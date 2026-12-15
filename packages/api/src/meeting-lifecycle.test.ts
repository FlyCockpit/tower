import { registerHooks } from "node:module";
import { hashPassword, WHISPER_TRANSCRIPTION_MODEL } from "@tower/core";
import {
  AuthRepository,
  CalendarMeetingRepository,
  createLocalD1Database,
  MemoryR2Bucket,
  type TowerEnvBindings,
} from "@tower/db";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createTowerApi, ROUTE_POLICY_MANIFEST } from "./index.ts";

// Register Node ESM hooks + Vitest mocks so importing apps/web/src/worker.ts resolves Cloudflare/Astro virtual modules.
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "cloudflare:workers") {
      return {
        url: "data:text/javascript,export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }",
        shortCircuit: true,
      };
    }
    if (
      specifier === "@astrojs/cloudflare/handler" ||
      specifier.includes("@astrojs/cloudflare") ||
      specifier.startsWith("virtual:") ||
      specifier.startsWith("astro:")
    ) {
      return {
        url: "data:text/javascript,export async function handle() { return new Response('astro-fallback', { status: 200 }); } export function createApp() { return { match: () => null, render: async () => new Response('astro-fallback', { status: 200 }) }; } export default {};",
        shortCircuit: true,
      };
    }
    return nextResolve(specifier, context);
  },
});

vi.mock("cloudflare:workers", () => ({
  DurableObject: class MockDurableObject<E = unknown> {
    ctx: unknown;
    env: E;
    constructor(ctx: unknown, env: E) {
      this.ctx = ctx;
      this.env = env;
    }
  },
}));

vi.mock("@astrojs/cloudflare/handler", () => ({
  handle: async () => new Response("astro-fallback", { status: 200 }),
}));

if (typeof (globalThis as Record<string, unknown>).WebSocketRequestResponsePair === "undefined") {
  (globalThis as Record<string, unknown>).WebSocketRequestResponsePair = class {
    request: string;
    response: string;
    constructor(request: string, response: string) {
      this.request = request;
      this.response = response;
    }
  };
}

const TEST_KEK = "dGVzdC1rZWstbWVldGluZy1saWZlY3ljbGUtMzItYnl0ZXM=";
const TEST_BOOTSTRAP_SECRET = "test-bootstrap-secret-meeting-lifecycle";
const TEST_WEBHOOK_SECRET = "whsec_realtimekit_test_secret_2026";

type TestMeetingEnv = TowerEnvBindings & {
  TOWER_BOOTSTRAP_SECRET?: string;
  MEETING_ROOM_HUB?: DurableObjectNamespace;
};

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) throw new Error(`Missing tower_session cookie in: ${setCookie}`);
  return match[1];
}

async function bootstrapAdmin(api: ReturnType<typeof createTowerApi>) {
  const res = await api.request("https://tower.example.com/api/v1/auth/bootstrap", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: "host@tower.example.com",
      password: "StrongPassword!2026",
      displayName: "Host Operator",
      bootstrapSecret: TEST_BOOTSTRAP_SECRET,
    }),
  });
  expect(res.status).toBe(201);
  const body = (await res.json()) as { user: { id: string; displayName: string } };
  return {
    userId: body.user.id,
    displayName: body.user.displayName,
    cookie: extractSessionCookie(res),
  };
}

async function signRealtimeKitWebhook(rawBody: string, secret: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(rawBody)));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

function makeMockMeetingHub() {
  const events: Array<{ meetingId: string; url: string; body: Record<string, unknown> | null }> =
    [];
  const hub = {
    idFromName(name: string) {
      return name as unknown as DurableObjectId;
    },
    get(id: DurableObjectId) {
      const meetingId = String(id);
      return {
        async fetch(url: string, init?: RequestInit) {
          events.push({
            meetingId,
            url,
            body: init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : null,
          });
          return Response.json({ ok: true });
        },
      };
    },
  } as unknown as DurableObjectNamespace;
  return { hub, events };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Meeting lifecycle: recordings, opt-in Whisper transcription, webhooks, and 15m idle sweep", () => {
  it("registers all new meeting lifecycle and webhook routes in ROUTE_POLICY_MANIFEST with zero wildcards", () => {
    const byKey = new Map(ROUTE_POLICY_MANIFEST.map((r) => [`${r.method} ${r.path}`, r]));
    const expected: Array<{
      key: string;
      auth: string;
      scopes: readonly string[];
    }> = [
      {
        key: "GET /api/v1/meetings/capabilities",
        auth: "bearer_or_session",
        scopes: ["meetings:read"],
      },
      {
        key: "GET /api/v1/meetings/:id/recordings",
        auth: "bearer_or_session",
        scopes: ["meetings:read"],
      },
      {
        key: "GET /api/v1/meetings/:id/recordings/:recordingId/download",
        auth: "bearer_or_session",
        scopes: ["meetings:read"],
      },
      {
        key: "GET /api/v1/meetings/:id/recordings/:recordingId/transcript",
        auth: "bearer_or_session",
        scopes: ["meetings:read"],
      },
      {
        key: "POST /api/v1/meetings/:id/recordings/:recordingId/transcribe",
        auth: "bearer_or_session",
        scopes: ["meetings:write"],
      },
      {
        key: "POST /api/v1/webhooks/realtimekit",
        auth: "public",
        scopes: [],
      },
    ];

    for (const item of expected) {
      const entry = byKey.get(item.key);
      expect(entry, `Expected ${item.key} in ROUTE_POLICY_MANIFEST`).toBeDefined();
      expect(entry?.auth).toBe(item.auth);
      expect(entry?.scopes).toEqual(item.scopes);
      for (const scope of entry?.scopes ?? []) {
        expect(scope.includes("*")).toBe(false);
      }
    }
  });

  it("enforces strict global transcription opt-out when TOWER_ENABLE_TRANSCRIPTION is unset or false", async () => {
    for (const flagValue of [undefined, "false"] as const) {
      const db = createLocalD1Database({ migrate: true });
      const archiveBucket = new MemoryR2Bucket();
      const aiCalls: Array<{ model: string; input: Record<string, unknown> }> = [];

      const env: TestMeetingEnv = {
        TOWER_DB: db,
        ARCHIVE_BUCKET: archiveBucket,
        TOWER_KEK_PRIMARY: TEST_KEK,
        TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
        CF_REALTIME_WEBHOOK_SECRET: TEST_WEBHOOK_SECRET,
        ...(flagValue !== undefined ? { TOWER_ENABLE_TRANSCRIPTION: flagValue } : {}),
        AI: {
          async run(model, input) {
            aiCalls.push({ model, input });
            return { text: "Should never run when globally disabled" };
          },
        },
      };

      const sampleAudio = new Uint8Array([0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70]);
      const mockFetch: typeof fetch = async (input) => {
        const url =
          typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url === "https://recordings.cloudflare.example/rec-optout.mp4") {
          return new Response(sampleAudio, {
            status: 200,
            headers: { "Content-Type": "video/mp4" },
          });
        }
        return new Response("Not Found", { status: 404 });
      };

      const api = createTowerApi(() => env, {
        db,
        seedDemo: false,
        buckets: { ARCHIVE_BUCKET: archiveBucket },
        realtimeFetch: mockFetch,
      });
      const admin = await bootstrapAdmin(api);

      // Admin overview reports transcriptionGloballyEnabled: false
      const overviewRes = await api.request("https://tower.example.com/api/v1/admin/overview", {
        headers: { Cookie: admin.cookie },
      });
      expect(overviewRes.status).toBe(200);
      expect(
        ((await overviewRes.json()) as { transcriptionGloballyEnabled: boolean })
          .transcriptionGloballyEnabled,
      ).toBe(false);

      // Capabilities endpoint reports transcriptionGloballyEnabled: false
      const capRes = await api.request("https://tower.example.com/api/v1/meetings/capabilities", {
        headers: { Cookie: admin.cookie },
      });
      expect(capRes.status).toBe(200);
      expect(await capRes.json()).toMatchObject({
        realtimeConfigured: false,
        recordingSupported: false,
        transcriptionGloballyEnabled: false,
        transcriptionModel: WHISPER_TRANSCRIPTION_MODEL,
        aiBound: true,
        idleTimeoutMinutes: 15,
      });

      // Creating a meeting with transcriptionEnabled: true is rejected with 403
      const rejectCreate = await api.request("https://tower.example.com/api/v1/meetings", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ title: "Blocked Transcript Room", transcriptionEnabled: true }),
      });
      expect(rejectCreate.status).toBe(403);
      expect(await rejectCreate.json()).toMatchObject({
        code: "TRANSCRIPTION_GLOBALLY_DISABLED",
      });

      // Creating without transcriptionEnabled succeeds with transcriptionEnabled: false
      const okCreate = await api.request("https://tower.example.com/api/v1/meetings", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ title: "Standard Room" }),
      });
      expect(okCreate.status).toBe(201);
      const { meeting } = (await okCreate.json()) as {
        meeting: { id: string; transcriptionEnabled: boolean };
      };
      expect(meeting.transcriptionEnabled).toBe(false);

      // Moderate enable_transcription is rejected with 403
      const modReject = await api.request(
        `https://tower.example.com/api/v1/meetings/${meeting.id}/moderate`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: admin.cookie },
          body: JSON.stringify({ action: "enable_transcription" }),
        },
      );
      expect(modReject.status).toBe(403);
      expect(await modReject.json()).toMatchObject({
        code: "TRANSCRIPTION_GLOBALLY_DISABLED",
      });

      // Start recording and ingest signed webhook -> archived to R2, NEVER transcribed via AI
      const startRes = await api.request(
        `https://tower.example.com/api/v1/meetings/${meeting.id}/moderate`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: admin.cookie },
          body: JSON.stringify({ action: "start_recording" }),
        },
      );
      expect(startRes.status).toBe(200);
      const startJson = (await startRes.json()) as { recordingId: string };

      const webhookBody = JSON.stringify({
        event: "recording.statusUpdate",
        meetingId: meeting.id,
        status: "UPLOADED",
        download_url: "https://recordings.cloudflare.example/rec-optout.mp4",
        durationSeconds: 42,
      });
      const sig = await signRealtimeKitWebhook(webhookBody, TEST_WEBHOOK_SECRET);
      const hookRes = await api.request("https://tower.example.com/api/v1/webhooks/realtimekit", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "rtk-signature": sig,
        },
        body: webhookBody,
      });
      expect(hookRes.status).toBe(200);
      expect(aiCalls).toHaveLength(0);

      // Explicit POST /transcribe fails closed with 403
      const transcribeRes = await api.request(
        `https://tower.example.com/api/v1/meetings/${meeting.id}/recordings/${startJson.recordingId}/transcribe`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: admin.cookie },
          body: JSON.stringify({}),
        },
      );
      expect(transcribeRes.status).toBe(403);
      expect(await transcribeRes.json()).toMatchObject({
        code: "TRANSCRIPTION_GLOBALLY_DISABLED",
      });
      expect(aiCalls).toHaveLength(0);
    }
  });

  it("runs full opt-in recording, signed webhook archive, Whisper Large v3 Turbo transcription, download, and transcript decryption", async () => {
    const db = createLocalD1Database({ migrate: true });
    const archiveBucket = new MemoryR2Bucket();
    const { hub, events } = makeMockMeetingHub();
    const upstreamCalls: Array<{ method: string; url: string; body: unknown }> = [];
    const aiCalls: Array<{ model: string; input: Record<string, unknown> }> = [];

    const sampleRecordingBytes = new TextEncoder().encode(
      "FAKE-MP4-RECORDING-PAYLOAD-FOR-TOWER-ARCHIVE-VERIFICATION-2026",
    );
    const expectedTranscript = "Welcome to the quarterly Tower architecture review.";

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = init?.method ?? "GET";
      const parsedBody = init?.body ? JSON.parse(String(init.body)) : null;
      upstreamCalls.push({ method, url, body: parsedBody });

      if (method === "POST" && url.endsWith("/meetings")) {
        return Response.json({
          success: true,
          data: { id: "cf-rtk-mtg-900", title: "Architecture Review", status: "ACTIVE" },
        });
      }
      if (method === "POST" && url.endsWith("/meetings/cf-rtk-mtg-900/participants")) {
        return Response.json({
          success: true,
          data: { id: "cf-part-host", token: "rtk_jwt_host_token" },
        });
      }
      if (method === "POST" && url.endsWith("/recordings")) {
        return Response.json({
          success: true,
          data: { id: "cf-rec-777", status: "INVOKED", meeting_id: "cf-rtk-mtg-900" },
        });
      }
      if (method === "PUT" && url.endsWith("/recordings/cf-rec-777")) {
        return Response.json({
          success: true,
          data: { id: "cf-rec-777", status: "STOPPING" },
        });
      }
      if (method === "GET" && url === "https://recordings.cloudflare.example/cf-rec-777.mp4") {
        expect(init?.redirect).toBe("manual");
        return new Response(sampleRecordingBytes, {
          status: 200,
          headers: { "Content-Type": "video/mp4" },
        });
      }
      return new Response("Not Found", { status: 404 });
    };

    const env: TestMeetingEnv = {
      TOWER_DB: db,
      ARCHIVE_BUCKET: archiveBucket,
      TOWER_KEK_PRIMARY: TEST_KEK,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      TOWER_ENABLE_TRANSCRIPTION: "true",
      CF_ACCOUNT_ID: "acct_tower_1",
      CF_REALTIME_APP_ID: "app_tower_1",
      CF_REALTIME_API_TOKEN: "cf_rtk_secret_token",
      CF_REALTIME_WEBHOOK_SECRET: TEST_WEBHOOK_SECRET,
      MEETING_ROOM_HUB: hub,
      AI: {
        async run(model, input) {
          aiCalls.push({ model, input });
          return {
            text: expectedTranscript,
            language: "en",
            segments: [{ start: 0, end: 4.5, text: expectedTranscript }],
          };
        },
      },
    };

    const api = createTowerApi(() => env, {
      db,
      seedDemo: false,
      buckets: { ARCHIVE_BUCKET: archiveBucket },
      realtimeFetch: mockFetch,
    });
    const admin = await bootstrapAdmin(api);

    // 1. Capabilities reflect global opt-in + RealtimeKit + AI binding
    const capRes = await api.request("https://tower.example.com/api/v1/meetings/capabilities", {
      headers: { Cookie: admin.cookie },
    });
    expect(capRes.status).toBe(200);
    expect(await capRes.json()).toEqual({
      realtimeConfigured: true,
      recordingSupported: true,
      transcriptionGloballyEnabled: true,
      transcriptionModel: WHISPER_TRANSCRIPTION_MODEL,
      aiBound: true,
      idleTimeoutMinutes: 15,
    });

    // 2. Create room and enable transcription via moderation (broadcasts consent indicator)
    const createRes = await api.request("https://tower.example.com/api/v1/meetings", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: admin.cookie },
      body: JSON.stringify({ title: "Architecture Review", waitingRoomEnabled: false }),
    });
    expect(createRes.status).toBe(201);
    const { meeting } = (await createRes.json()) as { meeting: { id: string } };

    const enableTxRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${meeting.id}/moderate`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ action: "enable_transcription" }),
      },
    );
    expect(enableTxRes.status).toBe(200);
    expect(await enableTxRes.json()).toMatchObject({
      ok: true,
      action: "enable_transcription",
      transcriptionEnabled: true,
    });
    expect(
      events.some(
        (e) =>
          e.body?.type === "meeting.moderated" &&
          e.body?.action === "enable_transcription" &&
          e.body?.transcriptionEnabled === true,
      ),
    ).toBe(true);

    // 3. Mint host token to provision providerMeetingId
    const tokenRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${meeting.id}/token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ displayName: "Host Operator" }),
      },
    );
    expect(tokenRes.status).toBe(200);

    // 4. Start recording -> calls POST .../recordings & creates meeting_recordings row
    const startRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${meeting.id}/moderate`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ action: "start_recording" }),
      },
    );
    expect(startRes.status).toBe(200);
    const startJson = (await startRes.json()) as {
      ok: boolean;
      recordingEnabled: boolean;
      recordingId: string;
    };
    expect(startJson.recordingEnabled).toBe(true);
    expect(startJson.recordingId).toBeTruthy();

    const startCall = upstreamCalls.find(
      (c) => c.method === "POST" && c.url.endsWith("/recordings"),
    );
    expect(startCall).toBeDefined();
    expect(startCall?.body).toMatchObject({
      meeting_id: "cf-rtk-mtg-900",
      file_name_prefix: meeting.id,
    });

    // 5. Stop recording -> calls PUT .../recordings/cf-rec-777 { action: "stop" }
    const stopRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${meeting.id}/moderate`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ action: "stop_recording" }),
      },
    );
    expect(stopRes.status).toBe(200);
    const stopCall = upstreamCalls.find(
      (c) => c.method === "PUT" && c.url.endsWith("/recordings/cf-rec-777"),
    );
    expect(stopCall).toBeDefined();
    expect(stopCall?.body).toEqual({ action: "stop" });

    // 6. Webhook fails closed on invalid signature
    const webhookPayload = JSON.stringify({
      event: "recording.statusUpdate",
      recordingId: "cf-rec-777",
      meetingId: "cf-rtk-mtg-900",
      status: "UPLOADED",
      download_url: "https://recordings.cloudflare.example/cf-rec-777.mp4",
      durationSeconds: 185,
    });
    const badSigRes = await api.request("https://tower.example.com/api/v1/webhooks/realtimekit", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "rtk-signature": "0000000000000000000000000000000000000000000000000000000000000000",
      },
      body: webhookPayload,
    });
    expect(badSigRes.status).toBe(401);

    // 7. Signed webhook downloads recording, encrypts into R2 archive, runs Whisper, encrypts transcript in D1
    const validSig = await signRealtimeKitWebhook(webhookPayload, TEST_WEBHOOK_SECRET);
    const hookRes = await api.request("https://tower.example.com/api/v1/webhooks/realtimekit", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "rtk-signature": validSig,
      },
      body: webhookPayload,
    });
    expect(hookRes.status).toBe(200);
    expect(await hookRes.json()).toMatchObject({
      ok: true,
      event: "recording.statusUpdate",
      recordingId: startJson.recordingId,
      meetingId: meeting.id,
      status: "ready",
      transcriptStatus: "ready",
    });

    // Verify Whisper Large v3 Turbo was invoked
    expect(aiCalls).toHaveLength(1);
    expect(aiCalls[0]?.model).toBe(WHISPER_TRANSCRIPTION_MODEL);

    // Verify ciphertext at rest in R2 and D1 (no plaintext leakage)
    const r2Key = `recordings/${meeting.id}/${startJson.recordingId}.bin`;
    const rawR2Bytes = archiveBucket.getRawBytesForTesting(r2Key);
    expect(rawR2Bytes).not.toBeNull();
    expect(new TextDecoder().decode(rawR2Bytes ?? new Uint8Array())).not.toContain(
      "FAKE-MP4-RECORDING-PAYLOAD",
    );

    const dbRec = await db
      .prepare("SELECT transcript_text_encrypted, dek_wrapped FROM meeting_recordings WHERE id = ?")
      .bind(startJson.recordingId)
      .first<{ transcript_text_encrypted: string | null; dek_wrapped: string | null }>();
    expect(dbRec?.dek_wrapped).toBeTruthy();
    expect(dbRec?.transcript_text_encrypted).toBeTruthy();
    expect(dbRec?.transcript_text_encrypted).not.toContain(expectedTranscript);

    // 8. List recordings returns metadata ONLY (never raw dekWrapped or encrypted ciphertexts)
    const listRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${meeting.id}/recordings`,
      { headers: { Cookie: admin.cookie } },
    );
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as { recordings: Array<Record<string, unknown>> };
    expect(listJson.recordings).toHaveLength(1);
    expect(listJson.recordings[0]).toMatchObject({
      id: startJson.recordingId,
      status: "ready",
      sizeBytes: sampleRecordingBytes.byteLength,
      durationSeconds: 185,
      hasDownload: true,
      transcriptStatus: "ready",
      hasTranscript: true,
      transcriptLanguage: "en",
    });
    expect(listJson.recordings[0]?.dekWrapped).toBeUndefined();
    expect(listJson.recordings[0]?.transcriptDekWrapped).toBeUndefined();
    expect(listJson.recordings[0]?.transcriptTextEncrypted).toBeUndefined();

    // 9. GET .../download decrypts and streams exact recording bytes
    const downloadRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${meeting.id}/recordings/${startJson.recordingId}/download`,
      { headers: { Cookie: admin.cookie } },
    );
    expect(downloadRes.status).toBe(200);
    expect(downloadRes.headers.get("content-type")).toBe("video/mp4");
    expect(downloadRes.headers.get("content-disposition")).toContain("attachment;");
    const downloadedBytes = new Uint8Array(await downloadRes.arrayBuffer());
    expect(downloadedBytes).toEqual(sampleRecordingBytes);

    // 10. GET .../transcript decrypts and returns exact Whisper transcript
    const transcriptRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${meeting.id}/recordings/${startJson.recordingId}/transcript`,
      { headers: { Cookie: admin.cookie } },
    );
    expect(transcriptRes.status).toBe(200);
    expect(await transcriptRes.json()).toEqual({
      recordingId: startJson.recordingId,
      meetingId: meeting.id,
      status: "ready",
      language: "en",
      text: expectedTranscript,
      summary: null,
    });

    // 11. Manual POST .../transcribe re-transcribes cleanly with language hint
    const manualTxRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${meeting.id}/recordings/${startJson.recordingId}/transcribe`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ language: "en" }),
      },
    );
    expect(manualTxRes.status).toBe(200);
    expect(await manualTxRes.json()).toMatchObject({
      ok: true,
      recordingId: startJson.recordingId,
      status: "ready",
      model: WHISPER_TRANSCRIPTION_MODEL,
      text: expectedTranscript,
    });
    expect(aiCalls).toHaveLength(2);
    expect(aiCalls[1]?.input.language).toBe("en");

    // 12. Unsafe SSRF download URL in signed webhook is rejected with 400
    const ssrfPayload = JSON.stringify({
      event: "recording.statusUpdate",
      recordingId: "cf-rec-ssrf",
      meetingId: "cf-rtk-mtg-900",
      status: "UPLOADED",
      download_url: "http://169.254.169.254/latest/meta-data/",
    });
    const ssrfSig = await signRealtimeKitWebhook(ssrfPayload, TEST_WEBHOOK_SECRET);
    const ssrfRes = await api.request("https://tower.example.com/api/v1/webhooks/realtimekit", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "rtk-signature": ssrfSig,
      },
      body: ssrfPayload,
    });
    expect(ssrfRes.status).toBe(400);
    expect(await ssrfRes.json()).toMatchObject({ code: "UNSAFE_DOWNLOAD_URL" });

    // 13. Signed meeting.ended webhook marks active participants left and touches activity
    const endedPayload = JSON.stringify({
      event: "meeting.ended",
      meetingId: "cf-rtk-mtg-900",
    });
    const endedSig = await signRealtimeKitWebhook(endedPayload, TEST_WEBHOOK_SECRET);
    const endedRes = await api.request("https://tower.example.com/api/v1/webhooks/realtimekit", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "rtk-signature": endedSig,
      },
      body: endedPayload,
    });
    expect(endedRes.status).toBe(200);
    const activeLeftRow = await db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM meeting_participants WHERE meeting_id = ? AND left_at IS NULL",
      )
      .bind(meeting.id)
      .first<{ cnt: number }>();
    expect(activeLeftRow?.cnt).toBe(0);
  });

  it("sweeps empty meetings idle >= 15 minutes in worker scheduled(): ends ad-hoc, pauses scheduled, stops active recordings, and leaves active rooms untouched", async () => {
    const db = createLocalD1Database({ migrate: true });
    const calRepo = new CalendarMeetingRepository(db);
    const { hub, events } = makeMockMeetingHub();
    const stopCalls: Array<{ method: string; url: string; body: unknown }> = [];

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      stopCalls.push({
        method: init?.method ?? "GET",
        url,
        body: init?.body ? JSON.parse(String(init.body)) : null,
      });
      return Response.json({ success: true, data: { id: "cf-rec-idle-1", status: "STOPPING" } });
    });

    const nowMs = Date.parse("2026-12-01T12:00:00.000Z");
    const twentyMinAgoIso = new Date(nowMs - 20 * 60_000).toISOString();
    const futureScheduleIso = new Date(nowMs + 60 * 60_000).toISOString();

    // Seed host user for FK integrity
    await db
      .prepare(
        `INSERT INTO users (id, email, display_name, role, password_hash, auth_generation, created_at, updated_at)
         VALUES ('usr_host', 'host@tower.example.com', 'Host', 'super_admin', 'hash', 1, ?, ?)`,
      )
      .bind(twentyMinAgoIso, twentyMinAgoIso)
      .run();

    // 1. Ad-hoc empty room idle for 20 min with active recording -> should be ENDED and recording stopped
    const adhocRoom = await calRepo.createMeetingRoom({
      title: "Forgotten Ad-Hoc Call",
      hostUserId: "usr_host",
      recordingEnabled: true,
    });
    await db
      .prepare(
        `UPDATE meeting_rooms
         SET status = 'live', provider_meeting_id = 'cf-mtg-adhoc', last_activity_at = ?
         WHERE id = ?`,
      )
      .bind(twentyMinAgoIso, adhocRoom.id)
      .run();
    const activeRec = await calRepo.createMeetingRecording({
      meetingId: adhocRoom.id,
      providerRecordingId: "cf-rec-idle-1",
      status: "recording",
    });

    // 2. Scheduled empty room (future end time) idle for 20 min -> should be PAUSED to 'idle'
    const scheduledRoom = await calRepo.createMeetingRoom({
      title: "Upcoming All-Hands",
      hostUserId: "usr_host",
      scheduledEndAt: futureScheduleIso,
    });
    await db
      .prepare("UPDATE meeting_rooms SET status = 'live', last_activity_at = ? WHERE id = ?")
      .bind(twentyMinAgoIso, scheduledRoom.id)
      .run();

    // 3. Active room with a live admitted participant -> must remain UNTOUCHED ('live')
    const activeRoom = await calRepo.createMeetingRoom({
      title: "Active Ongoing Sync",
      hostUserId: "usr_host",
    });
    await db
      .prepare("UPDATE meeting_rooms SET status = 'live', last_activity_at = ? WHERE id = ?")
      .bind(twentyMinAgoIso, activeRoom.id)
      .run();
    await calRepo.joinMeetingParticipant({
      meetingId: activeRoom.id,
      userId: "usr_host",
      displayName: "Host",
      role: "host",
      admissionState: "admitted",
    });

    const workerModule = await import("../../../apps/web/src/worker.ts");
    const env: TestMeetingEnv = {
      TOWER_DB: db,
      TOWER_KEK_PRIMARY: TEST_KEK,
      CF_ACCOUNT_ID: "acct_sweep",
      CF_REALTIME_APP_ID: "app_sweep",
      CF_REALTIME_API_TOKEN: "token_sweep",
      MEETING_ROOM_HUB: hub,
    };

    await workerModule.default.scheduled(
      {
        cron: "*/15 * * * *",
        scheduledTime: nowMs,
        noRetry() {},
      } as ScheduledController,
      env,
    );

    const adhocAfter = await calRepo.getMeetingRoomRowOnly(adhocRoom.id);
    const scheduledAfter = await calRepo.getMeetingRoomRowOnly(scheduledRoom.id);
    const activeAfter = await calRepo.getMeetingRoomRowOnly(activeRoom.id);
    const recAfter = await calRepo.getMeetingRecordingById(activeRec.id);

    expect(adhocAfter?.status).toBe("ended");
    expect(adhocAfter?.recordingEnabled).toBe(false);
    expect(scheduledAfter?.status).toBe("idle");
    expect(scheduledAfter?.recordingEnabled).toBe(false);
    expect(activeAfter?.status).toBe("live");

    // Active recording stopped upstream and transitioned to processing
    expect(stopCalls).toHaveLength(1);
    expect(stopCalls[0]?.method).toBe("PUT");
    expect(stopCalls[0]?.url).toContain("/recordings/cf-rec-idle-1");
    expect(stopCalls[0]?.body).toEqual({ action: "stop" });
    expect(recAfter?.status).toBe("processing");
    expect(recAfter?.endedAt).toBeTruthy();

    // MEETING_ROOM_HUB received end_meeting and pause_meeting broadcasts (none for active room)
    expect(events).toContainEqual(
      expect.objectContaining({
        meetingId: adhocRoom.id,
        body: expect.objectContaining({
          type: "meeting.moderated",
          action: "end_meeting",
          status: "ended",
          recordingEnabled: false,
        }),
      }),
    );
    expect(events).toContainEqual(
      expect.objectContaining({
        meetingId: scheduledRoom.id,
        body: expect.objectContaining({
          type: "meeting.moderated",
          action: "pause_meeting",
          status: "idle",
          recordingEnabled: false,
        }),
      }),
    );
    expect(events.some((e) => e.meetingId === activeRoom.id)).toBe(false);
  });
});

describe("Persistent meeting chat (lazy channels, admitted guests, 1:1 DM reuse & privacy guard)", () => {
  it("registers GET and POST /api/v1/meetings/:id/messages in ROUTE_POLICY_MANIFEST", () => {
    const byKey = new Map(ROUTE_POLICY_MANIFEST.map((r) => [`${r.method} ${r.path}`, r]));
    expect(byKey.get("GET /api/v1/meetings/:id/messages")?.action).toBe("meetings.messages.list");
    expect(byKey.get("POST /api/v1/meetings/:id/messages")?.action).toBe("meetings.messages.post");
  });

  it("lazily creates a private meeting channel on first message and gates guest access strictly to admitted live calls", async () => {
    const db = createLocalD1Database({ migrate: true });
    const { hub: meetingHub, events: meetingEvents } = makeMockMeetingHub();
    const env: TestMeetingEnv = {
      TOWER_DB: db,
      TOWER_KEK_PRIMARY: TEST_KEK,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      MEETING_ROOM_HUB: meetingHub,
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });
    const host = await bootstrapAdmin(api);

    // 1. Create a meeting room with waiting room enabled
    const createRes = await api.request("https://tower.example.com/api/v1/meetings", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: host.cookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({
        title: "Customer Onboarding Sync",
        waitingRoomEnabled: true,
        allowGuests: true,
      }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as { meeting: { id: string } };
    const roomId = created.meeting.id;

    // 2. Reading chat before first message does NOT create a channel (lazy creation)
    const emptyRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/messages`,
      {
        headers: { Cookie: host.cookie },
      },
    );
    expect(emptyRes.status).toBe(200);
    const emptyJson = (await emptyRes.json()) as { channel: unknown; messages: unknown[] };
    expect(emptyJson.channel).toBeNull();
    expect(emptyJson.messages).toEqual([]);

    // 3. Guest joins waiting room -> cannot read or post messages yet (403)
    const guestJoinRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "External Alex" }),
      },
    );
    expect(guestJoinRes.status).toBe(200);
    const guestJoin = (await guestJoinRes.json()) as {
      status: string;
      participantId: string;
      guestToken: string;
    };
    expect(guestJoin.status).toBe("waiting");

    const waitingReadRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/messages`,
      { headers: { "X-Tower-Guest-Token": guestJoin.guestToken } },
    );
    expect(waitingReadRes.status).toBe(403);

    const waitingPostRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/messages`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Tower-Guest-Token": guestJoin.guestToken,
        },
        body: JSON.stringify({ body: "Can anyone hear me?" }),
      },
    );
    expect(waitingPostRes.status).toBe(403);

    // 4. Host admits guest -> guest sends first message -> lazily creates private meeting channel with authorType="guest"
    const admitRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/participants/${guestJoin.participantId}/admit`,
      {
        method: "POST",
        headers: { Cookie: host.cookie, Origin: "https://tower.example.com" },
      },
    );
    expect(admitRes.status).toBe(200);

    const guestMsgRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/messages`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Tower-Guest-Token": guestJoin.guestToken,
        },
        body: JSON.stringify({ body: "Here is the deck link!" }),
      },
    );
    expect(guestMsgRes.status).toBe(201);
    const guestMsgJson = (await guestMsgRes.json()) as {
      channel: { id: string; slug: string; kind: string };
      message: { id: string; authorType: string; authorName: string; body: string };
    };
    expect(guestMsgJson.channel.kind).toBe("private");
    expect(guestMsgJson.message.authorType).toBe("guest");
    expect(guestMsgJson.message.authorName).toBe("External Alex");
    expect(guestMsgJson.message.body).toBe("Here is the deck link!");
    expect(
      meetingEvents.some((e) => e.meetingId === roomId && e.body?.type === "meeting.chat.message"),
    ).toBe(true);

    // 5. Host replies; guest sees both messages while still admitted
    const hostMsgRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/messages`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: host.cookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ body: "Thanks Alex, got it!" }),
      },
    );
    expect(hostMsgRes.status).toBe(201);

    const guestListRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/messages`,
      { headers: { "X-Tower-Guest-Token": guestJoin.guestToken } },
    );
    expect(guestListRes.status).toBe(200);
    const guestListJson = (await guestListRes.json()) as {
      messages: Array<{ body: string; authorType: string }>;
    };
    expect(guestListJson.messages.map((m) => m.body)).toEqual([
      "Here is the deck link!",
      "Thanks Alex, got it!",
    ]);

    // 6. Guest leaves -> guest can no longer read or send messages (403)
    const leaveRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/leave`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestToken: guestJoin.guestToken }),
      },
    );
    expect(leaveRes.status).toBe(200);

    const afterLeaveGuestRead = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/messages`,
      { headers: { "X-Tower-Guest-Token": guestJoin.guestToken } },
    );
    expect(afterLeaveGuestRead.status).toBe(403);

    // 7. Host ends meeting -> host still sees full history in Messages AND can send post-meeting follow-ups
    const endRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/moderate`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: host.cookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ action: "end_meeting" }),
      },
    );
    expect(endRes.status).toBe(200);

    const postMeetingChannelMsgs = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${guestMsgJson.channel.id}/messages`,
      { headers: { Cookie: host.cookie } },
    );
    expect(postMeetingChannelMsgs.status).toBe(200);
    const postMeetingJson = (await postMeetingChannelMsgs.json()) as {
      messages: Array<{ body: string; authorType: string }>;
    };
    expect(postMeetingJson.messages).toHaveLength(2);
    expect(postMeetingJson.messages[0]?.authorType).toBe("guest");
  });

  it("reuses an existing 1:1 DM for 2 workspace users and switches to a private meeting channel without leaking DM history if a guest joins", async () => {
    const db = createLocalD1Database({ migrate: true });
    const env: TestMeetingEnv = {
      TOWER_DB: db,
      TOWER_KEK_PRIMARY: TEST_KEK,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });
    const host = await bootstrapAdmin(api);

    // Create a second workspace user (Bob) and sign in
    const authRepo = new AuthRepository(db);
    const bobUser = await authRepo.createUser({
      email: "bob@tower.example.com",
      displayName: "Bob Teammate",
      passwordHash: await hashPassword("BobPassword!2026"),
      role: "user",
    });

    const bobLoginRes = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "bob@tower.example.com", password: "BobPassword!2026" }),
    });
    expect(bobLoginRes.status).toBe(200);
    const bobCookie = extractSessionCookie(bobLoginRes);

    // Create an existing 1:1 DM between Host and Bob with a private message
    const dmRes = await api.request("https://tower.example.com/api/v1/chat/channels", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: host.cookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({
        name: "Host & Bob",
        slug: "dm-host-bob",
        kind: "dm",
        memberUserIds: [bobUser.id],
      }),
    });
    expect(dmRes.status).toBe(201);
    const dmChannel = ((await dmRes.json()) as { channel: { id: string; slug: string } }).channel;

    const secretDmMsgRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${dmChannel.id}/messages`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: host.cookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ body: "TOP SECRET 1:1 DM NOTE" }),
      },
    );
    expect(secretDmMsgRes.status).toBe(201);

    // Create a standalone 1:1 meeting (no waiting room) and have Host + Bob join
    const mtgRes = await api.request("https://tower.example.com/api/v1/meetings", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: host.cookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({
        title: "Host + Bob 1:1",
        waitingRoomEnabled: false,
        allowGuests: true,
      }),
    });
    expect(mtgRes.status).toBe(201);
    const roomId = ((await mtgRes.json()) as { meeting: { id: string } }).meeting.id;

    expect(
      (
        await api.request(`https://tower.example.com/api/v1/meetings/${roomId}/token`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Cookie: host.cookie,
            Origin: "https://tower.example.com",
          },
          body: JSON.stringify({}),
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await api.request(`https://tower.example.com/api/v1/meetings/${roomId}/token`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Cookie: bobCookie,
            Origin: "https://tower.example.com",
          },
          body: JSON.stringify({}),
        })
      ).status,
    ).toBe(200);

    // First message in the 1:1 meeting reuses the existing 1:1 DM!
    const firstMsgRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/messages`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: bobCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ body: "Meeting note in our 1:1 DM" }),
      },
    );
    expect(firstMsgRes.status).toBe(201);
    const firstMsg = (await firstMsgRes.json()) as { channel: { id: string; kind: string } };
    expect(firstMsg.channel.id).toBe(dmChannel.id);
    expect(firstMsg.channel.kind).toBe("dm");

    // Now an external guest joins the meeting
    const guestJoinRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "Late Guest" }),
      },
    );
    expect(guestJoinRes.status).toBe(200);
    const guest = (await guestJoinRes.json()) as { status: string; guestToken: string };
    expect(guest.status).toBe("admitted");

    // DM privacy guard: guest reading chat MUST NOT see prior 1:1 DM messages
    const guestReadRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/messages`,
      { headers: { "X-Tower-Guest-Token": guest.guestToken } },
    );
    expect(guestReadRes.status).toBe(200);
    const guestReadJson = (await guestReadRes.json()) as {
      channel: unknown;
      messages: Array<{ body: string }>;
    };
    expect(guestReadJson.channel).toBeNull();
    expect(guestReadJson.messages).toEqual([]);

    // Guest sending a message cleanly forks to a dedicated private meeting channel (original DM untouched)
    const guestSendRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/messages`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Tower-Guest-Token": guest.guestToken,
        },
        body: JSON.stringify({ body: "Hi everyone!" }),
      },
    );
    expect(guestSendRes.status).toBe(201);
    const guestSendJson = (await guestSendRes.json()) as {
      channel: { id: string; kind: string };
    };
    expect(guestSendJson.channel.id).not.toBe(dmChannel.id);
    expect(guestSendJson.channel.kind).toBe("private");

    // Verify guest only sees messages in the new private channel, never the secret DM note
    const guestReadAfterSend = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/messages`,
      { headers: { "X-Tower-Guest-Token": guest.guestToken } },
    );
    const guestAfterJson = (await guestReadAfterSend.json()) as {
      messages: Array<{ body: string }>;
    };
    expect(guestAfterJson.messages.map((m) => m.body)).toEqual(["Hi everyone!"]);
  });
});
