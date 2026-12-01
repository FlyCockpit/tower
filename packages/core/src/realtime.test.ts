import { describe, expect, it, vi } from "vitest";
import {
  createRealtimeKitProvider,
  fetchCloudflareTurnCredentials,
  kickRealtimeParticipant,
  MAX_TURN_TTL_SECONDS,
  MIN_TURN_TTL_SECONDS,
  startRealtimeRecording,
  stopRealtimeRecording,
  transcribeAudioWithWhisper,
  verifyRealtimeKitWebhookSignature,
  WHISPER_MAX_AUDIO_BYTES,
  WHISPER_TRANSCRIPTION_MODEL,
  type WorkersAiBinding,
} from "./realtime.ts";

describe("@tower/core realtime (Cloudflare RealtimeKit & TURN)", () => {
  it("creates a meeting and mints participant tokens using Basic auth without leaking secrets", async () => {
    const secretApiKey = "super-secret-realtimekit-key-999";
    const orgId = "org-123";

    const fetchMock = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      expect(init?.redirect).toBe("manual");
      expect(init?.signal).toBeDefined();
      const headers = init?.headers as Record<string, string>;
      expect(headers.Authorization).toBe(`Basic ${btoa(`${orgId}:${secretApiKey}`)}`);

      if (String(url) === "https://api.realtime.cloudflare.com/v2/meetings") {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              id: "mtg_abc123",
              title: "Weekly Standup",
              status: "ACTIVE",
              created_at: "2026-11-28T15:00:00Z",
            },
          }),
          { status: 201 },
        );
      }

      if (
        String(url) === "https://api.realtime.cloudflare.com/v2/meetings/mtg_abc123/participants"
      ) {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              id: "part_01",
              token: "eyJhbGciOiJSUzI1NiJ9.participant-scoped-jwt",
            },
          }),
          { status: 201 },
        );
      }

      return new Response("Not found", { status: 404 });
    });

    const provider = createRealtimeKitProvider({
      auth: { kind: "basic", organizationId: orgId, apiKey: secretApiKey },
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const meeting = await provider.createMeeting({ title: "Weekly Standup" });
    expect(meeting).toEqual({
      meetingId: "mtg_abc123",
      title: "Weekly Standup",
      status: "ACTIVE",
      createdAt: "2026-11-28T15:00:00Z",
    });

    const participant = await provider.mintParticipantToken({
      meetingId: meeting.meetingId,
      participantName: "Alice",
      customParticipantId: "usr_alice",
      presetName: "group_call_host",
    });

    expect(participant).toEqual({
      participantId: "part_01",
      token: "eyJhbGciOiJSUzI1NiJ9.participant-scoped-jwt",
      presetName: "group_call_host",
      meetingId: "mtg_abc123",
    });

    // Verify server-side secret never leaks into serialized results
    expect(JSON.stringify({ meeting, participant })).not.toContain(secretApiKey);
  });

  it("supports Bearer auth with Cloudflare v4 accountId + appId endpoints", async () => {
    const fetchMock = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      expect(url).toBe(
        "https://api.cloudflare.com/client/v4/accounts/acct_1/realtime/kit/app_9/meetings",
      );
      const headers = init?.headers as Record<string, string>;
      expect(headers.Authorization).toBe("Bearer cf-bearer-secret");
      return new Response(
        JSON.stringify({
          success: true,
          result: { id: "mtg_v4_1", title: "Huddle", status: "ACTIVE" },
        }),
        { status: 200 },
      );
    });

    const provider = createRealtimeKitProvider({
      auth: { kind: "bearer", apiToken: "cf-bearer-secret" },
      accountId: "acct_1",
      appId: "app_9",
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const meeting = await provider.createMeeting({ title: "Huddle" });
    expect(meeting.meetingId).toBe("mtg_v4_1");
  });

  it("never leaks credentials in errors and rejects path-traversal meetingIds", async () => {
    const secretToken = "top-secret-bearer-token-xyz";
    const provider = createRealtimeKitProvider({
      auth: { kind: "bearer", apiToken: secretToken },
      fetchImpl: (async () =>
        new Response(`Unauthorized for ${secretToken}`, {
          status: 401,
        })) as unknown as typeof fetch,
    });

    await expect(provider.createMeeting({ title: "Blocked" })).rejects.toThrow(
      "Cloudflare RealtimeKit API error (HTTP 401)",
    );
    try {
      await provider.createMeeting({ title: "Blocked" });
    } catch (err) {
      expect(String(err)).not.toContain(secretToken);
    }

    await expect(
      provider.mintParticipantToken({
        meetingId: "../admin/secrets",
        participantName: "Eve",
        customParticipantId: "usr_eve",
        presetName: "guest",
      }),
    ).rejects.toThrow(/Invalid meetingId/);
  });

  it("fetches Cloudflare Managed Anycast TURN ICE credentials with bounded TTL (60-86400s)", async () => {
    const fetchMock = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      expect(url).toBe(
        "https://rtc.live.cloudflare.com/v1/turn/keys/turn-key-1/credentials/generate-ice-servers",
      );
      expect(init?.redirect).toBe("manual");
      expect(JSON.parse(String(init?.body))).toEqual({ ttl: 1800 });
      return new Response(
        JSON.stringify({
          iceServers: {
            urls: [
              "stun:stun.cloudflare.com:3478",
              "turn:turn.cloudflare.com:3478?transport=udp",
              "turns:turn.cloudflare.com:5349?transport=tcp",
            ],
            username: "u_temp_123",
            credential: "c_temp_456",
          },
        }),
        { status: 201 },
      );
    });

    const turnResult = await fetchCloudflareTurnCredentials(
      {
        turnTokenId: "turn-key-1",
        apiToken: "turn-api-secret",
        fetchImpl: fetchMock as unknown as typeof fetch,
      },
      { ttlSeconds: 1800 },
    );

    expect(turnResult.ttlSeconds).toBe(1800);
    expect(turnResult.iceServers).toHaveLength(1);
    expect(turnResult.iceServers[0]?.username).toBe("u_temp_123");
    expect(turnResult.iceServers[0]?.urls).toContain("stun:stun.cloudflare.com:3478");

    // Provider delegates getIceServers() to configured TURN credentials
    const provider = createRealtimeKitProvider({
      auth: { kind: "bearer", apiToken: "rtk-token" },
      turn: {
        turnTokenId: "turn-key-1",
        apiToken: "turn-api-secret",
        fetchImpl: fetchMock as unknown as typeof fetch,
      },
    });
    const servers = await provider.getIceServers({ ttlSeconds: 1800 });
    expect(servers).toHaveLength(1);
  });

  it("rejects out-of-range TURN TTL values", async () => {
    const fetchMock = vi.fn();
    const cfg = {
      turnTokenId: "turn-key-1",
      apiToken: "turn-api-secret",
      fetchImpl: fetchMock as unknown as typeof fetch,
    };

    await expect(
      fetchCloudflareTurnCredentials(cfg, { ttlSeconds: MIN_TURN_TTL_SECONDS - 1 }),
    ).rejects.toThrow(RangeError);
    await expect(
      fetchCloudflareTurnCredentials(cfg, { ttlSeconds: MAX_TURN_TTL_SECONDS + 1 }),
    ).rejects.toThrow(RangeError);
    await expect(fetchCloudflareTurnCredentials(cfg, { ttlSeconds: 120.5 })).rejects.toThrow(
      RangeError,
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("kicks an active RealtimeKit participant via active-session kick-participants API (HTTP 200)", async () => {
    const fetchMock = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      expect(String(url)).toBe(
        "https://api.realtime.cloudflare.com/v2/meetings/mtg_live_42/active-session/kick-participants",
      );
      expect(init?.method).toBe("POST");
      expect(init?.redirect).toBe("manual");
      expect(init?.signal).toBeDefined();
      const headers = init?.headers as Record<string, string>;
      expect(headers.Authorization).toBe("Bearer rtk-kick-secret");
      expect(JSON.parse(String(init?.body))).toEqual({
        custom_participant_ids: ["guest_99"],
      });
      return new Response(JSON.stringify({ success: true, data: { kicked: ["guest_99"] } }), {
        status: 200,
      });
    });

    const result = await kickRealtimeParticipant(
      { auth: { kind: "bearer", apiToken: "rtk-kick-secret" } },
      "mtg_live_42",
      "guest_99",
      fetchMock as unknown as typeof fetch,
    );

    expect(result).toEqual({
      revoked: true,
      status: 200,
    });

    // Also works through provider.kickParticipant()
    const provider = createRealtimeKitProvider({
      auth: { kind: "bearer", apiToken: "rtk-kick-secret" },
      fetchImpl: fetchMock as unknown as typeof fetch,
    });
    const delegated = await provider.kickParticipant?.("mtg_live_42", "guest_99");
    expect(delegated).toEqual({ revoked: true, status: 200 });
  });

  it("handles HTTP 404 gracefully when no active RealtimeKit session exists yet", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response(JSON.stringify({ success: false, error: "Active session not found" }), {
          status: 404,
        }),
    );

    const result = await kickRealtimeParticipant(
      { auth: { kind: "basic", organizationId: "org-1", apiKey: "secret-key-1" } },
      "mtg_waiting_1",
      "guest_waiting_7",
      fetchMock as unknown as typeof fetch,
    );

    expect(result.revoked).toBe(true);
    expect(result.status).toBe(404);
    expect(result.detail).toContain("No active RealtimeKit session");
  });

  it("reports upstream kick failures and network errors without leaking credentials", async () => {
    const secretToken = "super-secret-kick-bearer-987";

    const upstreamFail = vi.fn(
      async () => new Response(`Upstream error for ${secretToken}`, { status: 502 }),
    );
    const httpErr = await kickRealtimeParticipant(
      { auth: { kind: "bearer", apiToken: secretToken } },
      "mtg_err_1",
      "guest_err_1",
      upstreamFail as unknown as typeof fetch,
    );
    expect(httpErr.revoked).toBe(false);
    expect(httpErr.status).toBe(502);
    expect(httpErr.detail).toContain("HTTP 502");
    expect(JSON.stringify(httpErr)).not.toContain(secretToken);

    const networkFail = vi.fn(async () => {
      throw new Error(`socket hang up with ${secretToken}`);
    });
    const netErr = await kickRealtimeParticipant(
      { auth: { kind: "bearer", apiToken: secretToken } },
      "mtg_err_1",
      "guest_err_1",
      networkFail as unknown as typeof fetch,
    );
    expect(netErr.revoked).toBe(false);
    expect(netErr.status).toBe(0);
    expect(netErr.detail).toContain("network error or timeout");
    expect(JSON.stringify(netErr)).not.toContain(secretToken);

    await expect(
      kickRealtimeParticipant(
        { auth: { kind: "bearer", apiToken: secretToken } },
        "../admin",
        "guest_1",
        upstreamFail as unknown as typeof fetch,
      ),
    ).rejects.toThrow(/Invalid providerMeetingId/);
  });

  it("starts a RealtimeKit recording with Cloudflare v4 Bearer auth and v2 Basic auth", async () => {
    const v4Fetch = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      expect(String(url)).toBe(
        "https://api.cloudflare.com/client/v4/accounts/acct_42/realtime/kit/app_7/recordings",
      );
      expect(init?.method).toBe("POST");
      expect(init?.redirect).toBe("manual");
      expect(init?.signal).toBeDefined();
      const headers = init?.headers as Record<string, string>;
      expect(headers.Authorization).toBe("Bearer cf-v4-rec-token");
      expect(JSON.parse(String(init?.body))).toEqual({
        meeting_id: "mtg_rec_1",
        audio_only: true,
        file_name_prefix: "tower-standup",
        max_seconds: 3600,
        storage_config: { type: "r2", bucket: "tower-recordings" },
      });
      return new Response(
        JSON.stringify({
          success: true,
          result: {
            id: "rec_v4_99",
            status: "INVOKED",
            meeting_id: "mtg_rec_1",
          },
        }),
        { status: 201 },
      );
    });

    const v4Result = await startRealtimeRecording(
      {
        auth: { kind: "bearer", apiToken: "cf-v4-rec-token" },
        accountId: "acct_42",
        appId: "app_7",
        fetchImpl: v4Fetch as unknown as typeof fetch,
      },
      {
        meetingId: "mtg_rec_1",
        audioOnly: true,
        fileNamePrefix: "tower-standup",
        maxSeconds: 3600,
        storageConfig: { type: "r2", bucket: "tower-recordings" },
      },
    );
    expect(v4Result).toEqual({
      recordingId: "rec_v4_99",
      status: "INVOKED",
      meetingId: "mtg_rec_1",
    });

    const basicSecret = "basic-rec-secret-777";
    const basicFetch = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      expect(String(url)).toBe("https://api.realtime.cloudflare.com/v2/recordings");
      expect(init?.redirect).toBe("manual");
      const headers = init?.headers as Record<string, string>;
      expect(headers.Authorization).toBe(`Basic ${btoa(`org_basic:${basicSecret}`)}`);
      expect(JSON.parse(String(init?.body))).toEqual({
        meeting_id: "mtg_basic_2",
      });
      return new Response(
        JSON.stringify({
          success: true,
          data: {
            id: "rec_basic_88",
            status: "RECORDING",
            meeting_id: "mtg_basic_2",
          },
        }),
        { status: 200 },
      );
    });

    const basicResult = await startRealtimeRecording(
      {
        auth: { kind: "basic", organizationId: "org_basic", apiKey: basicSecret },
        fetchImpl: basicFetch as unknown as typeof fetch,
      },
      { meetingId: "mtg_basic_2" },
    );
    expect(basicResult).toEqual({
      recordingId: "rec_basic_88",
      status: "RECORDING",
      meetingId: "mtg_basic_2",
    });
    expect(JSON.stringify(basicResult)).not.toContain(basicSecret);
  });

  it("rejects 3xx redirects, non-2xx errors without leaking secrets, and invalid IDs in start/stop recording", async () => {
    const secretToken = "super-secret-rec-token-abc";

    const redirectFetch = vi.fn(
      async () =>
        new Response("", {
          status: 302,
          headers: { Location: "https://evil.example/steal" },
        }),
    );
    await expect(
      startRealtimeRecording(
        {
          auth: { kind: "bearer", apiToken: secretToken },
          fetchImpl: redirectFetch as unknown as typeof fetch,
        },
        { meetingId: "mtg_1" },
      ),
    ).rejects.toThrow(/redirect \(HTTP 302\)/i);

    const errFetch = vi.fn(
      async () => new Response(`Forbidden token ${secretToken}`, { status: 403 }),
    );
    try {
      await startRealtimeRecording(
        {
          auth: { kind: "bearer", apiToken: secretToken },
          fetchImpl: errFetch as unknown as typeof fetch,
        },
        { meetingId: "mtg_1" },
      );
      expect.unreachable("should have thrown");
    } catch (err) {
      expect(String(err)).toContain("HTTP 403");
      expect(String(err)).not.toContain(secretToken);
    }

    const stopFetch = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      expect(String(url)).toBe("https://api.realtime.cloudflare.com/v2/recordings/rec_live_55");
      expect(init?.method).toBe("PUT");
      expect(init?.redirect).toBe("manual");
      expect(init?.signal).toBeDefined();
      expect(JSON.parse(String(init?.body))).toEqual({ action: "stop" });
      return new Response(
        JSON.stringify({
          success: true,
          data: { id: "rec_live_55", status: "STOPPING" },
        }),
        { status: 200 },
      );
    });

    const stopped = await stopRealtimeRecording(
      {
        auth: { kind: "bearer", apiToken: secretToken },
        fetchImpl: stopFetch as unknown as typeof fetch,
      },
      "rec_live_55",
    );
    expect(stopped).toEqual({
      recordingId: "rec_live_55",
      status: "STOPPING",
    });

    await expect(
      stopRealtimeRecording(
        {
          auth: { kind: "bearer", apiToken: secretToken },
          fetchImpl: redirectFetch as unknown as typeof fetch,
        },
        "rec_live_55",
      ),
    ).rejects.toThrow(/redirect \(HTTP 302\)/i);

    await expect(
      stopRealtimeRecording(
        {
          auth: { kind: "bearer", apiToken: secretToken },
          fetchImpl: stopFetch as unknown as typeof fetch,
        },
        "../recordings/other",
      ),
    ).rejects.toThrow(/Invalid providerRecordingId/);
  });

  it("verifies RealtimeKit HMAC-SHA256 webhook signatures (hex, base64, sha256= prefix, tampered, missing)", async () => {
    const secret = "rtk-webhook-signing-secret-xyz";
    const payload = JSON.stringify({
      event: "recording.statusUpdate",
      recording: { id: "rec_1", status: "UPLOADED" },
    });
    const payloadBytes = new TextEncoder().encode(payload);

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const macBytes = new Uint8Array(await crypto.subtle.sign("HMAC", key, payloadBytes));
    const hexSig = Array.from(macBytes)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    let bin = "";
    for (const b of macBytes) bin += String.fromCharCode(b);
    const base64Sig = btoa(bin);

    // Valid hex & prefixed hex & uppercase hex
    expect(await verifyRealtimeKitWebhookSignature(payload, hexSig, secret)).toBe(true);
    expect(await verifyRealtimeKitWebhookSignature(payloadBytes, `sha256=${hexSig}`, secret)).toBe(
      true,
    );
    expect(
      await verifyRealtimeKitWebhookSignature(payload, `SHA256=${hexSig.toUpperCase()}`, secret),
    ).toBe(true);

    // Valid base64 & prefixed base64 & unpadded base64
    expect(await verifyRealtimeKitWebhookSignature(payload, base64Sig, secret)).toBe(true);
    expect(await verifyRealtimeKitWebhookSignature(payload, `sha256=${base64Sig}`, secret)).toBe(
      true,
    );
    expect(
      await verifyRealtimeKitWebhookSignature(payload, base64Sig.replace(/=+$/, ""), secret),
    ).toBe(true);

    // Tampered payload, tampered signature, wrong secret
    expect(await verifyRealtimeKitWebhookSignature(`${payload} `, hexSig, secret)).toBe(false);
    const flippedHex = `${hexSig.startsWith("0") ? "1" : "0"}${hexSig.slice(1)}`;
    expect(await verifyRealtimeKitWebhookSignature(payload, flippedHex, secret)).toBe(false);
    expect(await verifyRealtimeKitWebhookSignature(payload, hexSig, "wrong-secret")).toBe(false);

    // Fail-closed on empty/missing secret or header
    expect(await verifyRealtimeKitWebhookSignature(payload, "", secret)).toBe(false);
    expect(await verifyRealtimeKitWebhookSignature(payload, null, secret)).toBe(false);
    expect(await verifyRealtimeKitWebhookSignature(payload, undefined, secret)).toBe(false);
    expect(await verifyRealtimeKitWebhookSignature(payload, "sha256=", secret)).toBe(false);
    expect(await verifyRealtimeKitWebhookSignature(payload, hexSig, "")).toBe(false);
    expect(await verifyRealtimeKitWebhookSignature(payload, hexSig, "   ")).toBe(false);
  });

  it("transcribes audio with Workers AI Whisper Large v3 Turbo, enforces size caps, and chunk-encodes large buffers", async () => {
    // 150 KiB buffer exceeds typical JS Function.apply/spread call-stack limits (>65k args)
    const largeAudio = new Uint8Array(150_005);
    for (let i = 0; i < largeAudio.length; i++) {
      largeAudio[i] = (i * 31 + 17) & 0xff;
    }

    const aiRun = vi.fn(async (model: string, input: Record<string, unknown>) => {
      expect(model).toBe(WHISPER_TRANSCRIPTION_MODEL);
      expect(model).toBe("@cf/openai/whisper-large-v3-turbo");
      expect(input.language).toBe("en");
      expect(input.initial_prompt).toBe("Tower meeting notes");

      // Verify chunked base64 decodes back to the exact original 150,005 bytes
      const b64 = String(input.audio);
      const decodedBinary = atob(b64);
      expect(decodedBinary.length).toBe(largeAudio.length);
      expect(decodedBinary.charCodeAt(0)).toBe(largeAudio[0]);
      expect(decodedBinary.charCodeAt(12_288)).toBe(largeAudio[12_288]);
      expect(decodedBinary.charCodeAt(largeAudio.length - 1)).toBe(
        largeAudio[largeAudio.length - 1],
      );

      return {
        text: "  Hello from Tower meeting recording.  ",
        transcription_info: { language: "en" },
        segments: [
          { start: 0, end: 1.8, text: " Hello from Tower " },
          { start: 1.8, end: 3.4, text: "meeting recording." },
        ],
      };
    });

    const ai: WorkersAiBinding = { run: aiRun };
    const result = await transcribeAudioWithWhisper(ai, largeAudio, {
      language: "en",
      prompt: "Tower meeting notes",
    });

    expect(aiRun).toHaveBeenCalledTimes(1);
    expect(result).toEqual({
      model: "@cf/openai/whisper-large-v3-turbo",
      text: "Hello from Tower meeting recording.",
      wordCount: 5,
      language: "en",
      segments: [
        { start: 0, end: 1.8, text: "Hello from Tower" },
        { start: 1.8, end: 3.4, text: "meeting recording." },
      ],
    });

    // Rejects audio exceeding explicit maxBytes cap
    const neverCalledAi: WorkersAiBinding = { run: vi.fn() };
    await expect(
      transcribeAudioWithWhisper(neverCalledAi, new Uint8Array(2048), { maxBytes: 1024 }),
    ).rejects.toThrow(RangeError);
    expect(neverCalledAi.run).not.toHaveBeenCalled();

    // Rejects audio exceeding default 25 MiB hard cap (even if caller passes a larger maxBytes)
    const oversized = new Uint8Array(WHISPER_MAX_AUDIO_BYTES + 1);
    await expect(
      transcribeAudioWithWhisper(neverCalledAi, oversized, {
        maxBytes: WHISPER_MAX_AUDIO_BYTES + 1024,
      }),
    ).rejects.toThrow(RangeError);
    expect(neverCalledAi.run).not.toHaveBeenCalled();

    // Rejects empty audio
    await expect(transcribeAudioWithWhisper(neverCalledAi, new Uint8Array(0))).rejects.toThrow(
      /must not be empty/i,
    );
  });
});
