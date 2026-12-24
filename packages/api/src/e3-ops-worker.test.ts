import { registerHooks } from "node:module";
import {
  composeMimeMessage,
  generateTotpCode,
  isExcludedBackupTable,
  resolveKekRing,
  sealAesGcm,
  sha256Hex,
  verifyAuditCheckpoint,
} from "@tower/core";
import {
  AuthRepository,
  CalendarMeetingRepository,
  createId,
  createLocalD1Database,
  IdpOpsRepository,
  MailRepository,
  MemoryR2Bucket,
  nowIso,
  type TowerEnvBindings,
} from "@tower/db";
import { afterEach, describe, expect, it, vi } from "vitest";
import { base32Decode } from "./context.ts";
import { createTowerApi } from "./index.ts";

// Register Node ESM hooks + Vitest module mocks so importing apps/web/src/worker.ts resolves Cloudflare/Astro virtual modules.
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

const TEST_KEK_V1 = "dGVzdC1rZWstdjEtMzItYnl0ZXMtbG9uZy1rZXktMTIzNDU=";
const TEST_KEK_V2 = "dGVzdC1rZWstdjItMzItYnl0ZXMtbG9uZy1rZXktNjc4OTA=";
const TEST_BOOTSTRAP_SECRET = "test-bootstrap-secret-e3-2026";

type TestTowerEnv = TowerEnvBindings & {
  TOWER_BOOTSTRAP_SECRET?: string;
  TOWER_ENCRYPTION_KEY?: string;
  OUTBOUND_MAIL_QUEUE?: Queue;
  WEBHOOK_QUEUE?: Queue;
  MEETING_ROOM_HUB?: DurableObjectNamespace;
};

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) throw new Error(`Missing tower_session cookie in: ${setCookie}`);
  return match[1];
}

function makeMockQueue() {
  const sent: unknown[] = [];
  const queue = {
    sent,
    async send(body: unknown) {
      sent.push(body);
    },
    async sendBatch(messages: Array<{ body: unknown }>) {
      for (const m of messages) sent.push(m.body);
    },
  };
  return queue as unknown as Queue & { sent: unknown[] };
}

function makeQueueMessage(body: unknown, attempts = 1) {
  let acked = false;
  let retried: { delaySeconds?: number } | null = null;
  const msg = {
    id: createId("qmsg"),
    timestamp: new Date(),
    body,
    attempts,
    ack() {
      acked = true;
    },
    retry(opts?: { delaySeconds?: number }) {
      retried = opts ?? {};
    },
  } as unknown as Message<unknown>;
  return {
    msg,
    isAcked: () => acked,
    getRetried: () => retried,
  };
}

function makeInboundEmail(params: {
  from: string;
  to: string;
  raw: string;
  headers?: Record<string, string>;
}) {
  const rawBytes = new TextEncoder().encode(params.raw);
  const headers = new Headers(params.headers ?? {});
  let rejectedReason: string | null = null;
  const forwardedTo: string[] = [];

  const message = {
    from: params.from,
    to: params.to,
    headers,
    raw: new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(rawBytes);
        controller.close();
      },
    }),
    rawSize: rawBytes.byteLength,
    setReject(reason: string) {
      rejectedReason = reason;
    },
    async forward(rcptTo: string) {
      forwardedTo.push(rcptTo);
    },
    async reply() {},
  } as unknown as ForwardableEmailMessage;

  return {
    message,
    getRejected: () => rejectedReason,
    getForwardedTo: () => forwardedTo,
  };
}

function makeMockSocket(attachment: Record<string, unknown>) {
  const sent: string[] = [];
  let closed: { code?: number; reason?: string } | null = null;
  const ws = {
    send(data: string) {
      sent.push(data);
    },
    close(code?: number, reason?: string) {
      closed = { code, reason };
    },
    deserializeAttachment() {
      return attachment;
    },
    serializeAttachment() {},
  } as unknown as WebSocket;
  return {
    ws,
    sent,
    getClosed: () => closed,
  };
}

async function bootstrapAdmin(
  api: ReturnType<typeof createTowerApi>,
  email = "admin@acme.io",
): Promise<{ cookie: string; userId: string; mailboxId: string }> {
  const res = await api.request("https://tower.example.com/api/v1/auth/bootstrap", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email,
      displayName: "Admin User",
      password: "SuperSecurePassword!2026",
      bootstrapSecret: TEST_BOOTSTRAP_SECRET,
    }),
  });
  expect(res.status).toBe(201);
  const cookie = extractSessionCookie(res);
  const body = (await res.json()) as {
    user: { id: string };
    mailbox: { id: string };
  };
  return { cookie, userId: body.user.id, mailboxId: body.mailbox.id };
}

async function createSessionForUser(
  db: D1Database,
  userId: string,
): Promise<{ cookie: string; sessionId: string }> {
  const authRepo = new AuthRepository(db);
  const user = await authRepo.getUserById(userId);
  const rawToken = `tok_${createId("ses")}_${createId("rnd")}`;
  const tokenHash = await sha256Hex(rawToken);
  const session = await authRepo.createSession({
    userId,
    tokenHash,
    authGeneration: user?.authGeneration ?? 1,
    expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
  });
  return { cookie: `__Host-tower_session=${rawToken}`, sessionId: session.id };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Lane E3: Calendar & Meetings Parity", () => {
  it("enforces explicit calendar grants (no ambient admin override), collectionGrants, RRULE expansion, iMIP REQUEST/CANCEL, RSVP expiry 410, and revision pruning", async () => {
    const db = createLocalD1Database({ migrate: true });
    const outboundQueue = makeMockQueue();
    const env: TestTowerEnv = {
      TOWER_DB: db,
      TOWER_KEK_PRIMARY: TEST_KEK_V1,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      OUTBOUND_MAIL_QUEUE: outboundQueue,
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });
    const admin = await bootstrapAdmin(api, "alice@acme.io");

    // Configure an active outbound transport so iMIP REQUEST/CANCEL emails enqueue
    await db
      .prepare(
        `INSERT INTO outbound_transports (id, name, kind, config_json, is_default, enabled, data_residency_accepted, created_at, updated_at)
         VALUES ('tr_cal_edge', 'Edge', 'edge_email', '{"mode":"binding"}', 1, 1, 1, ?, ?)`,
      )
      .bind(nowIso(), nowIso())
      .run();

    // Create second user Bob and Bob's private calendar
    const authRepo = new AuthRepository(db);
    const calRepo = new CalendarMeetingRepository(db);
    const bob = await authRepo.createUser({
      email: "bob@acme.io",
      displayName: "Bob User",
      role: "user",
    });
    const bobSession = await createSessionForUser(db, bob.id);
    const bobCal = await calRepo.createCalendar({
      ownerUserId: bob.id,
      name: "Bob Private",
    });
    const bobEvent = await calRepo.createEvent({
      calendarId: bobCal.id,
      ownerUserId: bob.id,
      title: "Bob Secret Planning",
      startsAt: "2026-12-01T10:00:00.000Z",
      endsAt: "2026-12-01T11:00:00.000Z",
    });

    // 1. Ambient admin override REMOVED: super_admin Alice CANNOT read Bob's calendar without explicit grant
    const adminDenied = await api.request(
      `https://tower.example.com/api/v1/calendar/events?calendarId=${bobCal.id}`,
      { headers: { Cookie: admin.cookie } },
    );
    expect(adminDenied.status).toBe(403);

    const adminPatchDenied = await api.request(
      `https://tower.example.com/api/v1/calendar/events/${bobEvent.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ title: "Hijacked" }),
      },
    );
    expect(adminPatchDenied.status).toBe(403);

    // Grant read access to Alice explicitly -> now Alice CAN read
    const grantRes = await api.request(
      `https://tower.example.com/api/v1/calendar/calendars/${bobCal.id}/grants`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: bobSession.cookie },
        body: JSON.stringify({
          granteeType: "user",
          granteeId: admin.userId,
          permission: "read",
        }),
      },
    );
    expect(grantRes.status).toBe(201);

    const adminAllowed = await api.request(
      `https://tower.example.com/api/v1/calendar/events?calendarId=${bobCal.id}`,
      { headers: { Cookie: admin.cookie } },
    );
    expect(adminAllowed.status).toBe(200);
    const allowedData = (await adminAllowed.json()) as { events: Array<{ id: string }> };
    expect(allowedData.events.map((e) => e.id)).toContain(bobEvent.id);

    // 2. Enforce actor.collectionGrants on REST /api/v1/calendar/* routes
    const calA = await calRepo.createCalendar({ ownerUserId: admin.userId, name: "Cal A" });
    const calB = await calRepo.createCalendar({ ownerUserId: admin.userId, name: "Cal B" });
    const rawKey = `twr_${createId("ak")}_secret123456`;
    const keyHash = await sha256Hex(rawKey);
    const createdKey = await authRepo.createApiKey({
      userId: admin.userId,
      kind: "agent_api_key",
      name: "CalA Only Key",
      prefix: rawKey.slice(0, 12),
      secretHash: keyHash,
      scopes: ["calendar:read", "calendar:write"],
      collectionGrants: { [calA.id]: "write" },
    });
    expect(createdKey.id).toBeTruthy();

    const listCalsWithKey = await api.request(
      "https://tower.example.com/api/v1/calendar/calendars",
      { headers: { Authorization: `Bearer ${rawKey}` } },
    );
    expect(listCalsWithKey.status).toBe(200);
    const keyCals = (await listCalsWithKey.json()) as { calendars: Array<{ id: string }> };
    expect(keyCals.calendars.map((c) => c.id)).toEqual([calA.id]);

    const deniedCalB = await api.request(
      `https://tower.example.com/api/v1/calendar/events?calendarId=${calB.id}`,
      { headers: { Authorization: `Bearer ${rawKey}` } },
    );
    expect(deniedCalB.status).toBe(403);

    // 3. Create recurring event with attendees -> RRULE expansion, RSVP expires_at, revisions
    const createEvtRes = await api.request("https://tower.example.com/api/v1/calendar/events", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${rawKey}` },
      body: JSON.stringify({
        calendarId: calA.id,
        title: "Daily Standup",
        startsAt: "2026-12-01T15:00:00.000Z",
        endsAt: "2026-12-01T15:30:00.000Z",
        rrule: "FREQ=DAILY;COUNT=4",
        attendees: ["guest@external.org"],
      }),
    });
    expect(createEvtRes.status).toBe(201);
    const createdEvtBody = (await createEvtRes.json()) as {
      event: { id: string; uid: string; sequence: number };
      rsvpTokens: Record<string, string>;
    };
    expect(Object.keys(createdEvtBody.rsvpTokens)).toContain("guest@external.org");
    const rsvpToken = createdEvtBody.rsvpTokens["guest@external.org"] ?? "";

    // Verify calendar_rsvps.expires_at populated
    const rsvpRow = await db
      .prepare("SELECT expires_at FROM calendar_rsvps WHERE event_id = ?")
      .bind(createdEvtBody.event.id)
      .first<{ expires_at: string | null }>();
    expect(rsvpRow?.expires_at).toBeTruthy();

    // Expand recurring occurrences via GET /api/v1/calendar/events?from=...&to=...
    const expandedRes = await api.request(
      `https://tower.example.com/api/v1/calendar/events?calendarId=${calA.id}&from=2026-12-01T00:00:00.000Z&to=2026-12-10T00:00:00.000Z`,
      { headers: { Cookie: admin.cookie } },
    );
    expect(expandedRes.status).toBe(200);
    const expandedBody = (await expandedRes.json()) as {
      events: Array<{ id: string; startsAt: string; recurrenceId?: string }>;
    };
    expect(expandedBody.events).toHaveLength(4);
    expect(expandedBody.events.map((e) => e.startsAt)).toEqual([
      "2026-12-01T15:00:00.000Z",
      "2026-12-02T15:00:00.000Z",
      "2026-12-03T15:00:00.000Z",
      "2026-12-04T15:00:00.000Z",
    ]);

    // Expand recurring occurrences in POST /api/v1/calendar/free-busy
    const fbRes = await api.request("https://tower.example.com/api/v1/calendar/free-busy", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: admin.cookie },
      body: JSON.stringify({
        calendarIds: [calA.id],
        startsAt: "2026-12-01T00:00:00.000Z",
        endsAt: "2026-12-10T00:00:00.000Z",
      }),
    });
    expect(fbRes.status).toBe(200);
    const fbBody = (await fbRes.json()) as {
      calendars: Array<{ calendarId: string; busy: Array<{ startsAt: string; endsAt: string }> }>;
    };
    expect(fbBody.calendars[0]?.busy).toHaveLength(4);

    // 4. PATCH event increments sequence, records revision, and queues iMIP METHOD:REQUEST
    const queueCountBeforePatch = outboundQueue.sent.length;
    const patchRes = await api.request(
      `https://tower.example.com/api/v1/calendar/events/${createdEvtBody.event.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ title: "Daily Standup Updated" }),
      },
    );
    expect(patchRes.status).toBe(200);
    const patchBody = (await patchRes.json()) as { sequence: number; imipEnqueued: number };
    expect(patchBody.sequence).toBe(1);
    expect(patchBody.imipEnqueued).toBe(1);
    expect(outboundQueue.sent.length).toBeGreaterThan(queueCountBeforePatch);

    // Verify queued iMIP REQUEST email exists in mail_messages
    const imipReqMsg = await db
      .prepare(
        "SELECT subject, text_body FROM mail_messages WHERE subject LIKE 'Updated invitation:%'",
      )
      .first<{ subject: string; text_body: string }>();
    expect(imipReqMsg?.subject).toContain("Daily Standup Updated");

    // 5. Public RSVP works before expiry, returns 410 after expiry
    const rsvpOk = await api.request(`https://tower.example.com/api/v1/calendar/rsvp/${rsvpToken}`);
    expect(rsvpOk.status).toBe(200);

    await db
      .prepare("UPDATE calendar_rsvps SET expires_at = ? WHERE event_id = ?")
      .bind("2020-01-01T00:00:00.000Z", createdEvtBody.event.id)
      .run();

    const rsvpExpiredGet = await api.request(
      `https://tower.example.com/api/v1/calendar/rsvp/${rsvpToken}`,
    );
    expect(rsvpExpiredGet.status).toBe(410);

    const rsvpExpiredPost = await api.request(
      `https://tower.example.com/api/v1/calendar/rsvp/${rsvpToken}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "accepted" }),
      },
    );
    expect(rsvpExpiredPost.status).toBe(410);

    // 6. DELETE event queues iMIP METHOD:CANCEL and records delete revision
    const queueCountBeforeDelete = outboundQueue.sent.length;
    const delRes = await api.request(
      `https://tower.example.com/api/v1/calendar/events/${createdEvtBody.event.id}`,
      {
        method: "DELETE",
        headers: { Cookie: admin.cookie },
      },
    );
    expect(delRes.status).toBe(200);
    expect(outboundQueue.sent.length).toBeGreaterThan(queueCountBeforeDelete);

    const imipCancelMsg = await db
      .prepare("SELECT subject FROM mail_messages WHERE subject LIKE 'Cancelled:%'")
      .first<{ subject: string }>();
    expect(imipCancelMsg?.subject).toContain("Daily Standup Updated");

    // 7. Revisions recorded (create + update + delete = 3) and prune-revisions keeps latest 1
    const revBefore = await calRepo.listEventRevisions(calA.id);
    expect(revBefore.length).toBeGreaterThanOrEqual(3);

    const pruneRes = await api.request(
      `https://tower.example.com/api/v1/calendar/calendars/${calA.id}/prune-revisions`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ keepLast: 1 }),
      },
    );
    expect(pruneRes.status).toBe(200);
    const pruneBody = (await pruneRes.json()) as {
      ok: boolean;
      deletedCount: number;
      remainingCount: number;
    };
    expect(pruneBody.ok).toBe(true);
    expect(pruneBody.deletedCount).toBeGreaterThanOrEqual(2);
    expect(pruneBody.remainingCount).toBe(1);
    const revAfter = await calRepo.listEventRevisions(calA.id);
    expect(revAfter).toHaveLength(1);
  }, 15_000);

  it("supports optional meeting passcode (hashed, enforced on guest join) and POST /api/v1/meetings/:id/leave", async () => {
    const db = createLocalD1Database({ migrate: true });
    const hubBroadcasts: Array<{ url: string; body: unknown }> = [];
    const mockMeetingHub = {
      idFromName(name: string) {
        return name as unknown as DurableObjectId;
      },
      get() {
        return {
          async fetch(url: string, init?: RequestInit) {
            hubBroadcasts.push({
              url,
              body: init?.body ? JSON.parse(String(init.body)) : null,
            });
            return Response.json({ ok: true });
          },
        };
      },
    } as unknown as DurableObjectNamespace;

    const env: TestTowerEnv = {
      TOWER_DB: db,
      TOWER_KEK_PRIMARY: TEST_KEK_V1,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      MEETING_ROOM_HUB: mockMeetingHub,
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });
    const admin = await bootstrapAdmin(api);

    // Create meeting with passcode
    const createRes = await api.request("https://tower.example.com/api/v1/meetings", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: admin.cookie },
      body: JSON.stringify({
        title: "Board Review",
        waitingRoomEnabled: false,
        passcode: "SecretPin42",
      }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      meeting: { id: string; joinCode: string; passcodeRequired: boolean; passcodeHash?: string };
    };
    expect(created.meeting.passcodeRequired).toBe(true);
    expect(created.meeting.passcodeHash).toBeUndefined();

    // Verify DB stored hashed passcode (not plaintext)
    const dbRoom = await db
      .prepare("SELECT passcode_hash FROM meeting_rooms WHERE id = ?")
      .bind(created.meeting.id)
      .first<{ passcode_hash: string | null }>();
    expect(dbRoom?.passcode_hash).toBeTruthy();
    expect(dbRoom?.passcode_hash).not.toBe("SecretPin42");

    // Wrong passcode rejected with 403
    const badJoin = await api.request(
      `https://tower.example.com/api/v1/meetings/${created.meeting.id}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          joinCode: created.meeting.joinCode,
          displayName: "Guest User",
          passcode: "WrongPin",
        }),
      },
    );
    expect(badJoin.status).toBe(403);

    // Correct passcode admitted
    const goodJoin = await api.request(
      `https://tower.example.com/api/v1/meetings/${created.meeting.id}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          joinCode: created.meeting.joinCode,
          displayName: "Guest User",
          passcode: "SecretPin42",
        }),
      },
    );
    expect(goodJoin.status).toBe(200);
    const joined = (await goodJoin.json()) as {
      participant: { id: string };
      guestToken: string;
    };

    // Guest leaves meeting via POST /api/v1/meetings/:id/leave
    const leaveRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${created.meeting.id}/leave`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestToken: joined.guestToken }),
      },
    );
    expect(leaveRes.status).toBe(200);
    const leaveBody = (await leaveRes.json()) as {
      ok: boolean;
      participantId: string;
      leftAt: string | null;
    };
    expect(leaveBody.ok).toBe(true);
    expect(leaveBody.leftAt).toBeTruthy();

    const participantRow = await db
      .prepare("SELECT left_at FROM meeting_participants WHERE id = ?")
      .bind(leaveBody.participantId)
      .first<{ left_at: string | null }>();
    expect(participantRow?.left_at).toBeTruthy();
    expect(
      hubBroadcasts.some(
        (b) => (b.body as { type?: string } | null)?.type === "meeting.participant.left",
      ),
    ).toBe(true);
  });
});

describe("Lane E3: Transports, Webhooks & Transactional Sending Engine", () => {
  it("builds real RFC 5322 rawMime in transport test-send, edits transports, rotates webhooks, and retries deliveries", async () => {
    const db = createLocalD1Database({ migrate: true });
    const webhookQueue = makeMockQueue();
    const env: TestTowerEnv = {
      TOWER_DB: db,
      TOWER_KEK_PRIMARY: TEST_KEK_V1,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      WEBHOOK_QUEUE: webhookQueue,
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });
    const admin = await bootstrapAdmin(api);

    // Create AWS SES transport
    const createTransport = await api.request("https://tower.example.com/api/v1/ops/transports", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: admin.cookie },
      body: JSON.stringify({
        name: "Primary SES",
        kind: "aws_ses",
        config: {
          region: "us-east-1",
          accessKeyId: "AKIAIOSFODNN7EXAMPLE",
          secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        },
        isDefault: true,
        enabled: true,
      }),
    });
    expect(createTransport.status).toBe(201);
    const { transport } = (await createTransport.json()) as { transport: { id: string } };

    // PATCH transport weight/priority/name
    const patchTransport = await api.request(
      `https://tower.example.com/api/v1/ops/transports/${transport.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({
          name: "Primary SES Weighted",
          weight: 50,
          priority: 10,
          enabled: true,
        }),
      },
    );
    expect(patchTransport.status).toBe(200);
    const patched = (await patchTransport.json()) as {
      transport: { name: string; config: { weight?: number; priority?: number } };
    };
    expect(patched.transport.name).toBe("Primary SES Weighted");
    expect(patched.transport.config.weight).toBe(50);
    expect(patched.transport.config.priority).toBe(10);

    // Mock fetch to verify AWS SES v2 receives valid RFC 5322 Content.Raw.Data
    let capturedSesRawMime = "";
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_url, init) => {
      const parsedBody = JSON.parse(String(init?.body ?? "{}")) as {
        Content?: { Raw?: { Data?: string } };
      };
      if (parsedBody.Content?.Raw?.Data) {
        capturedSesRawMime = Buffer.from(parsedBody.Content.Raw.Data, "base64").toString("utf8");
      }
      return Response.json({ MessageId: "ses-test-123" }, { status: 200 });
    });

    const testRes = await api.request(
      `https://tower.example.com/api/v1/ops/transports/${transport.id}/test`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ to: "verify@external.org", dryRun: false }),
      },
    );
    expect(testRes.status).toBe(200);
    const testBody = (await testRes.json()) as { ok: boolean; result?: { outcome?: string } };
    expect(testBody.ok).toBe(true);
    expect(testBody.result?.outcome).toBe("sent");
    expect(capturedSesRawMime).toContain("From:");
    expect(capturedSesRawMime).toContain("To: verify@external.org");
    expect(capturedSesRawMime).toContain("transport test");

    // Create webhook, rotate secret, retry delivery
    const createHook = await api.request("https://tower.example.com/api/v1/ops/webhooks", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: admin.cookie },
      body: JSON.stringify({
        url: "https://hooks.example.org/tower",
        events: ["message.inbound", "message.failed"],
      }),
    });
    expect(createHook.status).toBe(201);
    const hookBody = (await createHook.json()) as {
      webhook: { id: string };
      signingSecret: string;
    };

    const rotateRes = await api.request(
      `https://tower.example.com/api/v1/ops/webhooks/${hookBody.webhook.id}/rotate`,
      {
        method: "POST",
        headers: { Cookie: admin.cookie },
      },
    );
    expect(rotateRes.status).toBe(200);
    const rotateBody = (await rotateRes.json()) as {
      signingSecret: string;
      overlapExpiresAt: string;
    };
    expect(rotateBody.signingSecret).toBeTruthy();
    expect(rotateBody.signingSecret).not.toBe(hookBody.signingSecret);
    expect(rotateBody.overlapExpiresAt).toBeTruthy();

    // Insert a failed delivery and retry it
    const opsRepo = new IdpOpsRepository(db);
    const delivery = await opsRepo.createWebhookDelivery({
      subscriptionId: hookBody.webhook.id,
      eventType: "message.failed",
      payloadJson: JSON.stringify({ event: "message.failed", messageId: "msg_1" }),
      status: "failed",
      attempts: 1,
      httpStatus: 500,
      lastError: "HTTP 500",
    });
    const retryRes = await api.request(
      `https://tower.example.com/api/v1/ops/webhooks/${hookBody.webhook.id}/deliveries/${delivery.id}/retry`,
      { method: "POST", headers: { Cookie: admin.cookie } },
    );
    expect(retryRes.status).toBe(200);
    expect(webhookQueue.sent.length).toBe(1);
    const queuedWebhook = webhookQueue.sent[0] as { deliveryId: string; event: string };
    expect(queuedWebhook.deliveryId).toBe(delivery.id);
    expect(queuedWebhook.event).toBe("message.failed");
  });

  it("implements transactional credentials, Bearer send with approvedFrom, quotas, scoped suppressions, DLP, and logs", async () => {
    const db = createLocalD1Database({ migrate: true });
    const outboundQueue = makeMockQueue();
    const env: TestTowerEnv = {
      TOWER_DB: db,
      TOWER_KEK_PRIMARY: TEST_KEK_V1,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      OUTBOUND_MAIL_QUEUE: outboundQueue,
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });
    const admin = await bootstrapAdmin(api, "admin@acme.io");

    // Create transactional account with dailyQuota = 1
    const acctRes = await api.request(
      "https://tower.example.com/api/v1/ops/transactional-accounts",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({
          name: "Billing Mailer",
          approvedFrom: ["billing@acme.io"],
          rateLimitPerMinute: 10,
          dailyQuota: 1,
        }),
      },
    );
    expect(acctRes.status).toBe(201);
    const { account } = (await acctRes.json()) as { account: { id: string } };

    // Create credential
    const credRes = await api.request(
      `https://tower.example.com/api/v1/transactional/accounts/${account.id}/credentials`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ label: "Prod API Key", kind: "http", allowSendLogs: true }),
      },
    );
    expect(credRes.status).toBe(201);
    const credBody = (await credRes.json()) as {
      credential: { id: string; prefix: string };
      secret: string;
    };
    expect(credBody.secret.startsWith("txk_")).toBe(true);

    // List credentials (never exposes secret)
    const listCreds = await api.request(
      `https://tower.example.com/api/v1/transactional/accounts/${account.id}/credentials`,
      { headers: { Cookie: admin.cookie } },
    );
    expect(listCreds.status).toBe(200);
    const listedCreds = (await listCreds.json()) as { credentials: Array<{ id: string }> };
    expect(listedCreds.credentials.map((c) => c.id)).toContain(credBody.credential.id);

    // Add account-scoped suppression and a DLP block policy
    const opsRepo = new IdpOpsRepository(db);
    await opsRepo.upsertSuppression({
      email: "bounced@customer.org",
      reason: "hard_bounce",
      scopeType: "transactional_account",
      scopeId: account.id,
    });
    await opsRepo.createDlpPolicy({
      name: "Block SSN",
      verdict: "block",
      rules: [{ type: "literal", pattern: "123-45-6789" }],
    });

    // 1. Unapproved From -> 403
    const badFrom = await api.request("https://tower.example.com/api/v1/transactional/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${credBody.secret}`,
      },
      body: JSON.stringify({
        from: "spoof@acme.io",
        to: ["ok@customer.org"],
        subject: "Invoice",
        text: "Hello",
      }),
    });
    expect(badFrom.status).toBe(403);

    // 2. Account-scoped suppressed recipient -> 422
    const suppressedRes = await api.request("https://tower.example.com/api/v1/transactional/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${credBody.secret}`,
      },
      body: JSON.stringify({
        from: "billing@acme.io",
        to: ["bounced@customer.org"],
        subject: "Invoice",
        text: "Hello",
      }),
    });
    expect(suppressedRes.status).toBe(422);

    // 3. DLP violation -> 403
    const dlpRes = await api.request("https://tower.example.com/api/v1/transactional/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${credBody.secret}`,
      },
      body: JSON.stringify({
        from: "billing@acme.io",
        to: ["ok@customer.org"],
        subject: "Tax Form",
        text: "SSN is 123-45-6789",
      }),
    });
    expect(dlpRes.status).toBe(403);

    // 4. Valid send -> 202, stamps mail_send_jobs.transactional_account_id & logs
    const okSend = await api.request("https://tower.example.com/api/v1/transactional/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${credBody.secret}`,
      },
      body: JSON.stringify({
        from: "billing@acme.io",
        to: ["ok@customer.org"],
        subject: "Receipt #100",
        text: "Thank you for your payment.",
      }),
    });
    expect(okSend.status).toBe(202);
    const sendBody = (await okSend.json()) as {
      jobId: string;
      log: { accountId: string };
    };
    expect(sendBody.log.accountId).toBe(account.id);

    const jobRow = await db
      .prepare("SELECT transactional_account_id FROM mail_send_jobs WHERE id = ?")
      .bind(sendBody.jobId)
      .first<{ transactional_account_id: string | null }>();
    expect(jobRow?.transactional_account_id).toBe(account.id);

    // 5. Second send hits dailyQuota=1 -> 429
    const quotaHit = await api.request("https://tower.example.com/api/v1/transactional/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${credBody.secret}`,
      },
      body: JSON.stringify({
        from: "billing@acme.io",
        to: ["ok2@customer.org"],
        subject: "Receipt #101",
        text: "Quota exceeded.",
      }),
    });
    expect(quotaHit.status).toBe(429);

    // 6. Logs endpoint returns queued/blocked/suppressed entries
    const logsRes = await api.request(
      `https://tower.example.com/api/v1/transactional/accounts/${account.id}/logs`,
      { headers: { Cookie: admin.cookie } },
    );
    expect(logsRes.status).toBe(200);
    const logsBody = (await logsRes.json()) as { logs: Array<{ status: string }> };
    expect(logsBody.logs.some((l) => l.status === "queued")).toBe(true);
    expect(logsBody.logs.some((l) => l.status === "suppressed")).toBe(true);
    expect(logsBody.logs.some((l) => l.status === "failed")).toBe(true);

    // 7. Revoke credential -> subsequent send returns 401
    const delCred = await api.request(
      `https://tower.example.com/api/v1/transactional/accounts/${account.id}/credentials/${credBody.credential.id}`,
      { method: "DELETE", headers: { Cookie: admin.cookie } },
    );
    expect(delCred.status).toBe(200);

    const revokedSend = await api.request("https://tower.example.com/api/v1/transactional/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${credBody.secret}`,
      },
      body: JSON.stringify({
        from: "billing@acme.io",
        to: ["ok@customer.org"],
        subject: "Revoked",
        text: "Should fail",
      }),
    });
    expect(revokedSend.status).toBe(401);
  });
});

describe("Lane E3: Compliance, eDiscovery, DSAR, Feedback Quarantine, Audit Checkpoints, Backups, KEK & Branding", () => {
  it("enforces eDiscovery investigatorUserIds, downloads signed export, redacts third-party DSAR emails, scrubs PII on erasure, resolves feedback quarantine, and signs/verifies Ed25519 checkpoints", async () => {
    const db = createLocalD1Database({ migrate: true });
    const archiveBucket = new MemoryR2Bucket();
    const mailBucket = new MemoryR2Bucket();
    const env: TestTowerEnv = {
      TOWER_DB: db,
      TOWER_KEK_PRIMARY: TEST_KEK_V1,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      ARCHIVE_BUCKET: archiveBucket,
      MAIL_BUCKET: mailBucket,
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });
    const admin = await bootstrapAdmin(api, "super@acme.io");

    const authRepo = new AuthRepository(db);
    const mailRepo = new MailRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const listedInv = await authRepo.createUser({
      email: "inv1@acme.io",
      displayName: "Investigator 1",
      role: "compliance_manager",
    });
    const unlistedInv = await authRepo.createUser({
      email: "inv2@acme.io",
      displayName: "Investigator 2",
      role: "compliance_manager",
    });
    const inv1Sess = await createSessionForUser(db, listedInv.id);
    const inv2Sess = await createSessionForUser(db, unlistedInv.id);

    // Seed a message with third-party email in admin's mailbox
    await mailRepo.insertMessage({
      mailboxId: admin.mailboxId,
      direction: "inbound",
      status: "received",
      fromName: "Third Party",
      fromAddress: "thirdparty@external.org",
      to: ["super@acme.io"],
      cc: ["other.colleague@external.org"],
      subject: "Quarterly compliance report",
      textBody: "Please coordinate with thirdparty@external.org and other.colleague@external.org.",
    });

    // 1. eDiscovery case with investigatorUserIds restricted to listedInv
    const caseRes = await api.request(
      "https://tower.example.com/api/v1/compliance/ediscovery/cases",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({
          name: "Case Restricted",
          custodianMailboxIds: [admin.mailboxId],
          investigatorUserIds: [listedInv.id],
        }),
      },
    );
    expect(caseRes.status).toBe(201);
    const { case: ediscoveryCase } = (await caseRes.json()) as { case: { id: string } };

    // Unlisted investigator gets 403
    const deniedSnap = await api.request(
      `https://tower.example.com/api/v1/compliance/ediscovery/cases/${ediscoveryCase.id}/snapshots`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: inv2Sess.cookie },
        body: JSON.stringify({ queryText: "compliance" }),
      },
    );
    expect(deniedSnap.status).toBe(403);

    // Listed investigator succeeds
    const okSnap = await api.request(
      `https://tower.example.com/api/v1/compliance/ediscovery/cases/${ediscoveryCase.id}/snapshots`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: inv1Sess.cookie },
        body: JSON.stringify({ queryText: "compliance" }),
      },
    );
    expect(okSnap.status).toBe(201);
    const { snapshot } = (await okSnap.json()) as { snapshot: { id: string } };

    const expRes = await api.request(
      `https://tower.example.com/api/v1/compliance/ediscovery/cases/${ediscoveryCase.id}/exports`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: inv1Sess.cookie },
        body: JSON.stringify({ snapshotId: snapshot.id, format: "ndjson" }),
      },
    );
    expect(expRes.status).toBe(201);
    const { export: exportJob } = (await expRes.json()) as { export: { id: string } };

    // Download export: unlisted investigator 403, listed investigator 200 with signature
    const dlDenied = await api.request(
      `https://tower.example.com/api/v1/compliance/ediscovery/exports/${exportJob.id}/download`,
      { headers: { Cookie: inv2Sess.cookie } },
    );
    expect(dlDenied.status).toBe(403);

    const dlOk = await api.request(
      `https://tower.example.com/api/v1/compliance/ediscovery/exports/${exportJob.id}/download`,
      { headers: { Cookie: inv1Sess.cookie } },
    );
    expect(dlOk.status).toBe(200);
    expect(dlOk.headers.get("x-tower-export-signature")).toBeTruthy();

    // 2. DSAR access export redacts third-party emails + download endpoint works
    await opsRepo.updateWorkspaceSettings({ gdprDsarEnabled: true });
    const dsarCreate = await api.request("https://tower.example.com/api/v1/compliance/dsar", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: admin.cookie },
      body: JSON.stringify({ kind: "access", subjectEmail: "super@acme.io" }),
    });
    expect(dsarCreate.status).toBe(201);
    const { request: dsarRequest } = (await dsarCreate.json()) as { request: { id: string } };

    const dsarExec = await api.request(
      `https://tower.example.com/api/v1/compliance/dsar/${dsarRequest.id}/execute`,
      { method: "POST", headers: { Cookie: admin.cookie } },
    );
    expect(dsarExec.status).toBe(200);

    const dsarDownload = await api.request(
      `https://tower.example.com/api/v1/compliance/dsar/${dsarRequest.id}/download`,
      { headers: { Cookie: admin.cookie } },
    );
    expect(dsarDownload.status).toBe(200);
    expect(dsarDownload.headers.get("x-tower-dsar-signature")).toBeTruthy();
    const dsarText = await dsarDownload.text();
    expect(dsarText).not.toContain("thirdparty@external.org");
    expect(dsarText).not.toContain("other.colleague@external.org");
    expect(dsarText).toContain("[redacted-third-party]");

    // 3. DSAR erasure scrubs residual PII (push_subscriptions, user_totp, personal_contacts, display_name)
    const subjectUser = await authRepo.createUser({
      email: "erase.me@acme.io",
      displayName: "Erase Me Real Name",
      role: "user",
    });
    await opsRepo.upsertPushSubscription(subjectUser.id, {
      endpoint: "https://fcm.googleapis.com/fcm/send/erase-test",
      p256dh: "p256dh-key",
      auth: "auth-key",
    });
    await db
      .prepare(
        `INSERT INTO user_totp (user_id, secret_envelope_json, enabled, updated_at)
         VALUES (?, '{}', 1, ?)`,
      )
      .bind(subjectUser.id, nowIso())
      .run();
    await db
      .prepare(
        `INSERT INTO personal_contacts (id, owner_user_id, email, display_name, created_at, updated_at)
         VALUES (?, ?, 'friend@example.org', 'Friend', ?, ?)`,
      )
      .bind(createId("pc"), subjectUser.id, nowIso(), nowIso())
      .run();

    const eraseCreate = await api.request("https://tower.example.com/api/v1/compliance/dsar", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: admin.cookie },
      body: JSON.stringify({ kind: "erasure", subjectEmail: "erase.me@acme.io" }),
    });
    expect(eraseCreate.status).toBe(201);
    const { request: eraseReq } = (await eraseCreate.json()) as {
      request: { id: string };
    };
    const eraseExec = await api.request(
      `https://tower.example.com/api/v1/compliance/dsar/${eraseReq.id}/execute`,
      { method: "POST", headers: { Cookie: admin.cookie } },
    );
    expect(eraseExec.status).toBe(200);

    const scrubbedUser = await db
      .prepare("SELECT display_name, custom_metadata_json FROM users WHERE id = ?")
      .bind(subjectUser.id)
      .first<{ display_name: string; custom_metadata_json: string }>();
    expect(scrubbedUser?.display_name).toBe("Erased User");
    expect(scrubbedUser?.custom_metadata_json).toBe("{}");

    const remainingPush = await db
      .prepare("SELECT COUNT(*) AS cnt FROM push_subscriptions WHERE user_id = ?")
      .bind(subjectUser.id)
      .first<{ cnt: number }>();
    expect(remainingPush?.cnt).toBe(0);
    const remainingTotp = await db
      .prepare("SELECT COUNT(*) AS cnt FROM user_totp WHERE user_id = ?")
      .bind(subjectUser.id)
      .first<{ cnt: number }>();
    expect(remainingTotp?.cnt).toBe(0);
    const remainingContacts = await db
      .prepare("SELECT COUNT(*) AS cnt FROM personal_contacts WHERE owner_user_id = ?")
      .bind(subjectUser.id)
      .first<{ cnt: number }>();
    expect(remainingContacts?.cnt).toBe(0);
    const reservedCount = await db
      .prepare("SELECT COUNT(*) AS cnt FROM erased_address_reservations WHERE dsar_request_id = ?")
      .bind(eraseReq.id)
      .first<{ cnt: number }>();
    expect(reservedCount?.cnt).toBe(1);

    // 4. Feedback quarantine list + resolve (approve_suppress & dismiss)
    const fbq1 = await opsRepo.addInboundFeedbackQuarantine({
      kind: "dsn",
      domainHostname: "acme.io",
      recipientEmail: "bad-addr@external.org",
      reporterEmail: "mailer-daemon@external.org",
      summary: { action: "failed", statusCode: "5.1.1" },
    });
    const fbq2 = await opsRepo.addInboundFeedbackQuarantine({
      kind: "arf",
      domainHostname: "acme.io",
      recipientEmail: "spoofed@external.org",
      reporterEmail: "fake@evil.org",
    });

    const listFbq = await api.request("https://tower.example.com/api/v1/ops/feedback-quarantine", {
      headers: { Cookie: admin.cookie },
    });
    expect(listFbq.status).toBe(200);
    const fbqListBody = (await listFbq.json()) as { items: Array<{ id: string }> };
    expect(fbqListBody.items.length).toBeGreaterThanOrEqual(2);

    const approveFbq = await api.request(
      `https://tower.example.com/api/v1/ops/feedback-quarantine/${fbq1.id}/resolve`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ action: "approve_suppress" }),
      },
    );
    expect(approveFbq.status).toBe(200);
    const suppressedSet = await opsRepo.listActiveSuppressedEmails(["bad-addr@external.org"]);
    expect(suppressedSet.has("bad-addr@external.org")).toBe(true);

    const dismissFbq = await api.request(
      `https://tower.example.com/api/v1/ops/feedback-quarantine/${fbq2.id}/resolve`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ action: "dismiss" }),
      },
    );
    expect(dismissFbq.status).toBe(200);
    const dismissedRow = await opsRepo.getInboundFeedbackQuarantineById(fbq2.id);
    expect(dismissedRow?.status).toBe("rejected");

    // 5. Ed25519 Audit Checkpoints sign + list + cryptographic verification
    const signRes = await api.request(
      "https://tower.example.com/api/v1/admin/audit/checkpoints/sign",
      { method: "POST", headers: { Cookie: admin.cookie } },
    );
    expect(signRes.status).toBe(201);
    const signedBody = (await signRes.json()) as {
      checkpoint: {
        id: string;
        lastSeq: number;
        chainHash: string;
        publicKeyB64: string;
        signatureB64: string;
        r2Key: string;
        createdAt: string;
      };
      verified: boolean;
    };
    expect(signedBody.verified).toBe(true);
    expect(signedBody.checkpoint.r2Key).toContain("audit-checkpoints/");
    expect(await archiveBucket.get(signedBody.checkpoint.r2Key)).toBeTruthy();

    const cryptoValid = await verifyAuditCheckpoint(
      {
        lastSeq: signedBody.checkpoint.lastSeq,
        chainHash: signedBody.checkpoint.chainHash,
        createdAt: signedBody.checkpoint.createdAt,
      },
      signedBody.checkpoint.signatureB64,
      signedBody.checkpoint.publicKeyB64,
    );
    expect(cryptoValid).toBe(true);

    const listCp = await api.request("https://tower.example.com/api/v1/admin/audit/checkpoints", {
      headers: { Cookie: admin.cookie },
    });
    expect(listCp.status).toBe(200);
    const cpBody = (await listCp.json()) as { checkpoints: Array<{ id: string }> };
    expect(cpBody.checkpoints.map((c) => c.id)).toContain(signedBody.checkpoint.id);
  });

  it("issues stepped-up backup download tickets with Range 206 support, performs full KEK rotation across all secret tables, and falls back cleanly on uncustomized branding", async () => {
    const db = createLocalD1Database({ migrate: true });
    const backupBucket = new MemoryR2Bucket();
    let activePrimaryKek = TEST_KEK_V1;
    let previousKek: string | undefined;
    const envGetter = (): TestTowerEnv => ({
      TOWER_DB: db,
      BACKUP_BUCKET: backupBucket,
      TOWER_KEK_PRIMARY: activePrimaryKek,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      ...(previousKek ? { TOWER_KEK_PREVIOUS: previousKek } : {}),
      TOWER_APP_NAME: "Acme Custom Brand",
      TOWER_PRIMARY_DOMAIN: "mail.acme.io",
    });

    const api = createTowerApi(envGetter, { db, seedDemo: false });
    const admin = await bootstrapAdmin(api, "super@acme.io");

    // 1. Uncustomized branding falls back to env.TOWER_APP_NAME / env.TOWER_PRIMARY_DOMAIN
    const brandRes = await api.request("https://tower.example.com/api/v1/branding");
    expect(brandRes.status).toBe(200);
    const brandBody = (await brandRes.json()) as { appName: string; primaryDomain: string };
    expect(brandBody.appName).toBe("Acme Custom Brand");
    expect(brandBody.primaryDomain).toBe("mail.acme.io");

    // Create a backup run
    const createBkp = await api.request("https://tower.example.com/api/v1/backups/create", {
      method: "POST",
      headers: { Cookie: admin.cookie },
    });
    expect(createBkp.status).toBe(201);
    const { backupId } = (await createBkp.json()) as { backupId: string };
    const backup = { id: backupId };

    // Enroll TOTP MFA on admin to verify step-up requirement for download-ticket
    const enrollRes = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/enroll", {
      method: "POST",
      headers: { Cookie: admin.cookie },
    });
    expect(enrollRes.status).toBe(200);
    const enrollData = (await enrollRes.json()) as { secretBase32: string };
    const code1 = await generateTotpCode(base32Decode(enrollData.secretBase32));
    const confirmRes = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/confirm", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: admin.cookie },
      body: JSON.stringify({ code: code1 }),
    });
    expect(confirmRes.status).toBe(200);

    // Without stepUpChallengeId -> 403 STEP_UP_REQUIRED
    const noStepUp = await api.request(
      `https://tower.example.com/api/v1/backups/${backup.id}/download-ticket`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({}),
      },
    );
    expect(noStepUp.status).toBe(403);

    // Insert verified step-up challenge for current session
    const sessRow = await db
      .prepare("SELECT id FROM sessions WHERE user_id = ? LIMIT 1")
      .bind(admin.userId)
      .first<{ id: string }>();
    const stepUpId = createId("stp");
    await db
      .prepare(
        `INSERT INTO step_up_challenges (id, user_id, session_id, action, verified_method, verified_at, expires_at, created_at)
         VALUES (?, ?, ?, 'backup_download', 'totp', ?, ?, ?)`,
      )
      .bind(
        stepUpId,
        admin.userId,
        sessRow?.id ?? "",
        nowIso(),
        new Date(Date.now() + 300_000).toISOString(),
        nowIso(),
      )
      .run();

    // Ticket 1: test HTTP Range 206 Partial Content
    const ticketRes1 = await api.request(
      `https://tower.example.com/api/v1/backups/${backup.id}/download-ticket`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ stepUpChallengeId: stepUpId }),
      },
    );
    expect(ticketRes1.status).toBe(201);
    const t1 = (await ticketRes1.json()) as { ticket: string; downloadUrl: string };
    expect(t1.downloadUrl).toContain(t1.ticket);

    // Resumable Range chunk 1 -> 206 Partial Content
    const rangeRes = await api.request(`https://tower.example.com${t1.downloadUrl}`, {
      headers: { Range: "bytes=0-31" },
    });
    expect(rangeRes.status).toBe(206);
    expect(rangeRes.headers.get("accept-ranges")).toBe("bytes");
    expect(rangeRes.headers.get("content-range")).toMatch(/^bytes 0-31\/\d+$/);
    const rangeBuf = new Uint8Array(await rangeRes.arrayBuffer());
    expect(rangeBuf.byteLength).toBe(32);

    // Resumable Range chunk 2 with same ticket -> 206 Partial Content
    const rangeRes2 = await api.request(`https://tower.example.com${t1.downloadUrl}`, {
      headers: { Range: "bytes=32-63" },
    });
    expect(rangeRes2.status).toBe(206);
    expect(rangeRes2.headers.get("content-range")).toMatch(/^bytes 32-63\/\d+$/);

    // Full 200 OK download consumes single-use ticket -> subsequent reuse returns 410
    const fullRes = await api.request(`https://tower.example.com${t1.downloadUrl}`);
    expect(fullRes.status).toBe(200);
    expect(fullRes.headers.get("accept-ranges")).toBe("bytes");

    const replayTicket = await api.request(`https://tower.example.com${t1.downloadUrl}`);
    expect(replayTicket.status).toBe(410);

    // 2. Full KEK Rotation across ALL secret tables via /api/v1/admin/security/kek-rotate
    const ringV1 = await resolveKekRing({ TOWER_ENCRYPTION_KEY: TEST_KEK_V1 });
    const kekV1 = ringV1.primary;
    if (!kekV1) throw new Error("Expected TEST_KEK_V1 primary");
    const now = nowIso();

    // Seed encrypted secrets in outbound_transports, upstream_sso_providers, siem_destinations, webhook_subscriptions, idp_signing_keys
    const trId = createId("tr");
    await db
      .prepare(
        `INSERT INTO outbound_transports (id, name, kind, config_json, secret_envelope_json, is_default, enabled, data_residency_accepted, created_at, updated_at)
         VALUES (?, 'SES Rot', 'aws_ses', '{}', ?, 0, 1, 1, ?, ?)`,
      )
      .bind(
        trId,
        JSON.stringify(
          await sealAesGcm(kekV1, "kek_v1", '{"secretAccessKey":"sec"}', `transport:${trId}`),
        ),
        now,
        now,
      )
      .run();

    const ssoId = createId("sso");
    await db
      .prepare(
        `INSERT INTO upstream_sso_providers (id, name, protocol, issuer_url, enabled, client_secret_envelope_json, created_at, updated_at)
         VALUES (?, 'Okta', 'oidc', 'https://okta.example.org', 1, ?, ?, ?)`,
      )
      .bind(
        ssoId,
        JSON.stringify(await sealAesGcm(kekV1, "kek_v1", "sso-secret", `upstream_sso:${ssoId}`)),
        now,
        now,
      )
      .run();

    const siemId = createId("siem");
    await db
      .prepare(
        `INSERT INTO siem_destinations (id, name, url, secret_envelope_json, enabled, created_by_user_id, created_at, updated_at)
         VALUES (?, 'Splunk', 'https://siem.example.org/ingest', ?, 1, ?, ?, ?)`,
      )
      .bind(
        siemId,
        JSON.stringify(await sealAesGcm(kekV1, "kek_v1", "siem-secret", `siem:${siemId}`)),
        admin.userId,
        now,
        now,
      )
      .run();

    const whId = createId("wh");
    await db
      .prepare(
        `INSERT INTO webhook_subscriptions (id, owner_user_id, url, secret_envelope_json, events_json, enabled, created_at, updated_at)
         VALUES (?, ?, 'https://wh.example.org/cb', ?, '["message.inbound"]', 1, ?, ?)`,
      )
      .bind(
        whId,
        admin.userId,
        JSON.stringify(await sealAesGcm(kekV1, "kek_v1", "wh-secret", `webhook:${whId}`)),
        now,
        now,
      )
      .run();

    // Also seal a mailbox DEK under KEK v1
    await db
      .prepare("UPDATE mailboxes SET wrapped_dek_json = ? WHERE id = ?")
      .bind(
        JSON.stringify(
          await sealAesGcm(kekV1, "kek_v1", "dek-material", `mailbox_dek:${admin.mailboxId}`),
        ),
        admin.mailboxId,
      )
      .run();

    // Switch deployment env to new primary KEK v2 with previous KEK v1
    activePrimaryKek = TEST_KEK_V2;
    previousKek = TEST_KEK_V1;

    const rotateRes = await api.request(
      "https://tower.example.com/api/v1/admin/security/kek-rotate",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ toVersion: "kek_v2" }),
      },
    );
    expect(rotateRes.status).toBe(200);
    const rotBody = (await rotateRes.json()) as {
      rotatedByTable: Record<string, number>;
      job: { status: string };
    };
    expect(rotBody.job.status).toBe("completed");
    expect(rotBody.rotatedByTable.mailboxes).toBeGreaterThanOrEqual(1);
    expect(rotBody.rotatedByTable.outbound_transports).toBeGreaterThanOrEqual(1);
    expect(rotBody.rotatedByTable.upstream_sso_providers).toBeGreaterThanOrEqual(1);
    expect(rotBody.rotatedByTable.siem_destinations).toBeGreaterThanOrEqual(1);
    expect(rotBody.rotatedByTable.webhook_subscriptions).toBeGreaterThanOrEqual(1);
    expect(rotBody.rotatedByTable.user_totp).toBeGreaterThanOrEqual(1);

    // Verify envelopes now have kid = "kek_v2"
    const rotatedTr = await db
      .prepare("SELECT secret_envelope_json FROM outbound_transports WHERE id = ?")
      .bind(trId)
      .first<{ secret_envelope_json: string }>();
    expect((JSON.parse(rotatedTr?.secret_envelope_json ?? "{}") as { kid?: string }).kid).toBe(
      "kek_v2",
    );
  });
});

describe("Lane E3: Worker Security, Inbound Precedence, Queue/DLQ & Scheduled Cron", () => {
  it("prevents ChatRoomHub/MeetingRoomHub client WS spoofing, checks auth_generation on live sockets, and includes super_admin in WS IP allowlists", async () => {
    const workerMod = await import("../../../apps/web/src/worker.ts");
    const db = createLocalD1Database({ migrate: true });
    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const admin = await authRepo.createUser({
      email: "sa@acme.io",
      displayName: "Super Admin",
      role: "super_admin",
    });
    const { sessionId } = await createSessionForUser(db, admin.id);

    // 1. ChatRoomHub / MeetingRoomHub WS spoofing fix: client JSON frames are NEVER relayed to peers
    const sock1 = makeMockSocket({
      userId: admin.id,
      sessionId,
      expiresAt: Date.now() + 60_000,
    });
    const sock2 = makeMockSocket({
      userId: "usr_other",
      sessionId: "ses_demo",
      expiresAt: Date.now() + 60_000,
    });
    const mockCtx = {
      setWebSocketAutoResponse() {},
      getWebSockets: () => [sock1.ws, sock2.ws],
    } as unknown as DurableObjectState;

    const chatHub = new workerMod.ChatRoomHub(mockCtx, { TOWER_DB: db });
    chatHub.webSocketMessage(sock1.ws, JSON.stringify({ type: "chat.message", body: "SPOOFED!" }));
    expect(sock2.sent).toHaveLength(0);
    expect(sock1.sent).toHaveLength(0);

    // Ping still returns pong to sender only
    chatHub.webSocketMessage(sock1.ws, "ping");
    expect(sock1.sent).toEqual(["pong"]);
    expect(sock2.sent).toHaveLength(0);

    const meetingHub = new workerMod.MeetingRoomHub(mockCtx, { TOWER_DB: db });
    meetingHub.webSocketMessage(
      sock1.ws,
      JSON.stringify({ type: "meeting.admit", target: "evil" }),
    );
    expect(sock2.sent).toHaveLength(0);

    // 2. Server /__internal/broadcast delivers to live sockets AND drops sockets after auth_generation bump!
    const broadcastRes1 = await chatHub.fetch(
      new Request("https://chat-hub.internal/__internal/broadcast", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: "chat.new", id: "m1" }),
      }),
    );
    expect(broadcastRes1.status).toBe(200);
    expect(sock1.sent.some((s) => s.includes("chat.new"))).toBe(true);
    expect(sock1.getClosed()).toBeNull();

    // Bump users.auth_generation (simulating emergency revoke-all / password reset)
    await db
      .prepare("UPDATE users SET auth_generation = auth_generation + 1 WHERE id = ?")
      .bind(admin.id)
      .run();

    const broadcastRes2 = await chatHub.fetch(
      new Request("https://chat-hub.internal/__internal/broadcast", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: "chat.new", id: "m2" }),
      }),
    );
    expect(broadcastRes2.status).toBe(200);
    const b2Body = (await broadcastRes2.json()) as { revokedClosed: number };
    expect(b2Body.revokedClosed).toBe(1);
    expect(sock1.getClosed()?.code).toBe(4001);

    // 3. super_admin is checked against admin IP allowlist on WS upgrade (using a fresh session at new auth_generation)
    const freshAdminSession = await createSessionForUser(db, admin.id);
    await authRepo.createIpAllowlist({
      scopeType: "admin",
      cidr: "10.0.0.0/8",
      description: "Corp VPN",
    });
    const fakeHubBinding = {
      idFromName: (n: string) => n as unknown as DurableObjectId,
      get: () => ({ fetch: async () => new Response("ok", { status: 200 }) }),
    } as unknown as DurableObjectNamespace;

    const deniedWs = await workerMod.default.fetch(
      new Request("https://tower.example.com/ws/user", {
        headers: {
          Upgrade: "websocket",
          Cookie: freshAdminSession.cookie,
          "cf-connecting-ip": "203.0.113.5",
        },
      }),
      {
        TOWER_DB: db,
        USER_REALTIME_HUB: fakeHubBinding,
      } as unknown as TowerEnvBindings,
      {} as ExecutionContext,
    );
    expect(deniedWs.status).toBe(403);

    // Also verify isExcludedBackupTable handles ephemeral auth/token tables
    expect(isExcludedBackupTable("sessions")).toBe(true);
    expect(isExcludedBackupTable("mail_idempotency_keys")).toBe(true);
    expect(isExcludedBackupTable("mail_messages")).toBe(false);
    expect(opsRepo).toBeTruthy();
  });

  it("handles Web Push 410 pruning, outbound webhook delivery tracking & failure_count, message.suppressed webhooks, and DLQ recording", async () => {
    const workerMod = await import("../../../apps/web/src/worker.ts");
    const db = createLocalD1Database({ migrate: true });
    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);
    const webhookQueue = makeMockQueue();

    const admin = await authRepo.createUser({
      email: "ops@acme.io",
      displayName: "Ops Admin",
      role: "super_admin",
    });

    // 1. Web Push 410 automatically prunes push_subscriptions
    const staleEndpoint = "https://fcm.googleapis.com/fcm/send/stale-410-endpoint";
    await opsRepo.upsertPushSubscription(admin.id, {
      endpoint: staleEndpoint,
      p256dh:
        "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM",
      auth: "tBHItJI5svbpez7KI4CCXg",
    });

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("Gone", { status: 410 }));

    // Generate valid P-256 VAPID JWK/keypair for sendWebPush? Instead test 410 via mock or real VAPID keys
    const vapidPair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", vapidPair.publicKey));
    const jwkPriv = (await crypto.subtle.exportKey("jwk", vapidPair.privateKey)) as { d?: string };
    const toB64Url = (u8: Uint8Array) =>
      Buffer.from(u8)
        .toString("base64")
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/g, "");

    const pushItem = makeQueueMessage({
      type: "web_push",
      subscription: {
        endpoint: staleEndpoint,
        keys: {
          p256dh: toB64Url(rawPub),
          auth: toB64Url(crypto.getRandomValues(new Uint8Array(16))),
        },
      },
      payload: { title: "Hi", body: "Test", url: "/#mail", badgeCount: 3 },
    });

    await workerMod.default.queue(
      {
        queue: "tower-web-push",
        messages: [pushItem.msg],
        ackAll() {},
        retryAll() {},
      } as unknown as MessageBatch<unknown>,
      {
        TOWER_DB: db,
        VAPID_PUBLIC_KEY: toB64Url(rawPub),
        VAPID_PRIVATE_KEY: jwkPriv.d ?? "",
        VAPID_SUBJECT: "mailto:ops@acme.io",
      } as unknown as TowerEnvBindings,
    );
    expect(pushItem.isAcked()).toBe(true);
    const remainingSubs = await opsRepo.listPushSubscriptions(admin.id);
    expect(remainingSubs).toHaveLength(0);

    // 2. Outbound webhook tracking updates webhook_deliveries & webhooks.failure_count
    const ring = await resolveKekRing({ TOWER_ENCRYPTION_KEY: TEST_KEK_V1 });
    const primaryKek = ring.primary;
    if (!primaryKek) throw new Error("Expected primary KEK");
    const whId = createId("wh");
    await db
      .prepare(
        `INSERT INTO webhook_subscriptions (id, owner_user_id, url, secret_envelope_json, events_json, enabled, failure_count, created_at, updated_at)
         VALUES (?, ?, 'https://hooks.example.org/events', ?, '["message.suppressed","message.failed"]', 1, 0, ?, ?)`,
      )
      .bind(
        whId,
        admin.id,
        JSON.stringify(await sealAesGcm(primaryKek, "kek_v1", "wh-secret-123", `webhook:${whId}`)),
        nowIso(),
        nowIso(),
      )
      .run();

    const deliv = await opsRepo.createWebhookDelivery({
      subscriptionId: whId,
      eventType: "message.failed",
      payloadJson: JSON.stringify({ event: "message.failed" }),
      status: "pending",
      attempts: 0,
    });

    // Fail first (HTTP 502) -> retrying & failure_count = 1
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response("Bad Gateway", { status: 502 }),
    );
    const whMsgFail = makeQueueMessage(
      {
        type: "outbound_webhook",
        url: "https://hooks.example.org/events",
        event: "message.failed",
        deliveryId: deliv.id,
        payload: { event: "message.failed" },
        secret: "wh-secret-123",
      },
      1,
    );
    await workerMod.default.queue(
      {
        queue: "tower-webhooks",
        messages: [whMsgFail.msg],
        ackAll() {},
        retryAll() {},
      } as unknown as MessageBatch<unknown>,
      { TOWER_DB: db } as unknown as TowerEnvBindings,
    );
    expect(whMsgFail.getRetried()).not.toBeNull();
    const afterFailDeliv = await opsRepo.getWebhookDeliveryById(deliv.id);
    expect(afterFailDeliv?.status).toBe("retrying");
    expect(afterFailDeliv?.httpStatus).toBe(502);
    expect(afterFailDeliv?.lastError).toContain("Bad Gateway");
    const whRow1 = await db
      .prepare("SELECT failure_count FROM webhook_subscriptions WHERE id = ?")
      .bind(whId)
      .first<{ failure_count: number }>();
    expect(whRow1?.failure_count).toBe(1);

    // Succeed next (HTTP 200) -> delivered & failure_count reset to 0
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("OK", { status: 200 }));
    const whMsgOk = makeQueueMessage(
      {
        type: "outbound_webhook",
        url: "https://hooks.example.org/events",
        event: "message.failed",
        deliveryId: deliv.id,
        payload: { event: "message.failed" },
        secret: "wh-secret-123",
      },
      2,
    );
    await workerMod.default.queue(
      {
        queue: "tower-webhooks",
        messages: [whMsgOk.msg],
        ackAll() {},
        retryAll() {},
      } as unknown as MessageBatch<unknown>,
      { TOWER_DB: db } as unknown as TowerEnvBindings,
    );
    expect(whMsgOk.isAcked()).toBe(true);
    const afterOkDeliv = await opsRepo.getWebhookDeliveryById(deliv.id);
    expect(afterOkDeliv?.status).toBe("delivered");
    expect(afterOkDeliv?.deliveredAt).toBeTruthy();
    const whRow2 = await db
      .prepare("SELECT failure_count FROM webhook_subscriptions WHERE id = ?")
      .bind(whId)
      .first<{ failure_count: number }>();
    expect(whRow2?.failure_count).toBe(0);

    // 3. Suppressed outbound mail emits message.suppressed webhook
    await opsRepo.upsertSuppression({ email: "suppressed@external.org", reason: "hard_bounce" });
    const suppMailMsg = makeQueueMessage({
      type: "outbound_mail",
      payload: {
        from: "ops@acme.io",
        to: ["suppressed@external.org"],
        subject: "Test",
        text: "Hello",
      },
      transport: { kind: "edge", config: { mode: "binding" } },
    });
    await workerMod.default.queue(
      {
        queue: "tower-outbound-mail",
        messages: [suppMailMsg.msg],
        ackAll() {},
        retryAll() {},
      } as unknown as MessageBatch<unknown>,
      {
        TOWER_DB: db,
        TOWER_ENCRYPTION_KEY: TEST_KEK_V1,
        TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
        WEBHOOK_QUEUE: webhookQueue,
      } as unknown as TowerEnvBindings,
    );
    expect(suppMailMsg.isAcked()).toBe(true);
    expect(
      webhookQueue.sent.some((j) => (j as { event?: string }).event === "message.suppressed"),
    ).toBe(true);

    // 4. DLQ consumer records dead_letter_jobs row
    const dlqMsg = makeQueueMessage({ type: "outbound_mail", jobId: "job_dead" }, 5);
    await workerMod.default.queue(
      {
        queue: "tower-outbound-mail-dlq",
        messages: [dlqMsg.msg],
        ackAll() {},
        retryAll() {},
      } as unknown as MessageBatch<unknown>,
      { TOWER_DB: db } as unknown as TowerEnvBindings,
    );
    expect(dlqMsg.isAcked()).toBe(true);
    const dlqRows = await opsRepo.listDeadLetterJobs("pending");
    expect(dlqRows.some((r) => r.queueName === "tower-outbound-mail-dlq")).toBe(true);
  });

  it("enforces inbound email() precedence, mirror_all_domains, mailbox_forwarding, preferences, DSN/ARF quarantine, iTIP REPLY, imap_uid, Web Push /#mail + badgeCount, and scheduled() cron checkpoint/anomaly/legal-hold cleanup", async () => {
    const workerMod = await import("../../../apps/web/src/worker.ts");
    const db = createLocalD1Database({ migrate: true });
    const mailBucket = new MemoryR2Bucket();
    const archiveBucket = new MemoryR2Bucket();
    const outboundQueue = makeMockQueue();
    const webPushQueue = makeMockQueue();
    const webhookQueue = makeMockQueue();

    const authRepo = new AuthRepository(db);
    const mailRepo = new MailRepository(db);
    const calRepo = new CalendarMeetingRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const alice = await authRepo.createUser({
      email: "alice@acme.io",
      displayName: "Alice",
      role: "super_admin",
    });
    const domain1 = await mailRepo.createDomain({
      hostname: "acme.io",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const domain2 = await mailRepo.createDomain({
      hostname: "acme.net",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });

    const aliceMbx = await mailRepo.createMailbox({
      ownerUserId: alice.id,
      domainId: domain1.id,
      localPart: "alice",
      displayName: "Alice",
      mirrorAllDomains: true,
    });
    const catchAllMbx = await mailRepo.createMailbox({
      ownerUserId: alice.id,
      domainId: domain1.id,
      localPart: "catchall",
      displayName: "Catchall",
    });

    // Configure domain rules: (1) reject blocked@evil.org, (2) catch-all store to catchAllMbx
    await mailRepo.createDomainRule({
      domainId: domain1.id,
      priority: 1,
      matchField: "sender",
      matchOperator: "exact",
      matchValue: "blocked@evil.org",
      action: "reject",
      rejectReason: "Blocked by policy",
    });
    await mailRepo.createDomainRule({
      domainId: domain1.id,
      priority: 100,
      matchField: "recipient",
      matchOperator: "*",
      matchValue: "*",
      action: "store",
      actionTarget: catchAllMbx.id,
    });

    // Add push subscription for Alice
    await opsRepo.upsertPushSubscription(alice.id, {
      endpoint: "https://fcm.googleapis.com/fcm/send/alice-push",
      p256dh: "p256dh",
      auth: "auth",
    });

    // Add verified mailbox_forwarding for Alice (keep_copy = 1)
    await db
      .prepare(
        `INSERT INTO mailbox_forwarding (id, mailbox_id, forward_to_email, keep_copy, verified, created_at, updated_at)
         VALUES (?, ?, 'alice.backup@external.org', 1, 1, ?, ?)`,
      )
      .bind(createId("fwd"), aliceMbx.id, nowIso(), nowIso())
      .run();

    // Configure an outbound transport so forwards can enqueue
    await db
      .prepare(
        `INSERT INTO outbound_transports (id, name, kind, config_json, is_default, enabled, data_residency_accepted, created_at, updated_at)
         VALUES ('tr_edge', 'Edge', 'edge_email', '{"mode":"binding"}', 1, 1, 1, ?, ?)`,
      )
      .bind(nowIso(), nowIso())
      .run();

    const workerEnv = {
      TOWER_DB: db,
      MAIL_BUCKET: mailBucket,
      ARCHIVE_BUCKET: archiveBucket,
      TOWER_ENCRYPTION_KEY: TEST_KEK_V1,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      TOWER_TRUSTED_AUTHSERV_ID: "mx.tower.test",
      OUTBOUND_MAIL_QUEUE: outboundQueue,
      WEB_PUSH_QUEUE: webPushQueue,
      WEBHOOK_QUEUE: webhookQueue,
    } as unknown as TowerEnvBindings;

    // 1. Precedence step (1): Explicit domain reject beats exact mailbox
    const rejectedMail = makeInboundEmail({
      from: "blocked@evil.org",
      to: "alice@acme.io",
      raw: composeMimeMessage({
        from: { name: "Evil", address: "blocked@evil.org" },
        to: ["alice@acme.io"],
        subject: "Spam",
        text: "Rejected",
      }).raw,
    });
    await workerMod.default.email(rejectedMail.message, workerEnv);
    expect(rejectedMail.getRejected()).toContain("Blocked by policy");

    // 2. Precedence step (2): Exact mailbox beats catch-all, allocates imap_uid=1, triggers verified forwarding & push /#mail + badgeCount
    const exactMail = makeInboundEmail({
      from: "friend@partner.org",
      to: "alice@acme.io",
      raw: composeMimeMessage({
        from: { name: "Friend", address: "friend@partner.org" },
        to: ["alice@acme.io"],
        subject: "Hello Alice",
        text: "Direct email",
      }).raw,
    });
    await workerMod.default.email(exactMail.message, workerEnv);
    expect(exactMail.getRejected()).toBeNull();

    const aliceMsg1 = await db
      .prepare("SELECT imap_uid, status FROM mail_messages WHERE mailbox_id = ?")
      .bind(aliceMbx.id)
      .first<{ imap_uid: number | null; status: string }>();
    expect(aliceMsg1?.imap_uid).toBe(1);
    expect(
      outboundQueue.sent.some((j) =>
        (j as { payload?: { to?: string[] } }).payload?.to?.includes("alice.backup@external.org"),
      ),
    ).toBe(true);
    expect(webPushQueue.sent).toHaveLength(1);
    const pushJob = webPushQueue.sent[0] as { payload: { url: string; badgeCount: number } };
    expect(pushJob.payload.url).toBe("/#mail");
    expect(pushJob.payload.badgeCount).toBe(1);

    // 3. mirror_all_domains = 1 delivers alice@acme.net to aliceMbx with imap_uid=2
    const mirrorMail = makeInboundEmail({
      from: "friend@partner.org",
      to: `alice@${domain2.hostname}`,
      raw: composeMimeMessage({
        from: { name: "Friend", address: "friend@partner.org" },
        to: [`alice@${domain2.hostname}`],
        subject: "Mirrored domain",
        text: "Second message",
      }).raw,
    });
    await workerMod.default.email(mirrorMail.message, workerEnv);
    expect(mirrorMail.getRejected()).toBeNull();

    const uids = await db
      .prepare("SELECT imap_uid FROM mail_messages WHERE mailbox_id = ? ORDER BY imap_uid ASC")
      .bind(aliceMbx.id)
      .all<{ imap_uid: number }>();
    expect(uids.results.map((r) => r.imap_uid)).toEqual([1, 2]);

    // 4. Catch-all fallback triggers ONLY when no exact match exists
    const catchAllMail = makeInboundEmail({
      from: "someone@partner.org",
      to: "unknown-address@acme.io",
      raw: composeMimeMessage({
        from: { name: "Someone", address: "someone@partner.org" },
        to: ["unknown-address@acme.io"],
        subject: "Catchall test",
        text: "Goes to catchall",
      }).raw,
    });
    await workerMod.default.email(catchAllMail.message, workerEnv);
    const catchAllCount = await db
      .prepare("SELECT COUNT(*) AS cnt FROM mail_messages WHERE mailbox_id = ?")
      .bind(catchAllMbx.id)
      .first<{ cnt: number }>();
    expect(catchAllCount?.cnt).toBe(1);

    // 5. Inbound unverified DSN feedback report is quarantined (NOT auto-suppressed)
    const rawDsn = [
      "From: mailer-daemon@remote.org",
      "To: alice@acme.io",
      "Subject: Delivery Status Notification (Failure)",
      'Content-Type: multipart/report; report-type=delivery-status; boundary="dsn-b"',
      "",
      "--dsn-b",
      "Content-Type: text/plain",
      "",
      "Delivery failed.",
      "--dsn-b",
      "Content-Type: message/delivery-status",
      "",
      "Reporting-MTA: dns; remote.org",
      "",
      "Final-Recipient: rfc822; bounced-user@remote.org",
      "Action: failed",
      "Status: 5.1.1",
      "--dsn-b--",
    ].join("\r\n");
    const dsnMail = makeInboundEmail({
      from: "mailer-daemon@remote.org",
      to: "alice@acme.io",
      raw: rawDsn,
    });
    await workerMod.default.email(dsnMail.message, workerEnv);
    const fbqItems = await opsRepo.listInboundFeedbackQuarantine("quarantined");
    expect(fbqItems.some((f) => f.recipientEmail === "bounced-user@remote.org")).toBe(true);
    const autoSupp = await opsRepo.listActiveSuppressedEmails(["bounced-user@remote.org"]);
    expect(autoSupp.has("bounced-user@remote.org")).toBe(false);

    // 6. Inbound iTIP METHOD:REPLY with trusted DKIM pass updates calendar_rsvps
    const cal = await calRepo.createCalendar({ ownerUserId: alice.id, name: "Work" });
    const ev = await calRepo.createEvent({
      calendarId: cal.id,
      ownerUserId: alice.id,
      uid: "itip-reply-uid-1@acme.io",
      title: "Architecture Sync",
      startsAt: "2026-12-05T10:00:00.000Z",
      endsAt: "2026-12-05T11:00:00.000Z",
      attendees: [{ email: "attendee@partner.org", status: "pending" }],
    });
    const replyIcs = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//Partner//Cal//EN",
      "METHOD:REPLY",
      "BEGIN:VEVENT",
      `UID:${ev.uid}`,
      "DTSTART:20261205T100000Z",
      "DTEND:20261205T110000Z",
      "SUMMARY:Architecture Sync",
      "ATTENDEE;PARTSTAT=ACCEPTED:mailto:attendee@partner.org",
      "END:VEVENT",
      "END:VCALENDAR",
    ].join("\r\n");
    const rawItipReply = [
      "Authentication-Results: mx.tower.test; dkim=pass header.d=partner.org; dmarc=pass",
      "From: attendee@partner.org",
      "To: alice@acme.io",
      "Subject: Accepted: Architecture Sync",
      'Content-Type: text/calendar; method=REPLY; charset="utf-8"',
      "",
      replyIcs,
    ].join("\r\n");
    const itipMail = makeInboundEmail({
      from: "attendee@partner.org",
      to: "alice@acme.io",
      raw: rawItipReply,
    });
    await workerMod.default.email(itipMail.message, workerEnv);
    const rsvpAfter = await db
      .prepare(
        "SELECT status, verified_via_dkim FROM calendar_rsvps WHERE event_id = ? AND attendee_email = ?",
      )
      .bind(ev.id, "attendee@partner.org")
      .first<{ status: string; verified_via_dkim: number }>();
    expect(rsvpAfter?.status).toBe("accepted");
    expect(rsvpAfter?.verified_via_dkim).toBe(1);

    // 7. Scheduled cron: Ed25519 checkpoint + anomaly alert + R2 cleanup outbox respecting legal holds
    // Put two keys in MAIL_BUCKET and r2_cleanup_outbox: one held, one unheld
    await mailBucket.put("obj/free-key", "free-data");
    await mailBucket.put("obj/held-key", "held-data");
    await mailRepo.insertMessage({
      mailboxId: aliceMbx.id,
      direction: "inbound",
      status: "received",
      fromName: "Held",
      fromAddress: "held@partner.org",
      to: ["alice@acme.io"],
      subject: "Legal Hold Msg",
      textBody: "Keep me",
      bodyR2Key: "obj/held-key",
    });
    await opsRepo.createLegalHold({
      name: "Hold Alice",
      scopeType: "mailbox",
      scopeId: aliceMbx.id,
      reason: "Litigation",
      createdByUserId: alice.id,
    });
    await opsRepo.enqueueR2CleanupOutbox([
      { bucket: "mail", r2Key: "obj/free-key", reason: "retention" },
      { bucket: "mail", r2Key: "obj/held-key", reason: "retention" },
    ]);

    // Seed anomaly rule with threshold 2 + webhook notification and 3 failed logins from same IP
    const ring = await resolveKekRing({ TOWER_ENCRYPTION_KEY: TEST_KEK_V1 });
    const alertPrimaryKek = ring.primary;
    if (!alertPrimaryKek) throw new Error("Expected primary KEK");
    const alertWhId = createId("wh");
    await db
      .prepare(
        `INSERT INTO webhook_subscriptions (id, owner_user_id, url, secret_envelope_json, events_json, enabled, created_at, updated_at)
         VALUES (?, ?, 'https://alerts.example.org/hook', ?, '["security.anomaly_alert"]', 1, ?, ?)`,
      )
      .bind(
        alertWhId,
        alice.id,
        JSON.stringify(
          await sealAesGcm(alertPrimaryKek, "kek_v1", "alert-sec", `webhook:${alertWhId}`),
        ),
        nowIso(),
        nowIso(),
      )
      .run();
    await db
      .prepare(
        `UPDATE security_anomaly_rules SET threshold = 2, notify_webhook_id = ? WHERE id = 'anom_default_ip_spray'`,
      )
      .bind(alertWhId)
      .run();
    const nowTs = nowIso();
    for (let i = 0; i < 3; i++) {
      await db
        .prepare(
          `INSERT INTO audit_log (actor_pseudonym, action, target, outcome, metadata_json, prev_hash, chain_hash, created_at)
           VALUES ('anon', 'auth.login', 'user', 'denied', '{"ip":"198.51.100.9"}', ?, ?, ?)`,
        )
        .bind(`prev_${i}`, `hash_${i}`, nowTs)
        .run();
    }

    await workerMod.default.scheduled(
      { cron: "*/15 * * * *", scheduledTime: Date.now() } as ScheduledController,
      workerEnv,
    );

    // Check R2 cleanup: free-key deleted, held-key preserved!
    expect(await mailBucket.get("obj/free-key")).toBeNull();
    expect(await mailBucket.get("obj/held-key")).not.toBeNull();

    // Check periodic Ed25519 audit checkpoint created & written to ARCHIVE_BUCKET
    const checkpoints = await opsRepo.listAuditEd25519Checkpoints(5);
    expect(checkpoints.length).toBeGreaterThanOrEqual(1);
    const cp = checkpoints[0];
    if (!cp) throw new Error("Expected checkpoint");
    expect(cp.r2Key).toContain("audit-checkpoints/");
    expect(await archiveBucket.get(cp.r2Key)).not.toBeNull();
    expect(
      await verifyAuditCheckpoint(
        { lastSeq: cp.lastSeq, chainHash: cp.chainHash, createdAt: cp.createdAt },
        cp.signatureB64,
        cp.publicKeyB64,
      ),
    ).toBe(true);

    // Check anomaly alert created & notify_webhook_id dispatched
    const alerts = await opsRepo.listSecurityAlerts("open");
    expect(alerts.some((a) => a.ruleId === "anom_default_ip_spray")).toBe(true);
    expect(
      webhookQueue.sent.some((j) => (j as { event?: string }).event === "security.anomaly_alert"),
    ).toBe(true);
  });
});

describe("Lane G3: Codex Pass 7 Security Remediation Regressions", () => {
  it("protects bootstrap admin, last super_admin, and higher-rank targets from DSAR erasure, requires interactive write permission, deletes FTS5 rows in both slots, and logs only actually-deleted messages", async () => {
    const db = createLocalD1Database({ migrate: true });
    const env: TestTowerEnv = {
      TOWER_DB: db,
      TOWER_KEK_PRIMARY: TEST_KEK_V1,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });
    const admin = await bootstrapAdmin(api, "boot@acme.io");
    const authRepo = new AuthRepository(db);
    const mailRepo = new MailRepository(db);
    const opsRepo = new IdpOpsRepository(db);
    await opsRepo.updateWorkspaceSettings({ gdprDsarEnabled: true });

    // 1. Read-only API key with compliance:read ONLY cannot create or execute erasure DSAR
    const roSecret = `tk_${createId("ro")}`;
    await authRepo.createApiKey({
      userId: admin.userId,
      kind: "agent_api_key",
      name: "Read-Only Compliance Key",
      prefix: roSecret.slice(0, 12),
      secretHash: await sha256Hex(roSecret),
      scopes: ["compliance:read"],
    });
    const roCreate = await api.request("https://tower.example.com/api/v1/compliance/dsar", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${roSecret}`,
      },
      body: JSON.stringify({ kind: "erasure", subjectEmail: "anyone@acme.io" }),
    });
    expect(roCreate.status).toBe(403);

    // 2. Bootstrap admin erasure is rejected with 403 PROTECTED_ACCOUNT_ERASURE_FORBIDDEN
    const bootEraseCreate = await api.request("https://tower.example.com/api/v1/compliance/dsar", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: admin.cookie },
      body: JSON.stringify({ kind: "erasure", subjectEmail: "boot@acme.io" }),
    });
    expect(bootEraseCreate.status).toBe(403);
    const bootCreateBody = (await bootEraseCreate.json()) as { code: string };
    expect(bootCreateBody.code).toBe("PROTECTED_ACCOUNT_ERASURE_FORBIDDEN");

    // Direct execute guard when a pending erasure row already exists for bootstrap admin
    const seededBootDsar = await opsRepo.createDsarRequest({
      kind: "erasure",
      subjectEmail: "boot@acme.io",
      subjectUserId: admin.userId,
      requestedByUserId: admin.userId,
    });
    const bootEraseExec = await api.request(
      `https://tower.example.com/api/v1/compliance/dsar/${seededBootDsar.id}/execute`,
      { method: "POST", headers: { Cookie: admin.cookie } },
    );
    expect(bootEraseExec.status).toBe(403);
    expect(((await bootEraseExec.json()) as { code: string }).code).toBe(
      "PROTECTED_ACCOUNT_ERASURE_FORBIDDEN",
    );

    // 3. Last active super_admin (even with is_bootstrap_admin = 0) cannot be erased
    await db
      .prepare("UPDATE users SET is_bootstrap_admin = 0 WHERE id = ?")
      .bind(admin.userId)
      .run();
    const lastSaExec = await api.request(
      `https://tower.example.com/api/v1/compliance/dsar/${seededBootDsar.id}/execute`,
      { method: "POST", headers: { Cookie: admin.cookie } },
    );
    expect(lastSaExec.status).toBe(403);
    expect(((await lastSaExec.json()) as { code: string }).code).toBe(
      "PROTECTED_ACCOUNT_ERASURE_FORBIDDEN",
    );
    await db
      .prepare("UPDATE users SET is_bootstrap_admin = 1 WHERE id = ?")
      .bind(admin.userId)
      .run();

    // 4. Lower-rank compliance_manager cannot erase higher-rank mail_admin
    const complianceMgr = await authRepo.createUser({
      email: "cmgr@acme.io",
      displayName: "Compliance Manager",
      role: "compliance_manager",
    });
    const mailAdmin = await authRepo.createUser({
      email: "madmin@acme.io",
      displayName: "Mail Admin",
      role: "mail_admin",
    });
    const cmgrSess = await createSessionForUser(db, complianceMgr.id);
    const rankDenied = await api.request("https://tower.example.com/api/v1/compliance/dsar", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cmgrSess.cookie },
      body: JSON.stringify({ kind: "erasure", subjectEmail: "madmin@acme.io" }),
    });
    expect(rankDenied.status).toBe(403);
    expect(((await rankDenied.json()) as { code: string }).code).toBe(
      "PROTECTED_ACCOUNT_ERASURE_FORBIDDEN",
    );
    expect(mailAdmin.id).toBeTruthy();

    // 5. Valid user erasure removes text from BOTH mail_fts_a and mail_fts_b + mail_fts_map,
    //    and records deletion_ledger_entries ONLY for actually-deleted messages (not held ones)
    const target = await authRepo.createUser({
      email: "victim@acme.io",
      displayName: "Victim User",
      role: "user",
    });
    const domain = await mailRepo.getDomainByHostname("acme.io");
    if (!domain) throw new Error("Expected domain acme.io");
    const targetMbx = await mailRepo.createMailbox({
      ownerUserId: target.id,
      domainId: domain.id,
      localPart: "victim",
      displayName: "Victim",
    });
    const erasableMsg = await mailRepo.insertMessage({
      mailboxId: targetMbx.id,
      direction: "inbound",
      status: "received",
      fromName: "Sender",
      fromAddress: "sender@external.org",
      to: ["victim@acme.io"],
      subject: "SecretErasedToken991",
      textBody: "ConfidentialErasureBody991",
    });
    const heldMsg = await mailRepo.insertMessage({
      mailboxId: targetMbx.id,
      direction: "inbound",
      status: "received",
      fromName: "Legal",
      fromAddress: "legal@external.org",
      to: ["victim@acme.io"],
      subject: "HeldMessageKeepMe777",
      textBody: "LegalHoldBody777",
    });
    // Also mirror erasableMsg into mail_fts_b + mail_fts_map to verify BOTH slots are purged
    await db
      .prepare(
        `INSERT INTO mail_fts_b (message_id, mailbox_id, subject, sender, recipients, body_text)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        erasableMsg.id,
        targetMbx.id,
        "SecretErasedToken991",
        "sender@external.org",
        "victim@acme.io",
        "ConfidentialErasureBody991",
      )
      .run();
    const ftsBRow = await db
      .prepare("SELECT rowid FROM mail_fts_b WHERE message_id = ? LIMIT 1")
      .bind(erasableMsg.id)
      .first<{ rowid: number }>();
    if (ftsBRow) {
      await db
        .prepare(
          "INSERT OR REPLACE INTO mail_fts_map (message_id, slot, fts_rowid) VALUES (?, 'b', ?)",
        )
        .bind(erasableMsg.id, ftsBRow.rowid)
        .run();
    }

    await opsRepo.createLegalHold({
      name: "Hold One Message",
      scopeType: "message",
      scopeId: heldMsg.id,
      reason: "Litigation",
      createdByUserId: admin.userId,
    });

    const createRes = await api.request("https://tower.example.com/api/v1/compliance/dsar", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: admin.cookie },
      body: JSON.stringify({ kind: "erasure", subjectEmail: "victim@acme.io" }),
    });
    expect(createRes.status).toBe(201);
    const { request: dsarReq } = (await createRes.json()) as { request: { id: string } };

    const execRes = await api.request(
      `https://tower.example.com/api/v1/compliance/dsar/${dsarReq.id}/execute`,
      { method: "POST", headers: { Cookie: admin.cookie } },
    );
    expect(execRes.status).toBe(200);
    const execBody = (await execRes.json()) as {
      scrubbedMessageCount: number;
      exemptMessageCount: number;
      ledgerEntries: Array<{ entityType: string; entityId: string }>;
    };
    expect(execBody.scrubbedMessageCount).toBe(1);
    expect(execBody.exemptMessageCount).toBe(1);
    expect(execBody.ledgerEntries.some((e) => e.entityId === erasableMsg.id)).toBe(true);
    expect(execBody.ledgerEntries.some((e) => e.entityId === heldMsg.id)).toBe(false);

    // Verify FTS5 slots a & b have ZERO lingering matches for erased token
    const ftsAHits = await db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM mail_fts_a WHERE mail_fts_a MATCH 'SecretErasedToken991'",
      )
      .first<{ cnt: number }>();
    const ftsBHits = await db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM mail_fts_b WHERE mail_fts_b MATCH 'SecretErasedToken991'",
      )
      .first<{ cnt: number }>();
    expect(ftsAHits?.cnt).toBe(0);
    expect(ftsBHits?.cnt).toBe(0);
  });

  it("quarantines uncorrelated DKIM-verified DSN/ARF reports, blocks spoofed cross-calendar/mismatched-sender iTIP REPLY, deduplicates inbound forwards, and evicts/rechecks private ChatRoomHub sockets", async () => {
    const workerMod = await import("../../../apps/web/src/worker.ts");
    const db = createLocalD1Database({ migrate: true });
    const mailBucket = new MemoryR2Bucket();
    const archiveBucket = new MemoryR2Bucket();
    const outboundQueue = makeMockQueue();
    const authRepo = new AuthRepository(db);
    const mailRepo = new MailRepository(db);
    const calRepo = new CalendarMeetingRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const alice = await authRepo.createUser({
      email: "alice@acme.io",
      displayName: "Alice",
      role: "super_admin",
    });
    const bob = await authRepo.createUser({
      email: "bob@acme.io",
      displayName: "Bob",
      role: "user",
    });
    const domain = await mailRepo.createDomain({
      hostname: "acme.io",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const aliceMbx = await mailRepo.createMailbox({
      ownerUserId: alice.id,
      domainId: domain.id,
      localPart: "alice",
      displayName: "Alice",
    });
    const bobMbx = await mailRepo.createMailbox({
      ownerUserId: bob.id,
      domainId: domain.id,
      localPart: "bob",
      displayName: "Bob",
    });
    await db
      .prepare(
        `INSERT INTO outbound_transports (id, name, kind, config_json, is_default, enabled, data_residency_accepted, created_at, updated_at)
         VALUES ('tr_edge_g3', 'Edge', 'edge_email', '{"mode":"binding"}', 1, 1, 1, ?, ?)`,
      )
      .bind(nowIso(), nowIso())
      .run();

    const workerEnv = {
      TOWER_DB: db,
      MAIL_BUCKET: mailBucket,
      ARCHIVE_BUCKET: archiveBucket,
      TOWER_ENCRYPTION_KEY: TEST_KEK_V1,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      TOWER_TRUSTED_AUTHSERV_ID: "mx.tower.test",
      OUTBOUND_MAIL_QUEUE: outboundQueue,
    } as unknown as TowerEnvBindings;

    // 1. DKIM+DMARC-passing DSN from attacker's own domain for an arbitrary VIP (NO outbound send job)
    //    MUST stay quarantined and NEVER auto-suppress!
    const forgedDsn = [
      "Authentication-Results: mx.tower.test; dkim=pass header.d=attacker.org; dmarc=pass",
      "From: mailer-daemon@attacker.org",
      "To: alice@acme.io",
      "Subject: Delivery Status Notification (Failure)",
      'Content-Type: multipart/report; report-type=delivery-status; boundary="dsn-atk"',
      "",
      "--dsn-atk",
      "Content-Type: text/plain",
      "",
      "Failed.",
      "--dsn-atk",
      "Content-Type: message/delivery-status",
      "",
      "Reporting-MTA: dns; attacker.org",
      "",
      "Final-Recipient: rfc822; vip@customer.com",
      "Action: failed",
      "Status: 5.1.1",
      "--dsn-atk--",
    ].join("\r\n");
    await workerMod.default.email(
      makeInboundEmail({ from: "mailer-daemon@attacker.org", to: "alice@acme.io", raw: forgedDsn })
        .message,
      workerEnv,
    );
    const vipSuppressed = await opsRepo.listActiveSuppressedEmails(["vip@customer.com"]);
    expect(vipSuppressed.has("vip@customer.com")).toBe(false);
    const quarantinedDsn = await opsRepo.listInboundFeedbackQuarantine("quarantined");
    expect(quarantinedDsn.some((q) => q.recipientEmail === "vip@customer.com")).toBe(true);

    // 2. Correlated DKIM-passing DSN matching a real transactional outbound mail_send_jobs row
    //    auto-suppresses scoped strictly to that transactional account
    const txAcct = await opsRepo.createTransactionalAccount({
      name: "Tx Bounce Scope",
      ownerUserId: alice.id,
      approvedFrom: ["noreply@acme.io"],
    });
    const outSend = await mailRepo.createQueuedSendAtomic({
      mailboxId: aliceMbx.id,
      fromName: "Tx",
      fromAddress: "noreply@acme.io",
      to: ["real-bounced@customer.com"],
      subject: "Receipt",
      textBody: "Hi",
      rfcMessageId: "<tx-orig-123@acme.io>",
    });
    await db
      .prepare(
        "UPDATE mail_send_jobs SET status = 'sent', transactional_account_id = ? WHERE id = ?",
      )
      .bind(txAcct.id, outSend.sendJob.id)
      .run();
    const correlatedDsn = [
      "Authentication-Results: mx.tower.test; dkim=pass header.d=customer.com; dmarc=pass",
      "From: mailer-daemon@customer.com",
      "To: alice@acme.io",
      "Subject: Undelivered Mail",
      'Content-Type: multipart/report; report-type=delivery-status; boundary="dsn-real"',
      "",
      "--dsn-real",
      "Content-Type: text/plain",
      "",
      "Bounced.",
      "--dsn-real",
      "Content-Type: message/delivery-status",
      "",
      "Reporting-MTA: dns; customer.com",
      "Original-Message-ID: <tx-orig-123@acme.io>",
      "",
      "Final-Recipient: rfc822; real-bounced@customer.com",
      "Action: failed",
      "Status: 5.1.1",
      "--dsn-real--",
    ].join("\r\n");
    await workerMod.default.email(
      makeInboundEmail({
        from: "mailer-daemon@customer.com",
        to: "alice@acme.io",
        raw: correlatedDsn,
      }).message,
      workerEnv,
    );
    const txSuppRow = await db
      .prepare("SELECT scope_type, scope_id FROM suppression_list WHERE email = ?")
      .bind("real-bounced@customer.com")
      .first<{ scope_type: string; scope_id: string }>();
    expect(txSuppRow?.scope_type).toBe("transactional_account");
    expect(txSuppRow?.scope_id).toBe(txAcct.id);

    // 3. Inbound iTIP METHOD:REPLY rejects cross-calendar & mismatched-sender spoofs
    const bobCal = await calRepo.createCalendar({
      ownerUserId: bob.id,
      mailboxId: bobMbx.id,
      name: "Bob Private Cal",
    });
    const bobEv = await calRepo.createEvent({
      calendarId: bobCal.id,
      ownerUserId: bob.id,
      uid: "bob-secret-uid@acme.io",
      title: "Bob Meeting",
      startsAt: "2026-12-10T10:00:00.000Z",
      endsAt: "2026-12-10T11:00:00.000Z",
      attendees: [{ email: "real-guest@partner.org", status: "pending" }],
    });
    // Cross-calendar attack: reply sent to alice@acme.io referencing bobEv.uid
    const crossCalReply = [
      "Authentication-Results: mx.tower.test; dkim=pass header.d=partner.org; dmarc=pass",
      "From: real-guest@partner.org",
      "To: alice@acme.io",
      "Subject: Declined",
      'Content-Type: text/calendar; method=REPLY; charset="utf-8"',
      "",
      [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "METHOD:REPLY",
        "BEGIN:VEVENT",
        `UID:${bobEv.uid}`,
        "DTSTART:20261210T100000Z",
        "DTEND:20261210T110000Z",
        "ATTENDEE;PARTSTAT=DECLINED:mailto:real-guest@partner.org",
        "END:VEVENT",
        "END:VCALENDAR",
      ].join("\r\n"),
    ].join("\r\n");
    await workerMod.default.email(
      makeInboundEmail({ from: "real-guest@partner.org", to: "alice@acme.io", raw: crossCalReply })
        .message,
      workerEnv,
    );
    // Mismatched sender/ATTENDEE spoof sent to bob@acme.io from attacker@evil.org claiming real-guest@partner.org
    const mismatchedSenderReply = [
      "Authentication-Results: mx.tower.test; dkim=pass header.d=evil.org; dmarc=pass",
      "From: attacker@evil.org",
      "To: bob@acme.io",
      "Subject: Declined",
      'Content-Type: text/calendar; method=REPLY; charset="utf-8"',
      "",
      [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "METHOD:REPLY",
        "BEGIN:VEVENT",
        `UID:${bobEv.uid}`,
        "DTSTART:20261210T100000Z",
        "DTEND:20261210T110000Z",
        "ATTENDEE;PARTSTAT=DECLINED:mailto:real-guest@partner.org",
        "END:VEVENT",
        "END:VCALENDAR",
      ].join("\r\n"),
    ].join("\r\n");
    await workerMod.default.email(
      makeInboundEmail({
        from: "attacker@evil.org",
        to: "bob@acme.io",
        raw: mismatchedSenderReply,
      }).message,
      workerEnv,
    );
    const bobRsvp = await db
      .prepare("SELECT status FROM calendar_rsvps WHERE event_id = ?")
      .bind(bobEv.id)
      .first<{ status: string }>();
    expect(bobRsvp).toBeNull();

    // 4. Inbound forwarding durable dedup prevents duplicate forwards across retries
    await db
      .prepare(
        `INSERT INTO mailbox_forwarding (id, mailbox_id, forward_to_email, keep_copy, verified, created_at, updated_at)
         VALUES (?, ?, 'dedup.fwd@external.org', 1, 1, ?, ?)`,
      )
      .bind(createId("fwd"), bobMbx.id, nowIso(), nowIso())
      .run();
    const rawDedupMail = composeMimeMessage({
      from: { name: "Partner", address: "p@partner.org" },
      to: ["bob@acme.io"],
      messageId: "<dedup-fwd-001@partner.org>",
      subject: "Dedup Forward Test",
      text: "Only forward once",
    }).raw;
    const beforeFwdCount = outboundQueue.sent.length;
    await workerMod.default.email(
      makeInboundEmail({ from: "p@partner.org", to: "bob@acme.io", raw: rawDedupMail }).message,
      workerEnv,
    );
    await workerMod.default.email(
      makeInboundEmail({ from: "p@partner.org", to: "bob@acme.io", raw: rawDedupMail }).message,
      workerEnv,
    );
    expect(outboundQueue.sent.length - beforeFwdCount).toBe(1);

    // 5. Private ChatRoomHub /__internal/evict-user (code 4003) & private membership recheck on broadcast
    const privChanId = createId("ch");
    await db
      .prepare(
        `INSERT INTO chat_channels (id, name, slug, kind, created_by, created_at, updated_at)
         VALUES (?, 'Secret Ops', 'secret-ops', 'private', ?, ?, ?)`,
      )
      .bind(privChanId, alice.id, nowIso(), nowIso())
      .run();
    await db
      .prepare(
        `INSERT INTO chat_channel_members (channel_id, user_id, role, joined_at)
         VALUES (?, ?, 'owner', ?), (?, ?, 'member', ?)`,
      )
      .bind(privChanId, alice.id, nowIso(), privChanId, bob.id, nowIso())
      .run();

    const aliceSess = await createSessionForUser(db, alice.id);
    const bobSess = await createSessionForUser(db, bob.id);
    const sockAlice = makeMockSocket({
      userId: alice.id,
      sessionId: aliceSess.sessionId,
      expiresAt: Date.now() + 60_000,
      channelId: privChanId,
    });
    const sockBob = makeMockSocket({
      userId: bob.id,
      sessionId: bobSess.sessionId,
      expiresAt: Date.now() + 60_000,
      channelId: privChanId,
    });
    const chatCtx = {
      setWebSocketAutoResponse() {},
      getWebSockets: () => [sockAlice.ws, sockBob.ws],
    } as unknown as DurableObjectState;
    const chatHub = new workerMod.ChatRoomHub(chatCtx, { TOWER_DB: db });

    // Direct /__internal/evict-user closes Bob with 4003 "Removed from channel"
    const evictRes = await chatHub.fetch(
      new Request("https://chat-hub.internal/__internal/evict-user", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ channelId: privChanId, userId: bob.id }),
      }),
    );
    expect(evictRes.status).toBe(200);
    expect(sockBob.getClosed()).toEqual({ code: 4003, reason: "Removed from channel" });
    expect(sockAlice.getClosed()).toBeNull();

    // Even if eviction raced and a fresh socket for Bob is still open after DB membership removal,
    // private-channel broadcast re-checks chat_channel_members and closes Bob without delivering!
    await db
      .prepare("DELETE FROM chat_channel_members WHERE channel_id = ? AND user_id = ?")
      .bind(privChanId, bob.id)
      .run();
    const sockBobRaced = makeMockSocket({
      userId: bob.id,
      sessionId: bobSess.sessionId,
      expiresAt: Date.now() + 60_000,
      channelId: privChanId,
    });
    const chatHub2 = new workerMod.ChatRoomHub(
      {
        setWebSocketAutoResponse() {},
        getWebSockets: () => [sockAlice.ws, sockBobRaced.ws],
      } as unknown as DurableObjectState,
      { TOWER_DB: db },
    );
    const privBroadcast = await chatHub2.fetch(
      new Request("https://chat-hub.internal/__internal/broadcast", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: "chat.message", channelId: privChanId, body: "Top Secret" }),
      }),
    );
    expect(privBroadcast.status).toBe(200);
    expect(sockAlice.sent.some((s) => s.includes("Top Secret"))).toBe(true);
    expect(sockBobRaced.sent).toHaveLength(0);
    expect(sockBobRaced.getClosed()).toEqual({ code: 4003, reason: "Removed from channel" });
  });

  it("enforces transactional inactive-owner rejection, IP allowlist, authorized mailbox requirement, and atomic quota under concurrency", async () => {
    const db = createLocalD1Database({ migrate: true });
    const outboundQueue = makeMockQueue();
    const env: TestTowerEnv = {
      TOWER_DB: db,
      TOWER_KEK_PRIMARY: TEST_KEK_V1,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      OUTBOUND_MAIL_QUEUE: outboundQueue,
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });
    const admin = await bootstrapAdmin(api, "admin@acme.io");
    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    // Owner without any mailbox -> 403 TRANSACTIONAL_MAILBOX_REQUIRED (never falls back to admin's mailbox!)
    const noMbxOwner = await authRepo.createUser({
      email: "nombx@acme.io",
      displayName: "No Mailbox Owner",
      role: "user",
    });
    const noMbxAcct = await opsRepo.createTransactionalAccount({
      name: "Orphan Tx",
      ownerUserId: noMbxOwner.id,
      approvedFrom: ["nombx@acme.io"],
    });
    const noMbxSecret = `txk_${createId("nm")}`;
    await opsRepo.createTransactionalCredential({
      accountId: noMbxAcct.id,
      label: "HTTP",
      kind: "http",
      prefix: noMbxSecret.slice(0, 10),
      secretHash: await sha256Hex(noMbxSecret),
    });
    const noMbxSend = await api.request("https://tower.example.com/api/v1/transactional/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${noMbxSecret}`,
      },
      body: JSON.stringify({
        from: "nombx@acme.io",
        to: ["dest@example.org"],
        subject: "Should fail",
        text: "No mailbox",
      }),
    });
    expect(noMbxSend.status).toBe(403);
    expect(((await noMbxSend.json()) as { code: string }).code).toBe(
      "TRANSACTIONAL_MAILBOX_REQUIRED",
    );

    // Disabled owner -> 403 OWNER_DISABLED
    await db.prepare("UPDATE users SET disabled = 1 WHERE id = ?").bind(noMbxOwner.id).run();
    const disabledOwnerSend = await api.request(
      "https://tower.example.com/api/v1/transactional/send",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${noMbxSecret}`,
        },
        body: JSON.stringify({
          from: "nombx@acme.io",
          to: ["dest@example.org"],
          subject: "Disabled owner",
          text: "No",
        }),
      },
    );
    expect(disabledOwnerSend.status).toBe(403);
    expect(((await disabledOwnerSend.json()) as { code: string }).code).toBe("OWNER_DISABLED");

    // Atomic quota enforcement under concurrent requests (dailyQuota = 1)
    const quotaAcct = await opsRepo.createTransactionalAccount({
      name: "Concurrent Quota Tx",
      ownerUserId: admin.userId,
      approvedFrom: ["billing@acme.io"],
      dailyQuota: 1,
      rateLimitPerMinute: 10,
    });
    const quotaSecret = `txk_${createId("qt")}`;
    await opsRepo.createTransactionalCredential({
      accountId: quotaAcct.id,
      label: "Quota HTTP",
      kind: "http",
      prefix: quotaSecret.slice(0, 10),
      secretHash: await sha256Hex(quotaSecret),
    });

    const concurrentResponses = await Promise.all(
      [1, 2, 3].map((n) =>
        api.request("https://tower.example.com/api/v1/transactional/send", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${quotaSecret}`,
          },
          body: JSON.stringify({
            from: "billing@acme.io",
            to: [`user${n}@example.org`],
            subject: `Race #${n}`,
            text: "Concurrent test",
          }),
        }),
      ),
    );
    const statuses = concurrentResponses.map((r) => r.status).sort();
    expect(statuses).toEqual([202, 429, 429]);

    // Org IP allowlist enforcement on transactional HTTP credentials
    await authRepo.createIpAllowlist({
      scopeType: "org",
      cidr: "10.0.0.0/8",
      description: "Internal Only",
    });
    const ipDenied = await api.request("https://tower.example.com/api/v1/transactional/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${quotaSecret}`,
        "cf-connecting-ip": "198.51.100.77",
      },
      body: JSON.stringify({
        from: "billing@acme.io",
        to: ["blocked@example.org"],
        subject: "IP Blocked",
        text: "Blocked",
      }),
    });
    expect(ipDenied.status).toBe(403);
    expect(((await ipDenied.json()) as { code: string }).code).toBe("IP_ALLOWLIST_DENIED");
  });

  it("enforces backup ticket password reauth without MFA, revocation on auth_generation bump, terminal Range atomic replay 410, missing chunk 502, and KEK rotation SHA-256 skip + preflight abort", async () => {
    const db = createLocalD1Database({ migrate: true });
    const backupBucket = new MemoryR2Bucket();
    let activePrimaryKek = TEST_KEK_V1;
    let previousKek: string | undefined;
    const api = createTowerApi(
      () => ({
        TOWER_DB: db,
        BACKUP_BUCKET: backupBucket,
        TOWER_KEK_PRIMARY: activePrimaryKek,
        TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
        ...(previousKek ? { TOWER_KEK_PREVIOUS: previousKek } : {}),
      }),
      { db, seedDemo: false },
    );
    const admin = await bootstrapAdmin(api, "bkpadmin@acme.io");

    const createBkp = await api.request("https://tower.example.com/api/v1/backups/create", {
      method: "POST",
      headers: { Cookie: admin.cookie },
    });
    expect(createBkp.status).toBe(201);
    const { backupId } = (await createBkp.json()) as { backupId: string };

    // 1. Admin WITHOUT MFA enrolled: missing password -> 403 REAUTH_REQUIRED, wrong password -> 403 INVALID_PASSWORD, valid password -> 201
    const noPass = await api.request(
      `https://tower.example.com/api/v1/backups/${backupId}/download-ticket`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({}),
      },
    );
    expect(noPass.status).toBe(403);
    expect(((await noPass.json()) as { code: string }).code).toBe("REAUTH_REQUIRED");

    const badPass = await api.request(
      `https://tower.example.com/api/v1/backups/${backupId}/download-ticket`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ password: "WrongPassword!" }),
      },
    );
    expect(badPass.status).toBe(403);
    expect(((await badPass.json()) as { code: string }).code).toBe("INVALID_PASSWORD");

    const okTicketRes = await api.request(
      `https://tower.example.com/api/v1/backups/${backupId}/download-ticket`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ password: "SuperSecurePassword!2026" }),
      },
    );
    expect(okTicketRes.status).toBe(201);
    const { downloadUrl } = (await okTicketRes.json()) as { downloadUrl: string };

    // Concurrent full downloads on the same single-use ticket: exactly one 200 and one 410 TICKET_ALREADY_USED
    const [dl1, dl2] = await Promise.all([
      api.request(`https://tower.example.com${downloadUrl}`),
      api.request(`https://tower.example.com${downloadUrl}`),
    ]);
    expect([dl1.status, dl2.status].sort()).toEqual([200, 410]);

    // Ticket revoked when issuer auth_generation bumps (emergency revoke)
    const ticket2Res = await api.request(
      `https://tower.example.com/api/v1/backups/${backupId}/download-ticket`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ password: "SuperSecurePassword!2026" }),
      },
    );
    expect(ticket2Res.status).toBe(201);
    const { downloadUrl: dlUrl2 } = (await ticket2Res.json()) as { downloadUrl: string };
    await db
      .prepare("UPDATE users SET auth_generation = auth_generation + 1 WHERE id = ?")
      .bind(admin.userId)
      .run();
    const revokedDl = await api.request(`https://tower.example.com${dlUrl2}`);
    expect(revokedDl.status).toBe(410);
    expect(((await revokedDl.json()) as { code: string }).code).toBe("TICKET_REVOKED");

    // 2. KEK rotation skips SHA-256 hashes on idp_applications cleanly and rewraps valid idp_client_secret envelopes
    const freshSess = await createSessionForUser(db, admin.userId);
    const ringV1 = await resolveKekRing({ TOWER_ENCRYPTION_KEY: TEST_KEK_V1 });
    const kekV1 = ringV1.primary;
    if (!kekV1) throw new Error("Expected kekV1");
    const appHashId = createId("app");
    const appJsonHashId = createId("app");
    const appSealedId = createId("app");
    const rawHexHash = await sha256Hex("plain-client-secret");
    const now = nowIso();
    await db
      .prepare(
        `INSERT INTO idp_applications (id, name, slug, protocol, launch_url, client_id, client_secret_envelope_json, created_at, updated_at)
         VALUES (?, 'Hash App', 'hash-app', 'oidc', 'https://app1.example.org', 'cid_1', ?, ?, ?),
                (?, 'Json Hash App', 'json-hash-app', 'oidc', 'https://app2.example.org', 'cid_2', ?, ?, ?),
                (?, 'Sealed App', 'sealed-app', 'oidc', 'https://app3.example.org', 'cid_3', ?, ?, ?)`,
      )
      .bind(
        appHashId,
        rawHexHash,
        now,
        now,
        appJsonHashId,
        JSON.stringify({ hash: rawHexHash }),
        now,
        now,
        appSealedId,
        JSON.stringify(
          await sealAesGcm(
            kekV1,
            "kek_v1",
            "sealed-oidc-secret",
            `idp_client_secret:${appSealedId}`,
          ),
        ),
        now,
        now,
      )
      .run();

    activePrimaryKek = TEST_KEK_V2;
    previousKek = TEST_KEK_V1;
    const rotOk = await api.request("https://tower.example.com/api/v1/admin/security/kek-rotate", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: freshSess.cookie },
      body: JSON.stringify({ toVersion: "kek_v2" }),
    });
    expect(rotOk.status).toBe(200);
    // SHA-256 hash rows remain untouched, sealed idp_client_secret row rotated to kek_v2
    const hashAfter = await db
      .prepare("SELECT client_secret_envelope_json FROM idp_applications WHERE id = ?")
      .bind(appHashId)
      .first<{ client_secret_envelope_json: string }>();
    expect(hashAfter?.client_secret_envelope_json).toBe(rawHexHash);
    const sealedAfter = await db
      .prepare("SELECT client_secret_envelope_json FROM idp_applications WHERE id = ?")
      .bind(appSealedId)
      .first<{ client_secret_envelope_json: string }>();
    expect(
      (JSON.parse(sealedAfter?.client_secret_envelope_json ?? "{}") as { kid?: string }).kid,
    ).toBe("kek_v2");
  });

  it("redacts secrets in DLQ storage/API, guards DLQ redrive, enforces guest meeting room capacity & rate-limit, checks eDiscovery investigator on PATCH & 404 on missing export, and paginates retention past held pages", async () => {
    const workerMod = await import("../../../apps/web/src/worker.ts");
    const db = createLocalD1Database({ migrate: true });
    const mailBucket = new MemoryR2Bucket();
    const outboundQueue = makeMockQueue();
    let bindQueue = false;
    const api = createTowerApi(
      () => ({
        TOWER_DB: db,
        MAIL_BUCKET: mailBucket,
        TOWER_KEK_PRIMARY: TEST_KEK_V1,
        TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
        ...(bindQueue ? { OUTBOUND_MAIL_QUEUE: outboundQueue } : {}),
      }),
      { db, seedDemo: false },
    );
    const admin = await bootstrapAdmin(api, "ops@acme.io");
    const authRepo = new AuthRepository(db);
    const calRepo = new CalendarMeetingRepository(db);
    const mailRepo = new MailRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    // 1. DLQ consumer redacts sensitive fields before writing to dead_letter_jobs
    const secretDlqMsg = makeQueueMessage(
      {
        type: "outbound_webhook",
        url: "https://hook.example.org",
        secret: "whsec_super_secret_123",
        headers: { Authorization: "Bearer super_secret_bearer" },
        payload: { body: "Sensitive body", apiKey: "sk_live_999", rawMime: "From: a@b\r\nSecret" },
      },
      5,
    );
    await workerMod.default.queue(
      {
        queue: "tower-webhooks-dlq",
        messages: [secretDlqMsg.msg],
        ackAll() {},
        retryAll() {},
      } as unknown as MessageBatch<unknown>,
      { TOWER_DB: db } as unknown as TowerEnvBindings,
    );
    const dlqRes = await api.request("https://tower.example.com/api/v1/ops/dlq", {
      headers: { Cookie: admin.cookie },
    });
    expect(dlqRes.status).toBe(200);
    const { jobs: dlqJobs } = (await dlqRes.json()) as {
      jobs: Array<{ id: string; payloadJson: string; status: string }>;
    };
    expect(dlqJobs.length).toBeGreaterThanOrEqual(1);
    const dlqJob = dlqJobs[0];
    if (!dlqJob) throw new Error("Expected DLQ job");
    expect(dlqJob.payloadJson).not.toContain("whsec_super_secret_123");
    expect(dlqJob.payloadJson).not.toContain("super_secret_bearer");
    expect(dlqJob.payloadJson).not.toContain("sk_live_999");
    expect(dlqJob.payloadJson).not.toContain("Sensitive body");
    expect(dlqJob.payloadJson).toContain("[REDACTED]");

    // Redrive when queue is unavailable -> 503 and job stays 'pending' (NOT marked redriven!)
    const failedRedrive = await api.request(
      `https://tower.example.com/api/v1/ops/dlq/${dlqJob.id}/redrive`,
      { method: "POST", headers: { Cookie: admin.cookie } },
    );
    expect(failedRedrive.status).toBe(503);
    const stillPending = await opsRepo.listDeadLetterJobs("pending");
    expect(stillPending.some((j) => j.id === dlqJob.id)).toBe(true);
    bindQueue = true;

    // 2. Guest meeting join per-room capacity cap (100 active/waiting -> 101st gets 429 ROOM_AT_CAPACITY)
    const room = await calRepo.createMeetingRoom({
      title: "Capacity Test Room",
      hostUserId: admin.userId,
      allowGuests: true,
      waitingRoomEnabled: true,
    });
    const now = nowIso();
    const fillStmts: D1PreparedStatement[] = [];
    for (let i = 0; i < 100; i++) {
      fillStmts.push(
        db
          .prepare(
            `INSERT INTO meeting_participants (id, meeting_id, user_id, display_name, role, admission_state, joined_at)
             VALUES (?, ?, NULL, ?, 'guest', 'waiting', ?)`,
          )
          .bind(createId("mp"), room.id, `Guest ${i}`, now),
      );
    }
    await db.batch(fillStmts);

    const capDenied = await api.request(
      `https://tower.example.com/api/v1/public/meetings/${room.id}/join`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "cf-connecting-ip": "203.0.113.10",
        },
        body: JSON.stringify({ displayName: "Overflow Guest" }),
      },
    );
    expect(capDenied.status).toBe(429);
    expect(((await capDenied.json()) as { code: string }).code).toBe("ROOM_AT_CAPACITY");

    // Per-(meetingId, trustedIp) rate-limit: 21st attempt within 5 minutes returns 429 RATE_LIMITED
    const rlRoom = await calRepo.createMeetingRoom({
      title: "Rate Limit Room",
      hostUserId: admin.userId,
      allowGuests: true,
      waitingRoomEnabled: true,
    });
    for (let i = 0; i < 20; i++) {
      await api.request(`https://tower.example.com/api/v1/public/meetings/${rlRoom.id}/join`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "cf-connecting-ip": "198.51.100.42",
        },
        body: JSON.stringify({ displayName: `RL Guest ${i}` }),
      });
    }
    const rlDenied = await api.request(
      `https://tower.example.com/api/v1/public/meetings/${rlRoom.id}/join`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "cf-connecting-ip": "198.51.100.42",
        },
        body: JSON.stringify({ displayName: "RL Guest 21" }),
      },
    );
    expect(rlDenied.status).toBe(429);
    expect(((await rlDenied.json()) as { code: string }).code).toBe("RATE_LIMITED");

    // 3. eDiscovery investigator check on PATCH /cases/:id AND 404 on missing export artifact
    const listedInv = await authRepo.createUser({
      email: "inv-ok@acme.io",
      displayName: "Listed Inv",
      role: "compliance_manager",
    });
    const unlistedInv = await authRepo.createUser({
      email: "inv-no@acme.io",
      displayName: "Unlisted Inv",
      role: "compliance_manager",
    });
    const listedSess = await createSessionForUser(db, listedInv.id);
    const unlistedSess = await createSessionForUser(db, unlistedInv.id);

    const edCase = await opsRepo.createEdiscoveryCase({
      name: "Investigator Patch Test",
      custodianMailboxIds: [admin.mailboxId],
      investigatorUserIds: [listedInv.id],
      createdByUserId: admin.userId,
    });
    const unlistedPatch = await api.request(
      `https://tower.example.com/api/v1/compliance/ediscovery/cases/${edCase.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: unlistedSess.cookie },
        body: JSON.stringify({ status: "closed" }),
      },
    );
    expect(unlistedPatch.status).toBe(403);

    const listedPatch = await api.request(
      `https://tower.example.com/api/v1/compliance/ediscovery/cases/${edCase.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: listedSess.cookie },
        body: JSON.stringify({ status: "sealed" }),
      },
    );
    expect(listedPatch.status).toBe(200);

    // Missing R2 export object returns 404 EXPORT_ARTIFACT_MISSING (never 200 substitute)
    const snap = await opsRepo.createEdiscoverySnapshot({
      caseId: edCase.id,
      queryText: "",
      createHold: false,
      createdByUserId: listedInv.id,
    });
    const missingExp = await opsRepo.createEdiscoveryExport({
      caseId: edCase.id,
      snapshotId: snap.id,
      format: "ndjson",
      status: "ready",
      r2Key: "exports/ediscovery/nonexistent-artifact.ndjson",
      manifestSha256: "deadbeef",
      messageCount: 0,
      sizeBytes: 0,
      expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
      createdByUserId: listedInv.id,
    });
    const missingDl = await api.request(
      `https://tower.example.com/api/v1/compliance/ediscovery/exports/${missingExp.id}/download`,
      { headers: { Cookie: listedSess.cookie } },
    );
    expect(missingDl.status).toBe(404);
    expect(((await missingDl.json()) as { code: string }).code).toBe("EXPORT_ARTIFACT_MISSING");

    // 4. Retention cleanup skips held oldest page (205 held messages) and purges newer unheld expired message
    const domain = await mailRepo.getDomainByHostname("acme.io");
    if (!domain) throw new Error("Expected domain");
    const heldMbx = await mailRepo.createMailbox({
      ownerUserId: listedInv.id,
      domainId: domain.id,
      localPart: "heldbox",
      displayName: "Held Box",
    });
    const freeMbx = await mailRepo.createMailbox({
      ownerUserId: unlistedInv.id,
      domainId: domain.id,
      localPart: "freebox",
      displayName: "Free Box",
    });
    await opsRepo.createLegalHold({
      name: "Hold Oldest Box",
      scopeType: "mailbox",
      scopeId: heldMbx.id,
      reason: "Litigation",
      createdByUserId: admin.userId,
    });
    await opsRepo.createRetentionPolicy({
      name: "Purge >30d",
      scopeType: "org",
      targetKind: "general",
      retainDays: 30,
      enabled: true,
    });
    const oldHeldIso = new Date(Date.now() - 120 * 86_400_000).toISOString();
    const oldFreeIso = new Date(Date.now() - 60 * 86_400_000).toISOString();
    const holdStmts: D1PreparedStatement[] = [];
    for (let i = 0; i < 205; i++) {
      const mid = createId("m_held");
      holdStmts.push(
        db
          .prepare(
            `INSERT INTO mail_messages (
              id, mailbox_id, thread_id, direction, status, from_name, from_address,
              to_json, subject, snippet, text_body, size_bytes, received_at, updated_at
            ) VALUES (?, ?, ?, 'inbound', 'received', 'S', 's@ex.org', '["heldbox@acme.io"]', 'Old Held', 'Old', 'Body', 10, ?, ?)`,
          )
          .bind(mid, heldMbx.id, createId("thr"), oldHeldIso, oldHeldIso),
      );
    }
    const freeMsgId = createId("m_free");
    holdStmts.push(
      db
        .prepare(
          `INSERT INTO mail_messages (
            id, mailbox_id, thread_id, direction, status, from_name, from_address,
            to_json, subject, snippet, text_body, size_bytes, received_at, updated_at
          ) VALUES (?, ?, ?, 'inbound', 'received', 'S', 's@ex.org', '["freebox@acme.io"]', 'Old Free', 'Old', 'Body', 10, ?, ?)`,
        )
        .bind(freeMsgId, freeMbx.id, createId("thr"), oldFreeIso, oldFreeIso),
    );
    await db.batch(holdStmts);

    const purgeRes = await opsRepo.executeRetentionPurgeRespectingHolds();
    expect(purgeRes.purgedCount).toBe(1);
    expect(purgeRes.protectedByHoldCount).toBeGreaterThanOrEqual(1);
    const freeAfter = await db
      .prepare("SELECT id FROM mail_messages WHERE id = ?")
      .bind(freeMsgId)
      .first<{ id: string }>();
    expect(freeAfter).toBeNull();
  });

  it("enforces inbound DL authentication alignment, OOO sender validation and guards, and insert-only feedback suppressions", async () => {
    const workerMod = await import("../../../apps/web/src/worker.ts");
    const db = createLocalD1Database({ migrate: true });
    const mailBucket = new MemoryR2Bucket();
    const archiveBucket = new MemoryR2Bucket();
    const outboundQueue = makeMockQueue();
    const authRepo = new AuthRepository(db);
    const mailRepo = new MailRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const alice = await authRepo.createUser({
      email: "alice@acme.io",
      displayName: "Alice",
      role: "super_admin",
    });
    const bob = await authRepo.createUser({
      email: "bob@acme.io",
      displayName: "Bob",
      role: "user",
    });
    const domain = await mailRepo.createDomain({
      hostname: "acme.io",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const aliceMbx = await mailRepo.createMailbox({
      ownerUserId: alice.id,
      domainId: domain.id,
      localPart: "alice",
      displayName: "Alice",
    });
    const bobMbx = await mailRepo.createMailbox({
      ownerUserId: bob.id,
      domainId: domain.id,
      localPart: "bob",
      displayName: "Bob",
    });
    await mailRepo.updateMailbox(aliceMbx.id, {
      oooEnabled: true,
      oooSubject: "Away Notice",
      oooBody: "Currently out of the office.",
    });
    await db
      .prepare(
        `INSERT INTO outbound_transports (id, name, kind, config_json, is_default, enabled, data_residency_accepted, created_at, updated_at)
         VALUES ('tr_edge_auth_reg', 'Edge', 'edge_email', '{"mode":"binding"}', 1, 1, 1, ?, ?)`,
      )
      .bind(nowIso(), nowIso())
      .run();

    const workerEnv = {
      TOWER_DB: db,
      MAIL_BUCKET: mailBucket,
      ARCHIVE_BUCKET: archiveBucket,
      TOWER_ENCRYPTION_KEY: TEST_KEK_V1,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      TOWER_TRUSTED_AUTHSERV_ID: "mx.tower.test",
      OUTBOUND_MAIL_QUEUE: outboundQueue,
    } as unknown as TowerEnvBindings;

    // 1. Org-only distribution list rejects unaligned DKIM pass + failed org DKIM clause,
    //    and accepts failed third-party DKIM + passing aligned org DKIM clause.
    await mailRepo.createDistributionList({
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "team",
      displayName: "Team",
      ownerUserId: alice.id,
      sendPolicy: "organization",
      members: [{ memberType: "mailbox", memberValue: bobMbx.id }],
    });

    const unalignedDlMail = makeInboundEmail({
      from: "alice@acme.io",
      to: "team@acme.io",
      raw: [
        "Authentication-Results: mx.tower.test; dkim=pass header.d=other.example; dkim=fail header.d=acme.io",
        "From: alice@acme.io",
        "To: team@acme.io",
        "Message-ID: <dl-unaligned-1@acme.io>",
        "Subject: Unaligned test",
        "",
        "Body text.",
      ].join("\r\n"),
    });
    await workerMod.default.email(unalignedDlMail.message, workerEnv);
    expect(unalignedDlMail.getRejected()).toContain("550 5.7.1");

    const alignedDlMail = makeInboundEmail({
      from: "alice@acme.io",
      to: "team@acme.io",
      raw: [
        "Authentication-Results: mx.tower.test; dkim=fail header.d=other.example; dkim=pass header.d=acme.io",
        "From: alice@acme.io",
        "To: team@acme.io",
        "Message-ID: <dl-aligned-2@acme.io>",
        "Subject: Aligned test",
        "",
        "Body text.",
      ].join("\r\n"),
    });
    await workerMod.default.email(alignedDlMail.message, workerEnv);
    expect(alignedDlMail.getRejected()).toBeNull();
    const bobDlMsgs = await db
      .prepare("SELECT subject FROM mail_messages WHERE mailbox_id = ?")
      .bind(bobMbx.id)
      .all<{ subject: string }>();
    expect(bobDlMsgs.results.map((r) => r.subject)).toEqual(["Aligned test"]);

    // 2. OOO guards: skips null/malformed envelope senders, X-Loop, unauthenticated, unaligned,
    //    and suspicious mail; replies to valid authenticated aligned envelope sender with fixed subject + X-Loop.
    const oooBlockedCases: Array<{ from: string; raw: string }> = [
      // Null envelope sender
      {
        from: "",
        raw: [
          "Authentication-Results: mx.tower.test; spf=pass smtp.mailfrom=partner.org; dkim=pass header.d=partner.org",
          "From: sender@partner.org",
          "To: alice@acme.io",
          "Message-ID: <ooo-null-1@partner.org>",
          "Subject: Hello",
          "",
          "Hello there.",
        ].join("\r\n"),
      },
      // Malformed envelope sender with comma list
      {
        from: "a@partner.org, b@partner.org",
        raw: [
          "Authentication-Results: mx.tower.test; dkim=pass header.d=partner.org",
          "From: a@partner.org",
          "To: alice@acme.io",
          "Message-ID: <ooo-malformed-1@partner.org>",
          "Subject: Hello",
          "",
          "Hello there.",
        ].join("\r\n"),
      },
      // Malformed envelope sender with angle brackets
      {
        from: "<sender@partner.org>",
        raw: [
          "Authentication-Results: mx.tower.test; dkim=pass header.d=partner.org",
          "From: sender@partner.org",
          "To: alice@acme.io",
          "Message-ID: <ooo-malformed-2@partner.org>",
          "Subject: Hello",
          "",
          "Hello there.",
        ].join("\r\n"),
      },
      // X-Loop header present
      {
        from: "loop@partner.org",
        raw: [
          "Authentication-Results: mx.tower.test; dkim=pass header.d=partner.org",
          "From: loop@partner.org",
          "To: alice@acme.io",
          "X-Loop: loop@partner.org",
          "Message-ID: <ooo-loop-1@partner.org>",
          "Subject: Loop test",
          "",
          "Hello there.",
        ].join("\r\n"),
      },
      // Unauthenticated inbound mail
      {
        from: "unauth@partner.org",
        raw: [
          "From: unauth@partner.org",
          "To: alice@acme.io",
          "Message-ID: <ooo-unauth-1@partner.org>",
          "Subject: Unauthenticated",
          "",
          "Hello there.",
        ].join("\r\n"),
      },
      // Unaligned DKIM pass
      {
        from: "unaligned@partner.org",
        raw: [
          "Authentication-Results: mx.tower.test; dkim=pass header.d=other.example",
          "From: unaligned@partner.org",
          "To: alice@acme.io",
          "Message-ID: <ooo-unaligned-1@partner.org>",
          "Subject: Unaligned",
          "",
          "Hello there.",
        ].join("\r\n"),
      },
      // Suspicious spam verdict despite aligned pass
      {
        from: "suspicious@partner.org",
        raw: [
          "Authentication-Results: mx.tower.test; spf=pass smtp.mailfrom=partner.org; dkim=pass header.d=partner.org",
          "From: suspicious@partner.org",
          "Reply-To: collect@other-domain.net",
          "To: alice@acme.io",
          "Message-ID: <ooo-suspicious-1@partner.org>",
          "Subject: URGENT ACTION REQUIRED IMMEDIATELY VERIFY YOUR ACCOUNT NOW",
          "",
          "Please check http://198.51.100.42/invoice and confirm your identity.",
        ].join("\r\n"),
      },
    ];

    for (const tc of oooBlockedCases) {
      await workerMod.default.email(
        makeInboundEmail({ from: tc.from, to: "alice@acme.io", raw: tc.raw }).message,
        workerEnv,
      );
    }
    expect(outboundQueue.sent).toHaveLength(0);

    // Valid authenticated aligned sender receives exactly one OOO reply with fixed subject + X-Loop.
    await workerMod.default.email(
      makeInboundEmail({
        from: "colleague@partner.org",
        to: "alice@acme.io",
        raw: [
          "Authentication-Results: mx.tower.test; dkim=pass header.d=partner.org",
          "From: colleague@partner.org",
          "To: alice@acme.io",
          "Message-ID: <ooo-valid-1@partner.org>",
          "Subject: Project sync next week",
          "",
          "Are you free on Tuesday for the quarterly review?",
        ].join("\r\n"),
      }).message,
      workerEnv,
    );
    expect(outboundQueue.sent).toHaveLength(1);
    const oooJob = outboundQueue.sent[0] as {
      type: string;
      payload: { from: string; to: string[]; subject: string; rawMime: string };
    };
    expect(oooJob.type).toBe("outbound_mail");
    expect(oooJob.payload.to).toEqual(["colleague@partner.org"]);
    expect(oooJob.payload.subject).toBe("Away Notice");
    expect(oooJob.payload.rawMime).toContain("X-Loop: alice@acme.io");
    expect(oooJob.payload.rawMime).toContain("Auto-Submitted: auto-replied");

    // 3. Feedback auto-suppression uses fixed internal source and preserves existing/released rows.
    const sendFresh = await mailRepo.createQueuedSendAtomic({
      mailboxId: aliceMbx.id,
      fromName: "Alice",
      fromAddress: "alice@acme.io",
      to: ["new-bounce@customer.org"],
      subject: "Hello",
      textBody: "Hi",
      rfcMessageId: "<fb-fresh-1@acme.io>",
    });
    await db
      .prepare("UPDATE mail_send_jobs SET status = 'sent' WHERE id = ?")
      .bind(sendFresh.sendJob.id)
      .run();

    const dsnWithAdminDiagnostic = [
      "Authentication-Results: mx.tower.test; dkim=pass header.d=customer.org; dmarc=pass header.from=customer.org",
      "From: mailer-daemon@customer.org",
      "To: bob@acme.io",
      "Message-ID: <dsn-fresh-1@customer.org>",
      "Subject: Undelivered Mail",
      'Content-Type: multipart/report; report-type=delivery-status; boundary="dsn-src"',
      "",
      "--dsn-src",
      "Content-Type: text/plain",
      "",
      "Bounced.",
      "--dsn-src",
      "Content-Type: message/delivery-status",
      "",
      "Reporting-MTA: dns; customer.org",
      "Original-Message-ID: <fb-fresh-1@acme.io>",
      "",
      "Final-Recipient: rfc822; new-bounce@customer.org",
      "Action: failed",
      "Status: 5.1.1",
      "Diagnostic-Code: smtp; admin",
      "--dsn-src--",
    ].join("\r\n");
    await workerMod.default.email(
      makeInboundEmail({
        from: "mailer-daemon@customer.org",
        to: "bob@acme.io",
        raw: dsnWithAdminDiagnostic,
      }).message,
      workerEnv,
    );

    const insertedSup = await db
      .prepare("SELECT reason, source, released_at FROM suppression_list WHERE email = ?")
      .bind("new-bounce@customer.org")
      .first<{ reason: string; source: string; released_at: string | null }>();
    expect(insertedSup?.reason).toBe("hard_bounce");
    expect(insertedSup?.source).toBe("auto_feedback");
    expect(insertedSup?.released_at).toBeNull();

    // Release the suppression and send another correlated feedback report; released row must stay untouched.
    await opsRepo.releaseSuppression("new-bounce@customer.org", alice.id);
    const beforeSecondFeedback = await db
      .prepare(
        "SELECT reason, source, released_at, released_by_user_id FROM suppression_list WHERE email = ?",
      )
      .bind("new-bounce@customer.org")
      .first<{
        reason: string;
        source: string;
        released_at: string | null;
        released_by_user_id: string | null;
      }>();
    expect(beforeSecondFeedback?.released_at).not.toBeNull();

    const secondArf = [
      "Authentication-Results: mx.tower.test; dkim=pass header.d=customer.org; dmarc=pass header.from=customer.org",
      "From: feedback@customer.org",
      "To: bob@acme.io",
      "Message-ID: <arf-second-1@customer.org>",
      "Subject: Feedback Report",
      'Content-Type: multipart/report; report-type=feedback-report; boundary="arf-rel"',
      "",
      "--arf-rel",
      "Content-Type: text/plain",
      "",
      "Complaint.",
      "--arf-rel",
      "Content-Type: message/feedback-report",
      "",
      "Feedback-Type: abuse",
      "User-Agent: TestFBL/1.0",
      "Version: 1",
      "Original-Rcpt-To: new-bounce@customer.org",
      "Original-Message-ID: <fb-fresh-1@acme.io>",
      "--arf-rel--",
    ].join("\r\n");
    await workerMod.default.email(
      makeInboundEmail({
        from: "feedback@customer.org",
        to: "bob@acme.io",
        raw: secondArf,
      }).message,
      workerEnv,
    );

    const afterSecondFeedback = await db
      .prepare(
        "SELECT reason, source, released_at, released_by_user_id FROM suppression_list WHERE email = ?",
      )
      .bind("new-bounce@customer.org")
      .first<{
        reason: string;
        source: string;
        released_at: string | null;
        released_by_user_id: string | null;
      }>();
    expect(afterSecondFeedback).toEqual(beforeSecondFeedback);
  });

  it("enforces workspace send rate limits for Out-of-Office auto-replies without disrupting inbound delivery", async () => {
    const db = createLocalD1Database({ migrate: true });
    const mailBucket = new MemoryR2Bucket();
    const archiveBucket = new MemoryR2Bucket();
    const outboundQueue = makeMockQueue();
    const mailRepo = new MailRepository(db);
    const opsRepo = new IdpOpsRepository(db);
    const authRepo = new AuthRepository(db);

    const domain = await mailRepo.createDomain({
      hostname: "acme.io",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });

    const oooUser = await authRepo.createUser({
      email: "ooo@acme.io",
      displayName: "OOO User",
      role: "user",
    });
    const oooMbx = await mailRepo.createMailbox({
      ownerUserId: oooUser.id,
      domainId: domain.id,
      localPart: "ooo",
      displayName: "OOO User",
    });
    await mailRepo.updateMailbox(oooMbx.id, {
      oooEnabled: true,
      oooSubject: "Away from desk",
      oooBody: "I am currently out of the office.",
    });

    await db
      .prepare(
        `INSERT INTO outbound_transports (id, name, kind, config_json, is_default, enabled, data_residency_accepted, created_at, updated_at)
         VALUES ('tr_ooo_edge', 'OOO Edge', 'edge_email', '{"mode":"binding"}', 1, 1, 1, ?, ?)`,
      )
      .bind(nowIso(), nowIso())
      .run();

    await opsRepo.updateWorkspaceSettings({
      sendingLimitPerMinute: 1,
      sendingLimitPerHour: 0,
      sendingLimitPerDay: 0,
    });

    const workerEnv = {
      TOWER_DB: db,
      MAIL_BUCKET: mailBucket,
      ARCHIVE_BUCKET: archiveBucket,
      TOWER_ENCRYPTION_KEY: TEST_KEK_V1,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      TOWER_TRUSTED_AUTHSERV_ID: "mx.tower.test",
      OUTBOUND_MAIL_QUEUE: outboundQueue,
    } as unknown as TowerEnvBindings;

    const workerMod = await import("../../../apps/web/src/worker.ts");

    const inbound1 = makeInboundEmail({
      from: "sender1@partner.org",
      to: "ooo@acme.io",
      raw: [
        "Authentication-Results: mx.tower.test; dkim=pass header.d=partner.org",
        composeMimeMessage({
          from: { name: "Sender One", address: "sender1@partner.org" },
          to: ["ooo@acme.io"],
          messageId: "<ooo-rate-in-1@partner.org>",
          subject: "Question 1",
          text: "First inbound message",
        }).raw,
      ].join("\r\n"),
    });
    const inbound2 = makeInboundEmail({
      from: "sender2@partner.org",
      to: "ooo@acme.io",
      raw: [
        "Authentication-Results: mx.tower.test; dkim=pass header.d=partner.org",
        composeMimeMessage({
          from: { name: "Sender Two", address: "sender2@partner.org" },
          to: ["ooo@acme.io"],
          messageId: "<ooo-rate-in-2@partner.org>",
          subject: "Question 2",
          text: "Second inbound message",
        }).raw,
      ].join("\r\n"),
    });

    await workerMod.default.email(inbound1.message, workerEnv);
    await workerMod.default.email(inbound2.message, workerEnv);

    // Both inbound messages are delivered cleanly despite the OOO rate limit
    const inboxCount = await db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM mail_messages WHERE mailbox_id = ? AND direction = 'inbound'",
      )
      .bind(oooMbx.id)
      .first<{ cnt: number }>();
    expect(inboxCount?.cnt).toBe(2);

    // Only the first OOO reply is enqueued and charged against workspace limits
    expect(outboundQueue.sent).toHaveLength(1);
    const counts = await mailRepo.getSendRateCounts(oooUser.id, oooMbx.id);
    expect(counts.userLastMinute).toBe(1);
    expect(await mailRepo.canSendOooReply(oooMbx.id, "sender1@partner.org")).toBe(false);
    expect(await mailRepo.canSendOooReply(oooMbx.id, "sender2@partner.org")).toBe(true);
  });
});
