import { createLocalD1Database, type TowerEnvBindings } from "@tower/db";
import { describe, expect, it } from "vitest";
import { createTowerApi, ROUTE_POLICY_MANIFEST } from "./index.ts";

const TEST_KEK = "dGVzdC1rZWstdjQtMzItYnl0ZXMtbG9uZy1rZXktMTIzNDU=";
const TEST_BOOTSTRAP_SECRET = "test-bootstrap-secret-realtime-v4";

type TestRealtimeEnv = TowerEnvBindings & {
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

function makeMockMeetingHub() {
  const events: Array<{ url: string; body: Record<string, unknown> | null }> = [];
  const hub = {
    idFromName(name: string) {
      return name as unknown as DurableObjectId;
    },
    get() {
      return {
        async fetch(url: string, init?: RequestInit) {
          events.push({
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

describe("Cloudflare RealtimeKit v4 Bearer mode and clean meeting leave", () => {
  it("registers POST /api/v1/meetings/:id/leave in ROUTE_POLICY_MANIFEST with zero wildcards", () => {
    const leaveRoute = ROUTE_POLICY_MANIFEST.find(
      (r) => r.method === "POST" && r.path === "/api/v1/meetings/:id/leave",
    );
    expect(leaveRoute).toBeDefined();
    expect(leaveRoute?.action).toBe("meetings.leave");
    expect(leaveRoute?.scopes).toEqual(["meetings:read"]);
    for (const scope of leaveRoute?.scopes ?? []) {
      expect(scope.includes("*")).toBe(false);
    }
  });

  it("uses Cloudflare API v4 Bearer mode for token, guest-join, kick, and clean leave when CF_ACCOUNT_ID is set", async () => {
    const db = createLocalD1Database({ migrate: true });
    const { hub, events } = makeMockMeetingHub();
    const calls: Array<{ url: string; authHeader: string | null; body: unknown }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const headers = new Headers(init?.headers);
      const parsedBody = init?.body ? JSON.parse(String(init.body)) : null;
      calls.push({ url, authHeader: headers.get("Authorization"), body: parsedBody });

      if (url.endsWith("/meetings")) {
        return Response.json({
          success: true,
          data: { id: "cf-v4-mtg-101", title: "Realtime V4 Sync", status: "ACTIVE" },
        });
      }
      if (url.endsWith("/meetings/cf-v4-mtg-101/participants")) {
        return Response.json({
          success: true,
          data: { id: "cf-provider-part-1", token: "rtk_v4_bearer_jwt_token" },
        });
      }
      if (url.endsWith("/meetings/cf-v4-mtg-101/active-session/kick-participants")) {
        return Response.json({ success: true, data: { kicked: true } });
      }
      return new Response("Not Found", { status: 404 });
    };

    const env: TestRealtimeEnv = {
      TOWER_DB: db,
      TOWER_KEK_PRIMARY: TEST_KEK,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      CF_ACCOUNT_ID: "acct_1234567890",
      CF_REALTIME_APP_ID: "app_realtime_v4",
      CF_REALTIME_API_TOKEN: "cf_v4_bearer_secret_token",
      MEETING_ROOM_HUB: hub,
    };

    const api = createTowerApi(() => env, { db, seedDemo: false, realtimeFetch: mockFetch });
    const admin = await bootstrapAdmin(api);

    // 1. Create meeting room
    const createRes = await api.request("https://tower.example.com/api/v1/meetings", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: admin.cookie },
      body: JSON.stringify({ title: "Realtime V4 Sync", waitingRoomEnabled: false }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as { meeting: { id: string } };
    const roomId = created.meeting.id;

    // 2. Authenticated POST /api/v1/meetings/:id/token uses API v4 Bearer endpoint
    const tokenRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({ displayName: "Host Operator" }),
      },
    );
    expect(tokenRes.status).toBe(200);
    const tokenJson = (await tokenRes.json()) as {
      configured: boolean;
      mode: string;
      participantId: string;
      providerParticipantId: string;
      userId: string;
      displayName: string;
      providerMeetingId: string;
      authToken: string;
    };

    expect(tokenJson).toMatchObject({
      configured: true,
      mode: "live",
      userId: admin.userId,
      displayName: "Host Operator",
      providerMeetingId: "cf-v4-mtg-101",
      providerParticipantId: "cf-provider-part-1",
      authToken: "rtk_v4_bearer_jwt_token",
    });

    // Returned participantId must match the D1 participant row so the client can deduplicate self tiles
    const hostRow = await db
      .prepare("SELECT id, user_id, left_at FROM meeting_participants WHERE id = ?")
      .bind(tokenJson.participantId)
      .first<{ id: string; user_id: string | null; left_at: string | null }>();
    expect(hostRow).toEqual({
      id: tokenJson.participantId,
      user_id: admin.userId,
      left_at: null,
    });

    expect(calls).toHaveLength(2);
    expect(calls[0]?.url).toBe(
      "https://api.cloudflare.com/client/v4/accounts/acct_1234567890/realtime/kit/app_realtime_v4/meetings",
    );
    expect(calls[0]?.authHeader).toBe("Bearer cf_v4_bearer_secret_token");
    expect(calls[1]?.url).toBe(
      "https://api.cloudflare.com/client/v4/accounts/acct_1234567890/realtime/kit/app_realtime_v4/meetings/cf-v4-mtg-101/participants",
    );
    expect(calls[1]?.authHeader).toBe("Bearer cf_v4_bearer_secret_token");

    // 3. Guest join reuses providerMeetingId and mints via API v4 Bearer endpoint
    const guestRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "External Guest" }),
      },
    );
    expect(guestRes.status).toBe(200);
    const guestJson = (await guestRes.json()) as {
      participantId: string;
      authToken: string;
      joinToken: string;
    };
    expect(guestJson.participantId).toBeTruthy();
    expect(guestJson.authToken).toBe("rtk_v4_bearer_jwt_token");
    expect(guestJson.joinToken).toBe("rtk_v4_bearer_jwt_token");

    expect(calls).toHaveLength(3);
    expect(calls[2]?.url).toBe(
      "https://api.cloudflare.com/client/v4/accounts/acct_1234567890/realtime/kit/app_realtime_v4/meetings/cf-v4-mtg-101/participants",
    );
    expect(calls[2]?.authHeader).toBe("Bearer cf_v4_bearer_secret_token");

    // 4. Host kick / remove participant uses API v4 Bearer kick endpoint
    const kickRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/moderate`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({
          action: "remove_participant",
          targetParticipantId: guestJson.participantId,
        }),
      },
    );
    expect(kickRes.status).toBe(200);
    expect(calls).toHaveLength(4);
    expect(calls[3]?.url).toBe(
      "https://api.cloudflare.com/client/v4/accounts/acct_1234567890/realtime/kit/app_realtime_v4/meetings/cf-v4-mtg-101/active-session/kick-participants",
    );
    expect(calls[3]?.authHeader).toBe("Bearer cf_v4_bearer_secret_token");

    // 5. Authenticated POST /api/v1/meetings/:id/leave marks participant left and broadcasts meeting.participant.left
    const leaveRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomId}/leave`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({}),
      },
    );
    expect(leaveRes.status).toBe(200);
    const leaveJson = (await leaveRes.json()) as {
      ok: boolean;
      participantId: string;
      admissionState: string;
      leftAt: string | null;
    };
    expect(leaveJson.ok).toBe(true);
    expect(leaveJson.participantId).toBe(tokenJson.participantId);
    expect(leaveJson.admissionState).toBe("left");
    expect(leaveJson.leftAt).toBeTruthy();

    const afterLeaveRow = await db
      .prepare("SELECT admission_state, left_at FROM meeting_participants WHERE id = ?")
      .bind(tokenJson.participantId)
      .first<{ admission_state: string; left_at: string | null }>();
    expect(afterLeaveRow?.admission_state).toBe("left");
    expect(afterLeaveRow?.left_at).toBeTruthy();

    const leftBroadcast = events.find((e) => e.body?.type === "meeting.participant.left");
    expect(leftBroadcast?.body).toMatchObject({
      type: "meeting.participant.left",
      participantId: tokenJson.participantId,
      userId: admin.userId,
    });
  });

  it("falls back to legacy Basic Auth on api.realtime.cloudflare.com/v2 when CF_ACCOUNT_ID is unset", async () => {
    const db = createLocalD1Database({ migrate: true });
    const calls: Array<{ url: string; authHeader: string | null }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const headers = new Headers(init?.headers);
      calls.push({ url, authHeader: headers.get("Authorization") });

      if (url.endsWith("/meetings")) {
        return Response.json({
          success: true,
          data: { id: "cf-legacy-mtg-77", title: "Legacy Basic Sync", status: "ACTIVE" },
        });
      }
      if (url.endsWith("/meetings/cf-legacy-mtg-77/participants")) {
        return Response.json({
          success: true,
          data: { id: "cf-legacy-part-1", token: "rtk_legacy_basic_jwt" },
        });
      }
      return new Response("Not Found", { status: 404 });
    };

    const env: TestRealtimeEnv = {
      TOWER_DB: db,
      TOWER_KEK_PRIMARY: TEST_KEK,
      TOWER_BOOTSTRAP_SECRET: TEST_BOOTSTRAP_SECRET,
      CF_REALTIME_APP_ID: "org_legacy_123",
      CF_REALTIME_API_TOKEN: "key_legacy_abc",
    };

    const api = createTowerApi(() => env, { db, seedDemo: false, realtimeFetch: mockFetch });
    const admin = await bootstrapAdmin(api);

    const createRes = await api.request("https://tower.example.com/api/v1/meetings", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: admin.cookie },
      body: JSON.stringify({ title: "Legacy Basic Sync", waitingRoomEnabled: false }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as { meeting: { id: string } };

    const tokenRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${created.meeting.id}/token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: admin.cookie },
        body: JSON.stringify({}),
      },
    );
    expect(tokenRes.status).toBe(200);
    const tokenJson = (await tokenRes.json()) as {
      configured: boolean;
      mode: string;
      authToken: string;
      userId: string;
      displayName: string;
    };
    expect(tokenJson).toMatchObject({
      configured: true,
      mode: "live",
      authToken: "rtk_legacy_basic_jwt",
      userId: admin.userId,
      displayName: admin.displayName,
    });

    const expectedBasic = `Basic ${btoa("org_legacy_123:key_legacy_abc")}`;
    expect(calls).toEqual([
      {
        url: "https://api.realtime.cloudflare.com/v2/meetings",
        authHeader: expectedBasic,
      },
      {
        url: "https://api.realtime.cloudflare.com/v2/meetings/cf-legacy-mtg-77/participants",
        authHeader: expectedBasic,
      },
    ]);
  });
});
