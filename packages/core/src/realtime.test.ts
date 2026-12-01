import { describe, expect, it, vi } from "vitest";
import {
  createRealtimeKitProvider,
  fetchCloudflareTurnCredentials,
  kickRealtimeParticipant,
  MAX_TURN_TTL_SECONDS,
  MIN_TURN_TTL_SECONDS,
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
});
