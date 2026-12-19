import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  fetchGuardedMeetingToken,
  meetingRoomChatProps,
  meetingRoomStageParticipants,
  resolveMeetingTokenState,
} from "./useMeetingRoomSession.ts";
import { isRealtimeKitAuthToken } from "./useRealtimeMeeting.ts";

/**
 * The token resolver is the exact 4-branch parsing the workspace host used
 * inline (live / waiting / preview / error). These assertions pin the branches
 * so a rewrite cannot silently downgrade a live call into preview mode.
 */
describe("resolveMeetingTokenState", () => {
  it("takes the live branch only for a configured RealtimeKit JWT", () => {
    const state = resolveMeetingTokenState(
      {
        configured: true,
        mode: "live",
        provider: "cloudflare-realtimekit",
        authToken: "a.b.c",
        participantId: "p-1",
        userId: "u-1",
        displayName: "Ada Lovelace",
        role: "host",
        iceServers: [{ urls: "stun:x" }, { urls: "turn:y" }],
      },
      200,
    );

    expect(state.status).toBe("live");
    expect(state.configured).toBe(true);
    expect(state.authToken).toBe("a.b.c");
    expect(state.participantId).toBe("p-1");
    expect(state.userId).toBe("u-1");
    expect(state.displayName).toBe("Ada Lovelace");
    expect(state.role).toBe("host");
    expect(state.provider).toBe("cloudflare-realtimekit");
    expect(state.iceServersCount).toBe(2);
    // The live token really is usable as a RealtimeKit auth token.
    expect(isRealtimeKitAuthToken(state.authToken, true)).toBe(true);
  });

  it("accepts the legacy `realtimekit` mode name and the `token` field", () => {
    const state = resolveMeetingTokenState(
      { configured: true, mode: "realtimekit", token: "x.y.z" },
      200,
    );
    expect(state.status).toBe("live");
    expect(state.authToken).toBe("x.y.z");
    // Provider falls back to the Cloudflare RealtimeKit default.
    expect(state.provider).toBe("cloudflare-realtimekit");
  });

  it("prefers authToken over token when both are returned", () => {
    const state = resolveMeetingTokenState(
      { configured: true, mode: "live", authToken: "primary.tok.en", token: "fallback.tok.en" },
      200,
    );
    expect(state.authToken).toBe("primary.tok.en");
  });

  it("refuses an opaque preview token even when the server claims mode live", () => {
    for (const opaque of ["gst_abc123", "lby_abc123", ""]) {
      const state = resolveMeetingTokenState(
        { configured: true, mode: "live", authToken: opaque, role: "host" },
        200,
      );
      expect(state.status).toBe("preview");
      expect(state.authToken).toBeNull();
      expect(state.configured).toBe(false);
    }
  });

  it("falls back to preview when the provider is not configured", () => {
    const state = resolveMeetingTokenState(
      { configured: false, mode: "preview", participantId: "p-2", role: "participant" },
      200,
    );
    expect(state.status).toBe("preview");
    expect(state.authToken).toBeNull();
    expect(state.participantId).toBe("p-2");
    expect(state.role).toBe("participant");
    expect(state.detail).toContain("preview");
  });

  it("takes the waiting branch for a lobby admission", () => {
    const state = resolveMeetingTokenState(
      {
        configured: true,
        mode: "waiting",
        participantId: "p-3",
        userId: "u-3",
        displayName: "Grace Hopper",
        role: "guest",
        authToken: null,
      },
      200,
    );
    expect(state.status).toBe("waiting");
    expect(state.configured).toBe(true);
    expect(state.authToken).toBeNull();
    expect(state.participantId).toBe("p-3");
    expect(state.role).toBe("guest");
    expect(state.detail).toContain("Waiting room");
  });

  it("takes the error branch for a non-2xx response and keeps the server message", () => {
    const state = resolveMeetingTokenState({ error: "Meeting room not found" }, 404);
    expect(state.status).toBe("error");
    expect(state.authToken).toBeNull();
    expect(state.detail).toBe("Meeting room not found");
  });

  it("falls back to a status-coded error detail when the body has no message", () => {
    const state = resolveMeetingTokenState(null, 503);
    expect(state.status).toBe("error");
    expect(state.detail).toBe("Unable to connect to video call (HTTP 503)");
  });

  it("treats a malformed body as preview rather than crashing", () => {
    const state = resolveMeetingTokenState(null, 200);
    expect(state.status).toBe("preview");
    expect(state.authToken).toBeNull();
    expect(state.iceServersCount).toBe(0);
  });
});

describe("meetingRoomChatProps", () => {
  const session = {
    chat: {
      messages: [],
      channel: null,
      loading: false,
      error: null,
      sending: false,
      unreadCount: 3,
    },
    actions: {
      loadChat: async () => {},
      sendChatMessage: async () => true,
    },
  } as unknown as Parameters<typeof meetingRoomChatProps>[0];

  it("passes through the chat slice and unread count", () => {
    const props = meetingRoomChatProps(session, { currentAuthorId: "u-1" });
    expect(props.unreadCount).toBe(3);
    expect(props.currentAuthorId).toBe("u-1");
    expect(props.sending).toBe(false);
    expect(props.messages).toEqual([]);
  });

  it("wires send/refresh to the session actions", async () => {
    const props = meetingRoomChatProps(session);
    expect(await props.onSendMessage("hello")).toBe(true);
    // onRefresh is fire-and-forget over the async session action.
    expect(() => props.onRefresh()).not.toThrow();
  });

  it("never marks the workspace chat as guest chat unless asked", () => {
    expect(meetingRoomChatProps(session).isGuest).toBeUndefined();
    expect(meetingRoomChatProps(session, { isGuest: true }).isGuest).toBe(true);
  });
});

describe("meetingRoomStageParticipants", () => {
  const self = {
    id: "sdk-self",
    customParticipantId: "p-self",
    name: "You",
    audioEnabled: true,
    videoEnabled: true,
    screenShareEnabled: false,
    videoTrack: null,
    screenShareTrack: null,
  };
  const remote = {
    id: "sdk-remote",
    customParticipantId: "p-remote",
    name: "Grace Hopper",
    isHost: false,
    audioEnabled: true,
    videoEnabled: true,
    screenShareEnabled: false,
    videoTrack: null,
    audioTrack: null,
    screenShareVideoTrack: null,
    screenShareAudioTrack: null,
  };

  function build(overrides: Record<string, unknown> = {}) {
    return meetingRoomStageParticipants({
      self,
      remoteParticipants: [remote],
      roster: [
        { id: "p-self", displayName: "Ada Lovelace", role: "host", isSelf: true },
        {
          id: "p-remote",
          displayName: "Grace Hopper",
          role: "participant",
          canModerate: true,
          serverParticipantId: "p-remote",
        },
      ],
      ...overrides,
    } as unknown as Parameters<typeof meetingRoomStageParticipants>[0]);
  }

  it("marks exactly one participant as self and prefers the roster display name", () => {
    const { self: stageSelf, remotes } = build();
    expect(stageSelf?.isSelf).toBe(true);
    expect(stageSelf?.displayName).toBe("Ada Lovelace");
    expect(remotes).toHaveLength(1);
    expect(remotes[0]?.isSelf).toBe(false);
    expect(remotes[0]?.displayName).toBe("Grace Hopper");
    // Self uses the server participant id so moderation rows line up.
    expect(stageSelf?.id).toBe("p-self");
    expect(remotes[0]?.id).toBe("p-remote");
  });

  it("carries the roster moderation capability onto remote tiles", () => {
    const { self: stageSelf, remotes } = build();
    expect(remotes[0]?.canModerate).toBe(true);
    // You can never moderate yourself.
    expect(stageSelf?.canModerate).toBe(false);
  });

  it("falls back to the SDK identity when no roster row matches", () => {
    const { remotes } = build({ roster: [] });
    expect(remotes[0]?.id).toBe("sdk-remote");
    expect(remotes[0]?.displayName).toBe("Grace Hopper");
    expect(remotes[0]?.canModerate).toBe(false);
  });

  it("passes live media tracks straight through to the stage", () => {
    const track = { kind: "video", id: "cam-1" } as unknown as MediaStreamTrack;
    const share = { kind: "video", id: "share-1" } as unknown as MediaStreamTrack;
    const { remotes } = build({
      remoteParticipants: [
        {
          ...remote,
          videoTrack: track,
          screenShareEnabled: true,
          screenShareVideoTrack: share,
        },
      ],
    });
    expect(remotes[0]?.videoTrack).toBe(track);
    expect(remotes[0]?.screenShareTrack).toBe(share);
    expect(remotes[0]?.screenSharing).toBe(true);
  });

  it("exposes the self screen-share track so the theater can show the calm pill", () => {
    const share = { kind: "video", id: "self-share" } as unknown as MediaStreamTrack;
    const { self: stageSelf } = build({
      self: { ...self, screenShareEnabled: true, screenShareTrack: share },
    });
    expect(stageSelf?.screenShareTrack).toBe(share);
    expect(stageSelf?.screenSharing).toBe(true);
  });
});

/**
 * The exit signal is one-shot (`exitNotifiedRef`), so a transient SDK
 * `roomLeft` (`disconnected` / `failed`) must never consume it. Pinned in source
 * because there is no DOM env to mount the hook.
 */
describe("session exit gating", () => {
  const hookSource = readFileSync(resolve(import.meta.dirname, "useMeetingRoomSession.ts"), "utf8");

  it("drops non-terminal reasons before burning the one-shot exit guard", () => {
    const notifyIndex = hookSource.indexOf("const notifyKickedOrLeft = useCallback(");
    expect(notifyIndex).toBeGreaterThan(-1);
    const body = hookSource.slice(notifyIndex, notifyIndex + 400);
    const guardIndex = body.indexOf("if (!isTerminalRoomLeftState(reason)) return;");
    const notifiedIndex = body.indexOf("exitNotifiedRef.current = true;");
    expect(guardIndex).toBeGreaterThan(-1);
    expect(notifiedIndex).toBeGreaterThan(guardIndex);
  });
});

/**
 * `tokenRequestNonce` re-probes `/token` for the same room (the signed-in
 * waiting-room lobby poll). Blanking the room back to `loading` on every poll
 * made the waiting card flash to "Connecting to the meeting room…" and back
 * every few seconds, so the loading reset is skipped on a re-probe.
 */
describe("token re-probe keeps the room on screen", () => {
  const hookSource = readFileSync(resolve(import.meta.dirname, "useMeetingRoomSession.ts"), "utf8");

  it("skips the loading reset when only the nonce changed for the same room", () => {
    expect(hookSource).toContain("lastTokenProbeRef");
    const body = hookSource.slice(hookSource.indexOf("const isReprobe ="));
    expect(body).toContain("lastTokenProbeRef.current.roomId === roomId");
    expect(body).toContain("lastTokenProbeRef.current.nonce !== tokenRequestNonce");
    // The `setTokenState({ status: "loading" })` reset must sit behind the guard.
    const guardIndex = body.indexOf("if (!isReprobe) {");
    const loadingIndex = body.indexOf('status: "loading"');
    expect(guardIndex).toBeGreaterThan(-1);
    expect(loadingIndex).toBeGreaterThan(guardIndex);
  });
});

describe("persistent pre-connect media intent and leave token invalidation", () => {
  const hookSource = readFileSync(resolve(import.meta.dirname, "useMeetingRoomSession.ts"), "utf8");

  it("owns pendingMedia in the persistent session and feeds desired defaults into useRealtimeMeeting", () => {
    expect(hookSource).toContain("resolveEffectiveInitialMedia({");
    expect(hookSource).toContain("initialAudio: desiredMedia.audio,");
    expect(hookSource).toContain("initialVideo: desiredMedia.video,");
    expect(hookSource).toContain("recordPendingMediaIntent");
    expect(hookSource).toContain("resolvePendingMediaReplay({");
    expect(hookSource).toContain("settlePendingMediaIntent(prev, {");
    // Replay effect must depend on rtkConnected + pendingMedia so it survives docking.
    const replayStart = hookSource.indexOf("const replay = resolvePendingMediaReplay(");
    const depsStart = hookSource.indexOf("}, [", replayStart);
    const depsEnd = hookSource.indexOf("]);", depsStart);
    const deps = hookSource.slice(depsStart, depsEnd);
    expect(deps).toContain("rtkConnected");
    expect(deps).toContain("pendingMedia");
  });

  it("invalidates tokenState, probe state, and in-flight /token generation on leave", () => {
    expect(hookSource).toContain("const tokenRequestGenRef = useRef(0);");
    expect(hookSource).toContain("const requestGen = ++tokenRequestGenRef.current;");
    expect(hookSource).toContain("fetchGuardedMeetingToken(");
    const leaveStart = hookSource.indexOf("const leave = useCallback(");
    expect(leaveStart).toBeGreaterThan(-1);
    const leaveBody = hookSource.slice(leaveStart, leaveStart + 700);
    expect(leaveBody).toContain("tokenRequestGenRef.current += 1;");
    expect(leaveBody).toContain("lastTokenProbeRef.current = { roomId: null, nonce: -1 };");
    expect(leaveBody).toContain("setTokenState(IDLE_TOKEN_STATE);");
    expect(leaveBody).toContain("setPendingMedia(NO_PENDING_MEDIA_INTENT);");
  });
});

describe("fetchGuardedMeetingToken (in-flight /token race with leave)", () => {
  it("discards a /token response whose res.json() resolves after leave() invalidated the generation", async () => {
    let resolveJson!: (body: unknown) => void;
    let gen = 1;
    const capturedGen = gen;

    const fakeResponse = {
      status: 200,
      json: () =>
        new Promise((res) => {
          resolveJson = res;
        }),
    } as unknown as Response;

    const pending = fetchGuardedMeetingToken(async () => fakeResponse, {
      isStale: () => gen !== capturedGen,
    });

    // Wait until fetch resolved and res.json() is actively awaiting.
    await new Promise((r) => setTimeout(r, 0));

    // User clicks Leave while res.json() is still in flight -> generation bumps.
    gen += 1;
    resolveJson({
      configured: true,
      mode: "live",
      authToken: "stale.departed.jwt",
      participantId: "p-old",
      role: "participant",
    });

    expect(await pending).toEqual({ status: "stale" });
  });

  it("discards a network rejection after leave() instead of overwriting idle state with an error", async () => {
    let rejectFetch!: (err: Error) => void;
    let stale = false;

    const pending = fetchGuardedMeetingToken(
      () =>
        new Promise<Response>((_res, rej) => {
          rejectFetch = rej;
        }),
      { isStale: () => stale },
    );

    stale = true;
    rejectFetch(new Error("aborted"));

    expect(await pending).toEqual({ status: "stale" });
  });

  it("applies the resolved token when the generation is still current", async () => {
    const fakeResponse = {
      status: 200,
      json: async () => ({
        configured: true,
        mode: "live",
        authToken: "fresh.admitted.jwt",
        participantId: "p-new",
        role: "participant",
      }),
    } as unknown as Response;

    const outcome = await fetchGuardedMeetingToken(async () => fakeResponse, {
      isStale: () => false,
    });

    expect(outcome.status).toBe("applied");
    if (outcome.status === "applied") {
      expect(outcome.tokenState.status).toBe("live");
      expect(outcome.tokenState.authToken).toBe("fresh.admitted.jwt");
      expect(outcome.tokenState.participantId).toBe("p-new");
    }
  });
});
