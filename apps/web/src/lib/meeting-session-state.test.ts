import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  isTerminalRoomLeftState,
  meetingConsentWording,
  meetingLiveChannelsAllowed,
  meetingRoomIdFromPath,
  meetingRoomInfoFromPublic,
  meetingRoomPath,
  meetingSessionActivation,
  NO_PENDING_MEDIA_INTENT,
  recordPendingMediaIntent,
  resolveDisplayedMuted,
  resolveEffectiveInitialMedia,
  resolveMeetAliasPath,
  resolveMeetingViewerKind,
  resolvePendingMediaReplay,
  resolveSignedInMeetingPhase,
  resolveSignedInSessionControl,
  roomLeftNotice,
  settlePendingMediaIntent,
  shouldRemintSignedInToken,
  shouldRenderGuestTheater,
} from "./meeting-session-state.ts";
import { isWorkspacePath } from "./workspace-routes.ts";

describe("meetingRoomPath", () => {
  it("builds the canonical /meet/<id> path", () => {
    expect(meetingRoomPath("room-123")).toBe("/meet/room-123");
    expect(meetingRoomPath("abc")).toBe("/meet/abc");
  });

  it("percent-encodes ids that would otherwise break the path", () => {
    expect(meetingRoomPath("a b")).toBe("/meet/a%20b");
    expect(meetingRoomPath("room/with/slash")).toBe("/meet/room%2Fwith%2Fslash");
    expect(meetingRoomPath("q?x=1&y=2")).toBe("/meet/q%3Fx%3D1%26y%3D2");
    expect(meetingRoomPath("hash#frag")).toBe("/meet/hash%23frag");
  });

  it("keeps the encoded id decodable back to the original", () => {
    const raw = "RoOm-ü 1/2?$";
    const path = meetingRoomPath(raw);
    expect(path.startsWith("/meet/")).toBe(true);
    expect(decodeURIComponent(path.slice("/meet/".length))).toBe(raw);
    // The encoded segment never introduces a second path separator.
    expect(path.slice("/meet/".length)).not.toContain("/");
  });
});

describe("meetingSessionActivation", () => {
  it("enables the session only while a call is active", () => {
    expect(meetingSessionActivation({ activeCallId: null, callDocked: false })).toEqual({
      enabled: false,
      showTheater: false,
      audioSinksMounted: false,
    });
  });

  it("shows the theater for an undocked active call", () => {
    expect(meetingSessionActivation({ activeCallId: "room-1", callDocked: false })).toEqual({
      enabled: true,
      showTheater: true,
      audioSinksMounted: true,
    });
  });

  it("keeps the session enabled while docked so WebRTC never tears down", () => {
    const docked = meetingSessionActivation({ activeCallId: "room-1", callDocked: true });
    expect(docked.enabled).toBe(true);
    expect(docked.showTheater).toBe(false);
  });

  it("keeps remote audio sinks mounted while docked", () => {
    // Unmounting the theater also unmounts every <audio> element the stage owned,
    // which silently muted participants and screen-share audio while docked.
    const docked = meetingSessionActivation({ activeCallId: "room-1", callDocked: true });
    expect(docked.audioSinksMounted).toBe(true);
    expect(
      meetingSessionActivation({ activeCallId: null, callDocked: true }).audioSinksMounted,
    ).toBe(false);
  });

  it("never reports showTheater without an active call, docked or not", () => {
    for (const callDocked of [false, true]) {
      const activation = meetingSessionActivation({ activeCallId: null, callDocked });
      expect(activation.showTheater).toBe(false);
      expect(activation.enabled).toBe(false);
    }
  });

  it("holds the docking invariant across every combination", () => {
    for (const activeCallId of [null, "room-1"]) {
      for (const callDocked of [false, true]) {
        const { enabled, showTheater, audioSinksMounted } = meetingSessionActivation({
          activeCallId,
          callDocked,
        });
        // Docking hides the theater but never disables the session.
        expect(enabled).toBe(Boolean(activeCallId));
        expect(showTheater).toBe(Boolean(activeCallId) && !callDocked);
        // Audio sinks follow the CALL, never the overlay.
        expect(audioSinksMounted).toBe(enabled);
        if (callDocked && enabled) expect(showTheater).toBe(false);
        if (showTheater) expect(enabled).toBe(true);
      }
    }
  });
});

describe("isTerminalRoomLeftState", () => {
  it("treats ended / kicked / rejected as terminal exits", () => {
    expect(isTerminalRoomLeftState("ended")).toBe(true);
    expect(isTerminalRoomLeftState("kicked")).toBe(true);
    expect(isTerminalRoomLeftState("rejected")).toBe(true);
  });

  it("ignores the transient states the SDK emits before reconnecting", () => {
    // `@cloudflare/realtimekit` emits `roomLeft` for `disconnected` and
    // `failed`, then reconnects via `roomJoined { reconnected: true }`. Treating
    // these as exits would show "you were removed" and tear down a live call.
    for (const transient of ["disconnected", "failed", "left", "", "reconnecting"]) {
      expect(isTerminalRoomLeftState(transient)).toBe(false);
    }
  });
});

describe("roomLeftNotice", () => {
  it("explains each terminal state and stays silent for transient ones", () => {
    expect(roomLeftNotice("ended")).toEqual({
      message: "The meeting was ended by the host.",
      tone: "info",
    });
    expect(roomLeftNotice("kicked")).toEqual({
      message: "You were removed from the meeting.",
      tone: "warning",
    });
    expect(roomLeftNotice("rejected")?.tone).toBe("warning");
    expect(roomLeftNotice("disconnected")).toBeNull();
    expect(roomLeftNotice("failed")).toBeNull();
    expect(roomLeftNotice("left")).toBeNull();
  });
});

describe("meetingRoomInfoFromPublic", () => {
  it("reads the room title and consent flags out of the /public payload", () => {
    // A room created from the Meetings view is not in the workspace snapshot,
    // so the shell resolves its title/flags from this session-less endpoint.
    const info = meetingRoomInfoFromPublic({
      id: "room-9",
      title: "Board Sync",
      locked: true,
      recordingEnabled: true,
      transcriptionEnabled: true,
    });
    expect(info).toEqual({
      id: "room-9",
      title: "Board Sync",
      locked: true,
      recordingEnabled: true,
      transcriptionEnabled: true,
    });
  });

  it("accepts the nested `room` envelope the endpoint also returns", () => {
    const info = meetingRoomInfoFromPublic({
      room: { id: "room-2", title: "Nested", transcriptionEnabled: true },
    });
    expect(info?.id).toBe("room-2");
    expect(info?.title).toBe("Nested");
    expect(info?.transcriptionEnabled).toBe(true);
    // Absent flags stay undefined so they never override live state.
    expect(info?.locked).toBeUndefined();
    expect(info?.recordingEnabled).toBeUndefined();
  });

  it("falls back to a neutral title and rejects payloads without an id", () => {
    expect(meetingRoomInfoFromPublic({ id: "r", title: "   " })?.title).toBe("Meeting Room");
    expect(meetingRoomInfoFromPublic({ title: "No id" })).toBeNull();
    expect(meetingRoomInfoFromPublic({ id: "  " })).toBeNull();
    expect(meetingRoomInfoFromPublic(null)).toBeNull();
    expect(meetingRoomInfoFromPublic("nope")).toBeNull();
  });
});

describe("meetingRoomIdFromPath", () => {
  it("reads the room id out of a canonical /meet/<id> path", () => {
    expect(meetingRoomIdFromPath("/meet/room-123")).toBe("room-123");
    expect(meetingRoomIdFromPath("/meet/a%20b")).toBe("a b");
    expect(meetingRoomIdFromPath("/meet/abc/")).toBe("abc");
    expect(meetingRoomIdFromPath("/meet/abc?mock=default")).toBe("abc");
    expect(meetingRoomIdFromPath("/meet/abc#frag")).toBe("abc");
  });

  it("matches the path meetingRoomPath produces", () => {
    for (const roomId of ["room-1", "RoOm-ü 1/2", "q?x=1&y=2"]) {
      expect(meetingRoomIdFromPath(meetingRoomPath(roomId))).toBe(roomId);
    }
  });

  it("returns null for workspace routes, the alias and malformed ids", () => {
    for (const pathname of [
      "/meetings",
      "/meeting/abc",
      "/meet",
      "/meet/",
      "/meet/a/b",
      "/meet/%20",
      "/meet/%E0%A4%A",
      "/mail/inbox",
      "/",
      "",
    ]) {
      expect(meetingRoomIdFromPath(pathname)).toBeNull();
    }
  });
});

describe("resolveMeetAliasPath", () => {
  it("maps /meeting/<id> onto the canonical /meet/<id>", () => {
    expect(resolveMeetAliasPath("/meeting/abc")).toBe("/meet/abc");
    expect(resolveMeetAliasPath("/meeting/room-123")).toBe("/meet/room-123");
  });

  it("preserves the query string verbatim", () => {
    expect(resolveMeetAliasPath("/meeting/abc", "?mock=default&mockRole=user")).toBe(
      "/meet/abc?mock=default&mockRole=user",
    );
    // A bare search without the leading `?` is normalized rather than dropped.
    expect(resolveMeetAliasPath("/meeting/abc", "mock=default&mockRole=user")).toBe(
      "/meet/abc?mock=default&mockRole=user",
    );
    expect(resolveMeetAliasPath("/meeting/abc", "?passcode=hunter2")).toBe(
      "/meet/abc?passcode=hunter2",
    );
  });

  it("strips a hash and any inline query before matching", () => {
    expect(resolveMeetAliasPath("/meeting/abc?x=1", "?x=1")).toBe("/meet/abc?x=1");
    expect(resolveMeetAliasPath("/meeting/abc#fragme", "?mock=default")).toBe(
      "/meet/abc?mock=default",
    );
  });

  it("tolerates a trailing slash and re-encodes the id segment", () => {
    expect(resolveMeetAliasPath("/meeting/abc/")).toBe("/meet/abc");
    expect(resolveMeetAliasPath("/meeting/a%20b")).toBe("/meet/a%20b");
    expect(resolveMeetAliasPath("/meeting/a%2Fb")).toBe("/meet/a%2Fb");
  });

  it("returns null for non-alias paths so the page can 404", () => {
    expect(resolveMeetAliasPath("/meet/abc")).toBeNull();
    expect(resolveMeetAliasPath("/meeting")).toBeNull();
    expect(resolveMeetAliasPath("/meeting/")).toBeNull();
    expect(resolveMeetAliasPath("/meeting/abc/def")).toBeNull();
    expect(resolveMeetAliasPath("/meetings")).toBeNull();
    expect(resolveMeetAliasPath("/")).toBeNull();
    expect(resolveMeetAliasPath("")).toBeNull();
  });

  it("returns null for an empty or malformed id segment", () => {
    expect(resolveMeetAliasPath("/meeting/%20")).toBeNull();
    expect(resolveMeetAliasPath("/meeting/%20%20")).toBeNull();
    expect(resolveMeetAliasPath("/meeting/%E0%A4%A")).toBeNull();
  });

  it("always targets the /meet/ namespace, never an attacker-controlled prefix", () => {
    for (const pathname of [
      "/meeting/abc",
      "/meeting/..%2F..%2Fadmin",
      "/meeting//evil.com",
      "/meeting/https:%2F%2Fevil.example",
    ]) {
      const target = resolveMeetAliasPath(pathname, "?mock=default&mockRole=user");
      // Either rejected outright (no redirect at all) or confined to /meet/.
      if (target !== null) {
        expect(target.startsWith("/meet/")).toBe(true);
        // The id segment stays a single, encoded path segment.
        const segment = target.slice("/meet/".length).split("?")[0] ?? "";
        expect(segment).not.toContain("/");
      }
    }
  });
});

describe("workspace route gate", () => {
  it("does not claim /meet/<id> as a workspace section", () => {
    expect(isWorkspacePath("/meet/abc")).toBe(false);
    expect(isWorkspacePath("/meet/room-123")).toBe(false);
    expect(isWorkspacePath("/meet")).toBe(false);
  });

  it("does not claim /meeting/<id> as a workspace section", () => {
    expect(isWorkspacePath("/meeting/abc")).toBe(false);
    expect(isWorkspacePath("/meeting")).toBe(false);
  });

  it("still claims the real meetings section and its subroutes", () => {
    expect(isWorkspacePath("/meetings")).toBe(true);
    expect(isWorkspacePath("/calendar")).toBe(true);
    expect(isWorkspacePath("/meetings/")).toBe(true);
  });
});

describe("alias page contract (src/pages/meeting/[id].astro)", () => {
  const pagePath = resolve(import.meta.dirname, "..", "pages", "meeting", "[id].astro");
  const source = readFileSync(pagePath, "utf8");

  it("is a server-rendered page, not an astro.config redirect", () => {
    expect(source).toContain("export const prerender = false;");
    const astroConfig = readFileSync(
      resolve(import.meta.dirname, "..", "..", "astro.config.mjs"),
      "utf8",
    );
    // Astro's build-time redirect renderer drops the query string, so the alias
    // must stay a real page.
    expect(astroConfig).not.toMatch(/redirects\s*:/);
  });

  it("302s to the canonical path built by resolveMeetAliasPath, keeping the search", () => {
    expect(source).toContain("resolveMeetAliasPath(Astro.url.pathname, Astro.url.search)");
    expect(source).toContain("return Astro.redirect(target, 302);");
    // 302 so the alias is never cached by browsers/CDN.
    expect(source).not.toMatch(/Astro\.redirect\(\s*target\s*,\s*(301|308)\s*\)/);
  });

  it("404s instead of redirecting when the id is empty or undecodable", () => {
    expect(source).toContain('return new Response("Meeting room not found", { status: 404 });');
  });

  it("documents that /meet/<id> is canonical", () => {
    expect(source).toContain("`/meet/<id>` is the canonical meeting room URL");
  });
});

describe("resolveMeetingViewerKind", () => {
  it("treats only a 200 from /api/v1/auth/me as a signed-in Tower user", () => {
    expect(resolveMeetingViewerKind(200)).toBe("signed-in");
  });

  it("falls back to the guest flow for every other outcome", () => {
    // 401 unauthenticated, 403 insufficient scope, 5xx outage and a network
    // failure (null probe) must all keep the public guest room usable.
    for (const status of [401, 403, 429, 500, 503, null]) {
      expect(resolveMeetingViewerKind(status)).toBe("guest");
    }
  });
});

describe("resolveSignedInMeetingPhase", () => {
  it("shows the loading screen until /token answers", () => {
    expect(resolveSignedInMeetingPhase({ tokenStatus: "idle", role: null })).toBe("loading");
    expect(resolveSignedInMeetingPhase({ tokenStatus: "loading", role: null })).toBe("loading");
  });

  it("instant-joins a host or cohost whose token is live", () => {
    expect(resolveSignedInMeetingPhase({ tokenStatus: "live", role: "host" })).toBe("in-call");
    expect(resolveSignedInMeetingPhase({ tokenStatus: "live", role: "cohost" })).toBe("in-call");
  });

  it("puts an ordinary signed-in participant through the compact pre-join first", () => {
    expect(resolveSignedInMeetingPhase({ tokenStatus: "live", role: "participant" })).toBe(
      "prejoin",
    );
    expect(
      resolveSignedInMeetingPhase({ tokenStatus: "live", role: "participant", confirmed: true }),
    ).toBe("in-call");
  });

  it("never skips confirmation on a preview-mode token", () => {
    expect(resolveSignedInMeetingPhase({ tokenStatus: "preview", role: "host" })).toBe("prejoin");
    expect(
      resolveSignedInMeetingPhase({ tokenStatus: "preview", role: "host", confirmed: true }),
    ).toBe("in-call");
  });

  it("shows the waiting room until the host admits a lobby token", () => {
    expect(resolveSignedInMeetingPhase({ tokenStatus: "waiting", role: "participant" })).toBe(
      "waiting",
    );
    expect(
      resolveSignedInMeetingPhase({
        tokenStatus: "waiting",
        role: "participant",
        confirmed: true,
      }),
    ).toBe("waiting");
  });

  it("returns to the pre-join form after a refused token (locked / passcode / ended)", () => {
    expect(resolveSignedInMeetingPhase({ tokenStatus: "error", role: null })).toBe("prejoin");
    expect(resolveSignedInMeetingPhase({ tokenStatus: "error", role: "participant" })).toBe(
      "prejoin",
    );
  });
});

describe("shouldRenderGuestTheater", () => {
  it("renders the shared theater only for an admitted guest", () => {
    expect(
      shouldRenderGuestTheater({ viewerKind: "guest", meetingState: "admitted_preview" }),
    ).toBe(true);
  });

  it("keeps every other guest screen on its pre-join card", () => {
    for (const meetingState of [
      "loading",
      "greenroom",
      "joining",
      "waiting_room",
      "denied",
      "ended",
      "error",
    ] as const) {
      expect(shouldRenderGuestTheater({ viewerKind: "guest", meetingState })).toBe(false);
    }
  });

  it("never renders the guest theater for a signed-in viewer or while probing", () => {
    expect(
      shouldRenderGuestTheater({ viewerKind: "signed-in", meetingState: "admitted_preview" }),
    ).toBe(false);
    expect(shouldRenderGuestTheater({ viewerKind: null, meetingState: "admitted_preview" })).toBe(
      false,
    );
  });
});

describe("/meet/<id> page contract (src/pages/meet/[id].astro)", () => {
  const pagePath = resolve(import.meta.dirname, "..", "pages", "meet", "[id].astro");
  const source = readFileSync(pagePath, "utf8");

  it("documents the canonical URL, the alias and the single host+guest page", () => {
    expect(source).toContain("Canonical meeting room page");
    expect(source).toContain("/meeting/<id>");
    expect(source).toContain("probes `GET /api/v1/auth/me`");
  });

  it("keeps main#main-content as the only scroller for the pre-join cards", () => {
    expect(source).toContain('id="main-content"');
    expect(source).toContain("overflow-y-auto");
    expect(source).toContain("<GuestMeetingView client:load meetingId={meetingId} />");
  });
});

describe("meetingConsentWording", () => {
  it("names every active consent flag", () => {
    expect(meetingConsentWording({ recording: true, transcription: true })).toBe(
      "Live recording & AI transcription active — all participants are notified.",
    );
    expect(meetingConsentWording({ recording: true, transcription: false })).toBe(
      "This meeting is being recorded — all participants are notified.",
    );
    expect(meetingConsentWording({ recording: false, transcription: true })).toBe(
      "AI transcription is active — all participants are notified.",
    );
  });

  it("is null when nothing is being recorded or transcribed", () => {
    expect(meetingConsentWording({ recording: false, transcription: false })).toBeNull();
  });
});

/**
 * A mute/camera click made while the room was still connecting used to be lost:
 * the SDK connected, its own `audioMuted` / `videoMuted` snapshot won, and the
 * microphone switched itself back on. These pin the replay model both fixes use.
 */
describe("pending media intent (toggles made during connection)", () => {
  it("records nothing until the user toggles, so a pre-join mute is never undone", () => {
    // No pending intent + a muted SDK stays muted: silence is the default, not
    // "enable".
    expect(
      resolvePendingMediaReplay({
        connected: true,
        pending: NO_PENDING_MEDIA_INTENT,
        sdkAudioEnabled: false,
        sdkVideoEnabled: false,
      }),
    ).toEqual({ applyMic: null, applyCam: null, micSettled: true, camSettled: true });
  });

  it("does nothing at all until the SDK connects", () => {
    const pending = recordPendingMediaIntent(NO_PENDING_MEDIA_INTENT, { mic: true });
    const replay = resolvePendingMediaReplay({
      connected: false,
      pending,
      sdkAudioEnabled: false,
      sdkVideoEnabled: false,
    });
    expect(replay).toEqual({
      applyMic: null,
      applyCam: null,
      micSettled: false,
      camSettled: false,
    });
  });

  it("replays a mute made while connecting once the SDK connects", () => {
    // User clicked Mute (wantsEnabled=false) before the SDK was ready; the SDK
    // then came up with the mic open.
    const pending = recordPendingMediaIntent(NO_PENDING_MEDIA_INTENT, { mic: false });
    const replay = resolvePendingMediaReplay({
      connected: true,
      pending,
      sdkAudioEnabled: true,
      sdkVideoEnabled: true,
    });
    expect(replay.applyMic).toBe(false);
    expect(replay.applyCam).toBeNull();
    // Not settled: the SDK still disagrees with the user.
    expect(replay.micSettled).toBe(false);
    // An intent the user never recorded for the camera is already settled.
    expect(replay.camSettled).toBe(true);
  });

  it("replays an unmute made while connecting", () => {
    const pending = recordPendingMediaIntent(NO_PENDING_MEDIA_INTENT, { cam: true });
    const replay = resolvePendingMediaReplay({
      connected: true,
      pending,
      sdkAudioEnabled: true,
      sdkVideoEnabled: false,
    });
    expect(replay.applyMic).toBeNull();
    expect(replay.applyCam).toBe(true);
    expect(replay.camSettled).toBe(false);
  });

  it("settles an intent the SDK already agrees with without calling the setter", () => {
    const pending = recordPendingMediaIntent(NO_PENDING_MEDIA_INTENT, { mic: false });
    const replay = resolvePendingMediaReplay({
      connected: true,
      pending,
      sdkAudioEnabled: false,
      sdkVideoEnabled: true,
    });
    expect(replay.applyMic).toBeNull();
    expect(replay.micSettled).toBe(true);
  });

  it("keeps the last toggle when the user flips twice before connecting", () => {
    const first = recordPendingMediaIntent(NO_PENDING_MEDIA_INTENT, { mic: false });
    const second = recordPendingMediaIntent(first, { mic: true });
    expect(second.mic).toBe(true);
    // An unrelated camera patch leaves the mic intent untouched.
    const third = recordPendingMediaIntent(second, { cam: false });
    expect(third).toEqual({ mic: true, cam: false });
  });

  it("settles only the channel the SDK now agrees with", () => {
    const pending = recordPendingMediaIntent(NO_PENDING_MEDIA_INTENT, { mic: false });
    // The SDK accepted the mute but the camera intent was never recorded.
    const replay = resolvePendingMediaReplay({
      connected: true,
      pending,
      sdkAudioEnabled: false,
      sdkVideoEnabled: true,
    });
    expect(settlePendingMediaIntent(pending, replay)).toEqual({
      mic: null,
      cam: null,
    });
  });

  it("keeps an unsettled intent so the next render still replays it", () => {
    const pending = recordPendingMediaIntent(NO_PENDING_MEDIA_INTENT, { mic: false });
    const replay = resolvePendingMediaReplay({
      connected: true,
      pending,
      sdkAudioEnabled: true,
      sdkVideoEnabled: true,
    });
    // The SDK has not accepted the mute yet: the intent must survive.
    expect(settlePendingMediaIntent(pending, replay)).toEqual(pending);
  });

  it("settles: an applied replay resolves to nothing to do on the next pass", () => {
    let pending = recordPendingMediaIntent(NO_PENDING_MEDIA_INTENT, { mic: false });
    let sdkAudioEnabled = true;
    const first = resolvePendingMediaReplay({
      connected: true,
      pending,
      sdkAudioEnabled,
      sdkVideoEnabled: true,
    });
    expect(first.applyMic).toBe(false);
    // The SDK takes the call.
    sdkAudioEnabled = false;
    pending = settlePendingMediaIntent(pending, first);
    expect(
      resolvePendingMediaReplay({
        connected: true,
        pending,
        sdkAudioEnabled,
        sdkVideoEnabled: true,
      }),
    ).toEqual({ applyMic: null, applyCam: null, micSettled: true, camSettled: true });
  });
});

describe("resolveDisplayedMuted", () => {
  it("uses the local intent before the SDK connects", () => {
    expect(
      resolveDisplayedMuted({
        connected: false,
        sdkEnabled: false,
        pendingDesiredEnabled: null,
        localMuted: true,
      }),
    ).toBe(true);
  });

  it("uses the SDK once connected and no replay is outstanding", () => {
    expect(
      resolveDisplayedMuted({
        connected: true,
        sdkEnabled: false,
        pendingDesiredEnabled: null,
        localMuted: false,
      }),
    ).toBe(true);
  });

  it("shows the pending decision, not the stale snapshot, while a replay lands", () => {
    expect(
      resolveDisplayedMuted({
        connected: true,
        sdkEnabled: true,
        pendingDesiredEnabled: false,
        localMuted: true,
      }),
    ).toBe(true);
  });

  it("shows a pre-connect pending toggle even before connected (e.g. docked bar or remounted theater)", () => {
    expect(
      resolveDisplayedMuted({
        connected: false,
        sdkEnabled: false,
        pendingDesiredEnabled: false,
        localMuted: false,
      }),
    ).toBe(true);
    expect(
      resolveDisplayedMuted({
        connected: false,
        sdkEnabled: false,
        pendingDesiredEnabled: true,
        localMuted: true,
      }),
    ).toBe(false);
  });
});

describe("resolveEffectiveInitialMedia", () => {
  it("falls back to initial defaults when no pre-connect toggle was made", () => {
    expect(
      resolveEffectiveInitialMedia({
        initialAudio: true,
        initialVideo: false,
        pending: NO_PENDING_MEDIA_INTENT,
      }),
    ).toEqual({ audio: true, video: false });
  });

  it("applies pre-connect pending overrides before RTC init/join", () => {
    const pending = recordPendingMediaIntent(NO_PENDING_MEDIA_INTENT, { mic: false, cam: true });
    expect(
      resolveEffectiveInitialMedia({
        initialAudio: true,
        initialVideo: false,
        pending,
      }),
    ).toEqual({ audio: false, video: true });
  });
});

describe("resolveSignedInSessionControl", () => {
  it("keeps signed-in session and RTC enabled only for an active, confirmed, non-departed room", () => {
    expect(
      resolveSignedInSessionControl({
        viewerKind: "signed-in",
        meetingState: "greenroom",
        roomStatus: "live",
        confirmed: true,
        left: false,
      }),
    ).toEqual({ roomEnded: false, sessionEnabled: true, connectRealtime: true });
  });

  it("disables both session and RTC immediately when metadata reports the room ended", () => {
    expect(
      resolveSignedInSessionControl({
        viewerKind: "signed-in",
        meetingState: "ended",
        roomStatus: "live",
        confirmed: true,
        left: false,
      }),
    ).toEqual({ roomEnded: true, sessionEnabled: false, connectRealtime: false });

    expect(
      resolveSignedInSessionControl({
        viewerKind: "signed-in",
        meetingState: "greenroom",
        roomStatus: "ended",
        confirmed: true,
        left: false,
      }),
    ).toEqual({ roomEnded: true, sessionEnabled: false, connectRealtime: false });
  });

  it("disables session and RTC after an explicit leave until the user rejoins", () => {
    expect(
      resolveSignedInSessionControl({
        viewerKind: "signed-in",
        meetingState: "greenroom",
        roomStatus: "live",
        confirmed: false,
        left: true,
      }),
    ).toEqual({ roomEnded: false, sessionEnabled: false, connectRealtime: false });
  });

  it("stays disabled for guests and while probing auth", () => {
    for (const viewerKind of ["guest", null] as const) {
      expect(
        resolveSignedInSessionControl({
          viewerKind,
          meetingState: "greenroom",
          roomStatus: "live",
          confirmed: true,
          left: false,
        }),
      ).toEqual({ roomEnded: false, sessionEnabled: false, connectRealtime: false });
    }
  });
});

describe("shouldRemintSignedInToken", () => {
  it("always remints when rejoining after leave, even with account name and no passcode", () => {
    expect(
      shouldRemintSignedInToken({
        wasLeft: true,
        tokenStatus: "live",
        passcode: "",
        chosenName: "Ada Lovelace",
        accountName: "Ada Lovelace",
      }),
    ).toBe(true);
  });

  it("remints when the previous token is not live, when a passcode is given, or when the name changed", () => {
    for (const tokenStatus of ["idle", "loading", "preview", "waiting", "error"] as const) {
      expect(
        shouldRemintSignedInToken({
          wasLeft: false,
          tokenStatus,
          passcode: "",
          chosenName: "Ada Lovelace",
          accountName: "Ada Lovelace",
        }),
      ).toBe(true);
    }
    expect(
      shouldRemintSignedInToken({
        wasLeft: false,
        tokenStatus: "live",
        passcode: "secret",
        chosenName: "Ada Lovelace",
        accountName: "Ada Lovelace",
      }),
    ).toBe(true);
    expect(
      shouldRemintSignedInToken({
        wasLeft: false,
        tokenStatus: "live",
        passcode: "",
        chosenName: "Ada (Laptop)",
        accountName: "Ada Lovelace",
      }),
    ).toBe(true);
  });

  it("reuses a fresh live initial admission on first pre-join with the account name and no passcode", () => {
    expect(
      shouldRemintSignedInToken({
        wasLeft: false,
        tokenStatus: "live",
        passcode: "",
        chosenName: "Ada Lovelace",
        accountName: "Ada Lovelace",
      }),
    ).toBe(false);
  });
});

/**
 * A signed-in visitor at `/meet/<id>` is not a participant until the pre-join is
 * accepted. The room hub admits `waiting` sockets and fans live chat out to
 * every socket, so the room's live channels must stay shut in the lobby.
 */
describe("meetingLiveChannelsAllowed", () => {
  it("opens only for a token the server granted (live or preview) plus admission", () => {
    expect(meetingLiveChannelsAllowed({ tokenStatus: "live", admitted: true })).toBe(true);
    expect(meetingLiveChannelsAllowed({ tokenStatus: "preview", admitted: true })).toBe(true);
  });

  it("stays shut while the viewer is in the waiting room, even if confirmed", () => {
    expect(meetingLiveChannelsAllowed({ tokenStatus: "waiting", admitted: true })).toBe(false);
    expect(meetingLiveChannelsAllowed({ tokenStatus: "waiting", admitted: false })).toBe(false);
  });

  it("stays shut before the pre-join is accepted", () => {
    expect(meetingLiveChannelsAllowed({ tokenStatus: "live", admitted: false })).toBe(false);
    expect(meetingLiveChannelsAllowed({ tokenStatus: "preview", admitted: false })).toBe(false);
  });

  it("stays shut for a refused token or while the first probe is in flight", () => {
    for (const tokenStatus of ["idle", "loading", "error"] as const) {
      expect(meetingLiveChannelsAllowed({ tokenStatus, admitted: true })).toBe(false);
    }
  });
});
