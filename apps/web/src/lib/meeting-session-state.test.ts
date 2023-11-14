import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  isTerminalRoomLeftState,
  meetingRoomIdFromPath,
  meetingRoomInfoFromPublic,
  meetingRoomPath,
  meetingSessionActivation,
  resolveMeetAliasPath,
  resolveMeetingViewerKind,
  resolveSignedInMeetingPhase,
  roomLeftNotice,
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
    });
  });

  it("shows the theater for an undocked active call", () => {
    expect(meetingSessionActivation({ activeCallId: "room-1", callDocked: false })).toEqual({
      enabled: true,
      showTheater: true,
    });
  });

  it("keeps the session enabled while docked so WebRTC never tears down", () => {
    const docked = meetingSessionActivation({ activeCallId: "room-1", callDocked: true });
    expect(docked.enabled).toBe(true);
    expect(docked.showTheater).toBe(false);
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
        const { enabled, showTheater } = meetingSessionActivation({ activeCallId, callDocked });
        // Docking hides the theater but never disables the session.
        expect(enabled).toBe(Boolean(activeCallId));
        expect(showTheater).toBe(Boolean(activeCallId) && !callDocked);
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
