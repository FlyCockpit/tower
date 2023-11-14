/**
 * Pure (React-free) helpers that describe how a Tower meeting session maps onto
 * the shared fullscreen theater room and its canonical `/meet/<roomId>` URL.
 *
 * Kept dependency-free so both the workspace island and the public guest page
 * can share one definition of "is this call live?", "where does it live?".
 */

export interface MeetingSessionActivationArgs {
  /** Room the workspace currently has an active call for, if any. */
  activeCallId: string | null;
  /** True while the call is minimised into the docked banner. */
  callDocked: boolean;
}

export interface MeetingSessionActivation {
  /**
   * Whether the RealtimeKit client must stay joined. Docking only hides the
   * theater — it must never tear the call down, so this stays true while docked.
   */
  enabled: boolean;
  /** Only an undocked call paints the fullscreen theater overlay. */
  showTheater: boolean;
}

/**
 * Session activation invariant: docking a call keeps the room session alive and
 * merely stops rendering it.
 */
export function meetingSessionActivation({
  activeCallId,
  callDocked,
}: MeetingSessionActivationArgs): MeetingSessionActivation {
  const enabled = Boolean(activeCallId);
  return { enabled, showTheater: enabled && !callDocked };
}

/**
 * `roomLeft` states that really end a session, mirroring the pre-theater call
 * card: `ended` (host ended the meeting for everyone, or `kickAll`),
 * `kicked` (removed by a moderator) and `rejected` (refused at the waiting
 * room).
 *
 * Everything else — notably `disconnected` and `failed` — is transient: the
 * RealtimeKit SDK emits `roomLeft` for those and then reconnects through
 * `roomJoined { reconnected: true }`. Treating them as exits would show a
 * "you were removed" toast and tear down a healthy call.
 */
const TERMINAL_ROOM_LEFT_STATES = new Set(["ended", "kicked", "rejected"]);

/** True when a `roomLeft` state string must end the call on this client. */
export function isTerminalRoomLeftState(state: string): boolean {
  return TERMINAL_ROOM_LEFT_STATES.has(state);
}

/** Copy shown when a session is terminated remotely (null when not terminal). */
export function roomLeftNotice(
  state: string,
): { message: string; tone: "info" | "warning" } | null {
  if (state === "ended") {
    return { message: "The meeting was ended by the host.", tone: "info" };
  }
  if (state === "kicked") {
    return { message: "You were removed from the meeting.", tone: "warning" };
  }
  if (state === "rejected") {
    return {
      message: "The host did not admit you to this meeting.",
      tone: "warning",
    };
  }
  return null;
}

/**
 * The active call's room row. Resolved for ANY room the user joins — not just
 * the ones present in the workspace snapshot (which only carries the first
 * `listVisibleMeetingRooms()` page and never contains a room freshly created
 * through the oRPC `rooms.create` path).
 */
export interface MeetingRoomInfo {
  id: string;
  title: string;
  locked?: boolean;
  recordingEnabled?: boolean;
  transcriptionEnabled?: boolean;
}

/**
 * Reads the fields the workspace shell needs out of a
 * `GET /api/v1/meetings/:id/public` payload. Returns `null` when the payload
 * does not identify the room, so a bad response can never overwrite the room
 * the user is actually in.
 */
export function meetingRoomInfoFromPublic(payload: unknown): MeetingRoomInfo | null {
  if (!payload || typeof payload !== "object") return null;
  const record = payload as {
    room?: unknown;
    id?: unknown;
    title?: unknown;
    locked?: unknown;
    recordingEnabled?: unknown;
    transcriptionEnabled?: unknown;
  };
  const node =
    record.room && typeof record.room === "object"
      ? (record.room as {
          id?: unknown;
          title?: unknown;
          locked?: unknown;
          recordingEnabled?: unknown;
          transcriptionEnabled?: unknown;
        })
      : record;
  if (typeof node.id !== "string" || node.id.trim().length === 0) return null;
  const title =
    typeof node.title === "string" && node.title.trim().length > 0 ? node.title : "Meeting Room";
  return {
    id: node.id,
    title,
    locked: typeof node.locked === "boolean" ? node.locked : undefined,
    recordingEnabled:
      typeof node.recordingEnabled === "boolean" ? node.recordingEnabled : undefined,
    transcriptionEnabled:
      typeof node.transcriptionEnabled === "boolean" ? node.transcriptionEnabled : undefined,
  };
}

/**
 * Canonical meeting room path. `/meet/<id>` is the single source of truth for
 * shareable meeting links (copied guest links, RSVP emails, calendar invites);
 * `/meeting/<id>` is only a redirect alias.
 */
export function meetingRoomPath(roomId: string): string {
  return `/meet/${encodeURIComponent(roomId)}`;
}

const MEET_ROOM_SEGMENT = /^\/meet\/([^/]+)$/;

/**
 * Reads the room id out of a canonical `/meet/<id>` pathname. Used by the
 * workspace shell when the browser pops back/forward through room URLs so it
 * can decide whether to re-show the theater, dock the call, or rewrite the URL
 * instead of falling through to the workspace route parser.
 */
export function meetingRoomIdFromPath(pathname: string): string | null {
  const withoutHash = pathname.split("#")[0] ?? "";
  const withoutQuery = withoutHash.split("?")[0] ?? "";
  const trimmed = withoutQuery.replace(/\/+$/, "");
  const rawId = MEET_ROOM_SEGMENT.exec(trimmed)?.[1];
  if (!rawId) return null;
  try {
    const decoded = decodeURIComponent(rawId);
    return decoded.trim().length === 0 ? null : decoded;
  } catch {
    return null;
  }
}

const MEET_ALIAS_SEGMENT = /^\/meeting\/([^/]+)$/;

/**
 * Resolves a legacy `/meeting/<id>` alias request to its canonical `/meet/<id>`
 * target, preserving the query string verbatim. Returns `null` when the path is
 * not an alias or the id segment is empty/undecodable, so the caller can 404.
 *
 * The id is re-encoded (never interpolated raw) and cannot contain `/`, so the
 * returned path can only ever point inside `/meet/`.
 */
export function resolveMeetAliasPath(pathname: string, search = ""): string | null {
  const withoutHash = pathname.split("#")[0] ?? "";
  const withoutQuery = withoutHash.split("?")[0] ?? "";
  const trimmed = withoutQuery.replace(/\/+$/, "");
  const match = MEET_ALIAS_SEGMENT.exec(trimmed);
  const rawId = match?.[1];
  if (!rawId) return null;

  let decodedId: string;
  try {
    decodedId = decodeURIComponent(rawId);
  } catch {
    return null;
  }
  if (decodedId.trim().length === 0) return null;

  const suffix = search.length === 0 ? "" : search.startsWith("?") ? search : `?${search}`;
  return `${meetingRoomPath(decodedId)}${suffix}`;
}

/**
 * Outcome of the `GET /api/v1/auth/me` probe that `/meet/<id>` runs before it
 * decides which flow to render. `signed-in` gets the host-style session (the
 * server still enforces lock / passcode / waiting room on `/token`); `guest`
 * keeps the public greenroom + waiting-room + Admit flow.
 */
export type MeetingViewerKind = "signed-in" | "guest";

/**
 * Maps the auth probe's HTTP status onto the viewer kind. Only a 200 proves a
 * Tower session. Anything else (401, 403, 5xx, network failure = `null`) falls
 * back to the guest flow so an outage can never lock a guest out of the room.
 */
export function resolveMeetingViewerKind(probeStatus: number | null): MeetingViewerKind {
  return probeStatus === 200 ? "signed-in" : "guest";
}

export type SignedInMeetingPhase = "loading" | "waiting" | "prejoin" | "in-call";

export interface ResolveSignedInMeetingPhaseArgs {
  tokenStatus: "idle" | "loading" | "live" | "preview" | "waiting" | "error";
  role: "host" | "cohost" | "participant" | "guest" | null;
  /** True once the viewer confirmed the compact pre-join (display name + passcode). */
  confirmed?: boolean;
}

/**
 * Which screen a *signed-in* visitor at `/meet/<id>` sees, derived purely from
 * the `/api/v1/meetings/:id/token` outcome (the server owns lock, passcode and
 * waiting-room policy — the client never mints or presumes admission).
 *
 * Hosts and co-hosts join instantly. Everyone else confirms a compact pre-join
 * (display name + optional passcode) before the theater opens, so a passcode
 * can be supplied without the page ever bypassing the server check.
 */
export function resolveSignedInMeetingPhase({
  tokenStatus,
  role,
  confirmed = false,
}: ResolveSignedInMeetingPhaseArgs): SignedInMeetingPhase {
  if (tokenStatus === "idle" || tokenStatus === "loading") return "loading";
  if (tokenStatus === "waiting") return "waiting";
  if (tokenStatus === "live") {
    if (role === "host" || role === "cohost") return "in-call";
    return confirmed ? "in-call" : "prejoin";
  }
  if (tokenStatus === "preview") return confirmed ? "in-call" : "prejoin";
  // `error` (locked room, passcode required/invalid, ended, network) retries
  // from the pre-join so the viewer can correct their input.
  return "prejoin";
}

/**
 * Whether the public guest page must render the shared theater room. The
 * theater is the live-call surface: it appears only after a guest was admitted
 * (`admitted_preview`), never on the greenroom, waiting room, denied or ended
 * screens, and never for the signed-in viewer (which drives its own session).
 */
export function shouldRenderGuestTheater(args: {
  viewerKind: MeetingViewerKind | null;
  meetingState:
    | "loading"
    | "greenroom"
    | "joining"
    | "waiting_room"
    | "admitted_preview"
    | "denied"
    | "ended"
    | "error";
}): boolean {
  return args.viewerKind === "guest" && args.meetingState === "admitted_preview";
}
