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
  /**
   * Remote audio sinks must stay mounted for the whole life of the call, not
   * just while the theater is on screen: docking unmounts the stage (and every
   * <audio> element inside it), which silently muted participants and
   * shared-screen audio while using Mail or Messages.
   */
  audioSinksMounted: boolean;
}

/**
 * Session activation invariant: docking a call keeps the room session alive and
 * merely stops rendering the theater. Audio sinks are NOT part of what docking
 * hides.
 */
export function meetingSessionActivation({
  activeCallId,
  callDocked,
}: MeetingSessionActivationArgs): MeetingSessionActivation {
  const enabled = Boolean(activeCallId);
  return { enabled, showTheater: enabled && !callDocked, audioSinksMounted: enabled };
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
 * A mic/camera toggle made BEFORE the SDK connected. While the room is
 * connecting (or in preview mode) there is no `meeting.self` to call, so
 * `setAudioEnabled` / `setVideoEnabled` returned early: the click moved only a
 * local label, and the moment the SDK connected the server's `audioMuted` /
 * `videoMuted` snapshot won — the microphone switched itself back on behind the
 * user's back.
 *
 * `null` means "the user expressed no intent while connecting", which is NOT
 * the same as `false` (muted): a pre-join mute is already carried into the
 * token, so replaying it is unnecessary and must never unmute anyone.
 */
export interface PendingMediaIntent {
  /** Desired mic state (`true` = open), or null when nothing was requested. */
  mic: boolean | null;
  /** Desired camera state (`true` = on), or null when nothing was requested. */
  cam: boolean | null;
}

export const NO_PENDING_MEDIA_INTENT: PendingMediaIntent = { mic: null, cam: null };

/**
 * Records a toggle on top of the current pending intent. `desiredEnabled` is the
 * state the user just asked for (the inverse of the mute flag they saw).
 */
export function recordPendingMediaIntent(
  current: PendingMediaIntent,
  patch: { mic?: boolean; cam?: boolean },
): PendingMediaIntent {
  return {
    mic: patch.mic ?? current.mic,
    cam: patch.cam ?? current.cam,
  };
}

/**
 * Resolves what still has to be replayed onto a connected SDK.
 *
 * Per channel (mic / camera):
 *   - `apply` is the setter argument to call while the SDK still disagrees with
 *     the stored intent, and `null` once it agrees (or has no intent);
 *   - `settled` says the stored intent has done its job and can be dropped.
 *
 * `settled` deliberately waits for the SDK to actually agree. Clearing the
 * intent on the same tick as the call would leave the dock's mute flag reading
 * from the server snapshot again until the round-trip landed, so the button
 * would flip back and forth.
 */
export interface PendingMediaReplay {
  applyMic: boolean | null;
  applyCam: boolean | null;
  /** Mic intent has been realised (or was never recorded). */
  micSettled: boolean;
  /** Camera intent has been realised (or was never recorded). */
  camSettled: boolean;
}

export function resolvePendingMediaReplay(args: {
  connected: boolean;
  pending: PendingMediaIntent;
  sdkAudioEnabled: boolean;
  sdkVideoEnabled: boolean;
}): PendingMediaReplay {
  if (!args.connected) {
    // Do not touch anything before the SDK can accept a setter call, and do not
    // settle either: the intent must survive until we are actually connected.
    return { applyMic: null, applyCam: null, micSettled: false, camSettled: false };
  }
  const micDiffers = args.pending.mic !== null && args.pending.mic !== args.sdkAudioEnabled;
  const camDiffers = args.pending.cam !== null && args.pending.cam !== args.sdkVideoEnabled;
  return {
    applyMic: micDiffers ? args.pending.mic : null,
    applyCam: camDiffers ? args.pending.cam : null,
    micSettled: args.pending.mic === null || !micDiffers,
    camSettled: args.pending.cam === null || !camDiffers,
  };
}

/** Drops whichever channel of the stored intent has been realised. */
export function settlePendingMediaIntent(
  current: PendingMediaIntent,
  settled: { micSettled: boolean; camSettled: boolean },
): PendingMediaIntent {
  const next: PendingMediaIntent = {
    mic: settled.micSettled ? null : current.mic,
    cam: settled.camSettled ? null : current.cam,
  };
  return next.mic === current.mic && next.cam === current.cam ? current : next;
}

export function resolveEffectiveInitialMedia(args: {
  initialAudio: boolean;
  initialVideo: boolean;
  pending: PendingMediaIntent;
}): { audio: boolean; video: boolean } {
  return {
    audio: args.pending.mic ?? args.initialAudio,
    video: args.pending.cam ?? args.initialVideo,
  };
}

/**
 * The mute flag the UI shows. A pending pre-connect / in-flight intent always
 * wins (both before connect — including across dock/undock — and while a replay
 * lands after connect); once settled, the SDK's own state is authoritative
 * while connected, and `localMuted` drives the pre-connect default.
 */
export function resolveDisplayedMuted(args: {
  connected: boolean;
  sdkEnabled: boolean;
  pendingDesiredEnabled: boolean | null;
  localMuted: boolean;
}): boolean {
  if (args.pendingDesiredEnabled !== null) return !args.pendingDesiredEnabled;
  if (!args.connected) return args.localMuted;
  return !args.sdkEnabled;
}

/**
 * Whether the room's live channels (the meeting WebSocket and the shared chat
 * history) may open.
 *
 * A signed-in visitor who opens `/meet/<id>` is NOT yet a participant: `/token`
 * may answer `waiting` (lobby), `error` (locked / passcode) or still be in
 * flight. The room hub admits `waiting` sockets and fans live chat out to every
 * socket in the room, and the chat endpoint returns the room's shared channel
 * history, so connecting before admission would hand a not-yet-admitted visitor
 * the live conversation.
 *
 * Guests are handled separately: their lobby flow never connects this socket at
 * all (the guest page polls `/guest-join` and only opens the room after
 * `admitted`), so this is about the authenticated path only.
 */
export function meetingLiveChannelsAllowed(args: {
  /** `/token` outcome for an authenticated viewer. */
  tokenStatus: "idle" | "loading" | "live" | "preview" | "waiting" | "error";
  /** True when the viewer has accepted the pre-join (or instant-joins). */
  admitted: boolean;
}): boolean {
  // `live` and `preview` are the two token states that mean the server let this
  // viewer into the room; `waiting` / `error` / still-loading mean it did not.
  const serverAdmitted = args.tokenStatus === "live" || args.tokenStatus === "preview";
  return serverAdmitted && args.admitted;
}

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
 * Recording / AI transcription consent wording (null when neither is active).
 *
 * One source of truth for the two surfaces that must carry the notice while a
 * call is live: the theater's top-left pill and the docked call banner that
 * replaces the theater when the call is minimised. Docking must not hide the
 * fact that the room is being recorded.
 */
export function meetingConsentWording(consent: {
  recording: boolean;
  transcription: boolean;
}): string | null {
  if (consent.recording && consent.transcription) {
    return "Live recording & AI transcription active — all participants are notified.";
  }
  if (consent.recording) return "This meeting is being recorded — all participants are notified.";
  if (consent.transcription) return "AI transcription is active — all participants are notified.";
  return null;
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

/**
 * Master gate for the signed-in `/meet/<id>` session.
 *
 * When the room ends (detected via metadata polling or WS/SDK) or the viewer
 * leaves, BOTH `sessionEnabled` and `connectRealtime` must drop to `false` so
 * RealtimeKit tears down immediately and leaves no live mic/cam/screen capture
 * running behind an ended or departed screen.
 */
export function resolveSignedInSessionControl(args: {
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
  roomStatus?: "idle" | "live" | "ended";
  confirmed: boolean;
  left: boolean;
}): {
  roomEnded: boolean;
  sessionEnabled: boolean;
  connectRealtime: boolean;
} {
  const isSignedIn = args.viewerKind === "signed-in";
  const roomEnded = args.meetingState === "ended" || args.roomStatus === "ended";
  const sessionEnabled = isSignedIn && !roomEnded && !args.left;
  const connectRealtime = sessionEnabled && args.confirmed;
  return { roomEnded, sessionEnabled, connectRealtime };
}

/**
 * Whether submitting the signed-in `/meet/<id>` Join form must request a fresh
 * `/api/v1/meetings/:id/token` admission before connecting RTC.
 *
 * Leaving marks the server participant row as departed (`left_at IS NOT NULL`),
 * so rejoining after a leave MUST always mint a fresh admission even when the
 * user keeps their account display name and enters no passcode.
 */
export function shouldRemintSignedInToken(args: {
  wasLeft: boolean;
  tokenStatus: "idle" | "loading" | "live" | "preview" | "waiting" | "error";
  passcode: string;
  chosenName: string;
  accountName: string;
}): boolean {
  if (args.wasLeft) return true;
  if (args.tokenStatus !== "live") return true;
  if (args.passcode.trim().length > 0) return true;
  const trimmedAccount = args.accountName.trim();
  return trimmedAccount.length > 0 && args.chosenName.trim() !== trimmedAccount;
}
