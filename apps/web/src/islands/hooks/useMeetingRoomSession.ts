import type { ChatMessageView } from "@tower/contracts";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  isTerminalRoomLeftState,
  meetingLiveChannelsAllowed,
  NO_PENDING_MEDIA_INTENT,
  type PendingMediaIntent,
  recordPendingMediaIntent,
  resolveDisplayedMuted,
  resolveEffectiveInitialMedia,
  resolvePendingMediaReplay,
  settlePendingMediaIntent,
} from "../../lib/meeting-session-state.ts";
import { getOrpcErrorMessage, towerRpc } from "../lib/orpc-client.ts";
import type { MeetingChatChannelSummary } from "../views/MeetingChatPanel.tsx";
import type {
  MeetingDrawerParticipant,
  MeetingPendingAdmission,
  MeetingRoomChatProps,
} from "../views/MeetingRoomDrawer.tsx";
import type { MeetingStageParticipant } from "../views/MeetingRoomStage.tsx";
import type { MeetingToast } from "../views/MeetingRoomToastStack.tsx";
import {
  isRealtimeKitAuthToken,
  type RealtimeConnectionState,
  type RealtimeRemoteParticipant,
  type RealtimeSelfState,
  type UseRealtimeMeetingResult,
  useRealtimeMeeting,
} from "./useRealtimeMeeting.ts";

export type MeetingParticipantRole = "host" | "cohost" | "participant" | "guest";

export interface MeetingTokenState {
  status: "idle" | "loading" | "live" | "preview" | "waiting" | "error";
  configured: boolean;
  provider?: string;
  authToken?: string | null;
  participantId?: string | null;
  userId?: string | null;
  displayName?: string | null;
  role?: MeetingParticipantRole | null;
  iceServersCount: number;
  detail: string;
}

export interface LiveMeetingParticipant {
  id: string;
  meetingId: string;
  userId: string | null;
  displayName: string;
  role: MeetingParticipantRole;
  admissionState: "admitted" | "waiting" | "denied" | "left";
  audioMuted: boolean;
  videoMuted: boolean;
  screenSharing: boolean;
  joinedAt: string;
  leftAt: string | null;
}

export interface MeetingRecordingItem {
  id: string;
  meetingId: string;
  providerRecordingId?: string | null;
  status: string;
  sizeBytes?: number | null;
  durationSeconds?: number | null;
  mimeType?: string | null;
  hasDownload?: boolean;
  transcriptStatus?: string | null;
  hasTranscript?: boolean;
  transcriptLanguage?: string | null;
  transcriptError?: string | null;
  startedAt?: string | null;
  endedAt?: string | null;
  createdAt?: string | null;
}

export interface MeetingRoomRecordingsState {
  items: MeetingRecordingItem[];
  loading: boolean;
  error: string | null;
  expanded: boolean;
  transcribingId: string | null;
}

/** Host moderation action union accepted by `towerRpc.meetings.rooms.moderate`. */
export type MeetingModerationAction =
  | "lock_room"
  | "unlock_room"
  | "end_meeting"
  | "mute_participant"
  | "remove_participant"
  | "start_recording"
  | "stop_recording"
  | "enable_transcription"
  | "disable_transcription";

/** Precedence inputs from the room record; live overrides always win (see `consent`). */
export interface MeetingRoomFlagDefaults {
  locked?: boolean;
  recordingEnabled?: boolean;
  transcriptionEnabled?: boolean;
}

export interface UseMeetingRoomSessionOptions {
  /** Meeting room id (also the canonical `/meet/<roomId>` segment). */
  roomId: string | null;
  /** Master switch. Must stay `true` while a call is docked or hidden. */
  enabled: boolean;
  /** Guests skip `/token` + the host-only roster/WS endpoints. */
  isGuest: boolean;
  /** Guest media token from `/guest-join` (RealtimeKit auth token when configured). */
  guestMediaToken?: string | null;
  /** Guest admission token used as `X-Tower-Guest-Token` for meeting chat. */
  guestToken?: string | null;
  /** Whether the guest media token comes from a configured RealtimeKit provider. */
  guestConfigured?: boolean;
  participantId?: string | null;
  displayName?: string | null;
  initialAudio?: boolean;
  initialVideo?: boolean;
  initialCameraDeviceId?: string | null;
  initialMicrophoneDeviceId?: string | null;
  initialSpeakerDeviceId?: string | null;
  /** Room-row consent/flag defaults; live WS/moderate state takes precedence. */
  initialRoomFlags?: MeetingRoomFlagDefaults;
  /** Signed-in viewer id, used to avoid counting your own chat messages as unread. */
  currentUserId?: string | null;
  /** Optional passcode for signed-in direct-link pre-join. */
  tokenPasscode?: string | null;
  /** Increment to retry /token after the initial signed-in probe. */
  tokenRequestNonce?: number;
  /** Keep a live token idle until an explicit pre-join confirmation. */
  connectRealtime?: boolean;
  onKickedOrLeft?: (reason: string) => void;
}

export interface MeetingRoomChatState {
  messages: ChatMessageView[];
  channel: MeetingChatChannelSummary | null;
  loading: boolean;
  error: string | null;
  sending: boolean;
  unreadCount: number;
}

export interface MeetingRoomSessionActions {
  refreshRoster: () => Promise<void>;
  admitGuest: (participantId: string) => Promise<void>;
  denyGuest: (participantId: string) => Promise<void>;
  moderate: (action: MeetingModerationAction, targetParticipantId?: string) => Promise<void>;
  muteParticipant: (participantId: string) => Promise<void>;
  removeParticipant: (participantId: string) => Promise<void>;
  toggleRecording: () => Promise<void>;
  toggleTranscription: () => Promise<void>;
  toggleLock: () => Promise<void>;
  endMeetingForAll: () => Promise<void>;
  leave: () => Promise<void>;
  /**
   * Persistent mic/camera toggle owned by the session (never lost on dock).
   * Before the SDK connects this updates `pendingMedia` so `useRealtimeMeeting`
   * starts with the user's latest intent before `join()` and replays if needed.
   */
  setAudioEnabled: (enabled: boolean) => Promise<void>;
  setVideoEnabled: (enabled: boolean) => Promise<void>;
  loadChat: (options?: { silent?: boolean }) => Promise<void>;
  sendChatMessage: (body: string) => Promise<boolean>;
  /** Tracks whether the chat drawer is visible so unread counts stay accurate. */
  setChatViewOpen: (open: boolean) => void;
  toggleRecordings: () => void;
  loadRecordings: () => Promise<void>;
  transcribeRecording: (recordingId: string) => Promise<void>;
  pushToast: (message: string, tone?: MeetingToast["tone"]) => void;
  dismissToast: (toastId: string) => void;
}

export interface MeetingRoomSession {
  tokenState: MeetingTokenState;
  rtk: UseRealtimeMeetingResult;
  roster: MeetingDrawerParticipant[];
  pendingAdmissions: MeetingPendingAdmission[];
  /**
   * True once the server roster has been read at least once. Callers use it to
   * decide whether the server roster is authoritative or whether to fall back to
   * the meeting row's cached participant list.
   */
  participantsLoaded: boolean;
  chat: MeetingRoomChatState;
  unreadChatCount: number;
  roomLocked: boolean;
  roomRecording: boolean;
  roomTranscription: boolean;
  recordings: MeetingRoomRecordingsState;
  consent: { recording: boolean; transcription: boolean };
  toasts: MeetingToast[];
  moderatingKey: string | null;
  participantsError: string | null;
  connectionState: RealtimeConnectionState;
  self: RealtimeSelfState;
  remoteParticipants: RealtimeRemoteParticipant[];
  pendingMedia: PendingMediaIntent;
  micMuted: boolean;
  camMuted: boolean;
  actions: MeetingRoomSessionActions;
}

const IDLE_TOKEN_STATE: MeetingTokenState = {
  status: "idle",
  configured: false,
  authToken: null,
  participantId: null,
  userId: null,
  displayName: null,
  role: null,
  iceServersCount: 0,
  detail: "Not joined",
};

const ROSTER_POLL_INTERVAL_MS = 5_000;
const ROSTER_RECONCILE_INTERVAL_MS = 8_000;
const GUEST_CHAT_POLL_INTERVAL_MS = 3_500;
const TOAST_DURATION_MS = 4_000;

function getOrpcStatusCode(err: unknown): number | null {
  if (!err || typeof err !== "object") return null;
  const candidate = err as { status?: unknown; code?: unknown };
  if (typeof candidate.status === "number") return candidate.status;
  if (candidate.code === "UNAUTHORIZED") return 401;
  if (candidate.code === "FORBIDDEN") return 403;
  if (candidate.code === "NOT_FOUND") return 404;
  if (candidate.code === "CONFLICT") return 409;
  if (candidate.code === "BAD_REQUEST") return 400;
  if (candidate.code === "SERVICE_UNAVAILABLE") return 503;
  return null;
}

interface MeetingTokenResponse {
  configured?: boolean;
  mode?: "live" | "realtimekit" | "preview" | "waiting";
  provider?: string;
  authToken?: string | null;
  token?: string | null;
  participantId?: string | null;
  userId?: string | null;
  displayName?: string | null;
  role?: MeetingParticipantRole | null;
  iceServers?: unknown[];
  error?: string;
}

/**
 * Resolves a `/api/v1/meetings/:id/token` response into the session token state.
 *
 * The four branches mirror the workspace host flow exactly: live RealtimeKit
 * media, waiting room, local preview, and error. `isRealtimeKitAuthToken` gates
 * the live branch so opaque preview tokens never reach the SDK.
 */
export function resolveMeetingTokenState(
  response: MeetingTokenResponse | null,
  httpStatus: number,
): MeetingTokenState {
  const returnedToken =
    typeof response?.authToken === "string"
      ? response.authToken
      : typeof response?.token === "string"
        ? response.token
        : null;
  const returnedParticipantId =
    typeof response?.participantId === "string" ? response.participantId : null;
  const returnedUserId = typeof response?.userId === "string" ? response.userId : null;
  const returnedDisplayName =
    typeof response?.displayName === "string" ? response.displayName : null;
  const returnedRole = response?.role ?? null;
  const iceCount = Array.isArray(response?.iceServers) ? response.iceServers.length : 0;

  if (httpStatus < 200 || httpStatus >= 300) {
    return {
      status: "error",
      configured: false,
      authToken: null,
      participantId: null,
      userId: null,
      displayName: null,
      role: null,
      iceServersCount: 0,
      detail: response?.error ?? `Unable to connect to video call (HTTP ${httpStatus})`,
    };
  }

  if (
    response?.configured &&
    (response.mode === "live" || response.mode === "realtimekit") &&
    isRealtimeKitAuthToken(returnedToken, true)
  ) {
    return {
      status: "live",
      configured: true,
      provider: response.provider ?? "cloudflare-realtimekit",
      authToken: returnedToken,
      participantId: returnedParticipantId,
      userId: returnedUserId,
      displayName: returnedDisplayName,
      role: returnedRole,
      iceServersCount: iceCount,
      detail: "Connected to live video call.",
    };
  }

  if (response?.mode === "waiting") {
    return {
      status: "waiting",
      configured: Boolean(response.configured),
      authToken: null,
      participantId: returnedParticipantId,
      userId: returnedUserId,
      displayName: returnedDisplayName,
      role: returnedRole,
      iceServersCount: 0,
      detail: "Waiting room active — waiting for the host to admit you.",
    };
  }

  return {
    status: "preview",
    configured: false,
    provider: response?.provider,
    authToken: null,
    participantId: returnedParticipantId,
    userId: returnedUserId,
    displayName: returnedDisplayName,
    role: returnedRole,
    iceServersCount: iceCount,
    detail: "Local preview mode — live video calling is not configured for this workspace.",
  };
}

export interface MeetingTokenFetchGuard {
  isStale: () => boolean;
}

export type GuardedMeetingTokenOutcome =
  | { status: "applied"; tokenState: MeetingTokenState }
  | { status: "stale" };

/**
 * Runs a `/api/v1/meetings/:id/token` fetch behind a monotonic stale guard
 * checked both BEFORE and AFTER `res.json()` (and on network error). If
 * `leave()` or teardown invalidates the session while `res.json()` is already
 * in flight, the departed token is discarded instead of resurrecting admission.
 */
export async function fetchGuardedMeetingToken(
  fetchToken: () => Promise<Response>,
  guard: MeetingTokenFetchGuard,
): Promise<GuardedMeetingTokenOutcome> {
  try {
    const res = await fetchToken();
    if (guard.isStale()) return { status: "stale" };
    const data = (await res.json().catch(() => null)) as MeetingTokenResponse | null;
    if (guard.isStale()) return { status: "stale" };
    return { status: "applied", tokenState: resolveMeetingTokenState(data, res.status) };
  } catch {
    if (guard.isStale()) return { status: "stale" };
    return {
      status: "applied",
      tokenState: {
        status: "error",
        configured: false,
        authToken: null,
        participantId: null,
        userId: null,
        displayName: null,
        role: null,
        iceServersCount: 0,
        detail: "Network error while connecting to the video call.",
      },
    };
  }
}

/**
 * The one hook that owns everything a joined theater room needs: host token
 * minting, the RealtimeKit client, the server roster + waiting room, the meeting
 * WebSocket, chat, recordings, consent/recording flags and toast feedback.
 *
 * It is designed to be called from a component that never unmounts (the workspace
 * shell), so docking a call only hides the theater — the session (and therefore
 * the WebRTC connection) stays alive.
 */
export function useMeetingRoomSession({
  roomId,
  enabled,
  isGuest,
  guestMediaToken = null,
  guestToken = null,
  guestConfigured,
  participantId = null,
  displayName = null,
  initialAudio = true,
  initialVideo = true,
  initialCameraDeviceId = null,
  initialMicrophoneDeviceId = null,
  initialSpeakerDeviceId = null,
  initialRoomFlags,
  currentUserId = null,
  tokenPasscode = null,
  tokenRequestNonce = 0,
  connectRealtime = true,
  onKickedOrLeft,
}: UseMeetingRoomSessionOptions): MeetingRoomSession {
  const [tokenState, setTokenState] = useState<MeetingTokenState>(IDLE_TOKEN_STATE);
  // A `tokenRequestNonce` bump re-probes `/token` for the SAME room (the
  // signed-in waiting-room lobby poll). Re-probing must not blank the room:
  // resetting to `loading` every few seconds made the waiting card flash to
  // "Connecting to the meeting room…" and back. Only a first probe for a room
  // shows the loading state.
  const lastTokenProbeRef = useRef<{ roomId: string | null; nonce: number }>({
    roomId: null,
    nonce: tokenRequestNonce,
  });
  // Monotonic generation invalidated on every new /token fetch, on disable /
  // cleanup, and inside `leave()` so an in-flight `res.json()` can never write
  // a departed participant's token back into `tokenState`.
  const tokenRequestGenRef = useRef(0);
  const [liveParticipants, setLiveParticipants] = useState<LiveMeetingParticipant[]>([]);
  const [participantsLoaded, setParticipantsLoaded] = useState(false);
  const [participantsError, setParticipantsError] = useState<string | null>(null);

  const [chatMessages, setChatMessages] = useState<ChatMessageView[]>([]);
  const [chatChannel, setChatChannel] = useState<MeetingChatChannelSummary | null>(null);
  const [chatLoading, setChatLoading] = useState(false);
  const [chatError, setChatError] = useState<string | null>(null);
  const [chatSending, setChatSending] = useState(false);
  const [unreadChatCount, setUnreadChatCount] = useState(0);
  const chatViewOpenRef = useRef(false);
  const seenChatMessageIdsRef = useRef<Set<string>>(new Set());

  const [roomLockedOverride, setRoomLockedOverride] = useState<boolean | null>(null);
  const [roomRecordingOverride, setRoomRecordingOverride] = useState<boolean | null>(null);
  const [roomTranscriptionOverride, setRoomTranscriptionOverride] = useState<boolean | null>(null);

  const [recordings, setRecordings] = useState<MeetingRecordingItem[]>([]);
  const [recordingsLoading, setRecordingsLoading] = useState(false);
  const [recordingsError, setRecordingsError] = useState<string | null>(null);
  const [recordingsExpanded, setRecordingsExpanded] = useState(false);
  const [transcribingRecordingId, setTranscribingRecordingId] = useState<string | null>(null);

  const [toasts, setToasts] = useState<MeetingToast[]>([]);
  const [moderatingKey, setModeratingKey] = useState<string | null>(null);
  // Pre-connect mic/camera intent lives in the persistent session (never in
  // the theater overlay) so docking mid-connect preserves it AND `useRealtimeMeeting`
  // receives the user's latest desired state before `init()` / `join()`.
  const [pendingMedia, setPendingMedia] = useState<PendingMediaIntent>(NO_PENDING_MEDIA_INTENT);

  const toastTimersRef = useRef<Map<string, number>>(new Map());
  const toastSeqRef = useRef(0);

  const desiredMedia = resolveEffectiveInitialMedia({
    initialAudio,
    initialVideo,
    pending: pendingMedia,
  });

  // Live audio/video intent at connect time; read through refs so re-renders
  // never re-mint a token or reconnect the room.
  const initialAudioRef = useRef(desiredMedia.audio);
  const initialVideoRef = useRef(desiredMedia.video);
  initialAudioRef.current = desiredMedia.audio;
  initialVideoRef.current = desiredMedia.video;

  const onKickedOrLeftRef = useRef(onKickedOrLeft);
  onKickedOrLeftRef.current = onKickedOrLeft;

  // The theater owns the exit signal: "ended" / "kicked" must reach the caller
  // at most once even when both the SDK and the meeting WebSocket report it.
  // Only terminal states count: the RealtimeKit SDK also emits `roomLeft` for
  // transient `disconnected` / `failed` blips and then reconnects, so acting on
  // those would burn the one-shot guard and drop a live call.
  const exitNotifiedRef = useRef(false);
  const notifyKickedOrLeft = useCallback((reason: string) => {
    if (!isTerminalRoomLeftState(reason)) return;
    if (exitNotifiedRef.current) return;
    exitNotifiedRef.current = true;
    onKickedOrLeftRef.current?.(reason);
  }, []);

  // A new room is a new session: drop every per-room override so a stale lock /
  // recording flag from the previous call can never leak into the next one.
  const previousRoomIdRef = useRef<string | null>(null);

  const dismissToast = useCallback((toastId: string) => {
    const timer = toastTimersRef.current.get(toastId);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      toastTimersRef.current.delete(toastId);
    }
    setToasts((prev) => prev.filter((toast) => toast.id !== toastId));
  }, []);

  const pushToast = useCallback((message: string, tone: MeetingToast["tone"] = "info") => {
    toastSeqRef.current += 1;
    const id = `meeting-toast-${toastSeqRef.current}`;
    setToasts((prev) => [...prev, { id, message, tone }]);
    if (typeof window === "undefined") return;
    const timer = window.setTimeout(() => {
      toastTimersRef.current.delete(id);
      setToasts((prev) => prev.filter((toast) => toast.id !== id));
    }, TOAST_DURATION_MS);
    toastTimersRef.current.set(id, timer);
  }, []);

  useEffect(() => {
    const timers = toastTimersRef.current;
    return () => {
      for (const timer of timers.values()) window.clearTimeout(timer);
      timers.clear();
    };
  }, []);

  // ---- Token: host mints via /token, guests use the media token they already have ----
  useEffect(() => {
    if (previousRoomIdRef.current !== roomId) {
      previousRoomIdRef.current = roomId;
      exitNotifiedRef.current = false;
      setRoomLockedOverride(null);
      setRoomRecordingOverride(null);
      setRoomTranscriptionOverride(null);
      setRecordings([]);
      setRecordingsError(null);
      setRecordingsLoading(false);
      setRecordingsExpanded(false);
      setTranscribingRecordingId(null);
      setLiveParticipants([]);
      setParticipantsLoaded(false);
      setParticipantsError(null);
      setModeratingKey(null);
      setPendingMedia(NO_PENDING_MEDIA_INTENT);
    }
  }, [roomId]);

  useEffect(() => {
    if (!enabled || !roomId) {
      tokenRequestGenRef.current += 1;
      lastTokenProbeRef.current = { roomId: null, nonce: -1 };
      setTokenState(IDLE_TOKEN_STATE);
      setPendingMedia(NO_PENDING_MEDIA_INTENT);
      return;
    }

    if (isGuest) {
      tokenRequestGenRef.current += 1;
      const liveGuestMedia =
        typeof guestMediaToken === "string" &&
        isRealtimeKitAuthToken(guestMediaToken, guestConfigured ?? undefined)
          ? guestMediaToken
          : null;
      setTokenState({
        status: liveGuestMedia ? "live" : "preview",
        configured: Boolean(liveGuestMedia),
        authToken: liveGuestMedia,
        participantId,
        userId: null,
        displayName,
        role: "guest",
        iceServersCount: 0,
        detail: liveGuestMedia
          ? "Connected to live video call."
          : "Local preview mode — live video calling is not configured for this workspace.",
      });
      return;
    }

    let cancelled = false;
    const requestGen = ++tokenRequestGenRef.current;
    const isStale = () => cancelled || tokenRequestGenRef.current !== requestGen;
    const isReprobe =
      lastTokenProbeRef.current.roomId === roomId &&
      lastTokenProbeRef.current.nonce !== tokenRequestNonce;
    lastTokenProbeRef.current = { roomId, nonce: tokenRequestNonce };
    if (!isReprobe) {
      setTokenState({
        status: "loading",
        configured: false,
        authToken: null,
        participantId: null,
        userId: null,
        displayName: null,
        role: null,
        iceServersCount: 0,
        detail: "Connecting to video call…",
      });
    }

    void fetchGuardedMeetingToken(
      () =>
        fetch(`/api/v1/meetings/${encodeURIComponent(roomId)}/token`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            audioMuted: !initialAudioRef.current,
            videoMuted: !initialVideoRef.current,
            ...(displayName?.trim() ? { displayName: displayName.trim() } : {}),
            ...(tokenPasscode?.trim() ? { passcode: tokenPasscode.trim() } : {}),
          }),
        }),
      { isStale },
    ).then((outcome) => {
      if (outcome.status === "applied" && !isStale()) {
        setTokenState(outcome.tokenState);
      }
    });

    return () => {
      cancelled = true;
      tokenRequestGenRef.current += 1;
    };
  }, [
    enabled,
    roomId,
    isGuest,
    guestMediaToken,
    guestConfigured,
    participantId,
    displayName,
    tokenPasscode,
    tokenRequestNonce,
  ]);

  const liveAuthToken =
    tokenState.status === "live" && isRealtimeKitAuthToken(tokenState.authToken, true)
      ? (tokenState.authToken as string)
      : null;

  // The single RealtimeKit client for the room. Never forked, never duplicated.
  const rtk = useRealtimeMeeting({
    authToken: liveAuthToken,
    enabled: Boolean(enabled && roomId && liveAuthToken && connectRealtime),
    initialAudio: desiredMedia.audio,
    initialVideo: desiredMedia.video,
    initialCameraDeviceId,
    initialMicrophoneDeviceId,
    initialSpeakerDeviceId,
    onKickedOrLeft: (reason) => notifyKickedOrLeft(reason),
  });

  const rtkConnected = rtk.connectionState === "connected";

  // Settle (and if the SDK diverged during join, replay) any pre-connect
  // mic/camera intent directly inside the persistent session so docking never
  // discards it.
  const setRtkAudioEnabled = rtk.setAudioEnabled;
  const setRtkVideoEnabled = rtk.setVideoEnabled;
  useEffect(() => {
    const replay = resolvePendingMediaReplay({
      connected: rtkConnected,
      pending: pendingMedia,
      sdkAudioEnabled: rtk.self.audioEnabled,
      sdkVideoEnabled: rtk.self.videoEnabled,
    });
    if (replay.applyMic !== null) {
      void setRtkAudioEnabled(replay.applyMic);
    }
    if (replay.applyCam !== null) {
      void setRtkVideoEnabled(replay.applyCam);
    }
    setPendingMedia((prev) =>
      settlePendingMediaIntent(prev, {
        micSettled: replay.micSettled,
        camSettled: replay.camSettled,
      }),
    );
  }, [
    rtkConnected,
    pendingMedia,
    rtk.self.audioEnabled,
    rtk.self.videoEnabled,
    setRtkAudioEnabled,
    setRtkVideoEnabled,
  ]);

  const micMuted = resolveDisplayedMuted({
    connected: rtkConnected,
    sdkEnabled: rtk.self.audioEnabled,
    pendingDesiredEnabled: pendingMedia.mic,
    localMuted: !desiredMedia.audio,
  });
  const camMuted = resolveDisplayedMuted({
    connected: rtkConnected,
    sdkEnabled: rtk.self.videoEnabled,
    pendingDesiredEnabled: pendingMedia.cam,
    localMuted: !desiredMedia.video,
  });

  // `rtk` is a fresh object on every render (it returns a new literal), so
  // long-lived callbacks reach the live methods through refs instead of
  // re-creating themselves on every pass.
  const leaveMeetingRef = useRef(rtk.leaveMeeting);
  leaveMeetingRef.current = rtk.leaveMeeting;
  const rtkConnectedRef = useRef(rtkConnected);
  rtkConnectedRef.current = rtkConnected;
  const setRtkAudioEnabledRef = useRef(rtk.setAudioEnabled);
  setRtkAudioEnabledRef.current = rtk.setAudioEnabled;
  const setRtkVideoEnabledRef = useRef(rtk.setVideoEnabled);
  setRtkVideoEnabledRef.current = rtk.setVideoEnabled;

  const setAudioEnabled = useCallback(async (nextEnabled: boolean) => {
    if (rtkConnectedRef.current) {
      setPendingMedia((prev) => (prev.mic === null ? prev : { ...prev, mic: null }));
      await setRtkAudioEnabledRef.current(nextEnabled);
      return;
    }
    setPendingMedia((prev) => recordPendingMediaIntent(prev, { mic: nextEnabled }));
  }, []);

  const setVideoEnabled = useCallback(async (nextEnabled: boolean) => {
    if (rtkConnectedRef.current) {
      setPendingMedia((prev) => (prev.cam === null ? prev : { ...prev, cam: null }));
      await setRtkVideoEnabledRef.current(nextEnabled);
      return;
    }
    setPendingMedia((prev) => recordPendingMediaIntent(prev, { cam: nextEnabled }));
  }, []);

  // ---- Server roster (host/cohost only; guests get the SDK roster instead) ----
  // A signed-in direct-link joiner can also be an ordinary participant: only
  // host/cohost tokens may read the host-only roster + waiting room, so the
  // pollers stay idle for everyone else instead of collecting 403s.
  const canManageRoom = tokenState.role === "host" || tokenState.role === "cohost";

  const fetchMeetingParticipants = useCallback(
    async (targetRoomId: string): Promise<"ok" | "terminal" | "retry"> => {
      try {
        const data = await towerRpc.meetings.rooms.participants({ id: targetRoomId });
        if (Array.isArray(data.participants)) {
          setLiveParticipants(data.participants as unknown as LiveMeetingParticipant[]);
          setParticipantsLoaded(true);
          setParticipantsError(null);
        }
        return "ok";
      } catch (err) {
        const status = getOrpcStatusCode(err);
        if (status === 403) {
          setParticipantsError(
            getOrpcErrorMessage(err, "Host or admin role required to manage waiting room."),
          );
          return "terminal";
        }
        if (status === 404) {
          setParticipantsError(getOrpcErrorMessage(err, "Meeting room not found or has ended."));
          return "terminal";
        }
        return "retry";
      }
    },
    [],
  );

  const refreshRoster = useCallback(async () => {
    if (!roomId || isGuest || !canManageRoom) return;
    await fetchMeetingParticipants(roomId);
  }, [roomId, isGuest, canManageRoom, fetchMeetingParticipants]);

  // ---- Meeting WebSocket (/ws/meetings/:id) + 5s fallback + 8s reconcile ----
  // The WS itself authorizes any admitted/waiting participant (it powers chat
  // and `meeting.*` events), while `/participants` is host/cohost only — so the
  // roster polls stay off for ordinary signed-in joiners instead of 403-ing.
  //
  // Gated on admission as well: a signed-in visitor at `/meet/<id>` is NOT a
  // participant until the pre-join is accepted. The hub admits `waiting` sockets
  // and fans live chat out to every socket in the room, so connecting from the
  // lobby would deliver the live conversation to someone the host has not let
  // in yet.
  const liveChannelsAllowed = meetingLiveChannelsAllowed({
    tokenStatus: tokenState.status,
    admitted: connectRealtime,
  });
  useEffect(() => {
    if (!enabled || !roomId || isGuest || !liveChannelsAllowed) {
      setParticipantsLoaded(false);
      setParticipantsError(null);
      return;
    }

    let cancelled = false;
    let rosterPollingDisabled = false;
    const targetRoomId = roomId;

    let ws: WebSocket | null = null;
    let heartbeatTimer: number | null = null;
    let reconnectTimer: number | null = null;
    let pollTimer: number | null = null;
    let reconcileTimer: number | null = null;
    let reconnectAttempts = 0;

    const stopPollingFallback = () => {
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
    };

    const stopReconcileTimer = () => {
      if (reconcileTimer !== null) {
        window.clearInterval(reconcileTimer);
        reconcileTimer = null;
      }
    };

    const pollParticipantsOnce = async () => {
      if (cancelled || rosterPollingDisabled || !canManageRoom) return;
      const outcome = await fetchMeetingParticipants(targetRoomId);
      if (outcome === "terminal") {
        rosterPollingDisabled = true;
        stopPollingFallback();
        stopReconcileTimer();
      }
    };

    const startPollingFallback = () => {
      if (cancelled || rosterPollingDisabled || pollTimer !== null) return;
      pollTimer = window.setInterval(() => {
        if (cancelled || rosterPollingDisabled) {
          stopPollingFallback();
          return;
        }
        void pollParticipantsOnce();
      }, ROSTER_POLL_INTERVAL_MS);
    };

    // Gentle 8s reconcile stays active even while the WS is connected so the
    // roster and waiting room never drift stale.
    reconcileTimer = window.setInterval(() => {
      if (cancelled || rosterPollingDisabled) {
        stopReconcileTimer();
        return;
      }
      void pollParticipantsOnce();
    }, ROSTER_RECONCILE_INTERVAL_MS);

    const connectMeetingWs = () => {
      if (cancelled || typeof WebSocket === "undefined") return;
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = `${proto}//${window.location.host}/ws/meetings/${encodeURIComponent(targetRoomId)}`;
      try {
        ws = new WebSocket(wsUrl);
      } catch {
        startPollingFallback();
        return;
      }

      ws.onopen = () => {
        if (cancelled) {
          ws?.close(1000, "Unmounted");
          return;
        }
        reconnectAttempts = 0;
        stopPollingFallback();
        void pollParticipantsOnce();
        if (heartbeatTimer !== null) window.clearInterval(heartbeatTimer);
        heartbeatTimer = window.setInterval(() => {
          if (ws?.readyState === WebSocket.OPEN) {
            try {
              ws.send("ping");
            } catch {
              // Ignore
            }
          }
        }, 30_000);
      };

      ws.onmessage = (evt) => {
        if (cancelled || typeof evt.data !== "string" || evt.data === "pong") return;
        try {
          const parsed = JSON.parse(evt.data) as {
            type?: string;
            channel?: MeetingChatChannelSummary | null;
            message?: ChatMessageView;
            event?: {
              type?: string;
              action?: string;
              locked?: boolean;
              recordingEnabled?: boolean;
              transcriptionEnabled?: boolean;
              channel?: MeetingChatChannelSummary | null;
              message?: ChatMessageView;
            };
          };
          const eventType = parsed.event?.type ?? parsed.type ?? "";
          if (eventType === "meeting.chat.message") {
            const incomingChannel = parsed.event?.channel ?? parsed.channel ?? null;
            const incomingMsg = parsed.event?.message ?? parsed.message;
            if (incomingChannel) setChatChannel(incomingChannel);
            if (incomingMsg && typeof incomingMsg.id === "string") {
              setChatMessages((prev) => {
                if (prev.some((m) => m.id === incomingMsg.id)) return prev;
                if (!chatViewOpenRef.current && incomingMsg.authorId !== currentUserId) {
                  setUnreadChatCount((n) => n + 1);
                }
                return [...prev, incomingMsg];
              });
            }
            return;
          }
          if (eventType.startsWith("meeting.")) {
            void pollParticipantsOnce();
            if (typeof parsed.event?.locked === "boolean") {
              setRoomLockedOverride(parsed.event.locked);
            } else if (parsed.event?.action === "lock_room") {
              setRoomLockedOverride(true);
            } else if (parsed.event?.action === "unlock_room") {
              setRoomLockedOverride(false);
            }
            if (typeof parsed.event?.recordingEnabled === "boolean") {
              setRoomRecordingOverride(parsed.event.recordingEnabled);
            } else if (parsed.event?.action === "start_recording") {
              setRoomRecordingOverride(true);
            } else if (parsed.event?.action === "stop_recording") {
              setRoomRecordingOverride(false);
            }
            if (typeof parsed.event?.transcriptionEnabled === "boolean") {
              setRoomTranscriptionOverride(parsed.event.transcriptionEnabled);
            } else if (parsed.event?.action === "enable_transcription") {
              setRoomTranscriptionOverride(true);
            } else if (parsed.event?.action === "disable_transcription") {
              setRoomTranscriptionOverride(false);
            }
            if (parsed.event?.action === "end_meeting") {
              setRoomRecordingOverride(false);
              notifyKickedOrLeft("ended");
            }
          }
        } catch {
          // Ignore malformed WS payloads
        }
      };

      ws.onerror = () => {
        // Silent fallback
      };

      ws.onclose = (ev) => {
        if (heartbeatTimer !== null) {
          window.clearInterval(heartbeatTimer);
          heartbeatTimer = null;
        }
        if (cancelled || ev.code === 4001) return;
        startPollingFallback();
        if (reconnectAttempts < 4) {
          reconnectAttempts += 1;
          const delay = Math.min(1000 * 2 ** reconnectAttempts, 15_000);
          reconnectTimer = window.setTimeout(connectMeetingWs, delay);
        }
      };
    };

    void pollParticipantsOnce();

    void fetch("/api/health", { credentials: "same-origin" })
      .then((res) => (res.ok ? (res.json() as Promise<{ realtimeWs?: boolean }>) : null))
      .then((health) => {
        if (cancelled) return;
        if (health?.realtimeWs === true) {
          connectMeetingWs();
        } else {
          startPollingFallback();
        }
      })
      .catch(() => {
        if (!cancelled) startPollingFallback();
      });

    const handleBeforeUnload = () => {
      try {
        void fetch(`/api/v1/meetings/${encodeURIComponent(targetRoomId)}/leave`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({}),
          keepalive: true,
        });
      } catch {
        // Best-effort unload leave
      }
    };
    window.addEventListener("beforeunload", handleBeforeUnload);

    return () => {
      cancelled = true;
      window.removeEventListener("beforeunload", handleBeforeUnload);
      if (heartbeatTimer !== null) window.clearInterval(heartbeatTimer);
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      stopPollingFallback();
      stopReconcileTimer();
      if (ws) {
        ws.onopen = null;
        ws.onmessage = null;
        ws.onerror = null;
        ws.onclose = null;
        try {
          ws.close(1000, "Left room");
        } catch {
          // Ignore
        }
      }
    };
  }, [
    enabled,
    roomId,
    isGuest,
    canManageRoom,
    currentUserId,
    fetchMeetingParticipants,
    liveChannelsAllowed,
  ]);

  // Reconcile the server roster whenever the SDK participant count changes.
  const rtkRemoteCount = rtk.remoteParticipants.length;
  useEffect(() => {
    if (!enabled || !roomId || isGuest || !canManageRoom || !rtkConnected) return;
    void fetchMeetingParticipants(roomId);
  }, [
    enabled,
    roomId,
    isGuest,
    canManageRoom,
    rtkConnected,
    rtkRemoteCount,
    fetchMeetingParticipants,
  ]);

  // ---- Meeting chat ----
  const loadChat = useCallback(
    async (options?: { silent?: boolean }) => {
      if (!roomId) return;
      const silent = Boolean(options?.silent);
      if (isGuest && !guestToken) return;
      if (!silent) {
        setChatLoading(true);
        setChatError(null);
      }
      try {
        const res = await fetch(`/api/v1/meetings/${encodeURIComponent(roomId)}/messages`, {
          headers: {
            Accept: "application/json",
            ...(isGuest && guestToken ? { "X-Tower-Guest-Token": guestToken } : {}),
          },
          cache: "no-store",
        });
        if (res.status === 409) {
          if (isGuest) notifyKickedOrLeft("ended");
          setChatError("This meeting has ended.");
          return;
        }
        const data = (await res.json().catch(() => null)) as {
          channel?: MeetingChatChannelSummary | null;
          messages?: ChatMessageView[];
          error?: string;
        } | null;
        if (!res.ok) {
          if (!silent) setChatError(data?.error ?? "Unable to load meeting chat.");
          return;
        }
        const incoming = Array.isArray(data?.messages) ? data.messages : [];
        const selfAuthorId = isGuest && participantId ? `guest:${participantId}` : currentUserId;
        let newUnread = 0;
        for (const msg of incoming) {
          if (!seenChatMessageIdsRef.current.has(msg.id)) {
            seenChatMessageIdsRef.current.add(msg.id);
            if (!chatViewOpenRef.current && msg.authorId !== selfAuthorId) {
              newUnread += 1;
            }
          }
        }
        if (newUnread > 0) setUnreadChatCount((n) => n + newUnread);
        setChatChannel(data?.channel ?? null);
        setChatMessages(incoming);
        setChatError(null);
      } catch {
        if (!silent) setChatError("Unable to load meeting chat.");
      } finally {
        if (!silent) setChatLoading(false);
      }
    },
    [roomId, isGuest, guestToken, participantId, currentUserId],
  );

  const sendChatMessage = useCallback(
    async (body: string): Promise<boolean> => {
      if (!roomId) return false;
      setChatSending(true);
      setChatError(null);
      try {
        const res = await fetch(`/api/v1/meetings/${encodeURIComponent(roomId)}/messages`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
            ...(isGuest && guestToken ? { "X-Tower-Guest-Token": guestToken } : {}),
          },
          body: JSON.stringify({ body }),
        });
        if (res.status === 409) {
          if (isGuest) notifyKickedOrLeft("ended");
          setChatError("This meeting has ended.");
          return false;
        }
        const data = (await res.json().catch(() => null)) as {
          channel?: MeetingChatChannelSummary | null;
          message?: ChatMessageView;
          error?: string;
        } | null;
        if (!res.ok) {
          setChatError(data?.error ?? "Unable to send message.");
          return false;
        }
        if (data?.channel) setChatChannel(data.channel);
        const sent = data?.message;
        if (sent) {
          seenChatMessageIdsRef.current.add(sent.id);
          setChatMessages((prev) => (prev.some((m) => m.id === sent.id) ? prev : [...prev, sent]));
        }
        return true;
      } catch {
        setChatError("Unable to send message.");
        return false;
      } finally {
        setChatSending(false);
      }
    },
    [roomId, isGuest, guestToken],
  );

  useEffect(() => {
    if (!enabled || !roomId) {
      setChatMessages([]);
      setChatChannel(null);
      setChatError(null);
      setUnreadChatCount(0);
      seenChatMessageIdsRef.current.clear();
      return;
    }
    setChatMessages([]);
    setChatChannel(null);
    setChatError(null);
    setUnreadChatCount(0);
    seenChatMessageIdsRef.current.clear();
    // `connectRealtime` false means the viewer has not been let into the room
    // yet (signed-in lobby / pre-join): the shared chat history must not load.
    if (connectRealtime) void loadChat();
  }, [enabled, roomId, loadChat, connectRealtime]);

  // Guests have no meeting WebSocket session, so poll the chat channel gently.
  useEffect(() => {
    if (!enabled || !roomId || !isGuest || !guestToken) return;
    if (typeof window === "undefined") return;
    const intervalId = window.setInterval(() => {
      void loadChat({ silent: true });
    }, GUEST_CHAT_POLL_INTERVAL_MS);
    return () => window.clearInterval(intervalId);
  }, [enabled, roomId, isGuest, guestToken, loadChat]);

  const setChatViewOpen = useCallback((open: boolean) => {
    chatViewOpenRef.current = open;
    if (open) setUnreadChatCount(0);
  }, []);

  // ---- Room flags with the same precedence the workspace used ----
  const roomLocked = roomLockedOverride ?? Boolean(initialRoomFlags?.locked);
  const roomRecording = roomRecordingOverride ?? Boolean(initialRoomFlags?.recordingEnabled);
  const roomTranscription =
    roomTranscriptionOverride ?? Boolean(initialRoomFlags?.transcriptionEnabled);

  const consent = useMemo(
    () => ({ recording: roomRecording, transcription: roomTranscription }),
    [roomRecording, roomTranscription],
  );

  // ---- Moderation + admissions ----
  const handleAdmissionDecision = useCallback(
    async (targetRoomId: string, targetParticipantId: string, decision: "admit" | "deny") => {
      const key = `${decision}:${targetParticipantId}`;
      setModeratingKey(key);
      try {
        const res = await fetch(
          `/api/v1/meetings/${encodeURIComponent(targetRoomId)}/participants/${encodeURIComponent(targetParticipantId)}/${decision}`,
          { method: "POST" },
        );
        if (res.ok) {
          await fetchMeetingParticipants(targetRoomId);
          pushToast(
            decision === "admit" ? "Admitted guest into the meeting." : "Denied guest entry.",
          );
        } else {
          const err = (await res.json().catch(() => null)) as { error?: string } | null;
          setParticipantsError(err?.error ?? `Failed to ${decision} participant.`);
        }
      } catch {
        setParticipantsError(`Network error while attempting to ${decision} participant.`);
      } finally {
        setModeratingKey(null);
      }
    },
    [fetchMeetingParticipants, pushToast],
  );

  const loadRecordingsForRoom = useCallback(async (targetRoomId: string) => {
    setRecordingsLoading(true);
    setRecordingsError(null);
    try {
      const data = await towerRpc.meetings.rooms.recordings.list({ id: targetRoomId });
      setRecordings(
        Array.isArray(data.recordings)
          ? (data.recordings as unknown as MeetingRecordingItem[])
          : [],
      );
    } catch (err) {
      setRecordingsError(getOrpcErrorMessage(err, "Unable to load recordings for this room."));
    } finally {
      setRecordingsLoading(false);
    }
  }, []);

  const handleModerateRoom = useCallback(
    async (targetRoomId: string, action: MeetingModerationAction, targetParticipantId?: string) => {
      const key = `${action}:${targetParticipantId ?? "room"}`;
      setModeratingKey(key);
      setParticipantsError(null);
      try {
        const result = await towerRpc.meetings.rooms.moderate({
          id: targetRoomId,
          action,
          ...(targetParticipantId ? { targetParticipantId } : {}),
        });

        setRoomLockedOverride(result.locked);
        setRoomRecordingOverride(result.recordingEnabled);
        setRoomTranscriptionOverride(result.transcriptionEnabled);

        if (action === "lock_room") {
          pushToast("Meeting room locked — new guests cannot enter.");
        } else if (action === "unlock_room") {
          pushToast("Meeting room unlocked.");
        } else if (action === "start_recording") {
          pushToast("Recording started — all participants are notified.");
          if (recordingsExpanded) void loadRecordingsForRoom(targetRoomId);
        } else if (action === "stop_recording") {
          pushToast("Recording stopped — archive is processing.");
          if (recordingsExpanded) void loadRecordingsForRoom(targetRoomId);
        } else if (action === "enable_transcription") {
          pushToast("AI transcription enabled — all participants are notified.");
        } else if (action === "disable_transcription") {
          pushToast("AI transcription disabled for this meeting.");
        } else if (action === "end_meeting") {
          pushToast("Meeting ended for all participants.");
          await leaveMeetingRef.current();
          notifyKickedOrLeft("ended");
        } else {
          await fetchMeetingParticipants(targetRoomId);
        }
      } catch (err) {
        setParticipantsError(getOrpcErrorMessage(err, `Moderation action "${action}" failed.`));
      } finally {
        setModeratingKey(null);
      }
    },
    [recordingsExpanded, loadRecordingsForRoom, fetchMeetingParticipants, pushToast],
  );

  const transcribeRecording = useCallback(
    async (recordingId: string) => {
      if (!roomId || transcribingRecordingId) return;
      setTranscribingRecordingId(recordingId);
      setRecordingsError(null);
      try {
        const result = await towerRpc.meetings.rooms.recordings.transcribe({
          id: roomId,
          recordingId,
        });
        pushToast(
          `Transcribed recording (${result.wordCount} word${result.wordCount === 1 ? "" : "s"}).`,
        );
        await loadRecordingsForRoom(roomId);
      } catch (err) {
        setRecordingsError(getOrpcErrorMessage(err, "Unable to transcribe recording."));
      } finally {
        setTranscribingRecordingId(null);
      }
    },
    [roomId, transcribingRecordingId, loadRecordingsForRoom, pushToast],
  );

  // ---- Leave / end ----
  const leave = useCallback(async () => {
    // Leaving marks the server participant row as departed (`left_at IS NOT NULL`),
    // so invalidate any in-flight `/token` fetch, the cached token, and the probe
    // marker immediately; rejoining must always mint a fresh server admission.
    tokenRequestGenRef.current += 1;
    lastTokenProbeRef.current = { roomId: null, nonce: -1 };
    setTokenState(IDLE_TOKEN_STATE);
    setPendingMedia(NO_PENDING_MEDIA_INTENT);
    if (!roomId) {
      await leaveMeetingRef.current();
      return;
    }
    if (isGuest && guestToken) {
      await Promise.allSettled([
        leaveMeetingRef.current(),
        fetch(`/api/v1/meetings/${encodeURIComponent(roomId)}/leave`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestToken }),
        }),
      ]);
      return;
    }
    await Promise.allSettled([
      leaveMeetingRef.current(),
      towerRpc.meetings.rooms.leave({ id: roomId }),
    ]);
  }, [roomId, isGuest, guestToken]);

  // ---- Derived roster / waiting room ----
  const selfParticipantId = tokenState.participantId ?? participantId ?? null;
  const selfUserId = currentUserId || tokenState.userId || null;

  const waitingParticipants = useMemo(
    () => liveParticipants.filter((p) => p.admissionState === "waiting"),
    [liveParticipants],
  );
  const admittedParticipants = useMemo(
    () => liveParticipants.filter((p) => p.admissionState === "admitted"),
    [liveParticipants],
  );

  const isSelfRosterParticipant = useCallback(
    (p: { id: string; userId: string | null }): boolean => {
      if (selfParticipantId && p.id === selfParticipantId) return true;
      if (rtk.self.customParticipantId && p.id === rtk.self.customParticipantId) return true;
      if (rtk.self.id && p.id === rtk.self.id) return true;
      if (selfUserId && p.userId && p.userId === selfUserId) return true;
      return false;
    },
    [selfParticipantId, selfUserId, rtk.self.customParticipantId, rtk.self.id],
  );

  const selfRosterMatch = useMemo(
    () => admittedParticipants.find((p) => isSelfRosterParticipant(p)) ?? null,
    [admittedParticipants, isSelfRosterParticipant],
  );

  // Never assume "host": an authenticated direct-link joiner is an ordinary
  // participant until the server says otherwise (host/cohost come from /token
  // or the roster match). Guests are always guests.
  const selfRole: MeetingParticipantRole =
    tokenState.role ?? selfRosterMatch?.role ?? (isGuest ? "guest" : "participant");
  const selfDisplayName =
    displayName?.trim() ||
    tokenState.displayName?.trim() ||
    selfRosterMatch?.displayName?.trim() ||
    (rtkConnected && rtk.self.name && rtk.self.name !== "You" ? rtk.self.name : null) ||
    "You";
  const isModerator = selfRole === "host" || selfRole === "cohost";

  const roster = useMemo<MeetingDrawerParticipant[]>(() => {
    const rows: MeetingDrawerParticipant[] = [
      {
        id: selfParticipantId ?? rtk.self.id ?? "self",
        displayName: selfDisplayName,
        role: selfRole,
        isSelf: true,
        muted: micMuted,
      },
    ];

    const matchedRtkIds = new Set<string>();
    for (const participant of admittedParticipants) {
      if (isSelfRosterParticipant(participant)) continue;
      const rtkMatch = rtkConnected
        ? (rtk.remoteParticipants.find(
            (rp) => rp.customParticipantId === participant.id || rp.id === participant.id,
          ) ?? null)
        : null;
      if (rtkMatch) matchedRtkIds.add(rtkMatch.id);
      rows.push({
        id: participant.id,
        displayName: rtkMatch?.name || participant.displayName,
        role: participant.role,
        muted: rtkMatch ? !rtkMatch.audioEnabled : participant.audioMuted,
        canModerate: isModerator && participant.role !== "host",
        serverParticipantId: participant.id,
      });
    }

    if (rtkConnected) {
      for (const rp of rtk.remoteParticipants) {
        if (matchedRtkIds.has(rp.id)) continue;
        // Already represented by the server roster row when ids line up.
        if (rows.some((row) => row.id === rp.id || row.id === rp.customParticipantId)) continue;
        rows.push({
          id: rp.id,
          displayName: rp.name,
          role: rp.isHost ? "host" : "participant",
          muted: !rp.audioEnabled,
          canModerate: false,
        });
      }
    }

    return rows;
  }, [
    selfParticipantId,
    rtk.self.id,
    micMuted,
    selfDisplayName,
    selfRole,
    admittedParticipants,
    isSelfRosterParticipant,
    rtkConnected,
    isModerator,
    rtk.remoteParticipants,
  ]);

  const pendingAdmissions = useMemo<MeetingPendingAdmission[]>(
    () =>
      waitingParticipants.map((participant) => ({
        id: participant.id,
        displayName: participant.displayName,
        role: participant.role,
        joinedAt: participant.joinedAt,
      })),
    [waitingParticipants],
  );

  const toggleRecordings = useCallback(() => {
    setRecordingsExpanded((prev) => {
      const next = !prev;
      if (next && roomId) void loadRecordingsForRoom(roomId);
      return next;
    });
  }, [roomId, loadRecordingsForRoom]);

  const actions = useMemo<MeetingRoomSessionActions>(
    () => ({
      refreshRoster,
      admitGuest: async (targetParticipantId) => {
        if (!roomId) return;
        await handleAdmissionDecision(roomId, targetParticipantId, "admit");
      },
      denyGuest: async (targetParticipantId) => {
        if (!roomId) return;
        await handleAdmissionDecision(roomId, targetParticipantId, "deny");
      },
      moderate: async (action, targetParticipantId) => {
        if (!roomId) return;
        await handleModerateRoom(roomId, action, targetParticipantId);
      },
      muteParticipant: async (targetParticipantId) => {
        if (!roomId) return;
        await handleModerateRoom(roomId, "mute_participant", targetParticipantId);
      },
      removeParticipant: async (targetParticipantId) => {
        if (!roomId) return;
        await handleModerateRoom(roomId, "remove_participant", targetParticipantId);
      },
      toggleRecording: async () => {
        if (!roomId) return;
        await handleModerateRoom(roomId, roomRecording ? "stop_recording" : "start_recording");
      },
      toggleTranscription: async () => {
        if (!roomId) return;
        await handleModerateRoom(
          roomId,
          roomTranscription ? "disable_transcription" : "enable_transcription",
        );
      },
      toggleLock: async () => {
        if (!roomId) return;
        await handleModerateRoom(roomId, roomLocked ? "unlock_room" : "lock_room");
      },
      endMeetingForAll: async () => {
        if (!roomId) return;
        await handleModerateRoom(roomId, "end_meeting");
      },
      leave,
      setAudioEnabled,
      setVideoEnabled,
      loadChat,
      sendChatMessage,
      setChatViewOpen,
      toggleRecordings,
      loadRecordings: async () => {
        if (!roomId) return;
        await loadRecordingsForRoom(roomId);
      },
      transcribeRecording,
      pushToast,
      dismissToast,
    }),
    [
      refreshRoster,
      roomId,
      handleAdmissionDecision,
      handleModerateRoom,
      roomRecording,
      roomTranscription,
      roomLocked,
      leave,
      setAudioEnabled,
      setVideoEnabled,
      loadChat,
      sendChatMessage,
      setChatViewOpen,
      toggleRecordings,
      loadRecordingsForRoom,
      transcribeRecording,
      pushToast,
      dismissToast,
    ],
  );

  return {
    tokenState,
    rtk,
    roster,
    pendingAdmissions,
    participantsLoaded,
    chat: {
      messages: chatMessages,
      channel: chatChannel,
      loading: chatLoading,
      error: chatError,
      sending: chatSending,
      unreadCount: unreadChatCount,
    },
    unreadChatCount,
    roomLocked,
    roomRecording,
    roomTranscription,
    recordings: {
      items: recordings,
      loading: recordingsLoading,
      error: recordingsError,
      expanded: recordingsExpanded,
      transcribingId: transcribingRecordingId,
    },
    consent,
    toasts,
    moderatingKey,
    participantsError,
    connectionState: rtk.connectionState,
    self: rtk.self,
    remoteParticipants: rtk.remoteParticipants,
    pendingMedia,
    micMuted,
    camMuted,
    actions,
  };
}

/**
 * Adapts the session's chat slice into the props the theater's drawer expects.
 * Kept as a plain function so both callers (workspace host + guest page) build
 * identical chat panels and tests can assert the mapping without React.
 */
export function meetingRoomChatProps(
  session: Pick<MeetingRoomSession, "chat" | "actions">,
  options?: {
    currentAuthorId?: string | null;
    isGuest?: boolean;
    onOpenInMessages?: (slug: string) => void;
  },
): MeetingRoomChatProps {
  return {
    messages: session.chat.messages,
    channel: session.chat.channel,
    loading: session.chat.loading,
    error: session.chat.error,
    sending: session.chat.sending,
    currentAuthorId: options?.currentAuthorId ?? null,
    isGuest: options?.isGuest,
    onSendMessage: session.actions.sendChatMessage,
    onRefresh: () => {
      void session.actions.loadChat();
    },
    onOpenInMessages: options?.onOpenInMessages,
    unreadCount: session.chat.unreadCount,
  };
}

export interface MeetingRoomStageParticipants {
  self: MeetingStageParticipant | null;
  remotes: MeetingStageParticipant[];
}

/**
 * Maps the session (SDK self + remotes, enriched with the server roster for
 * role/moderation capability) onto the theater stage's participant props.
 *
 * Server roster rows win for identity/role/moderation so a participant who is
 * still connecting over WebRTC keeps their name and host controls, while the
 * SDK supplies every live media track.
 */
export function meetingRoomStageParticipants(
  session: Pick<MeetingRoomSession, "self" | "remoteParticipants" | "roster">,
): MeetingRoomStageParticipants {
  const rosterById = new Map(session.roster.map((row) => [row.id, row]));
  const findRosterRow = (participantId: string, customId?: string) =>
    rosterById.get(participantId) ?? (customId ? rosterById.get(customId) : undefined);

  const selfRow = findRosterRow(
    session.self.id ?? "",
    session.self.customParticipantId ?? undefined,
  );
  const self: MeetingStageParticipant = {
    id: session.self.customParticipantId ?? session.self.id ?? "self",
    displayName: selfRow?.displayName ?? session.self.name,
    isSelf: true,
    role: selfRow?.role,
    videoTrack: session.self.videoTrack,
    audioTrack: null,
    screenShareTrack: session.self.screenShareTrack,
    videoEnabled: session.self.videoEnabled,
    audioEnabled: session.self.audioEnabled,
    screenSharing: session.self.screenShareEnabled,
    canModerate: false,
  };

  const remotes: MeetingStageParticipant[] = session.remoteParticipants.map((remote) => {
    const row = findRosterRow(remote.id, remote.customParticipantId);
    return {
      id: row?.id ?? remote.id,
      displayName: remote.name || row?.displayName || "Participant",
      isSelf: false,
      role: row?.role ?? (remote.isHost ? "host" : "participant"),
      videoTrack: remote.videoTrack,
      audioTrack: remote.audioTrack,
      screenShareTrack: remote.screenShareVideoTrack,
      videoEnabled: remote.videoEnabled,
      audioEnabled: remote.audioEnabled,
      screenSharing: remote.screenShareEnabled,
      canModerate: Boolean(row?.canModerate),
    };
  });

  return { self, remotes };
}
