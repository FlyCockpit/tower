import type { MeetingRoomView } from "@tower/contracts";
import {
  GUEST_MEETING_MACHINE,
  type GuestMeetingEvent,
  type GuestMeetingState,
  transition,
} from "@tower/contracts";
import { Badge, Button, Card, cn, Disclosure, Input, Select } from "@tower/ui";
import {
  AlertCircle,
  Clock,
  FileText,
  Lock,
  Mic,
  MicOff,
  Moon,
  PhoneOff,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sun,
  UserCheck,
  Video,
  VideoOff,
} from "lucide-react";
import { type SyntheticEvent, useCallback, useEffect, useRef, useState } from "react";
import {
  type MeetingViewerKind,
  resolveMeetingViewerKind,
  resolveSignedInMeetingPhase,
  resolveSignedInSessionControl,
  shouldRemintSignedInToken,
  shouldRenderGuestTheater,
} from "../../lib/meeting-session-state.ts";
import { useMeetingRoomSession } from "../hooks/useMeetingRoomSession.ts";
import { useMeetingTheaterPreview } from "../hooks/useMeetingTheaterPreview.ts";
import { MeetingRoomTheaterSession } from "./MeetingRoomTheaterSession.tsx";

interface DeviceOption {
  deviceId: string;
  label: string;
}

type GuestMeetingRoomState = Pick<
  MeetingRoomView,
  "id" | "title" | "provider" | "waitingRoomEnabled" | "allowGuests" | "recordingEnabled"
> & {
  status?: "idle" | "live" | "ended";
  hostName?: string;
  locked?: boolean;
  passcodeRequired?: boolean;
  hasPasscode?: boolean;
  transcriptionEnabled?: boolean;
};

interface GuestJoinResponsePayload {
  status?: "admitted" | "waiting" | "denied";
  admissionState?: "admitted" | "waiting" | "denied";
  configured?: boolean;
  participantId?: string | null;
  guestToken?: string | null;
  token?: string | null;
  mediaToken?: string | null;
  realtimeToken?: string | null;
  joinToken?: string | null;
  authToken?: string | null;
}

function extractReturnedMediaToken(data: GuestJoinResponsePayload): string | null {
  const candidate =
    data.mediaToken ?? data.realtimeToken ?? data.token ?? data.joinToken ?? data.authToken ?? null;
  return typeof candidate === "string" && candidate.trim().length > 0 ? candidate.trim() : null;
}

export interface GuestMeetingViewProps {
  meetingId: string;
  appName?: string;
  initialRoom?: GuestMeetingRoomState;
  /**
   * SSR/test seam mirroring `initialRoom`: skips the `/api/v1/auth/me` probe so
   * a caller (or a static render) can pin the viewer kind. Production always
   * lets the probe decide.
   */
  initialViewerKind?: MeetingViewerKind;
  /** SSR/test seam: start on a specific guest screen. */
  initialMeetingState?: GuestMeetingState;
}

const DEFAULT_AUDIO_INPUTS: DeviceOption[] = [
  { deviceId: "default-mic", label: "System Default Microphone" },
];
const DEFAULT_VIDEO_INPUTS: DeviceOption[] = [
  { deviceId: "default-cam", label: "System Default Camera" },
];
const DEFAULT_AUDIO_OUTPUTS: DeviceOption[] = [
  { deviceId: "default-speaker", label: "System Default Speaker" },
];

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "G";
  return parts
    .map((part) => part[0] ?? "")
    .join("")
    .slice(0, 2)
    .toUpperCase();
}

const GUEST_TOKEN_STORAGE_PREFIX = "tower-guest-token:";
const LOBBY_POLL_INTERVAL_MS = 4_000;
const ROOM_METADATA_POLL_INTERVAL_MS = 10_000;
/** Re-probe `/token` while a signed-in joiner waits in the lobby. */
const SIGNED_IN_LOBBY_POLL_INTERVAL_MS = 4_000;

function readStoredGuestToken(roomId: string): string | null {
  if (typeof window === "undefined" || !roomId) return null;
  try {
    const raw = window.sessionStorage.getItem(`${GUEST_TOKEN_STORAGE_PREFIX}${roomId}`);
    return raw && raw.trim().length > 0 ? raw.trim() : null;
  } catch {
    return null;
  }
}

function writeStoredGuestToken(roomId: string, token: string): void {
  if (typeof window === "undefined" || !roomId || !token) return;
  try {
    window.sessionStorage.setItem(`${GUEST_TOKEN_STORAGE_PREFIX}${roomId}`, token);
  } catch {
    // Ignore storage quota or private-mode restrictions.
  }
}

function clearStoredGuestToken(roomId: string): void {
  if (typeof window === "undefined" || !roomId) return;
  try {
    window.sessionStorage.removeItem(`${GUEST_TOKEN_STORAGE_PREFIX}${roomId}`);
  } catch {
    // Ignore storage restrictions.
  }
}

function resolveInitialMachineState(
  meetingId: string,
  initialRoom?: GuestMeetingRoomState,
): GuestMeetingState {
  if (initialRoom) {
    return initialRoom.status === "ended" ? "ended" : "greenroom";
  }
  if (!meetingId.trim()) {
    return "greenroom";
  }
  return GUEST_MEETING_MACHINE.initial;
}

export function GuestMeetingView({
  meetingId,
  appName = "Cockpit Tower",
  initialRoom,
  initialViewerKind,
  initialMeetingState,
}: GuestMeetingViewProps) {
  const [dark, setDark] = useState(false);
  const [room, setRoom] = useState<GuestMeetingRoomState>(
    () =>
      initialRoom ?? {
        id: meetingId || "tower-room",
        title: "Cockpit Tower Video Meeting",
        provider: "cloudflare-realtimekit" as const,
        status: "idle",
        hostName: "Meeting Host",
        waitingRoomEnabled: true,
        allowGuests: true,
        recordingEnabled: false,
        transcriptionEnabled: false,
        passcodeRequired: false,
      },
  );

  const initialMachineState =
    initialMeetingState ?? resolveInitialMachineState(meetingId, initialRoom);
  const [meetingState, setMeetingState] = useState<GuestMeetingState>(initialMachineState);
  const meetingStateRef = useRef<GuestMeetingState>(initialMachineState);

  // Guest greenroom state
  const [displayName, setDisplayName] = useState("");
  const [passcode, setPasscode] = useState("");
  const [micMuted, setMicMuted] = useState(false);
  const [camMuted, setCamMuted] = useState(false);
  const [audioInputs, setAudioInputs] = useState<DeviceOption[]>(DEFAULT_AUDIO_INPUTS);
  const [videoInputs, setVideoInputs] = useState<DeviceOption[]>(DEFAULT_VIDEO_INPUTS);
  const [audioOutputs, setAudioOutputs] = useState<DeviceOption[]>(DEFAULT_AUDIO_OUTPUTS);
  const [selectedMic, setSelectedMic] = useState("default-mic");
  const [selectedCam, setSelectedCam] = useState("default-cam");
  const [selectedSpeaker, setSelectedSpeaker] = useState("default-speaker");
  const [nameError, setNameError] = useState<string | null>(null);
  const [passcodeError, setPasscodeError] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [guestToken, setGuestToken] = useState<string | null>(null);
  const [mediaToken, setMediaToken] = useState<string | null>(null);
  const [mediaConfigured, setMediaConfigured] = useState<boolean | undefined>(undefined);
  const [selfParticipantId, setSelfParticipantId] = useState<string | null>(null);

  // Honest local camera preview + preview screen share state for the preview
  // fallback (RealtimeKit not configured) — handed to the shared theater by
  // `useMeetingTheaterPreview`, the same hook the workspace host uses.
  const [reloadNonce, setReloadNonce] = useState(0);

  // ---- Signed-in detection (canonical `/meet/<id>` opened in a new tab) ----
  // `null` while the probe is in flight. A 200 from `GET /api/v1/auth/me`
  // switches the page to the signed-in room (the server enforces lock / passcode
  // / waiting room on `/token`); anything else keeps today's guest flow.
  const [viewerKind, setViewerKind] = useState<MeetingViewerKind | null>(initialViewerKind ?? null);
  const [signedInUser, setSignedInUser] = useState<{ id: string; displayName: string } | null>(
    null,
  );
  const [signedInName, setSignedInName] = useState("");
  const [signedInPasscode, setSignedInPasscode] = useState("");
  const [signedInNameCommitted, setSignedInNameCommitted] = useState<string | null>(null);
  const [signedInPasscodeCommitted, setSignedInPasscodeCommitted] = useState<string | null>(null);
  const [signedInConfirmed, setSignedInConfirmed] = useState(false);
  /** Latched after an explicit Leave so the room cannot re-open by itself. */
  const [signedInLeft, setSignedInLeft] = useState(false);
  const [signedInLeaving, setSignedInLeaving] = useState(false);
  const [signedInNotice, setSignedInNotice] = useState<string | null>(null);
  const [tokenRequestNonce, setTokenRequestNonce] = useState(0);

  const dispatchMeeting = useCallback((event: GuestMeetingEvent): GuestMeetingState | null => {
    const result = transition(GUEST_MEETING_MACHINE, meetingStateRef.current, event);
    if (!result.ok) {
      return null;
    }
    meetingStateRef.current = result.to;
    setMeetingState(result.to);
    return result.to;
  }, []);

  const clearGuestSessionCredentials = useCallback((roomId: string) => {
    clearStoredGuestToken(roomId);
    setGuestToken(null);
    setMediaToken(null);
    setMediaConfigured(undefined);
    setSelfParticipantId(null);
  }, []);

  const isSignedIn = viewerKind === "signed-in";
  const isGuestViewer = viewerKind === "guest";
  const trimmedGuestName = displayName.trim() || "Guest";
  const guestTheaterVisible = shouldRenderGuestTheater({ viewerKind, meetingState });
  const signedInControl = resolveSignedInSessionControl({
    viewerKind,
    meetingState,
    roomStatus: room.status,
    confirmed: signedInConfirmed,
    left: signedInLeft,
  });
  const roomEnded = signedInControl.roomEnded;

  // ---- Guest room session (live theater) ----
  // `/meet/<id>` owns its own session: the workspace shell is never mounted on
  // this page, so there is no second RealtimeKit client to conflict with. A
  // signed-in user who opens `/meet/<id>` in a new tab gets the session below
  // instead (the workspace path owns its own when reached via pushState).
  const guestSession = useMeetingRoomSession({
    roomId: room.id || meetingId || null,
    enabled: isGuestViewer && meetingState === "admitted_preview",
    isGuest: true,
    guestMediaToken: mediaToken,
    guestToken,
    guestConfigured: mediaConfigured,
    participantId: selfParticipantId,
    displayName: trimmedGuestName,
    initialAudio: !micMuted,
    initialVideo: !camMuted,
    initialCameraDeviceId: selectedCam,
    initialMicrophoneDeviceId: selectedMic,
    initialSpeakerDeviceId: selectedSpeaker,
    initialRoomFlags: {
      locked: room.locked,
      recordingEnabled: room.recordingEnabled,
      transcriptionEnabled: room.transcriptionEnabled,
    },
    onKickedOrLeft: (reason) => {
      clearGuestSessionCredentials(room.id);
      if (reason === "ended") {
        setErrorMessage("This meeting was ended by the host.");
        dispatchMeeting("ROOM_ENDED");
      } else if (reason === "kicked") {
        setErrorMessage("You were removed from this meeting by the host.");
        dispatchMeeting("DENIED");
      }
    },
  });

  // ---- Signed-in room session (canonical `/meet/<id>` opened in a new tab) ----
  // Only POSTs `/api/v1/meetings/:id/token`, which enforces host/cohost/
  // participant/waiting/locked/passcode server-side via admitMeetingParticipant.
  const signedInSession = useMeetingRoomSession({
    roomId: isSignedIn ? meetingId || null : null,
    enabled: signedInControl.sessionEnabled,
    isGuest: false,
    displayName: signedInNameCommitted ?? signedInUser?.displayName ?? null,
    currentUserId: signedInUser?.id ?? null,
    tokenPasscode: signedInPasscodeCommitted,
    tokenRequestNonce,
    // The SDK only connects when a form of pre-join has been accepted and the
    // room is neither ended nor departed: hosts and co-hosts pass immediately
    // on a live token, everyone else after confirming.
    connectRealtime: signedInControl.connectRealtime,
    initialAudio: !micMuted,
    initialVideo: !camMuted,
    initialCameraDeviceId: selectedCam,
    initialMicrophoneDeviceId: selectedMic,
    initialSpeakerDeviceId: selectedSpeaker,
    initialRoomFlags: {
      locked: room.locked,
      recordingEnabled: room.recordingEnabled,
      transcriptionEnabled: room.transcriptionEnabled,
    },
    onKickedOrLeft: (reason) => {
      setSignedInConfirmed(false);
      setSignedInLeft(true);
      if (reason === "ended") {
        setErrorMessage("This meeting was ended by the host.");
        dispatchMeeting("ROOM_ENDED");
      }
      setSignedInNotice(
        reason === "ended"
          ? "This meeting was ended by the host."
          : reason === "kicked"
            ? "You were removed from this meeting by the host."
            : "The host did not admit you to this meeting.",
      );
    },
  });

  const signedInPhase = resolveSignedInMeetingPhase({
    tokenStatus: signedInSession.tokenState.status,
    role: signedInSession.tokenState.role ?? null,
    confirmed: signedInConfirmed,
  });

  // A signed-in joiner who lands in the lobby is admitted by the host out of
  // band, so re-probe `/token` gently until the server says admitted.
  //
  // Reaching the lobby does NOT count as pre-join confirmation: that would let
  // an admitted viewer's mic and camera open without ever clicking Join. The
  // lobby poll only re-probes; the explicit Join stays the thing that opens the
  // room (see `signedInConfirmed`).
  useEffect(() => {
    if (!signedInControl.sessionEnabled || signedInSession.tokenState.status !== "waiting") return;
    if (typeof window === "undefined") return;
    const intervalId = window.setInterval(() => {
      setTokenRequestNonce((n) => n + 1);
    }, SIGNED_IN_LOBBY_POLL_INTERVAL_MS);
    return () => window.clearInterval(intervalId);
  }, [signedInControl.sessionEnabled, signedInSession.tokenState.status]);

  // Hosts and co-hosts are instant-join: a live token with a host/cohost role
  // counts as confirmed, so the room opens without the compact pre-join.
  useEffect(() => {
    if (!signedInControl.sessionEnabled) return;
    const instantJoin =
      signedInSession.tokenState.status === "live" &&
      (signedInSession.tokenState.role === "host" || signedInSession.tokenState.role === "cohost");
    if (instantJoin) setSignedInConfirmed(true);
  }, [
    signedInControl.sessionEnabled,
    signedInSession.tokenState.status,
    signedInSession.tokenState.role,
  ]);

  // The theater opens the moment the server admits this viewer AND the identity
  // was submitted; `signedInLeft` keeps an explicit Leave sticky and `roomEnded`
  // guarantees the theater and preview media close immediately when the room ends.
  const signedInInCall =
    signedInControl.sessionEnabled && !signedInLeft && signedInPhase === "in-call";

  const signedInMediaNotice =
    signedInSession.rtk.error ??
    signedInSession.participantsError ??
    (signedInSession.tokenState.status === "error" ? signedInSession.tokenState.detail : null) ??
    signedInNotice;

  // The active room session (guest after admission, or signed-in). Device lists
  // come from whichever session owns the RealtimeKit client.
  const activeSession = isSignedIn ? signedInSession : guestSession;
  const activeRtk = activeSession.rtk;
  const activeRtkConnected = activeRtk.connectionState === "connected";

  useEffect(() => {
    if (!activeRtkConnected) return;
    if (activeRtk.devices.cameras.length > 0) setVideoInputs(activeRtk.devices.cameras);
    if (activeRtk.devices.microphones.length > 0) setAudioInputs(activeRtk.devices.microphones);
    if (activeRtk.devices.speakers.length > 0) setAudioOutputs(activeRtk.devices.speakers);
    if (activeRtk.devices.selectedCameraId) setSelectedCam(activeRtk.devices.selectedCameraId);
    if (activeRtk.devices.selectedMicrophoneId) {
      setSelectedMic(activeRtk.devices.selectedMicrophoneId);
    }
    if (activeRtk.devices.selectedSpeakerId)
      setSelectedSpeaker(activeRtk.devices.selectedSpeakerId);
  }, [activeRtkConnected, activeRtk.devices]);

  useEffect(() => {
    setDark(document.documentElement.classList.contains("dark"));
  }, []);

  useEffect(() => {
    if (meetingState === "denied" || meetingState === "ended") {
      clearGuestSessionCredentials(room.id);
      return;
    }
    setGuestToken(readStoredGuestToken(room.id));
  }, [room.id, meetingState, clearGuestSessionCredentials]);

  // ---- Signed-in probe (once per page load) ----
  // `/meet/<id>` must work for both a signed-in teammate and an anonymous guest,
  // and the guest flow posts to session-less endpoints. `GET /api/v1/auth/me`
  // is the only cheap check that distinguishes them: 200 with `user{id,
  // displayName, role} + authKind` means a Tower session; 401 or any network
  // failure falls back to today's guest flow.
  useEffect(() => {
    if (initialViewerKind) return;
    let cancelled = false;
    void fetch("/api/v1/auth/me", {
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    })
      .then(async (res) => {
        if (cancelled) return;
        if (resolveMeetingViewerKind(res.status) !== "signed-in") {
          setViewerKind("guest");
          return;
        }
        const data = (await res.json().catch(() => null)) as {
          user?: { id?: string; displayName?: string; role?: string };
          authKind?: string;
        } | null;
        const user = data?.user;
        if (!user || typeof user.id !== "string" || user.id.trim().length === 0) {
          setViewerKind("guest");
          return;
        }
        const displayName =
          typeof user.displayName === "string" && user.displayName.trim().length > 0
            ? user.displayName.trim()
            : "";
        setSignedInUser({ id: user.id, displayName });
        setSignedInName(displayName);
        setViewerKind("signed-in");
      })
      .catch(() => {
        if (!cancelled) setViewerKind("guest");
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Load public room metadata during "loading" or on explicit retry from "error"
  useEffect(() => {
    if (initialRoom || !meetingId) return;
    if (meetingStateRef.current !== "loading" && meetingStateRef.current !== "error") {
      return;
    }
    let cancelled = false;

    async function loadRoomMetadata() {
      try {
        const res = await fetch(`/api/v1/meetings/${encodeURIComponent(meetingId)}/public`, {
          headers: { Accept: "application/json" },
          cache: "no-store",
        });
        if (cancelled) return;

        if (res.status === 409 || res.status === 410) {
          clearGuestSessionCredentials(meetingId);
          setErrorMessage("This meeting has ended.");
          dispatchMeeting("ROOM_ENDED");
          return;
        }

        if (!res.ok) {
          const errBody = (await res.json().catch(() => null)) as { error?: string } | null;
          setErrorMessage(
            errBody?.error ??
              (res.status === 404
                ? "This meeting room could not be found."
                : "Unable to load meeting room details right now."),
          );
          dispatchMeeting("LOAD_FAILED");
          return;
        }

        const data = (await res.json()) as {
          room?: Partial<GuestMeetingRoomState>;
        } & Partial<GuestMeetingRoomState>;
        const loadedRoom = data.room ?? data;
        const requiresPasscode = Boolean(loadedRoom.passcodeRequired || loadedRoom.hasPasscode);
        setRoom((prev) => ({
          ...prev,
          ...loadedRoom,
          id: meetingId,
          recordingEnabled: Boolean(loadedRoom.recordingEnabled),
          transcriptionEnabled: Boolean(loadedRoom.transcriptionEnabled),
          passcodeRequired: requiresPasscode,
          hasPasscode: requiresPasscode,
        }));

        if (loadedRoom.status === "ended") {
          clearGuestSessionCredentials(meetingId);
          setErrorMessage("This meeting has ended.");
          dispatchMeeting("ROOM_ENDED");
          return;
        }

        setErrorMessage(null);
        dispatchMeeting("ROOM_LOADED");
      } catch {
        if (!cancelled) {
          setErrorMessage("Unable to reach the meeting service. Check your connection and retry.");
          dispatchMeeting("LOAD_FAILED");
        }
      }
    }

    void loadRoomMetadata();
    return () => {
      cancelled = true;
    };
  }, [initialRoom, meetingId, reloadNonce, dispatchMeeting, clearGuestSessionCredentials]);

  // Periodically poll public room metadata so guests immediately see recording / transcription consent updates.
  useEffect(() => {
    if (initialRoom || !meetingId || typeof window === "undefined") return;
    if (
      meetingState !== "greenroom" &&
      meetingState !== "waiting_room" &&
      meetingState !== "admitted_preview"
    ) {
      return;
    }

    let cancelled = false;
    let inFlight = false;
    const controller = new AbortController();

    async function refreshPublicMetadata() {
      if (cancelled || inFlight) return;
      inFlight = true;
      try {
        const res = await fetch(`/api/v1/meetings/${encodeURIComponent(meetingId)}/public`, {
          headers: { Accept: "application/json" },
          cache: "no-store",
          signal: controller.signal,
        });
        if (cancelled) return;
        if (res.status === 409 || res.status === 410) {
          clearGuestSessionCredentials(meetingId);
          setErrorMessage("This meeting has ended.");
          dispatchMeeting("ROOM_ENDED");
          return;
        }
        if (!res.ok) return;
        const data = (await res.json()) as {
          room?: Partial<GuestMeetingRoomState>;
        } & Partial<GuestMeetingRoomState>;
        const loadedRoom = data.room ?? data;
        const requiresPasscode = Boolean(loadedRoom.passcodeRequired || loadedRoom.hasPasscode);
        setRoom((prev) => ({
          ...prev,
          ...loadedRoom,
          id: meetingId,
          recordingEnabled: Boolean(loadedRoom.recordingEnabled),
          transcriptionEnabled: Boolean(loadedRoom.transcriptionEnabled),
          passcodeRequired: requiresPasscode,
          hasPasscode: requiresPasscode,
        }));
        if (loadedRoom.status === "ended") {
          clearGuestSessionCredentials(meetingId);
          setErrorMessage("This meeting has ended.");
          dispatchMeeting("ROOM_ENDED");
        }
      } catch {
        // Ignore transient network errors while polling room metadata
      } finally {
        inFlight = false;
      }
    }

    const intervalId = window.setInterval(() => {
      void refreshPublicMetadata();
    }, ROOM_METADATA_POLL_INTERVAL_MS);

    return () => {
      cancelled = true;
      controller.abort();
      window.clearInterval(intervalId);
    };
  }, [initialRoom, meetingId, meetingState, dispatchMeeting, clearGuestSessionCredentials]);

  const refreshGuestDevices = useCallback(async (preferredStream?: MediaStream | null) => {
    if (typeof navigator === "undefined" || !navigator.mediaDevices?.enumerateDevices) {
      return;
    }
    try {
      const devices = await navigator.mediaDevices.enumerateDevices();
      const mics = devices
        .filter((d) => d.kind === "audioinput")
        .map((d, idx) => ({
          deviceId: d.deviceId || `placeholder-mic-${idx}`,
          label: d.label || `Microphone ${idx + 1}`,
        }));
      const cams = devices
        .filter((d) => d.kind === "videoinput")
        .map((d, idx) => ({
          deviceId: d.deviceId || `placeholder-cam-${idx}`,
          label: d.label || `Camera ${idx + 1}`,
        }));
      const speakers = devices
        .filter((d) => d.kind === "audiooutput")
        .map((d, idx) => ({
          deviceId: d.deviceId || `placeholder-speaker-${idx}`,
          label: d.label || `Speaker ${idx + 1}`,
        }));

      const streamCamId = preferredStream?.getVideoTracks()[0]?.getSettings?.()?.deviceId ?? null;
      const streamMicId = preferredStream?.getAudioTracks()[0]?.getSettings?.()?.deviceId ?? null;

      if (mics.length > 0) {
        setAudioInputs(mics);
        setSelectedMic((prev) => {
          if (mics.some((m) => m.deviceId === prev)) return prev;
          if (streamMicId && mics.some((m) => m.deviceId === streamMicId)) return streamMicId;
          return mics[0]?.deviceId ?? "default-mic";
        });
      }
      if (cams.length > 0) {
        setVideoInputs(cams);
        setSelectedCam((prev) => {
          if (cams.some((c) => c.deviceId === prev)) return prev;
          if (streamCamId && cams.some((c) => c.deviceId === streamCamId)) return streamCamId;
          return cams[0]?.deviceId ?? "default-cam";
        });
      }
      if (speakers.length > 0) {
        setAudioOutputs(speakers);
        setSelectedSpeaker((prev) => {
          if (speakers.some((s) => s.deviceId === prev)) return prev;
          return speakers[0]?.deviceId ?? "default-speaker";
        });
      }
    } catch {
      // Retain safe default device labels when browser restricts enumeration.
    }
  }, []);

  useEffect(() => {
    void refreshGuestDevices();
    if (typeof navigator === "undefined" || !navigator.mediaDevices?.addEventListener) return;
    const handleDeviceChange = () => {
      void refreshGuestDevices();
    };
    navigator.mediaDevices.addEventListener("devicechange", handleDeviceChange);
    return () => {
      navigator.mediaDevices.removeEventListener("devicechange", handleDeviceChange);
    };
  }, [refreshGuestDevices]);

  // The theater is the live-call surface for BOTH viewers: a guest after
  // admission, or a signed-in user who reached `/meet/<id>` directly. The
  // preview fallback (RealtimeKit not configured) keeps a local camera track
  // and a `getDisplayMedia` share track alive here and hands them to the room.
  const theaterVisible = isSignedIn ? signedInInCall : guestTheaterVisible;
  const sdkManagesMedia = Boolean(
    theaterVisible &&
      (isSignedIn
        ? signedInSession.rtk.connectionState === "connected"
        : guestSession.connectionState === "connected"),
  );
  const previewActive =
    theaterVisible &&
    !sdkManagesMedia &&
    (isSignedIn
      ? signedInSession.tokenState.status === "preview"
      : guestSession.tokenState.status === "preview");

  // Best-effort leave notification if the guest closes the tab while admitted.
  useEffect(() => {
    if (meetingState !== "admitted_preview" || isSignedIn || typeof window === "undefined") return;
    const handleBeforeUnload = () => {
      const activeGuestToken = guestToken ?? readStoredGuestToken(room.id);
      if (!activeGuestToken) return;
      try {
        void fetch(`/api/v1/meetings/${encodeURIComponent(room.id)}/leave`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestToken: activeGuestToken }),
          keepalive: true,
        });
      } catch {
        // Best-effort unload leave
      }
    };
    window.addEventListener("beforeunload", handleBeforeUnload);
    return () => {
      window.removeEventListener("beforeunload", handleBeforeUnload);
    };
  }, [meetingState, isSignedIn, guestToken, room.id]);

  // Local-media fallback for preview mode (RealtimeKit not configured): the
  // shared hook opens the real camera + microphone and a `getDisplayMedia`
  // share, exactly as the workspace host does, and never runs while the SDK
  // owns the devices. Tracks are handed to the theater as preview tracks.
  const theaterPreviewState = useMeetingTheaterPreview({
    active: previewActive,
    cameraDeviceId: selectedCam,
    microphoneDeviceId: selectedMic,
    micMuted: theaterVisible ? activeSession.micMuted : micMuted,
    camMuted: theaterVisible ? activeSession.camMuted : camMuted,
    onStreamAcquired: (stream) => void refreshGuestDevices(stream),
  });

  // When metadata polling (or a terminal event) reports that the meeting has
  // ended, immediately tear down any active signed-in SDK session and local
  // preview tracks so mic/camera/screen sharing can never run behind the ended card.
  const signedInLeaveMeetingRef = useRef(signedInSession.rtk.leaveMeeting);
  signedInLeaveMeetingRef.current = signedInSession.rtk.leaveMeeting;
  const stopPreviewScreenShareRef = useRef(theaterPreviewState.onStopScreenShare);
  stopPreviewScreenShareRef.current = theaterPreviewState.onStopScreenShare;
  useEffect(() => {
    if (!roomEnded) return;
    setSignedInConfirmed(false);
    stopPreviewScreenShareRef.current();
    void signedInLeaveMeetingRef.current();
  }, [roomEnded]);

  function toggleTheme() {
    const next = !dark;
    setDark(next);
    document.documentElement.classList.toggle("dark", next);
    localStorage.setItem("tower-theme", next ? "dark" : "light");
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", next ? "#0e131a" : "#ffffff");
  }

  function persistGuestToken(roomId: string, token: string | null | undefined) {
    if (typeof token === "string" && token.trim().length > 0) {
      const trimmed = token.trim();
      setGuestToken(trimmed);
      writeStoredGuestToken(roomId, trimmed);
    }
  }

  // Lobby polling runs strictly in "waiting_room" and stops immediately on admitted/denied/ended/leave.
  useEffect(() => {
    if (meetingState !== "waiting_room" || typeof window === "undefined") return;
    const trimmedName = displayName.trim();
    if (trimmedName.length < 2) return;

    let cancelled = false;
    let inFlight = false;
    const controller = new AbortController();

    async function pollLobbyStatus() {
      if (cancelled || inFlight || meetingStateRef.current !== "waiting_room") return;
      const activeToken = guestToken ?? readStoredGuestToken(room.id);
      if (!activeToken) return;
      inFlight = true;
      try {
        const res = await fetch(`/api/v1/meetings/${encodeURIComponent(room.id)}/guest-join`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          signal: controller.signal,
          body: JSON.stringify({
            displayName: trimmedName,
            audioMuted: micMuted,
            videoMuted: camMuted,
            guestToken: activeToken,
          }),
        });
        if (cancelled) return;

        if (res.ok) {
          const data = (await res.json()) as GuestJoinResponsePayload;
          const effectiveStatus = data.status ?? data.admissionState;
          if (effectiveStatus === "denied") {
            clearGuestSessionCredentials(room.id);
            setErrorMessage("The host declined your request to join this meeting.");
            dispatchMeeting("DENIED");
            return;
          }
          if (typeof data.guestToken === "string" && data.guestToken.trim().length > 0) {
            const trimmed = data.guestToken.trim();
            setGuestToken(trimmed);
            writeStoredGuestToken(room.id, trimmed);
          }
          if (effectiveStatus === "admitted") {
            setMediaToken(extractReturnedMediaToken(data));
            setMediaConfigured(typeof data.configured === "boolean" ? data.configured : undefined);
            setSelfParticipantId(
              typeof data.participantId === "string" ? data.participantId : null,
            );
            setErrorMessage(null);
            setStatusMessage(null);
            dispatchMeeting("ADMITTED");
          }
          return;
        }

        if (res.status === 409 || res.status === 410) {
          const errData = (await res.json().catch(() => null)) as { error?: string } | null;
          clearGuestSessionCredentials(room.id);
          setErrorMessage(errData?.error ?? "This meeting has ended.");
          dispatchMeeting("ROOM_ENDED");
          return;
        }

        if (res.status === 403) {
          const errData = (await res.json().catch(() => null)) as { error?: string } | null;
          const msg =
            errData?.error ?? "Your waiting room session is no longer valid. Please rejoin.";
          clearGuestSessionCredentials(room.id);
          setErrorMessage(msg);
          if (msg.toLowerCase().includes("denied")) {
            dispatchMeeting("DENIED");
          } else {
            dispatchMeeting("LEAVE");
          }
        }
      } catch {
        // Retain waiting_room state on transient network error or abort.
      } finally {
        inFlight = false;
      }
    }

    const intervalId = window.setInterval(() => {
      void pollLobbyStatus();
    }, LOBBY_POLL_INTERVAL_MS);

    return () => {
      cancelled = true;
      controller.abort();
      window.clearInterval(intervalId);
    };
  }, [
    meetingState,
    room.id,
    displayName,
    micMuted,
    camMuted,
    guestToken,
    dispatchMeeting,
    clearGuestSessionCredentials,
  ]);

  async function submitGuestJoinRequest(
    trimmedName: string,
    tokenToSend: string | null,
    trimmedPasscode: string,
  ): Promise<Response> {
    return fetch(`/api/v1/meetings/${encodeURIComponent(room.id)}/guest-join`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        displayName: trimmedName,
        audioMuted: micMuted,
        videoMuted: camMuted,
        ...(trimmedPasscode ? { passcode: trimmedPasscode } : {}),
        ...(tokenToSend ? { guestToken: tokenToSend } : {}),
      }),
    });
  }

  async function handleJoinSubmit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    setNameError(null);
    setPasscodeError(null);
    setErrorMessage(null);
    setStatusMessage(null);

    const trimmedName = displayName.trim();
    const trimmedPasscode = passcode.trim();
    const passcodeNeeded = Boolean(room.passcodeRequired || room.hasPasscode);
    if (trimmedName.length < 2) {
      setNameError("Enter a display name (at least 2 characters) to join as a guest.");
      return;
    }
    if (passcodeNeeded && trimmedPasscode.length === 0) {
      setPasscodeError("Enter the meeting passcode to join this room.");
      return;
    }
    if (!room.allowGuests) {
      setErrorMessage("This meeting is restricted to authenticated workspace members.");
      return;
    }

    if (dispatchMeeting("SUBMIT_JOIN") !== "joining") {
      return;
    }

    try {
      const existingToken = guestToken ?? readStoredGuestToken(room.id);
      let res = await submitGuestJoinRequest(trimmedName, existingToken, trimmedPasscode);

      if (res.status === 403 && existingToken) {
        const errBody = (await res
          .clone()
          .json()
          .catch(() => null)) as { error?: string } | null;
        if (errBody?.error?.toLowerCase().includes("guest admission token")) {
          clearStoredGuestToken(room.id);
          setGuestToken(null);
          res = await submitGuestJoinRequest(trimmedName, null, trimmedPasscode);
        }
      }

      if (res.status === 409 || res.status === 410) {
        const errBody = (await res.json().catch(() => null)) as { error?: string } | null;
        clearGuestSessionCredentials(room.id);
        setErrorMessage(errBody?.error ?? "This meeting has ended.");
        dispatchMeeting("ROOM_ENDED");
        return;
      }

      if (res.status === 403) {
        const errBody = (await res.json().catch(() => null)) as {
          error?: string;
          code?: string;
        } | null;
        const msg =
          errBody?.error ??
          "Guest access is disabled for this room. Sign in with your workspace account.";
        if (msg.toLowerCase().includes("denied")) {
          clearGuestSessionCredentials(room.id);
          setErrorMessage(msg);
          dispatchMeeting("DENIED");
          return;
        }
        if (errBody?.code === "PASSCODE_REQUIRED" || msg.toLowerCase().includes("passcode")) {
          setRoom((prev) =>
            prev.passcodeRequired && prev.hasPasscode
              ? prev
              : { ...prev, passcodeRequired: true, hasPasscode: true },
          );
          setPasscodeError(msg);
        }
        setErrorMessage(msg);
        dispatchMeeting("JOIN_FAILED");
        return;
      }

      if (res.ok) {
        const data = (await res.json()) as GuestJoinResponsePayload;
        const effectiveStatus = data.status ?? data.admissionState;
        if (effectiveStatus === "denied") {
          clearGuestSessionCredentials(room.id);
          setErrorMessage("The host declined your request to join this meeting.");
          dispatchMeeting("DENIED");
          return;
        }
        persistGuestToken(room.id, data.guestToken);
        const admitted =
          effectiveStatus === "admitted" || (!effectiveStatus && !room.waitingRoomEnabled);
        if (admitted) {
          setMediaToken(extractReturnedMediaToken(data));
          setMediaConfigured(typeof data.configured === "boolean" ? data.configured : undefined);
          setSelfParticipantId(typeof data.participantId === "string" ? data.participantId : null);
          setErrorMessage(null);
          dispatchMeeting("ADMITTED");
        } else {
          setMediaToken(null);
          setMediaConfigured(undefined);
          setSelfParticipantId(typeof data.participantId === "string" ? data.participantId : null);
          setErrorMessage(null);
          dispatchMeeting("QUEUED_LOBBY");
        }
        return;
      }

      const errBody = (await res.json().catch(() => null)) as { error?: string } | null;
      setMediaToken(null);
      setMediaConfigured(undefined);
      setErrorMessage(errBody?.error ?? "Unable to join this meeting right now. Please try again.");
      dispatchMeeting("JOIN_FAILED");
    } catch {
      setMediaToken(null);
      setMediaConfigured(undefined);
      setErrorMessage("Unable to reach the meeting server. Check your connection and try again.");
      dispatchMeeting("JOIN_FAILED");
    }
  }

  /** Guest leave: `/leave` POST + RealtimeKit leave, back to the greenroom. */
  async function handleLeaveRoom() {
    theaterPreviewState.onStopScreenShare();
    const activeGuestToken = guestToken ?? readStoredGuestToken(room.id);
    await Promise.allSettled([
      guestSession.rtk.leaveMeeting(),
      activeGuestToken
        ? fetch(`/api/v1/meetings/${encodeURIComponent(room.id)}/leave`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ guestToken: activeGuestToken }),
            keepalive: true,
          })
        : Promise.resolve(),
    ]);
    setMediaToken(null);
    setMediaConfigured(undefined);
    setSelfParticipantId(null);
    setStatusMessage(`You left ${room.title}. Adjust your devices to rejoin.`);
    dispatchMeeting("LEAVE");
  }

  /** Signed-in leave from a directly-opened `/meet/<id>`. */
  async function handleSignedInLeave() {
    theaterPreviewState.onStopScreenShare();
    setSignedInLeaving(true);
    setSignedInConfirmed(false);
    setSignedInLeft(true);
    try {
      await signedInSession.actions.leave().catch(() => {});
      setSignedInNotice(`You left ${room.title}.`);
    } finally {
      setSignedInLeaving(false);
    }
  }

  /** Submits the compact signed-in pre-join (display name + optional passcode). */
  function handleSignedInPreJoin(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (signedInLeaving) return;
    const name = signedInName.trim();
    if (name.length < 2) {
      setErrorMessage("Enter a display name (at least 2 characters) to join.");
      return;
    }
    const wasLeft = signedInLeft;
    setErrorMessage(null);
    setSignedInNotice(null);
    setSignedInLeft(false);
    setSignedInNameCommitted(name);
    setSignedInPasscodeCommitted(signedInPasscode.trim() || null);
    setSignedInConfirmed(true);
    // Always mint a fresh server admission when rejoining after Leave (since
    // `/leave` marked the server participant departed), when the previous token
    // was not live, when a passcode was entered, or when the chosen display
    // name differs from the account name.
    const needsRemint = shouldRemintSignedInToken({
      wasLeft,
      tokenStatus: signedInSession.tokenState.status,
      passcode: signedInPasscode,
      chosenName: name,
      accountName: signedInUser?.displayName ?? "",
    });
    if (needsRemint) setTokenRequestNonce((n) => n + 1);
  }

  const busy = meetingState === "joining";
  const selectedMicLabel =
    audioInputs.find((d) => d.deviceId === selectedMic)?.label ?? "System Default Microphone";
  const selectedCamLabel =
    videoInputs.find((d) => d.deviceId === selectedCam)?.label ?? "System Default Camera";

  // ---- Theater wiring (shared by the guest and signed-in viewers) ----
  const theaterRoomTitle = room.title || "Meeting Room";
  const theaterPreview = previewActive
    ? {
        selfVideoTrack: theaterPreviewState.selfVideoTrack,
        screenShareTrack: theaterPreviewState.screenShareTrack,
        onToggleScreenShare: theaterPreviewState.onToggleScreenShare,
        onStopScreenShare: theaterPreviewState.onStopScreenShare,
        onToggleMic: () => setMicMuted((prev) => !prev),
        onToggleCamera: () => setCamMuted((prev) => !prev),
        micMuted,
        camMuted,
        error: theaterPreviewState.error,
      }
    : null;

  const recordingActive = Boolean(room.recordingEnabled);
  const transcriptionActive = Boolean(room.transcriptionEnabled);
  const consentBannerTitle =
    recordingActive && transcriptionActive
      ? "Recording & AI transcription active"
      : recordingActive
        ? "Recording active"
        : transcriptionActive
          ? "AI transcription active"
          : null;
  const consentBannerDetail =
    recordingActive && transcriptionActive
      ? "This meeting is being recorded and transcribed with AI — all participants are notified."
      : recordingActive
        ? "This meeting is being recorded — all participants are notified."
        : transcriptionActive
          ? "AI transcription is enabled for this meeting — all participants are notified."
          : null;

  return (
    <div
      className="flex min-h-full flex-col justify-between bg-muted/25 px-4 py-6 sm:px-6 lg:px-8 dark:bg-background"
      data-meeting-state={meetingState}
      data-viewer-kind={viewerKind ?? "probing"}
    >
      {/* Top minimal FlyCockpit bar */}
      <header
        className={cn(
          "mx-auto flex w-full items-center justify-between gap-3",
          meetingState === "admitted_preview" && isGuestViewer ? "max-w-5xl" : "max-w-3xl",
        )}
      >
        <a
          href="/"
          className="inline-flex min-h-11 items-center gap-2.5 rounded-lg text-sm font-semibold text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
        >
          <img
            src="/logos/tower.webp"
            alt=""
            width={36}
            height={36}
            className="size-9 shrink-0 object-contain"
          />
          <span className="truncate">{appName}</span>
        </a>
        <Button
          variant="ghost"
          size="icon-touch"
          aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
          title={dark ? "Switch to light mode" : "Switch to dark mode"}
          onClick={toggleTheme}
        >
          {dark ? (
            <Sun className="size-4" aria-hidden="true" />
          ) : (
            <Moon className="size-4" aria-hidden="true" />
          )}
        </Button>
      </header>

      {/* Main Meeting Card */}
      <div
        className={cn(
          "mx-auto my-6 w-full",
          meetingState === "admitted_preview" && isGuestViewer ? "max-w-5xl" : "max-w-3xl",
        )}
      >
        {/* Probing `GET /api/v1/auth/me` — neither flow renders until we know. */}
        {viewerKind === null ? (
          <Card className="mx-auto max-w-lg p-6 text-center shadow-xs sm:p-8 dark:shadow-none">
            <div className="space-y-4">
              <div className="mx-auto flex size-14 items-center justify-center rounded-2xl border border-border bg-muted/50 text-primary">
                <Video className="size-7" aria-hidden="true" />
              </div>
              <div className="space-y-1.5">
                <h1 className="text-xl font-semibold tracking-tight text-foreground">
                  Loading meeting room…
                </h1>
                <p className="text-sm text-muted-foreground">
                  Checking room status for{" "}
                  <code className="font-mono text-xs text-foreground">{meetingId}</code>.
                </p>
              </div>
            </div>
          </Card>
        ) : null}

        {/* ---- Signed-in viewer: canonical `/meet/<id>` opened in a new tab ----
            A 200 from `GET /api/v1/auth/me` selects this path. Every screen below
            is driven by the server's `/api/v1/meetings/:id/token` answer, which
            owns host/cohost, lock, passcode and waiting-room policy. */}
        {isSignedIn && meetingState === "ended" ? (
          <Card className="mx-auto max-w-md p-6 text-center shadow-xs sm:p-7 dark:shadow-none">
            <div role="status" className="space-y-4">
              <div className="mx-auto flex size-12 items-center justify-center rounded-xl bg-muted text-muted-foreground">
                <PhoneOff className="size-6" aria-hidden="true" />
              </div>
              <div className="space-y-1.5">
                <h1 className="text-xl font-semibold tracking-tight text-foreground">
                  This meeting has ended
                </h1>
                <p className="text-xs text-muted-foreground">
                  {errorMessage ?? `${room.title} is no longer active.`}
                </p>
              </div>
            </div>
          </Card>
        ) : isSignedIn && meetingState === "error" && !signedInInCall ? (
          <Card className="mx-auto max-w-lg p-6 text-center shadow-xs sm:p-8 dark:shadow-none">
            <div className="space-y-4">
              <div className="mx-auto flex size-14 items-center justify-center rounded-2xl border border-destructive/30 bg-destructive/10 text-destructive">
                <AlertCircle className="size-7" aria-hidden="true" />
              </div>
              <div className="space-y-1.5">
                <h1 className="text-xl font-semibold tracking-tight text-foreground">
                  Unable to load meeting room
                </h1>
                <p className="text-sm text-muted-foreground">
                  {errorMessage ?? "The meeting room details could not be loaded."}
                </p>
              </div>
              <Button
                variant="primary"
                size="touch"
                className="w-full"
                onClick={() => setReloadNonce((n) => n + 1)}
              >
                <RefreshCw className="size-4" aria-hidden="true" />
                <span>Try Again</span>
              </Button>
            </div>
          </Card>
        ) : isSignedIn ? (
          signedInInCall ? (
            <MeetingRoomTheaterSession
              session={signedInSession}
              roomId={meetingId}
              roomTitle={theaterRoomTitle}
              preview={theaterPreview}
              currentUserId={signedInUser?.id ?? null}
              onLeave={() => void handleSignedInLeave()}
              onLeft={() => {
                setSignedInLeft(true);
                setSignedInConfirmed(false);
              }}
            />
          ) : !signedInLeft && signedInPhase === "loading" ? (
            <Card className="mx-auto max-w-lg p-6 text-center shadow-xs sm:p-8 dark:shadow-none">
              <div className="space-y-4">
                <div className="mx-auto flex size-14 items-center justify-center rounded-2xl border border-border bg-muted/50 text-primary">
                  <Video className="size-7" aria-hidden="true" />
                </div>
                <div className="space-y-1.5">
                  <h1 className="text-xl font-semibold tracking-tight text-foreground">
                    Connecting to the meeting room…
                  </h1>
                  <p className="text-sm text-muted-foreground">
                    Verifying your seat in <strong>{theaterRoomTitle}</strong>.
                  </p>
                </div>
                {signedInMediaNotice ? (
                  <p role="alert" className="text-xs text-destructive">
                    {signedInMediaNotice}
                  </p>
                ) : null}
              </div>
            </Card>
          ) : !signedInLeft && signedInPhase === "waiting" ? (
            <Card className="mx-auto max-w-lg p-6 text-center shadow-xs sm:p-8 dark:shadow-none">
              <div className="space-y-5">
                <div className="mx-auto flex size-14 items-center justify-center rounded-2xl border border-primary/25 bg-accent text-primary">
                  <Clock className="size-7" aria-hidden="true" />
                </div>
                <div className="space-y-1.5">
                  <h1 className="text-xl font-semibold tracking-tight text-foreground">
                    Waiting for host to admit you…
                  </h1>
                  <p className="text-sm text-muted-foreground">
                    You are in the waiting room for{" "}
                    <strong className="font-medium text-foreground">{theaterRoomTitle}</strong>. The
                    moment the host admits you, you will confirm your display name and join — your
                    camera and microphone stay off until you do.
                  </p>
                </div>
                {signedInMediaNotice ? (
                  <div
                    role="alert"
                    className="flex items-start gap-2.5 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-left text-xs text-destructive"
                  >
                    <AlertCircle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                    <span>{signedInMediaNotice}</span>
                  </div>
                ) : null}
              </div>
            </Card>
          ) : (
            <Card className="mx-auto max-w-lg p-5 shadow-xs sm:p-7 dark:shadow-none">
              <form onSubmit={handleSignedInPreJoin} className="space-y-4" noValidate>
                <div className="space-y-1.5 border-b border-border pb-4">
                  <h1 className="break-words text-xl font-semibold tracking-tight text-foreground">
                    {theaterRoomTitle}
                  </h1>
                  <p className="text-sm text-muted-foreground">
                    Signed in as{" "}
                    <strong className="font-medium text-foreground">
                      {signedInUser?.displayName || signedInName || "you"}
                    </strong>
                    . Confirm your name to join.
                  </p>
                </div>

                {signedInMediaNotice || errorMessage ? (
                  <div
                    role="alert"
                    className="flex items-start gap-2.5 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
                  >
                    <AlertCircle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                    <span>{signedInMediaNotice ?? errorMessage}</span>
                  </div>
                ) : null}

                <Input
                  label="Display name"
                  type="text"
                  required
                  maxLength={80}
                  autoComplete="name"
                  value={signedInName}
                  onChange={(e) => {
                    setSignedInName(e.target.value);
                    if (errorMessage) setErrorMessage(null);
                  }}
                  placeholder="Your name shown to participants"
                />

                {room.passcodeRequired || room.hasPasscode ? (
                  <Input
                    label="Meeting passcode (required)"
                    type="password"
                    maxLength={64}
                    autoComplete="off"
                    value={signedInPasscode}
                    onChange={(e) => setSignedInPasscode(e.target.value)}
                    placeholder="Enter room passcode"
                  />
                ) : null}

                <div className="grid grid-cols-2 gap-2">
                  <Button
                    type="button"
                    variant={micMuted ? "destructive" : "outline"}
                    size="touch"
                    aria-pressed={micMuted}
                    className="w-full"
                    onClick={() => setMicMuted((prev) => !prev)}
                  >
                    {micMuted ? (
                      <MicOff className="size-4" aria-hidden="true" />
                    ) : (
                      <Mic className="size-4" aria-hidden="true" />
                    )}
                    <span>{micMuted ? "Unmute Mic" : "Mute Mic"}</span>
                  </Button>
                  <Button
                    type="button"
                    variant={camMuted ? "destructive" : "outline"}
                    size="touch"
                    aria-pressed={camMuted}
                    className="w-full"
                    onClick={() => setCamMuted((prev) => !prev)}
                  >
                    {camMuted ? (
                      <VideoOff className="size-4" aria-hidden="true" />
                    ) : (
                      <Video className="size-4" aria-hidden="true" />
                    )}
                    <span>{camMuted ? "Start Camera" : "Stop Camera"}</span>
                  </Button>
                </div>

                <Button
                  type="submit"
                  variant="primary"
                  size="touch"
                  className="w-full"
                  disabled={signedInLeaving}
                >
                  <UserCheck className="size-4" aria-hidden="true" />
                  <span>{signedInLeaving ? "Leaving…" : "Join Meeting"}</span>
                </Button>
                <p className="text-center text-xs text-muted-foreground">
                  Joined from your Tower workspace. Host controls apply automatically.
                </p>
              </form>
            </Card>
          )
        ) : null}

        {/* STATE: LOADING */}
        {isGuestViewer && meetingState === "loading" ? (
          <Card className="mx-auto max-w-lg p-6 text-center shadow-xs sm:p-8 dark:shadow-none">
            <div className="space-y-4">
              <div className="mx-auto flex size-14 items-center justify-center rounded-2xl border border-border bg-muted/50 text-primary">
                <Video className="size-7" aria-hidden="true" />
              </div>
              <div className="space-y-1.5">
                <h1 className="text-xl font-semibold tracking-tight text-foreground">
                  Loading meeting room…
                </h1>
                <p className="text-sm text-muted-foreground">
                  Checking room status, waiting-room policy, and guest access for{" "}
                  <code className="font-mono text-xs text-foreground">{meetingId}</code>.
                </p>
              </div>
            </div>
          </Card>
        ) : null}

        {/* STATE: ERROR (recoverable metadata load failure) */}
        {isGuestViewer && meetingState === "error" ? (
          <Card className="mx-auto max-w-lg p-6 text-center shadow-xs sm:p-8 dark:shadow-none">
            <div className="space-y-4">
              <div className="mx-auto flex size-14 items-center justify-center rounded-2xl border border-destructive/30 bg-destructive/10 text-destructive">
                <AlertCircle className="size-7" aria-hidden="true" />
              </div>
              <div className="space-y-1.5">
                <h1 className="text-xl font-semibold tracking-tight text-foreground">
                  Unable to load meeting room
                </h1>
                <p className="text-sm text-muted-foreground">
                  {errorMessage ?? "The meeting room details could not be loaded."}
                </p>
              </div>
              <Button
                variant="primary"
                size="touch"
                className="w-full"
                onClick={() => setReloadNonce((n) => n + 1)}
              >
                <RefreshCw className="size-4" aria-hidden="true" />
                <span>Try Again</span>
              </Button>
            </div>
          </Card>
        ) : null}

        {/* STATE: GREENROOM / JOINING */}
        {isGuestViewer && (meetingState === "greenroom" || meetingState === "joining") ? (
          <Card className="p-5 shadow-xs sm:p-7 dark:shadow-none">
            <div className="space-y-5">
              {/* Room Header + Security Badges */}
              <div className="space-y-2.5 border-b border-border pb-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-3">
                    <img
                      src="/logos/webcam.webp"
                      alt=""
                      width={44}
                      height={44}
                      className="size-11 shrink-0 object-contain"
                    />
                    <div className="min-w-0">
                      <h1 className="break-words text-xl font-semibold tracking-tight text-foreground">
                        {room.title}
                      </h1>
                      <p className="mt-1 break-all font-mono text-xs text-muted-foreground">
                        Room ID: {room.id}
                      </p>
                    </div>
                  </div>
                  <Badge tone="primary" className="shrink-0">
                    <Video className="size-3.5" aria-hidden="true" />
                    <span>Guest Greenroom</span>
                  </Badge>
                </div>

                {/* Room Security Indicators */}
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <Badge tone={room.waitingRoomEnabled ? "success" : "neutral"}>
                    <ShieldCheck className="size-3.5" aria-hidden="true" />
                    <span>
                      {room.waitingRoomEnabled ? "Waiting room enabled" : "Direct room entry"}
                    </span>
                  </Badge>
                  <Badge tone={recordingActive ? "destructive" : "neutral"}>
                    <Radio className="size-3.5" aria-hidden="true" />
                    <span>{recordingActive ? "Recording active" : "Recording off"}</span>
                  </Badge>
                  {transcriptionActive ? (
                    <Badge tone="warning">
                      <FileText className="size-3.5" aria-hidden="true" />
                      <span>AI transcription active</span>
                    </Badge>
                  ) : null}
                  {room.passcodeRequired || room.hasPasscode ? (
                    <Badge tone="warning">
                      <Lock className="size-3.5" aria-hidden="true" />
                      <span>Passcode required</span>
                    </Badge>
                  ) : null}
                </div>
              </div>

              {consentBannerTitle ? (
                <div
                  role="status"
                  aria-live="polite"
                  data-consent-banner="greenroom"
                  className="flex items-start gap-2.5 rounded-lg border border-destructive/35 bg-destructive/10 p-3 text-xs text-foreground"
                >
                  <span
                    className="mt-1 size-2.5 shrink-0 animate-pulse rounded-full bg-destructive motion-reduce:animate-none"
                    aria-hidden="true"
                  />
                  <div className="min-w-0 space-y-0.5">
                    <p className="font-semibold text-destructive">{consentBannerTitle}</p>
                    <p className="text-muted-foreground">{consentBannerDetail}</p>
                  </div>
                </div>
              ) : null}

              {statusMessage ? (
                <div
                  role="status"
                  className="flex items-start gap-2.5 rounded-lg border border-border bg-muted/45 p-3 text-xs text-foreground"
                >
                  <ShieldCheck className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
                  <span>{statusMessage}</span>
                </div>
              ) : null}

              {errorMessage ? (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
                >
                  <AlertCircle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                  <span>{errorMessage}</span>
                </div>
              ) : null}

              <div className="grid grid-cols-1 gap-4 md:grid-cols-12 md:gap-6">
                {/* Camera Preview & Mute Controls */}
                <div className="space-y-3 md:col-span-7">
                  <div className="relative flex aspect-video w-full flex-col items-center justify-center overflow-hidden rounded-xl border border-border bg-muted/50 p-4 text-center">
                    <div
                      className={cn(
                        "flex size-16 items-center justify-center rounded-full text-lg font-semibold ring-1",
                        camMuted
                          ? "bg-muted text-muted-foreground ring-border"
                          : "bg-accent text-primary ring-primary/25",
                      )}
                    >
                      {getInitials(trimmedGuestName)}
                    </div>
                    <p className="mt-3 max-w-full truncate text-sm font-medium text-foreground">
                      {trimmedGuestName}
                    </p>
                    <p className="mt-0.5 text-xs text-muted-foreground">
                      {camMuted ? "Camera is off" : `Camera selected · ${selectedCamLabel}`}
                    </p>

                    <div className="mt-3 flex flex-wrap items-center justify-center gap-1.5">
                      <Badge tone={micMuted ? "destructive" : "success"}>
                        {micMuted ? "Mic muted" : "Mic active"}
                      </Badge>
                      <Badge tone={camMuted ? "neutral" : "info"}>
                        {camMuted ? "Video off" : "Video on"}
                      </Badge>
                    </div>
                  </div>

                  {/* Quick Pre-Join Media Toggles */}
                  <div className="grid grid-cols-2 gap-2">
                    <Button
                      variant={micMuted ? "destructive" : "outline"}
                      size="touch"
                      aria-pressed={micMuted}
                      disabled={busy}
                      className="w-full"
                      onClick={() => setMicMuted((prev) => !prev)}
                    >
                      {micMuted ? (
                        <MicOff className="size-4" aria-hidden="true" />
                      ) : (
                        <Mic className="size-4" aria-hidden="true" />
                      )}
                      <span>{micMuted ? "Unmute Mic" : "Mute Mic"}</span>
                    </Button>
                    <Button
                      variant={camMuted ? "destructive" : "outline"}
                      size="touch"
                      aria-pressed={camMuted}
                      disabled={busy}
                      className="w-full"
                      onClick={() => setCamMuted((prev) => !prev)}
                    >
                      {camMuted ? (
                        <VideoOff className="size-4" aria-hidden="true" />
                      ) : (
                        <Video className="size-4" aria-hidden="true" />
                      )}
                      <span>{camMuted ? "Start Camera" : "Stop Camera"}</span>
                    </Button>
                  </div>
                </div>

                {/* Guest Details & Device Selectors */}
                <form
                  onSubmit={handleJoinSubmit}
                  className="flex flex-col justify-between gap-4 md:col-span-5"
                  noValidate
                >
                  <div className="space-y-3.5">
                    <Input
                      label="Display name (required)"
                      type="text"
                      required
                      maxLength={80}
                      autoComplete="name"
                      disabled={busy}
                      value={displayName}
                      onChange={(e) => {
                        setDisplayName(e.target.value);
                        if (nameError) setNameError(null);
                      }}
                      error={nameError ?? undefined}
                      placeholder="Your name shown to participants"
                    />

                    {room.passcodeRequired || room.hasPasscode ? (
                      <Input
                        label="Meeting passcode (required)"
                        type="password"
                        required
                        maxLength={64}
                        autoComplete="off"
                        disabled={busy}
                        value={passcode}
                        onChange={(e) => {
                          setPasscode(e.target.value);
                          if (passcodeError) setPasscodeError(null);
                        }}
                        error={passcodeError ?? undefined}
                        placeholder="Enter room passcode"
                      />
                    ) : null}

                    <Disclosure
                      label="Audio & video devices"
                      summary={selectedMicLabel}
                      contentClassName="space-y-3"
                    >
                      <Select
                        label="Microphone"
                        disabled={busy}
                        value={selectedMic}
                        onChange={(e) => setSelectedMic(e.target.value)}
                      >
                        {audioInputs.map((device) => (
                          <option key={device.deviceId} value={device.deviceId}>
                            {device.label}
                          </option>
                        ))}
                      </Select>

                      <Select
                        label="Camera"
                        disabled={busy}
                        value={selectedCam}
                        onChange={(e) => setSelectedCam(e.target.value)}
                      >
                        {videoInputs.map((device) => (
                          <option key={device.deviceId} value={device.deviceId}>
                            {device.label}
                          </option>
                        ))}
                      </Select>

                      <Select
                        label="Speaker output"
                        disabled={busy}
                        value={selectedSpeaker}
                        onChange={(e) => setSelectedSpeaker(e.target.value)}
                      >
                        {audioOutputs.map((device) => (
                          <option key={device.deviceId} value={device.deviceId}>
                            {device.label}
                          </option>
                        ))}
                      </Select>
                    </Disclosure>
                  </div>

                  <div className="space-y-2 pt-1">
                    <Button
                      type="submit"
                      variant="primary"
                      size="touch"
                      disabled={busy || !room.allowGuests}
                      className="w-full"
                    >
                      <UserCheck className="size-4" aria-hidden="true" />
                      <span>
                        {busy
                          ? "Requesting entry…"
                          : room.waitingRoomEnabled
                            ? "Request to Join"
                            : "Join Meeting"}
                      </span>
                    </Button>
                    <p className="text-center text-xs text-muted-foreground">
                      No account required. You can change devices before or during the call.
                    </p>
                  </div>
                </form>
              </div>
            </div>
          </Card>
        ) : null}

        {/* STATE: WAITING ROOM */}
        {isGuestViewer && meetingState === "waiting_room" ? (
          <Card className="mx-auto max-w-lg p-6 shadow-xs sm:p-8 dark:shadow-none">
            <div className="space-y-5 text-center">
              <div className="mx-auto flex size-14 items-center justify-center rounded-2xl border border-primary/25 bg-accent text-primary">
                <Clock className="size-7" aria-hidden="true" />
              </div>

              <div className="space-y-1.5">
                <h1 className="text-xl font-semibold tracking-tight text-foreground">
                  Waiting for host to admit you…
                </h1>
                <p className="text-sm text-muted-foreground">
                  You are in the waiting room for{" "}
                  <strong className="font-medium text-foreground">{room.title}</strong> as{" "}
                  <strong className="font-medium text-foreground">{trimmedGuestName}</strong>. You
                  will enter automatically as soon as the host admits you.
                </p>
              </div>

              <div className="flex flex-wrap items-center justify-center gap-2">
                <Badge tone="success">
                  <ShieldCheck className="size-3.5" aria-hidden="true" />
                  <span>Waiting room enabled</span>
                </Badge>
                <Badge tone={recordingActive ? "destructive" : "neutral"}>
                  <Radio className="size-3.5" aria-hidden="true" />
                  <span>{recordingActive ? "Recording active" : "Recording off"}</span>
                </Badge>
                {transcriptionActive ? (
                  <Badge tone="warning">
                    <FileText className="size-3.5" aria-hidden="true" />
                    <span>AI transcription active</span>
                  </Badge>
                ) : null}
              </div>

              {consentBannerTitle ? (
                <div
                  role="status"
                  aria-live="polite"
                  data-consent-banner="waiting-room"
                  className="flex items-start gap-2.5 rounded-lg border border-destructive/35 bg-destructive/10 p-3 text-left text-xs text-foreground"
                >
                  <span
                    className="mt-1 size-2.5 shrink-0 animate-pulse rounded-full bg-destructive motion-reduce:animate-none"
                    aria-hidden="true"
                  />
                  <div className="min-w-0 space-y-0.5">
                    <p className="font-semibold text-destructive">{consentBannerTitle}</p>
                    <p className="text-muted-foreground">{consentBannerDetail}</p>
                  </div>
                </div>
              ) : null}

              {/* Adjust pre-join mute state while waiting */}
              <div className="rounded-xl border border-border bg-muted/35 p-4 text-left">
                <p className="text-xs font-medium text-foreground">Your join preferences</p>
                <div className="mt-3 grid grid-cols-2 gap-2">
                  <Button
                    variant={micMuted ? "destructive" : "outline"}
                    size="touch"
                    aria-pressed={micMuted}
                    className="w-full"
                    onClick={() => setMicMuted((prev) => !prev)}
                  >
                    {micMuted ? (
                      <MicOff className="size-4" aria-hidden="true" />
                    ) : (
                      <Mic className="size-4" aria-hidden="true" />
                    )}
                    <span>{micMuted ? "Unmute Mic" : "Mute Mic"}</span>
                  </Button>
                  <Button
                    variant={camMuted ? "destructive" : "outline"}
                    size="touch"
                    aria-pressed={camMuted}
                    className="w-full"
                    onClick={() => setCamMuted((prev) => !prev)}
                  >
                    {camMuted ? (
                      <VideoOff className="size-4" aria-hidden="true" />
                    ) : (
                      <Video className="size-4" aria-hidden="true" />
                    )}
                    <span>{camMuted ? "Start Camera" : "Stop Camera"}</span>
                  </Button>
                </div>
              </div>

              <div className="pt-1">
                <Button
                  variant="outline"
                  size="touch"
                  className="w-full"
                  onClick={() => {
                    setStatusMessage("You left the waiting room.");
                    dispatchMeeting("LEAVE");
                  }}
                >
                  Back to Greenroom
                </Button>
              </div>
            </div>
          </Card>
        ) : null}

        {/* STATE: ADMITTED — the shared fullscreen theater room */}
        {guestTheaterVisible ? (
          <MeetingRoomTheaterSession
            session={guestSession}
            roomId={room.id}
            roomTitle={room.title}
            isGuest
            preview={theaterPreview}
            onLeave={() => void handleLeaveRoom()}
          />
        ) : null}

        {/* TERMINAL STATE: DENIED */}
        {isGuestViewer && meetingState === "denied" ? (
          <Card className="mx-auto max-w-md border-destructive/30 p-6 text-center shadow-xs sm:p-7 dark:shadow-none">
            <div role="alert" className="space-y-4">
              <div className="mx-auto flex size-12 items-center justify-center rounded-xl bg-destructive/12 text-destructive">
                <ShieldAlert className="size-6" aria-hidden="true" />
              </div>
              <div className="space-y-1.5">
                <h1 className="text-xl font-semibold tracking-tight text-foreground">
                  Entry declined by host
                </h1>
                <p className="text-xs text-muted-foreground">
                  {errorMessage ?? "The host declined your request to join this meeting."} Your
                  guest session token and media credentials have been cleared.
                </p>
              </div>
            </div>
          </Card>
        ) : null}

        {/* TERMINAL STATE: ENDED */}
        {isGuestViewer && meetingState === "ended" ? (
          <Card className="mx-auto max-w-md p-6 text-center shadow-xs sm:p-7 dark:shadow-none">
            <div role="status" className="space-y-4">
              <div className="mx-auto flex size-12 items-center justify-center rounded-xl bg-muted text-muted-foreground">
                <PhoneOff className="size-6" aria-hidden="true" />
              </div>
              <div className="space-y-1.5">
                <h1 className="text-xl font-semibold tracking-tight text-foreground">
                  This meeting has ended
                </h1>
                <p className="text-xs text-muted-foreground">
                  {errorMessage ?? `${room.title} is no longer active.`} Your guest session token
                  and media credentials have been cleared.
                </p>
              </div>
            </div>
          </Card>
        ) : null}
      </div>

      {/* Footer */}
      <footer className="mx-auto w-full max-w-3xl text-center text-xs text-muted-foreground">
        <p>Encrypted guest video room · Access expires when this meeting ends.</p>
      </footer>
    </div>
  );
}

export default GuestMeetingView;
