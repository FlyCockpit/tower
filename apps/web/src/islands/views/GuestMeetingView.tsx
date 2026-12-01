import type { MeetingRoomView } from "@tower/contracts";
import {
  GUEST_MEETING_MACHINE,
  type GuestMeetingEvent,
  type GuestMeetingState,
  transition,
} from "@tower/contracts";
import { Badge, Button, Card, cn, Input, Select } from "@tower/ui";
import {
  AlertCircle,
  Clock,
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
  Volume2,
} from "lucide-react";
import { type SyntheticEvent, useCallback, useEffect, useRef, useState } from "react";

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
};

interface GuestJoinResponsePayload {
  status?: "admitted" | "waiting" | "denied";
  admissionState?: "admitted" | "waiting" | "denied";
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
        passcodeRequired: false,
      },
  );

  const initialMachineState = resolveInitialMachineState(meetingId, initialRoom);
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

  // Honest local camera preview state for admitted_preview
  const localVideoRef = useRef<HTMLVideoElement | null>(null);
  const [localCameraActive, setLocalCameraActive] = useState(false);
  const [reloadNonce, setReloadNonce] = useState(0);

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
  }, []);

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

  useEffect(() => {
    if (typeof navigator === "undefined" || !navigator.mediaDevices?.enumerateDevices) {
      return;
    }
    let cancelled = false;

    async function discoverDevices() {
      try {
        const devices = await navigator.mediaDevices.enumerateDevices();
        if (cancelled) return;

        const mics = devices
          .filter((d) => d.kind === "audioinput")
          .map((d, idx) => ({
            deviceId: d.deviceId || `mic-${idx}`,
            label: d.label || `Microphone ${idx + 1}`,
          }));
        const cams = devices
          .filter((d) => d.kind === "videoinput")
          .map((d, idx) => ({
            deviceId: d.deviceId || `cam-${idx}`,
            label: d.label || `Camera ${idx + 1}`,
          }));
        const speakers = devices
          .filter((d) => d.kind === "audiooutput")
          .map((d, idx) => ({
            deviceId: d.deviceId || `speaker-${idx}`,
            label: d.label || `Speaker ${idx + 1}`,
          }));

        if (mics.length > 0) {
          setAudioInputs(mics);
          setSelectedMic(mics[0]?.deviceId ?? "default-mic");
        }
        if (cams.length > 0) {
          setVideoInputs(cams);
          setSelectedCam(cams[0]?.deviceId ?? "default-cam");
        }
        if (speakers.length > 0) {
          setAudioOutputs(speakers);
          setSelectedSpeaker(speakers[0]?.deviceId ?? "default-speaker");
        }
      } catch {
        // Retain safe default device labels when browser restricts enumeration.
      }
    }

    void discoverDevices();
    return () => {
      cancelled = true;
    };
  }, []);

  // Optional local camera preview in admitted_preview — gracefully falls back to avatar tile
  // in headless/no-camera environments with zero errors.
  useEffect(() => {
    if (
      meetingState !== "admitted_preview" ||
      camMuted ||
      typeof navigator === "undefined" ||
      !navigator.mediaDevices?.getUserMedia
    ) {
      setLocalCameraActive(false);
      if (localVideoRef.current) {
        localVideoRef.current.srcObject = null;
      }
      return;
    }

    let cancelled = false;
    let activeStream: MediaStream | null = null;

    async function startLocalCameraPreview() {
      try {
        const videoConstraint: MediaTrackConstraints | boolean =
          selectedCam && selectedCam !== "default-cam"
            ? { deviceId: { ideal: selectedCam } }
            : true;
        const stream = await navigator.mediaDevices.getUserMedia({
          video: videoConstraint,
          audio: false,
        });
        if (cancelled) {
          for (const track of stream.getTracks()) {
            track.stop();
          }
          return;
        }
        activeStream = stream;
        const videoEl = localVideoRef.current;
        if (videoEl) {
          videoEl.srcObject = stream;
          void videoEl.play().catch(() => {
            // Autoplay restrictions in headless browsers fall back silently.
          });
        }
        setLocalCameraActive(true);
      } catch {
        if (!cancelled) {
          setLocalCameraActive(false);
        }
      }
    }

    void startLocalCameraPreview();

    return () => {
      cancelled = true;
      setLocalCameraActive(false);
      if (activeStream) {
        for (const track of activeStream.getTracks()) {
          track.stop();
        }
      }
      if (localVideoRef.current) {
        localVideoRef.current.srcObject = null;
      }
    };
  }, [meetingState, camMuted, selectedCam]);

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
          setErrorMessage(null);
          dispatchMeeting("ADMITTED");
        } else {
          setMediaToken(null);
          setErrorMessage(null);
          dispatchMeeting("QUEUED_LOBBY");
        }
        return;
      }

      const errBody = (await res.json().catch(() => null)) as { error?: string } | null;
      setMediaToken(null);
      setErrorMessage(errBody?.error ?? "Unable to join this meeting right now. Please try again.");
      dispatchMeeting("JOIN_FAILED");
    } catch {
      setMediaToken(null);
      setErrorMessage("Unable to reach the meeting server. Check your connection and try again.");
      dispatchMeeting("JOIN_FAILED");
    }
  }

  const busy = meetingState === "joining";
  const trimmedGuestName = displayName.trim() || "Guest";
  const selectedMicLabel =
    audioInputs.find((d) => d.deviceId === selectedMic)?.label ?? "System Default Microphone";
  const selectedCamLabel =
    videoInputs.find((d) => d.deviceId === selectedCam)?.label ?? "System Default Camera";

  return (
    <div
      className="flex min-h-full flex-col justify-between px-4 py-6 sm:px-6 lg:px-8"
      data-meeting-state={meetingState}
    >
      {/* Top minimal FlyCockpit bar */}
      <header className="mx-auto flex w-full max-w-3xl items-center justify-between gap-3">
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
        <div className="flex items-center gap-2">
          <Badge tone="info" className="hidden sm:inline-flex">
            Cloudflare Realtime
          </Badge>
          <Button
            variant="ghost"
            size="icon-touch"
            aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
            onClick={toggleTheme}
          >
            {dark ? (
              <Sun className="size-4" aria-hidden="true" />
            ) : (
              <Moon className="size-4" aria-hidden="true" />
            )}
          </Button>
        </div>
      </header>

      {/* Main Meeting Card */}
      <div className="mx-auto my-6 w-full max-w-3xl">
        {/* STATE: LOADING */}
        {meetingState === "loading" ? (
          <Card className="mx-auto max-w-lg p-6 text-center shadow-md sm:p-8">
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
        {meetingState === "error" ? (
          <Card className="mx-auto max-w-lg p-6 text-center shadow-md sm:p-8">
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
                <span>Retry</span>
              </Button>
            </div>
          </Card>
        ) : null}

        {/* STATE: GREENROOM / JOINING */}
        {meetingState === "greenroom" || meetingState === "joining" ? (
          <Card className="p-5 shadow-md sm:p-7">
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
                  <Badge tone={room.recordingEnabled ? "warning" : "neutral"}>
                    <Radio className="size-3.5" aria-hidden="true" />
                    <span>{room.recordingEnabled ? "Recording enabled" : "Recording off"}</span>
                  </Badge>
                  {room.passcodeRequired || room.hasPasscode ? (
                    <Badge tone="warning">
                      <Lock className="size-3.5" aria-hidden="true" />
                      <span>Passcode required</span>
                    </Badge>
                  ) : null}
                  <Badge tone="neutral">
                    <Lock className="size-3.5" aria-hidden="true" />
                    <span>Cloudflare Realtime · Managed TURN</span>
                  </Badge>
                </div>
              </div>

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

              <div className="grid grid-cols-1 gap-6 md:grid-cols-12">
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
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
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
                      <span>{camMuted ? "Turn Camera On" : "Turn Camera Off"}</span>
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
                      No account required. Audio: {selectedMicLabel}.
                    </p>
                  </div>
                </form>
              </div>
            </div>
          </Card>
        ) : null}

        {/* STATE: WAITING ROOM */}
        {meetingState === "waiting_room" ? (
          <Card className="mx-auto max-w-lg p-6 shadow-md sm:p-8">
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
                <Badge tone={room.recordingEnabled ? "warning" : "neutral"}>
                  <Radio className="size-3.5" aria-hidden="true" />
                  <span>{room.recordingEnabled ? "Recording enabled" : "Recording off"}</span>
                </Badge>
              </div>

              {/* Adjust pre-join mute state while waiting */}
              <div className="rounded-xl border border-border bg-muted/35 p-4 text-left">
                <p className="text-xs font-medium text-foreground">Your join preferences</p>
                <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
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
                    <span>{micMuted ? "Mic Muted" : "Mic On"}</span>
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
                    <span>{camMuted ? "Camera Off" : "Camera On"}</span>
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

        {/* STATE: ADMITTED PREVIEW (SEC-08 honest media state) */}
        {meetingState === "admitted_preview" ? (
          <Card className="overflow-hidden border-primary/35 shadow-md">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/50 px-4 py-3 sm:px-5">
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <Badge tone={mediaToken ? "info" : "warning"}>
                  {mediaToken
                    ? "Room Admitted · Media Token Ready (RealtimeKit WebRTC SDK standby)"
                    : "Room Admitted · Local Preview Only (RealtimeKit credentials not configured)"}
                </Badge>
                <h1 className="truncate text-sm font-semibold text-foreground">{room.title}</h1>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge tone={room.waitingRoomEnabled ? "neutral" : "info"}>
                  <ShieldCheck className="size-3" aria-hidden="true" />
                  <span>{room.waitingRoomEnabled ? "Waiting room on" : "Open room"}</span>
                </Badge>
                <Badge tone={room.recordingEnabled ? "warning" : "neutral"}>
                  <span>{room.recordingEnabled ? "Recording on" : "Recording off"}</span>
                </Badge>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 bg-background/60 p-4 sm:grid-cols-2 sm:p-5">
              <div className="flex aspect-video flex-col items-center justify-center rounded-xl border border-border bg-card p-4 text-center">
                <div className="flex size-14 items-center justify-center rounded-full bg-accent text-base font-semibold text-primary">
                  {getInitials(room.hostName ?? "Meeting Host")}
                </div>
                <p className="mt-3 text-sm font-medium text-foreground">
                  {room.hostName ?? "Meeting Host"}
                </p>
                <div className="mt-1 flex flex-wrap items-center justify-center gap-1.5">
                  <Badge tone="primary">host</Badge>
                  <Badge tone="neutral">
                    <Volume2 className="size-3" aria-hidden="true" />
                    <span>WebRTC SDK standby</span>
                  </Badge>
                </div>
                <p className="mt-2 max-w-xs text-[11px] text-muted-foreground">
                  Remote participant audio and video streams are inactive until the RealtimeKit
                  WebRTC SDK transport connects.
                </p>
              </div>

              <div className="relative flex aspect-video flex-col items-center justify-center overflow-hidden rounded-xl border border-primary/35 bg-card p-4 text-center">
                <video
                  ref={localVideoRef}
                  autoPlay
                  muted
                  playsInline
                  aria-label="Local camera preview"
                  className={cn(
                    "absolute inset-0 size-full object-cover",
                    (!localCameraActive || camMuted) && "hidden",
                  )}
                />
                {!localCameraActive || camMuted ? (
                  <>
                    <div className="flex size-14 items-center justify-center rounded-full bg-accent text-base font-semibold text-primary">
                      {getInitials(trimmedGuestName)}
                    </div>
                    <p className="mt-3 max-w-full truncate text-sm font-medium text-foreground">
                      {trimmedGuestName} (You)
                    </p>
                    <div className="mt-1 flex flex-wrap items-center justify-center gap-1.5">
                      <Badge tone="neutral">local preview</Badge>
                      {micMuted ? <Badge tone="destructive">Mic muted</Badge> : null}
                      {camMuted ? <Badge tone="neutral">Camera off</Badge> : null}
                    </div>
                  </>
                ) : (
                  <div className="absolute inset-x-3 bottom-3 flex flex-wrap items-center justify-between gap-1.5 rounded-lg bg-background/85 px-2.5 py-1.5 text-left backdrop-blur-xs">
                    <span className="truncate text-xs font-medium text-foreground">
                      {trimmedGuestName} (Local camera preview)
                    </span>
                    <div className="flex items-center gap-1">
                      {micMuted ? <Badge tone="destructive">Muted</Badge> : null}
                      <Badge tone="info">Local preview</Badge>
                    </div>
                  </div>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-center gap-2 border-t border-border bg-card px-4 py-3">
              <Button
                variant={micMuted ? "destructive" : "outline"}
                size="touch"
                aria-pressed={micMuted}
                onClick={() => setMicMuted((prev) => !prev)}
              >
                {micMuted ? (
                  <MicOff className="size-4" aria-hidden="true" />
                ) : (
                  <Mic className="size-4" aria-hidden="true" />
                )}
                <span>{micMuted ? "Unmute" : "Mute"}</span>
              </Button>
              <Button
                variant={camMuted ? "destructive" : "outline"}
                size="touch"
                aria-pressed={camMuted}
                onClick={() => setCamMuted((prev) => !prev)}
              >
                {camMuted ? (
                  <VideoOff className="size-4" aria-hidden="true" />
                ) : (
                  <Video className="size-4" aria-hidden="true" />
                )}
                <span>{camMuted ? "Camera Off" : "Camera On"}</span>
              </Button>
              <Button
                variant="destructive"
                size="touch"
                onClick={() => {
                  const activeGuestToken = guestToken ?? readStoredGuestToken(room.id);
                  if (activeGuestToken) {
                    void fetch(`/api/v1/meetings/${encodeURIComponent(room.id)}/leave`, {
                      method: "POST",
                      headers: { "Content-Type": "application/json" },
                      body: JSON.stringify({ guestToken: activeGuestToken }),
                    }).catch(() => {});
                  }
                  setMediaToken(null);
                  setStatusMessage(`You left ${room.title}. Adjust your devices to rejoin.`);
                  dispatchMeeting("LEAVE");
                }}
              >
                <PhoneOff className="size-4" aria-hidden="true" />
                <span>Leave Room</span>
              </Button>
            </div>
          </Card>
        ) : null}

        {/* TERMINAL STATE: DENIED */}
        {meetingState === "denied" ? (
          <Card className="mx-auto max-w-md border-destructive/30 p-6 text-center shadow-md sm:p-7">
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
        {meetingState === "ended" ? (
          <Card className="mx-auto max-w-md p-6 text-center shadow-md sm:p-7">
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
        <p>
          Powered by Cloudflare Realtime SFU &amp; Managed Anycast TURN · Short-lived guest tokens
          scoped strictly to this room.
        </p>
      </footer>
    </div>
  );
}

export default GuestMeetingView;
