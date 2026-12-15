import type { ChatMessageView, MeetingRoomView } from "@tower/contracts";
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
  MessageSquare,
  Mic,
  MicOff,
  MonitorUp,
  Moon,
  PhoneOff,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  UserCheck,
  Video,
  VideoOff,
  Volume2,
} from "lucide-react";
import { type SyntheticEvent, useCallback, useEffect, useRef, useState } from "react";
import {
  isConcreteMediaDeviceId,
  isRealtimeKitAuthToken,
  TrackAudio,
  TrackVideo,
  useRealtimeMeeting,
} from "../hooks/useRealtimeMeeting.ts";
import { type MeetingChatChannelSummary, MeetingChatPanel } from "./MeetingChatPanel.tsx";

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
        transcriptionEnabled: false,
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
  const [inCallDevicesOpen, setInCallDevicesOpen] = useState(false);
  const [inCallChatOpen, setInCallChatOpen] = useState(false);
  const inCallChatOpenRef = useRef(inCallChatOpen);
  inCallChatOpenRef.current = inCallChatOpen;
  const [chatMessages, setChatMessages] = useState<ChatMessageView[]>([]);
  const [chatChannel, setChatChannel] = useState<MeetingChatChannelSummary | null>(null);
  const [chatLoading, setChatLoading] = useState(false);
  const [chatError, setChatError] = useState<string | null>(null);
  const [chatSending, setChatSending] = useState(false);
  const [chatUnreadCount, setChatUnreadCount] = useState(0);
  const seenChatMessageIdsRef = useRef<Set<string>>(new Set());

  const [nameError, setNameError] = useState<string | null>(null);
  const [passcodeError, setPasscodeError] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [guestToken, setGuestToken] = useState<string | null>(null);
  const [mediaToken, setMediaToken] = useState<string | null>(null);
  const [mediaConfigured, setMediaConfigured] = useState<boolean | undefined>(undefined);
  const [selfParticipantId, setSelfParticipantId] = useState<string | null>(null);

  // Honest local camera preview + preview screen share state for admitted_preview
  const localVideoRef = useRef<HTMLVideoElement | null>(null);
  const previewScreenStreamRef = useRef<MediaStream | null>(null);
  const [previewScreenTrack, setPreviewScreenTrack] = useState<MediaStreamTrack | null>(null);
  const [previewScreenError, setPreviewScreenError] = useState<string | null>(null);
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

  const stopPreviewScreenShare = useCallback(() => {
    if (previewScreenStreamRef.current) {
      for (const track of previewScreenStreamRef.current.getTracks()) {
        track.onended = null;
        track.stop();
      }
      previewScreenStreamRef.current = null;
    }
    setPreviewScreenTrack(null);
  }, []);

  const clearGuestSessionCredentials = useCallback(
    (roomId: string) => {
      clearStoredGuestToken(roomId);
      setGuestToken(null);
      setMediaToken(null);
      setMediaConfigured(undefined);
      setSelfParticipantId(null);
      stopPreviewScreenShare();
    },
    [stopPreviewScreenShare],
  );

  const liveMediaToken =
    meetingState === "admitted_preview" && isRealtimeKitAuthToken(mediaToken, mediaConfigured)
      ? mediaToken
      : null;

  const rtk = useRealtimeMeeting({
    authToken: liveMediaToken,
    enabled: Boolean(liveMediaToken),
    initialAudio: !micMuted,
    initialVideo: !camMuted,
    initialCameraDeviceId: selectedCam,
    initialMicrophoneDeviceId: selectedMic,
    initialSpeakerDeviceId: selectedSpeaker,
    onKickedOrLeft: (reason) => {
      if (reason === "ended") {
        clearGuestSessionCredentials(room.id);
        setErrorMessage("This meeting was ended by the host.");
        dispatchMeeting("ROOM_ENDED");
      } else if (reason === "kicked") {
        clearGuestSessionCredentials(room.id);
        setErrorMessage("You were removed from this meeting by the host.");
        dispatchMeeting("DENIED");
      }
    },
  });

  const rtkConnected = rtk.connectionState === "connected";
  const rtkManagingMedia = Boolean(liveMediaToken && rtk.connectionState !== "error");

  const fetchGuestChatMessages = useCallback(
    async (silent = false) => {
      const activeGuestToken = guestToken ?? readStoredGuestToken(room.id);
      if (!activeGuestToken || !room.id) return;
      if (!silent) {
        setChatLoading(true);
        setChatError(null);
      }
      try {
        const res = await fetch(`/api/v1/meetings/${encodeURIComponent(room.id)}/messages`, {
          headers: {
            Accept: "application/json",
            "X-Tower-Guest-Token": activeGuestToken,
          },
          cache: "no-store",
        });
        if (res.status === 409) {
          clearGuestSessionCredentials(room.id);
          setErrorMessage("This meeting has ended.");
          dispatchMeeting("ROOM_ENDED");
          return;
        }
        const data = (await res.json().catch(() => null)) as {
          channel?: MeetingChatChannelSummary | null;
          messages?: ChatMessageView[];
          error?: string;
        } | null;
        if (!res.ok) {
          if (!silent) {
            setChatError(data?.error ?? "Unable to load meeting chat.");
          }
          return;
        }
        const incoming = Array.isArray(data?.messages) ? data.messages : [];
        const selfAuthorId = selfParticipantId ? `guest:${selfParticipantId}` : null;
        let newUnread = 0;
        for (const msg of incoming) {
          if (!seenChatMessageIdsRef.current.has(msg.id)) {
            seenChatMessageIdsRef.current.add(msg.id);
            if (!inCallChatOpenRef.current && msg.authorId !== selfAuthorId) {
              newUnread += 1;
            }
          }
        }
        if (newUnread > 0) {
          setChatUnreadCount((n) => n + newUnread);
        }
        setChatChannel(data?.channel ?? null);
        setChatMessages(incoming);
        setChatError(null);
      } catch {
        if (!silent) {
          setChatError("Unable to load meeting chat.");
        }
      } finally {
        if (!silent) {
          setChatLoading(false);
        }
      }
    },
    [guestToken, room.id, selfParticipantId, clearGuestSessionCredentials, dispatchMeeting],
  );

  const handleSendGuestChatMessage = useCallback(
    async (body: string): Promise<boolean> => {
      const activeGuestToken = guestToken ?? readStoredGuestToken(room.id);
      if (!activeGuestToken || !room.id) return false;
      setChatSending(true);
      setChatError(null);
      try {
        const res = await fetch(`/api/v1/meetings/${encodeURIComponent(room.id)}/messages`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
            "X-Tower-Guest-Token": activeGuestToken,
          },
          body: JSON.stringify({ body }),
        });
        if (res.status === 409) {
          clearGuestSessionCredentials(room.id);
          setErrorMessage("This meeting has ended.");
          dispatchMeeting("ROOM_ENDED");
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
        if (data?.channel) {
          setChatChannel(data.channel);
        }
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
    [guestToken, room.id, clearGuestSessionCredentials, dispatchMeeting],
  );

  useEffect(() => {
    if (meetingState !== "admitted_preview") {
      setInCallDevicesOpen(false);
      setInCallChatOpen(false);
      setChatMessages([]);
      setChatChannel(null);
      setChatError(null);
      setChatUnreadCount(0);
      seenChatMessageIdsRef.current.clear();
      return;
    }
    void fetchGuestChatMessages(false);
    if (typeof window === "undefined") return;
    const intervalId = window.setInterval(() => {
      void fetchGuestChatMessages(true);
    }, 3_500);
    return () => {
      window.clearInterval(intervalId);
    };
  }, [meetingState, fetchGuestChatMessages]);

  useEffect(() => {
    if (!rtkConnected) return;
    if (rtk.devices.cameras.length > 0) {
      setVideoInputs(rtk.devices.cameras);
    }
    if (rtk.devices.microphones.length > 0) {
      setAudioInputs(rtk.devices.microphones);
    }
    if (rtk.devices.speakers.length > 0) {
      setAudioOutputs(rtk.devices.speakers);
    }
    if (rtk.devices.selectedCameraId) {
      setSelectedCam(rtk.devices.selectedCameraId);
    }
    if (rtk.devices.selectedMicrophoneId) {
      setSelectedMic(rtk.devices.selectedMicrophoneId);
    }
    if (rtk.devices.selectedSpeakerId) {
      setSelectedSpeaker(rtk.devices.selectedSpeakerId);
    }
  }, [rtkConnected, rtk.devices]);

  const effectiveVideoInputs =
    rtkConnected && rtk.devices.cameras.length > 0 ? rtk.devices.cameras : videoInputs;
  const effectiveAudioInputs =
    rtkConnected && rtk.devices.microphones.length > 0 ? rtk.devices.microphones : audioInputs;
  const effectiveAudioOutputs =
    rtkConnected && rtk.devices.speakers.length > 0 ? rtk.devices.speakers : audioOutputs;
  const effectiveSelectedCam =
    rtkConnected && rtk.devices.selectedCameraId ? rtk.devices.selectedCameraId : selectedCam;
  const effectiveSelectedMic =
    rtkConnected && rtk.devices.selectedMicrophoneId
      ? rtk.devices.selectedMicrophoneId
      : selectedMic;
  const effectiveSelectedSpeaker =
    rtkConnected && rtk.devices.selectedSpeakerId ? rtk.devices.selectedSpeakerId : selectedSpeaker;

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

  // Clean up preview screen share when leaving admitted state, switching to RealtimeKit, or unmounting
  useEffect(() => {
    if (meetingState !== "admitted_preview" || rtkManagingMedia) {
      stopPreviewScreenShare();
      setPreviewScreenError(null);
    }
  }, [meetingState, rtkManagingMedia, stopPreviewScreenShare]);

  useEffect(() => {
    return () => {
      stopPreviewScreenShare();
    };
  }, [stopPreviewScreenShare]);

  // Best-effort leave notification if guest closes tab while admitted
  useEffect(() => {
    if (meetingState !== "admitted_preview" || typeof window === "undefined") return;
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
  }, [meetingState, guestToken, room.id]);

  // Optional local camera preview in admitted_preview (preview mode only — never double-claims camera when RealtimeKit is active)
  useEffect(() => {
    if (
      meetingState !== "admitted_preview" ||
      rtkManagingMedia ||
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
        const videoConstraint: MediaTrackConstraints | boolean = isConcreteMediaDeviceId(
          selectedCam,
        )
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
        void refreshGuestDevices(stream);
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
  }, [meetingState, rtkManagingMedia, camMuted, selectedCam, refreshGuestDevices]);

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

  async function handleTogglePreviewScreenShare() {
    setPreviewScreenError(null);
    if (previewScreenTrack) {
      stopPreviewScreenShare();
      return;
    }
    if (typeof navigator === "undefined" || !navigator.mediaDevices?.getDisplayMedia) {
      setPreviewScreenError("Screen sharing is not supported in this browser.");
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
      const videoTrack = stream.getVideoTracks()[0] ?? null;
      if (!videoTrack) {
        for (const t of stream.getTracks()) t.stop();
        return;
      }
      previewScreenStreamRef.current = stream;
      videoTrack.onended = () => {
        stopPreviewScreenShare();
      };
      setPreviewScreenTrack(videoTrack);
    } catch {
      setPreviewScreenError("Screen share canceled or permission denied.");
    }
  }

  async function handleLeaveRoom() {
    stopPreviewScreenShare();
    const activeGuestToken = guestToken ?? readStoredGuestToken(room.id);
    await Promise.allSettled([
      rtk.leaveMeeting(),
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

  const busy = meetingState === "joining";
  const trimmedGuestName = displayName.trim() || "Guest";
  const selectedMicLabel =
    audioInputs.find((d) => d.deviceId === selectedMic)?.label ?? "System Default Microphone";
  const selectedCamLabel =
    videoInputs.find((d) => d.deviceId === selectedCam)?.label ?? "System Default Camera";

  const effectiveMicMuted = rtkConnected ? !rtk.self.audioEnabled : micMuted;
  const effectiveCamMuted = rtkConnected ? !rtk.self.videoEnabled : camMuted;
  const effectiveSharing = rtkConnected ? rtk.self.screenShareEnabled : previewScreenTrack !== null;

  const remoteParticipants = rtk.remoteParticipants.filter((p) => {
    if (rtk.self.id && p.id === rtk.self.id) return false;
    if (selfParticipantId && p.customParticipantId === selfParticipantId) return false;
    return true;
  });

  const spotlightScreenShare = rtkConnected
    ? rtk.activeScreenShare
    : previewScreenTrack
      ? {
          participantId: selfParticipantId ?? "self",
          participantName: trimmedGuestName,
          isSelf: true,
          videoTrack: previewScreenTrack,
          audioTrack: null,
        }
      : null;

  const callMediaNotice = rtk.error ?? rtk.screenShareError ?? previewScreenError;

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
    >
      {/* Top minimal FlyCockpit bar */}
      <header
        className={cn(
          "mx-auto flex w-full items-center justify-between gap-3",
          meetingState === "admitted_preview" ? "max-w-5xl" : "max-w-3xl",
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
          meetingState === "admitted_preview" ? "max-w-5xl" : "max-w-3xl",
        )}
      >
        {/* STATE: LOADING */}
        {meetingState === "loading" ? (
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
        {meetingState === "error" ? (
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
        {meetingState === "greenroom" || meetingState === "joining" ? (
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
        {meetingState === "waiting_room" ? (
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

        {/* STATE: ADMITTED (Live WebRTC or Local Preview Fallback) */}
        {meetingState === "admitted_preview" ? (
          <Card className="overflow-hidden border-primary/35 shadow-xs dark:shadow-none">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/50 px-4 py-3 sm:px-5">
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <Badge
                  tone={
                    rtkConnected
                      ? "success"
                      : rtk.connectionState === "error"
                        ? "destructive"
                        : liveMediaToken
                          ? "info"
                          : "warning"
                  }
                >
                  {rtkConnected
                    ? "Connected · Live"
                    : rtk.connectionState === "connecting"
                      ? "Connecting…"
                      : rtk.connectionState === "error"
                        ? "Connection interrupted"
                        : liveMediaToken
                          ? "Connecting to room…"
                          : "Local Preview Mode"}
                </Badge>
                <h1 className="truncate text-sm font-semibold text-foreground">{room.title}</h1>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge tone={room.waitingRoomEnabled ? "neutral" : "info"}>
                  <ShieldCheck className="size-3" aria-hidden="true" />
                  <span>{room.waitingRoomEnabled ? "Waiting room on" : "Open room"}</span>
                </Badge>
                <Badge tone={recordingActive ? "destructive" : "neutral"}>
                  <span>{recordingActive ? "Recording active" : "Recording off"}</span>
                </Badge>
                {transcriptionActive ? (
                  <Badge tone="warning">
                    <FileText className="size-3" aria-hidden="true" />
                    <span>AI transcription</span>
                  </Badge>
                ) : null}
              </div>
            </div>

            {consentBannerTitle ? (
              <div
                role="status"
                aria-live="polite"
                data-consent-banner="live-call"
                className="flex flex-wrap items-center gap-2.5 border-b border-destructive/35 bg-destructive/12 px-4 py-2.5 text-xs text-foreground sm:px-5"
              >
                <span
                  className="size-2.5 shrink-0 animate-pulse rounded-full bg-destructive motion-reduce:animate-none"
                  aria-hidden="true"
                />
                <span className="font-semibold text-destructive">{consentBannerTitle}</span>
                <span className="text-muted-foreground">{consentBannerDetail}</span>
              </div>
            ) : null}

            {rtk.autoplayBlocked ? (
              <div
                role="status"
                className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-accent/50 px-4 py-2.5 text-xs text-foreground sm:px-5"
              >
                <span className="flex items-center gap-2 font-medium">
                  <Volume2 className="size-4 shrink-0 text-primary" aria-hidden="true" />
                  <span>Your browser paused call audio until you interact with the page.</span>
                </span>
                <Button
                  variant="primary"
                  size="sm"
                  className="min-h-11"
                  onClick={() => void rtk.unlockAudio()}
                >
                  <Volume2 className="size-3.5" aria-hidden="true" />
                  <span>Enable Call Audio</span>
                </Button>
              </div>
            ) : null}

            {callMediaNotice ? (
              <div
                role="alert"
                className="border-b border-destructive/25 bg-destructive/10 px-4 py-2 text-xs font-medium text-destructive sm:px-5"
              >
                {callMediaNotice}
              </div>
            ) : null}

            {/* Active Screen Share Spotlight Stage */}
            {spotlightScreenShare ? (
              <div className="border-b border-border bg-background/80 p-4 sm:p-5">
                <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2 text-xs font-semibold text-foreground">
                    <MonitorUp className="size-4 shrink-0 text-primary" aria-hidden="true" />
                    <span className="truncate">
                      {spotlightScreenShare.isSelf
                        ? `${trimmedGuestName} is sharing their screen (You)`
                        : `${spotlightScreenShare.participantName} is sharing their screen`}
                    </span>
                    {!rtkConnected ? <Badge tone="neutral">Local Preview</Badge> : null}
                  </div>
                  {spotlightScreenShare.isSelf ? (
                    <Button
                      variant="destructive"
                      size="sm"
                      className="min-h-11"
                      onClick={() => {
                        if (rtkConnected) {
                          void rtk.toggleScreenShare();
                        } else {
                          stopPreviewScreenShare();
                        }
                      }}
                    >
                      <MonitorUp className="size-3.5" aria-hidden="true" />
                      <span>Stop Sharing</span>
                    </Button>
                  ) : null}
                </div>
                <div className="relative aspect-video w-full overflow-hidden rounded-xl border border-primary/35 bg-black/90">
                  <TrackVideo
                    track={spotlightScreenShare.videoTrack}
                    muted={spotlightScreenShare.isSelf}
                    className="size-full object-contain"
                    ariaLabel={`${spotlightScreenShare.participantName} shared screen`}
                  />
                  {!spotlightScreenShare.isSelf && spotlightScreenShare.audioTrack ? (
                    <TrackAudio
                      track={spotlightScreenShare.audioTrack}
                      sinkId={effectiveSelectedSpeaker}
                      unlockNonce={rtk.audioUnlockNonce}
                      onAutoplayBlocked={rtk.reportAutoplayBlocked}
                    />
                  ) : null}
                </div>
              </div>
            ) : null}

            {/* Multi-Party Video Grid */}
            <div className="grid grid-cols-1 gap-3 bg-background/60 p-4 sm:grid-cols-2 sm:p-5">
              {/* Self Guest Tile */}
              <div className="relative flex aspect-video flex-col items-center justify-center overflow-hidden rounded-xl border border-primary/35 bg-card p-4 text-center">
                {rtkConnected ? (
                  <TrackVideo
                    track={rtk.self.videoTrack}
                    muted
                    ariaLabel={`${trimmedGuestName} camera`}
                    className={cn(
                      "absolute inset-0 size-full object-cover",
                      rtk.self.videoEnabled && rtk.self.videoTrack ? "block" : "hidden",
                    )}
                  />
                ) : (
                  <video
                    ref={localVideoRef}
                    autoPlay
                    muted
                    playsInline
                    aria-label="Local camera preview"
                    className={cn(
                      "absolute inset-0 size-full object-cover",
                      (!localCameraActive || effectiveCamMuted) && "hidden",
                    )}
                  />
                )}
                {(
                  rtkConnected
                    ? !rtk.self.videoEnabled || !rtk.self.videoTrack
                    : !localCameraActive || effectiveCamMuted
                ) ? (
                  <>
                    <div className="flex size-14 items-center justify-center rounded-full bg-accent text-base font-semibold text-primary">
                      {getInitials(trimmedGuestName)}
                    </div>
                    <p className="mt-3 max-w-full truncate text-sm font-medium text-foreground">
                      {trimmedGuestName} (You)
                    </p>
                  </>
                ) : null}
                <div className="relative z-10 mt-auto flex flex-wrap items-center justify-center gap-1.5 rounded-lg bg-background/85 px-2.5 py-1 backdrop-blur-xs">
                  <span className="max-w-36 truncate text-xs font-medium text-foreground">
                    {trimmedGuestName}
                  </span>
                  <Badge tone="primary">You</Badge>
                  {!rtkConnected ? <Badge tone="neutral">Local preview</Badge> : null}
                  {effectiveMicMuted ? <Badge tone="destructive">Muted</Badge> : null}
                  {effectiveCamMuted ? <Badge tone="warning">Camera off</Badge> : null}
                  {effectiveSharing ? <Badge tone="info">Sharing screen</Badge> : null}
                </div>
              </div>

              {/* Remote Participants (Live RealtimeKit or Standby Host Card) */}
              {rtkConnected ? (
                remoteParticipants.length > 0 ? (
                  remoteParticipants.map((participant) => (
                    <div
                      key={participant.id}
                      className="relative flex aspect-video flex-col items-center justify-center overflow-hidden rounded-xl border border-border bg-card p-4 text-center"
                    >
                      {participant.videoEnabled && participant.videoTrack ? (
                        <TrackVideo
                          track={participant.videoTrack}
                          muted
                          ariaLabel={`${participant.name} video`}
                          className="absolute inset-0 size-full object-cover"
                        />
                      ) : (
                        <>
                          <div className="flex size-14 items-center justify-center rounded-full bg-accent text-base font-semibold text-primary">
                            {getInitials(participant.name)}
                          </div>
                          <p className="mt-3 max-w-full truncate text-sm font-medium text-foreground">
                            {participant.name}
                          </p>
                        </>
                      )}
                      {participant.audioTrack ? (
                        <TrackAudio
                          track={participant.audioTrack}
                          sinkId={effectiveSelectedSpeaker}
                          unlockNonce={rtk.audioUnlockNonce}
                          onAutoplayBlocked={rtk.reportAutoplayBlocked}
                        />
                      ) : null}
                      <div className="relative z-10 mt-auto flex flex-wrap items-center justify-center gap-1.5 rounded-lg bg-background/85 px-2.5 py-1 backdrop-blur-xs">
                        {participant.videoEnabled && participant.videoTrack ? (
                          <span className="max-w-36 truncate text-xs font-medium text-foreground">
                            {participant.name}
                          </span>
                        ) : null}
                        <Badge tone={participant.isHost ? "primary" : "neutral"}>
                          {participant.isHost ? "host" : "participant"}
                        </Badge>
                        {!participant.audioEnabled ? <Badge tone="destructive">Muted</Badge> : null}
                        {participant.screenShareEnabled ? (
                          <Badge tone="info">Sharing screen</Badge>
                        ) : null}
                      </div>
                    </div>
                  ))
                ) : (
                  <div className="flex aspect-video flex-col items-center justify-center rounded-xl border border-border bg-card p-4 text-center">
                    <div className="flex size-14 items-center justify-center rounded-full bg-accent text-base font-semibold text-primary">
                      {getInitials(room.hostName ?? "Meeting Host")}
                    </div>
                    <p className="mt-3 text-sm font-medium text-foreground">
                      {room.hostName ?? "Meeting Host"}
                    </p>
                    <div className="mt-1 flex flex-wrap items-center justify-center gap-1.5">
                      <Badge tone="success">Connected</Badge>
                    </div>
                    <p className="mt-2 max-w-xs text-[11px] text-muted-foreground">
                      Waiting for other participants to join.
                    </p>
                  </div>
                )
              ) : (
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
                      <span>
                        {rtk.connectionState === "connecting" ? "Connecting…" : "Preview mode"}
                      </span>
                    </Badge>
                  </div>
                  <p className="mt-2 max-w-xs text-[11px] text-muted-foreground">
                    {rtk.connectionState === "connecting"
                      ? "Connecting to the meeting room…"
                      : "Live audio and video are not enabled on this server yet. You are viewing a local camera preview."}
                  </p>
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-center gap-2 border-t border-border bg-card px-4 py-3">
              <Button
                variant={effectiveMicMuted ? "destructive" : "outline"}
                size="touch"
                aria-pressed={effectiveMicMuted}
                onClick={() => {
                  if (rtkConnected) {
                    const nextMuted = !effectiveMicMuted;
                    setMicMuted(nextMuted);
                    void rtk.setAudioEnabled(!nextMuted);
                  } else {
                    setMicMuted((prev) => !prev);
                  }
                }}
              >
                {effectiveMicMuted ? (
                  <MicOff className="size-4" aria-hidden="true" />
                ) : (
                  <Mic className="size-4" aria-hidden="true" />
                )}
                <span>{effectiveMicMuted ? "Unmute Mic" : "Mute Mic"}</span>
              </Button>
              <Button
                variant={effectiveCamMuted ? "destructive" : "outline"}
                size="touch"
                aria-pressed={effectiveCamMuted}
                onClick={() => {
                  if (rtkConnected) {
                    const nextMuted = !effectiveCamMuted;
                    setCamMuted(nextMuted);
                    void rtk.setVideoEnabled(!nextMuted);
                  } else {
                    setCamMuted((prev) => !prev);
                  }
                }}
              >
                {effectiveCamMuted ? (
                  <VideoOff className="size-4" aria-hidden="true" />
                ) : (
                  <Video className="size-4" aria-hidden="true" />
                )}
                <span>{effectiveCamMuted ? "Start Camera" : "Stop Camera"}</span>
              </Button>
              <Button
                variant={effectiveSharing ? "primary" : "outline"}
                size="touch"
                aria-pressed={effectiveSharing}
                onClick={() => {
                  if (rtkConnected) {
                    void rtk.toggleScreenShare();
                  } else {
                    void handleTogglePreviewScreenShare();
                  }
                }}
              >
                <MonitorUp className="size-4" aria-hidden="true" />
                <span>{effectiveSharing ? "Stop Share" : "Share Screen"}</span>
              </Button>
              <Button
                variant={inCallChatOpen ? "secondary" : "outline"}
                size="touch"
                aria-expanded={inCallChatOpen}
                aria-controls="guest-call-meeting-chat"
                onClick={() => {
                  const nextOpen = !inCallChatOpen;
                  setInCallChatOpen(nextOpen);
                  if (nextOpen) {
                    setChatUnreadCount(0);
                    void fetchGuestChatMessages(false);
                  }
                }}
              >
                <MessageSquare className="size-4" aria-hidden="true" />
                <span>Chat</span>
                {chatUnreadCount > 0 && !inCallChatOpen ? (
                  <Badge tone="primary">{chatUnreadCount}</Badge>
                ) : null}
              </Button>
              <Button
                variant={inCallDevicesOpen ? "secondary" : "outline"}
                size="touch"
                aria-expanded={inCallDevicesOpen}
                aria-controls="guest-call-device-settings"
                onClick={() => {
                  const nextOpen = !inCallDevicesOpen;
                  setInCallDevicesOpen(nextOpen);
                  if (nextOpen) {
                    if (rtkConnected) {
                      void rtk.refreshDevices();
                    } else {
                      void refreshGuestDevices();
                    }
                  }
                }}
              >
                <SlidersHorizontal className="size-4" aria-hidden="true" />
                <span>Devices</span>
              </Button>
              <Button variant="destructive" size="touch" onClick={() => void handleLeaveRoom()}>
                <PhoneOff className="size-4" aria-hidden="true" />
                <span>Leave Room</span>
              </Button>
            </div>
            {inCallDevicesOpen ? (
              <div
                id="guest-call-device-settings"
                className="grid grid-cols-1 gap-3 border-t border-border bg-muted/30 px-4 py-3 sm:grid-cols-3 sm:px-5"
              >
                <Select
                  label="Camera"
                  value={effectiveSelectedCam}
                  disabled={rtk.switchingDevice === "camera"}
                  onChange={(e) => {
                    const nextId = e.target.value;
                    setSelectedCam(nextId);
                    if (rtkConnected) {
                      void rtk.setCameraDevice(nextId);
                    }
                  }}
                >
                  {effectiveVideoInputs.map((device) => (
                    <option key={device.deviceId} value={device.deviceId}>
                      {device.label}
                    </option>
                  ))}
                </Select>

                <Select
                  label="Microphone"
                  value={effectiveSelectedMic}
                  disabled={rtk.switchingDevice === "microphone"}
                  onChange={(e) => {
                    const nextId = e.target.value;
                    setSelectedMic(nextId);
                    if (rtkConnected) {
                      void rtk.setMicrophoneDevice(nextId);
                    }
                  }}
                >
                  {effectiveAudioInputs.map((device) => (
                    <option key={device.deviceId} value={device.deviceId}>
                      {device.label}
                    </option>
                  ))}
                </Select>

                <Select
                  label="Speaker output"
                  value={effectiveSelectedSpeaker}
                  disabled={rtk.switchingDevice === "speaker"}
                  onChange={(e) => {
                    const nextId = e.target.value;
                    setSelectedSpeaker(nextId);
                    if (rtkConnected) {
                      void rtk.setSpeakerDevice(nextId);
                    }
                  }}
                >
                  {effectiveAudioOutputs.map((device) => (
                    <option key={device.deviceId} value={device.deviceId}>
                      {device.label}
                    </option>
                  ))}
                </Select>
              </div>
            ) : null}
            {inCallChatOpen ? (
              <MeetingChatPanel
                id="guest-call-meeting-chat"
                messages={chatMessages}
                channel={chatChannel}
                loading={chatLoading}
                error={chatError}
                sending={chatSending}
                currentAuthorId={selfParticipantId ? `guest:${selfParticipantId}` : null}
                isGuest
                onSendMessage={handleSendGuestChatMessage}
                onRefresh={() => void fetchGuestChatMessages(false)}
                onClose={() => setInCallChatOpen(false)}
              />
            ) : null}
          </Card>
        ) : null}

        {/* TERMINAL STATE: DENIED */}
        {meetingState === "denied" ? (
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
        {meetingState === "ended" ? (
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
