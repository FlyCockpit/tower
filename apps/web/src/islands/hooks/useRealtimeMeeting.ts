import { createElement, useCallback, useEffect, useRef, useState } from "react";

export type RealtimeConnectionState = "idle" | "connecting" | "connected" | "error";

export interface RealtimeSelfState {
  id: string | null;
  customParticipantId: string | null;
  name: string;
  audioEnabled: boolean;
  videoEnabled: boolean;
  screenShareEnabled: boolean;
  videoTrack: MediaStreamTrack | null;
  screenShareTrack: MediaStreamTrack | null;
}

export interface RealtimeRemoteParticipant {
  id: string;
  customParticipantId?: string;
  name: string;
  isHost: boolean;
  audioEnabled: boolean;
  videoEnabled: boolean;
  screenShareEnabled: boolean;
  videoTrack: MediaStreamTrack | null;
  audioTrack: MediaStreamTrack | null;
  screenShareVideoTrack: MediaStreamTrack | null;
  screenShareAudioTrack: MediaStreamTrack | null;
}

export interface RealtimeActiveScreenShare {
  participantId: string;
  participantName: string;
  isSelf: boolean;
  videoTrack: MediaStreamTrack;
  audioTrack: MediaStreamTrack | null;
}

export interface UseRealtimeMeetingOptions {
  authToken: string | null;
  enabled: boolean;
  initialAudio: boolean;
  initialVideo: boolean;
  onKickedOrLeft?: (reason: string) => void;
}

export interface UseRealtimeMeetingResult {
  connectionState: RealtimeConnectionState;
  error: string | null;
  screenShareError: string | null;
  autoplayBlocked: boolean;
  audioUnlockNonce: number;
  unlockAudio: () => Promise<void>;
  reportAutoplayBlocked: () => void;
  self: RealtimeSelfState;
  remoteParticipants: RealtimeRemoteParticipant[];
  activeScreenShare: RealtimeActiveScreenShare | null;
  setAudioEnabled: (enabled: boolean) => Promise<void>;
  setVideoEnabled: (enabled: boolean) => Promise<void>;
  toggleScreenShare: () => Promise<void>;
  leaveMeeting: () => Promise<void>;
}

/**
 * Structural interfaces matching `@cloudflare/realtimekit` v2 so the hook
 * never has any static import from the SDK and code-splits cleanly for SSR.
 */
interface RtkEmitter {
  on(event: string, listener: (...args: unknown[]) => void): unknown;
  off(event: string, listener: (...args: unknown[]) => void): unknown;
}

interface RtkScreenShareTracks {
  audio?: MediaStreamTrack | null;
  video?: MediaStreamTrack | null;
}

interface RtkParticipantLike extends RtkEmitter {
  id: string;
  customParticipantId?: string;
  name: string;
  isHost: boolean;
  audioEnabled: boolean;
  videoEnabled: boolean;
  screenShareEnabled: boolean;
  videoTrack?: MediaStreamTrack | null;
  audioTrack?: MediaStreamTrack | null;
  screenShareTracks?: RtkScreenShareTracks | null;
}

interface RtkParticipantMapLike extends RtkEmitter {
  toArray(): RtkParticipantLike[];
}

interface RtkSelfLike extends RtkEmitter {
  id: string;
  customParticipantId?: string;
  name: string;
  audioEnabled: boolean;
  videoEnabled: boolean;
  screenShareEnabled: boolean;
  videoTrack?: MediaStreamTrack | null;
  screenShareTracks?: RtkScreenShareTracks | null;
  enableAudio(): Promise<void>;
  disableAudio(): Promise<void>;
  enableVideo(): Promise<void>;
  disableVideo(): Promise<void>;
  enableScreenShare(): Promise<void>;
  disableScreenShare(): Promise<void>;
  playAudio(): Promise<void>;
}

interface RtkClientLike {
  join(): Promise<void>;
  leave(): Promise<void>;
  readonly self: RtkSelfLike;
  readonly participants: {
    readonly joined: RtkParticipantMapLike;
  };
}

interface RtkClientStatic {
  init(options: {
    authToken: string;
    defaults?: {
      audio?: boolean;
      video?: boolean;
    };
  }): Promise<RtkClientLike>;
}

const EMPTY_SELF: RealtimeSelfState = {
  id: null,
  customParticipantId: null,
  name: "You",
  audioEnabled: false,
  videoEnabled: false,
  screenShareEnabled: false,
  videoTrack: null,
  screenShareTrack: null,
};

function getLiveTrack(track: MediaStreamTrack | null | undefined): MediaStreamTrack | null {
  if (!track) return null;
  if (track.readyState === "ended") return null;
  return track;
}

function describeError(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message.trim();
  }
  if (typeof err === "string" && err.trim().length > 0) {
    return err.trim();
  }
  return fallback;
}

/**
 * Distinguishes real Cloudflare RealtimeKit JWT auth tokens from preview-mode
 * opaque tokens (`gst_...`, `lby_...`).
 */
export function isRealtimeKitAuthToken(
  token: string | null | undefined,
  configured?: boolean,
): token is string {
  if (typeof token !== "string") return false;
  const trimmed = token.trim();
  if (trimmed.length === 0) return false;
  if (trimmed.startsWith("gst_") || trimmed.startsWith("lby_")) return false;
  if (configured === false) return false;
  if (configured === true) return true;
  return trimmed.split(".").length === 3;
}

export function useRealtimeMeeting({
  authToken,
  enabled,
  initialAudio,
  initialVideo,
  onKickedOrLeft,
}: UseRealtimeMeetingOptions): UseRealtimeMeetingResult {
  const [connectionState, setConnectionState] = useState<RealtimeConnectionState>("idle");
  const [error, setError] = useState<string | null>(null);
  const [screenShareError, setScreenShareError] = useState<string | null>(null);
  const [autoplayBlocked, setAutoplayBlocked] = useState(false);
  const [audioUnlockNonce, setAudioUnlockNonce] = useState(0);
  const [selfState, setSelfState] = useState<RealtimeSelfState>(EMPTY_SELF);
  const [remoteParticipants, setRemoteParticipants] = useState<RealtimeRemoteParticipant[]>([]);
  const [activeScreenShare, setActiveScreenShare] = useState<RealtimeActiveScreenShare | null>(
    null,
  );

  const meetingRef = useRef<RtkClientLike | null>(null);
  const userInitiatedLeaveRef = useRef(false);
  const initialAudioRef = useRef(initialAudio);
  const initialVideoRef = useRef(initialVideo);
  const onKickedOrLeftRef = useRef(onKickedOrLeft);

  initialAudioRef.current = initialAudio;
  initialVideoRef.current = initialVideo;
  onKickedOrLeftRef.current = onKickedOrLeft;

  const syncFromMeeting = useCallback((meeting: RtkClientLike) => {
    const self = meeting.self;
    const selfVideoTrack = self.videoEnabled ? getLiveTrack(self.videoTrack) : null;
    const selfScreenVideoTrack = self.screenShareEnabled
      ? getLiveTrack(self.screenShareTracks?.video)
      : null;
    const selfScreenAudioTrack = self.screenShareEnabled
      ? getLiveTrack(self.screenShareTracks?.audio)
      : null;

    const nextSelf: RealtimeSelfState = {
      id: self.id || null,
      customParticipantId: self.customParticipantId || null,
      name: self.name?.trim() || "You",
      audioEnabled: Boolean(self.audioEnabled),
      videoEnabled: Boolean(self.videoEnabled),
      screenShareEnabled: Boolean(self.screenShareEnabled),
      videoTrack: selfVideoTrack,
      screenShareTrack: selfScreenVideoTrack,
    };

    const joinedList = meeting.participants.joined.toArray();
    const nextRemotes: RealtimeRemoteParticipant[] = [];
    for (const participant of joinedList) {
      if (!participant || participant.id === self.id) continue;
      nextRemotes.push({
        id: participant.id,
        customParticipantId: participant.customParticipantId || undefined,
        name: participant.name?.trim() || "Participant",
        isHost: Boolean(participant.isHost),
        audioEnabled: Boolean(participant.audioEnabled),
        videoEnabled: Boolean(participant.videoEnabled),
        screenShareEnabled: Boolean(participant.screenShareEnabled),
        videoTrack: participant.videoEnabled ? getLiveTrack(participant.videoTrack) : null,
        audioTrack: participant.audioEnabled ? getLiveTrack(participant.audioTrack) : null,
        screenShareVideoTrack: participant.screenShareEnabled
          ? getLiveTrack(participant.screenShareTracks?.video)
          : null,
        screenShareAudioTrack: participant.screenShareEnabled
          ? getLiveTrack(participant.screenShareTracks?.audio)
          : null,
      });
    }

    let nextScreenShare: RealtimeActiveScreenShare | null = null;
    if (nextSelf.screenShareEnabled && selfScreenVideoTrack) {
      nextScreenShare = {
        participantId: nextSelf.id ?? "self",
        participantName: nextSelf.name,
        isSelf: true,
        videoTrack: selfScreenVideoTrack,
        audioTrack: selfScreenAudioTrack,
      };
    } else {
      const sharingRemote = nextRemotes.find(
        (p) => p.screenShareEnabled && p.screenShareVideoTrack !== null,
      );
      if (sharingRemote?.screenShareVideoTrack) {
        nextScreenShare = {
          participantId: sharingRemote.id,
          participantName: sharingRemote.name,
          isSelf: false,
          videoTrack: sharingRemote.screenShareVideoTrack,
          audioTrack: sharingRemote.screenShareAudioTrack,
        };
      }
    }

    setSelfState(nextSelf);
    setRemoteParticipants(nextRemotes);
    setActiveScreenShare(nextScreenShare);
  }, []);

  useEffect(() => {
    if (typeof window === "undefined" || !enabled || !authToken) {
      meetingRef.current = null;
      setConnectionState("idle");
      setError(null);
      setScreenShareError(null);
      setAutoplayBlocked(false);
      setSelfState(EMPTY_SELF);
      setRemoteParticipants([]);
      setActiveScreenShare(null);
      return;
    }

    let cancelled = false;
    let activeMeeting: RtkClientLike | null = null;
    let hasLeft = false;
    userInitiatedLeaveRef.current = false;

    const participantCleanups = new Map<string, () => void>();
    const rootCleanups: Array<() => void> = [];

    const detachParticipant = (participantId: string) => {
      const detach = participantCleanups.get(participantId);
      if (detach) {
        detach();
        participantCleanups.delete(participantId);
      }
    };

    const detachAllParticipants = () => {
      for (const detach of participantCleanups.values()) {
        detach();
      }
      participantCleanups.clear();
    };

    const attachParticipant = (participant: RtkParticipantLike, meeting: RtkClientLike) => {
      if (!participant?.id || participant.id === meeting.self.id) return;
      if (participantCleanups.has(participant.id)) return;

      const onParticipantMediaUpdate = () => {
        if (!cancelled) {
          syncFromMeeting(meeting);
        }
      };

      participant.on("videoUpdate", onParticipantMediaUpdate);
      participant.on("audioUpdate", onParticipantMediaUpdate);
      participant.on("screenShareUpdate", onParticipantMediaUpdate);

      participantCleanups.set(participant.id, () => {
        participant.off("videoUpdate", onParticipantMediaUpdate);
        participant.off("audioUpdate", onParticipantMediaUpdate);
        participant.off("screenShareUpdate", onParticipantMediaUpdate);
      });
    };

    const syncParticipantListeners = (meeting: RtkClientLike) => {
      const current = meeting.participants.joined.toArray();
      const currentIds = new Set(current.map((p) => p.id));
      for (const existingId of [...participantCleanups.keys()]) {
        if (!currentIds.has(existingId)) {
          detachParticipant(existingId);
        }
      }
      for (const participant of current) {
        attachParticipant(participant, meeting);
      }
    };

    const cleanupListeners = () => {
      detachAllParticipants();
      for (const fn of rootCleanups) {
        fn();
      }
      rootCleanups.length = 0;
    };

    setConnectionState("connecting");
    setError(null);
    setScreenShareError(null);
    setAutoplayBlocked(false);

    void (async () => {
      try {
        const mod = (await import("@cloudflare/realtimekit")) as unknown as {
          default: RtkClientStatic;
        };
        if (cancelled) return;

        const RealtimeKitClient = mod.default;
        const meeting = await RealtimeKitClient.init({
          authToken,
          defaults: {
            audio: initialAudioRef.current,
            video: initialVideoRef.current,
          },
        });

        if (cancelled) {
          hasLeft = true;
          await meeting.leave().catch(() => {});
          return;
        }

        activeMeeting = meeting;
        meetingRef.current = meeting;

        const onSelfUpdate = () => {
          if (!cancelled) {
            syncFromMeeting(meeting);
          }
        };

        const onAutoplayError = () => {
          if (!cancelled) {
            setAutoplayBlocked(true);
          }
        };

        const onRoomLeft = (payload: unknown) => {
          if (cancelled) return;
          hasLeft = true;
          syncFromMeeting(meeting);
          const state =
            payload &&
            typeof payload === "object" &&
            "state" in payload &&
            typeof (payload as { state?: unknown }).state === "string"
              ? (payload as { state: string }).state
              : "left";
          if (!userInitiatedLeaveRef.current) {
            onKickedOrLeftRef.current?.(state);
          }
        };

        const onParticipantJoined = (participant: unknown) => {
          if (cancelled) return;
          if (participant && typeof participant === "object" && "id" in participant) {
            attachParticipant(participant as RtkParticipantLike, meeting);
          }
          syncFromMeeting(meeting);
        };

        const onParticipantLeft = (participant: unknown) => {
          if (cancelled) return;
          if (
            participant &&
            typeof participant === "object" &&
            "id" in participant &&
            typeof (participant as { id?: unknown }).id === "string"
          ) {
            detachParticipant((participant as { id: string }).id);
          }
          syncFromMeeting(meeting);
        };

        const onParticipantsUpdate = () => {
          if (cancelled) return;
          syncParticipantListeners(meeting);
          syncFromMeeting(meeting);
        };

        const onParticipantsCleared = () => {
          if (cancelled) return;
          detachAllParticipants();
          syncFromMeeting(meeting);
        };

        meeting.self.on("videoUpdate", onSelfUpdate);
        meeting.self.on("audioUpdate", onSelfUpdate);
        meeting.self.on("screenShareUpdate", onSelfUpdate);
        meeting.self.on("autoplayError", onAutoplayError);
        meeting.self.on("roomLeft", onRoomLeft);

        meeting.participants.joined.on("participantJoined", onParticipantJoined);
        meeting.participants.joined.on("participantLeft", onParticipantLeft);
        meeting.participants.joined.on("participantsUpdate", onParticipantsUpdate);
        meeting.participants.joined.on("participantsCleared", onParticipantsCleared);

        rootCleanups.push(
          () => meeting.self.off("videoUpdate", onSelfUpdate),
          () => meeting.self.off("audioUpdate", onSelfUpdate),
          () => meeting.self.off("screenShareUpdate", onSelfUpdate),
          () => meeting.self.off("autoplayError", onAutoplayError),
          () => meeting.self.off("roomLeft", onRoomLeft),
          () => meeting.participants.joined.off("participantJoined", onParticipantJoined),
          () => meeting.participants.joined.off("participantLeft", onParticipantLeft),
          () => meeting.participants.joined.off("participantsUpdate", onParticipantsUpdate),
          () => meeting.participants.joined.off("participantsCleared", onParticipantsCleared),
        );

        await meeting.join();

        if (cancelled) {
          cleanupListeners();
          if (!hasLeft) {
            hasLeft = true;
            await meeting.leave().catch(() => {});
          }
          return;
        }

        syncParticipantListeners(meeting);
        syncFromMeeting(meeting);
        setConnectionState("connected");
      } catch (err) {
        if (cancelled) return;
        cleanupListeners();
        if (activeMeeting && !hasLeft) {
          hasLeft = true;
          await activeMeeting.leave().catch(() => {});
        }
        meetingRef.current = null;
        setConnectionState("error");
        setError(describeError(err, "Unable to connect to Cloudflare RealtimeKit."));
      }
    })();

    return () => {
      cancelled = true;
      userInitiatedLeaveRef.current = true;
      cleanupListeners();
      const toLeave = activeMeeting ?? meetingRef.current;
      if (meetingRef.current === toLeave) {
        meetingRef.current = null;
      }
      if (toLeave && !hasLeft) {
        hasLeft = true;
        void toLeave.leave().catch(() => {});
      }
    };
  }, [authToken, enabled, syncFromMeeting]);

  const setAudioEnabled = useCallback(
    async (nextEnabled: boolean) => {
      const meeting = meetingRef.current;
      if (!meeting) return;
      try {
        if (nextEnabled) {
          await meeting.self.enableAudio();
        } else {
          await meeting.self.disableAudio();
        }
        setError(null);
        syncFromMeeting(meeting);
      } catch (err) {
        setError(describeError(err, "Unable to toggle microphone."));
      }
    },
    [syncFromMeeting],
  );

  const setVideoEnabled = useCallback(
    async (nextEnabled: boolean) => {
      const meeting = meetingRef.current;
      if (!meeting) return;
      try {
        if (nextEnabled) {
          await meeting.self.enableVideo();
        } else {
          await meeting.self.disableVideo();
        }
        setError(null);
        syncFromMeeting(meeting);
      } catch (err) {
        setError(describeError(err, "Unable to toggle camera."));
      }
    },
    [syncFromMeeting],
  );

  const toggleScreenShare = useCallback(async () => {
    const meeting = meetingRef.current;
    if (!meeting) return;
    setScreenShareError(null);
    try {
      if (meeting.self.screenShareEnabled) {
        await meeting.self.disableScreenShare();
      } else {
        await meeting.self.enableScreenShare();
      }
      syncFromMeeting(meeting);
    } catch (err) {
      const message = describeError(err, "Screen sharing was canceled or permission was denied.");
      setScreenShareError(message);
      syncFromMeeting(meeting);
    }
  }, [syncFromMeeting]);

  const unlockAudio = useCallback(async () => {
    const meeting = meetingRef.current;
    if (meeting) {
      try {
        await meeting.self.playAudio();
      } catch {
        // Also retry HTMLAudioElement playback via audioUnlockNonce below.
      }
    }
    setAutoplayBlocked(false);
    setAudioUnlockNonce((n) => n + 1);
  }, []);

  const reportAutoplayBlocked = useCallback(() => {
    setAutoplayBlocked(true);
  }, []);

  const leaveMeeting = useCallback(async () => {
    const meeting = meetingRef.current;
    if (!meeting) return;
    userInitiatedLeaveRef.current = true;
    meetingRef.current = null;
    try {
      await meeting.leave();
    } catch {
      // Best-effort leave
    }
  }, []);

  return {
    connectionState,
    error,
    screenShareError,
    autoplayBlocked,
    audioUnlockNonce,
    unlockAudio,
    reportAutoplayBlocked,
    self: selfState,
    remoteParticipants,
    activeScreenShare,
    setAudioEnabled,
    setVideoEnabled,
    toggleScreenShare,
    leaveMeeting,
  };
}

export interface TrackVideoProps {
  track: MediaStreamTrack | null;
  muted?: boolean;
  className?: string;
  ariaLabel?: string;
}

export function TrackVideo({ track, muted = false, className, ariaLabel }: TrackVideoProps) {
  const videoRef = useRef<HTMLVideoElement | null>(null);

  useEffect(() => {
    const el = videoRef.current;
    if (!el) return;
    if (!track) {
      el.srcObject = null;
      return;
    }
    const stream = new MediaStream([track]);
    el.srcObject = stream;
    void el.play().catch(() => {
      // Autoplay restrictions handled gracefully
    });
    return () => {
      el.srcObject = null;
    };
  }, [track]);

  return createElement("video", {
    ref: videoRef,
    autoPlay: true,
    playsInline: true,
    muted,
    className,
    "aria-label": ariaLabel,
  });
}

export interface TrackAudioProps {
  track: MediaStreamTrack | null;
  muted?: boolean;
  unlockNonce?: number;
  onAutoplayBlocked?: () => void;
}

export function TrackAudio({
  track,
  muted = false,
  unlockNonce = 0,
  onAutoplayBlocked,
}: TrackAudioProps) {
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const onBlockedRef = useRef(onAutoplayBlocked);
  onBlockedRef.current = onAutoplayBlocked;

  useEffect(() => {
    const el = audioRef.current;
    if (!el) return;
    if (!track) {
      el.srcObject = null;
      return;
    }
    const stream = new MediaStream([track]);
    el.srcObject = stream;
    void el.play().catch((err: unknown) => {
      if (err instanceof DOMException && err.name === "NotAllowedError") {
        onBlockedRef.current?.();
      }
    });
    return () => {
      el.srcObject = null;
    };
  }, [track, unlockNonce]);

  return createElement("audio", {
    ref: audioRef,
    autoPlay: true,
    muted,
    className: "hidden",
  });
}
