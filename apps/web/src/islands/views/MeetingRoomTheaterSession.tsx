import { Badge, Button, Modal } from "@tower/ui";
import { Check, Copy } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  NO_PENDING_MEDIA_INTENT,
  type PendingMediaIntent,
  recordPendingMediaIntent,
  resolveDisplayedMuted,
  resolvePendingMediaReplay,
  settlePendingMediaIntent,
} from "../../lib/meeting-session-state.ts";
import {
  type MeetingRoomSession,
  meetingRoomChatProps,
  meetingRoomStageParticipants,
} from "../hooks/useMeetingRoomSession.ts";
import { getOrpcErrorMessage, towerRpc } from "../lib/orpc-client.ts";
import type { MeetingRole } from "./MeetingControlDock.tsx";
import { MeetingRecordingsPanel } from "./MeetingRecordingsPanel.tsx";
import { MeetingRoomTheater } from "./MeetingRoomTheater.tsx";

/**
 * `useMeetingRoomSession` keys in-flight moderation actions as
 * `mute_participant:<id>` / `remove_participant:<id>` (the moderation API's
 * action names), while the theater's tiles and roster rows render their
 * disabled state from the shorter `mute:<id>` / `remove:<id>` keys. Normalizing
 * here keeps the session untouched and the buttons from double-firing.
 */
export function theaterModeratingKey(moderatingKey: string | null): string | null {
  if (!moderatingKey) return null;
  if (moderatingKey.startsWith("mute_participant:")) {
    return `mute:${moderatingKey.slice("mute_participant:".length)}`;
  }
  if (moderatingKey.startsWith("remove_participant:")) {
    return `remove:${moderatingKey.slice("remove_participant:".length)}`;
  }
  return moderatingKey;
}

interface MeetingsCapabilities {
  recordingSupported: boolean;
  transcriptionGloballyEnabled: boolean;
  /**
   * Whether a Workers AI binding is present. The transcribe route 503s without
   * it, so the button is gated on it just like the room list is.
   */
  aiBound: boolean;
}

interface TranscriptModalState {
  recordingId: string;
  loading: boolean;
  error: string | null;
  status: string | null;
  language: string | null;
  text: string | null;
  summary: string | null;
}

export interface MeetingTheaterPreview {
  /**
   * Local camera preview track used while RealtimeKit is not connected
   * (realtime not configured, or before the first connect).
   */
  selfVideoTrack?: MediaStreamTrack | null;
  /** Local `getDisplayMedia` screen-share preview track for preview mode. */
  screenShareTrack?: MediaStreamTrack | null;
  onToggleScreenShare?: () => void;
  onStopScreenShare?: () => void;
  /** Preview-mode notice (e.g. screen-share permission denied). */
  error?: string | null;
  /** Local intent from the pre-join (preview mode has no SDK to report it). */
  micMuted?: boolean;
  camMuted?: boolean;
  onToggleMic?: () => void;
  onToggleCamera?: () => void;
}

export interface MeetingRoomTheaterSessionProps {
  session: MeetingRoomSession;
  roomId: string;
  roomTitle: string;
  /** In-workspace only: collapses the theater into the docked banner. */
  onDockCall?: () => void;
  /** Called after the session has left the room (dismiss the theater). */
  onLeft?: () => void;
  /**
   * Overrides the default leave action (guest page runs its own `/leave` POST +
   * local preview cleanup before dispatching its state machine).
   */
  onLeave?: () => void | Promise<void>;
  /** Workspace only: jump to the meeting chat channel in Messages. */
  onOpenChatChannel?: (slug: string) => void;
  currentUserId?: string | null;
  /** Public guest page: guest chat identity + no "Open in Messages" link. */
  isGuest?: boolean;
  /** Local-preview fallback tracks when RealtimeKit is not connected. */
  preview?: MeetingTheaterPreview | null;
  /** Host-only link copy feedback hook (shared with the workspace). */
  onCopyGuestLink?: () => void;
  linkCopied?: boolean;
  /**
   * `external` means the caller owns the room's audio sinks for the whole call
   * (the workspace shell does, so Dock Call cannot silence the room).
   */
  audioSinksMode?: "mount" | "external";
}

/**
 * Binds a live `useMeetingRoomSession` to the presentational theater. Both
 * callers (the signed-in workspace overlay and the public guest page) render
 * this, so host and guest rooms are visually and behaviourally identical.
 */
export function MeetingRoomTheaterSession({
  session,
  roomId,
  roomTitle,
  onDockCall,
  onLeft,
  onLeave,
  onOpenChatChannel,
  currentUserId = null,
  isGuest = false,
  preview = null,
  onCopyGuestLink,
  linkCopied = false,
  audioSinksMode = "mount",
}: MeetingRoomTheaterSessionProps) {
  const { rtk, actions } = session;
  const rtkConnected = session.connectionState === "connected";

  const previewVideoTrack = preview?.selfVideoTrack ?? null;
  const previewScreenShareTrack = preview?.screenShareTrack ?? null;

  // Local intent is used before the SDK connects (preview / connecting); once
  // connected the SDK's own state is authoritative.
  const [localMicMuted, setLocalMicMuted] = useState(preview?.micMuted ?? false);
  const [localCamMuted, setLocalCamMuted] = useState(preview?.camMuted ?? false);
  // A dock toggle made while the room was still connecting. Without replaying
  // it the server's mute snapshot won at connect time and the mic came back on.
  const [pendingMedia, setPendingMedia] = useState<PendingMediaIntent>(NO_PENDING_MEDIA_INTENT);
  const [leaving, setLeaving] = useState(false);

  const micMuted = resolveDisplayedMuted({
    connected: rtkConnected,
    sdkEnabled: session.self.audioEnabled,
    pendingDesiredEnabled: pendingMedia.mic,
    localMuted: localMicMuted,
  });
  const camMuted = resolveDisplayedMuted({
    connected: rtkConnected,
    sdkEnabled: session.self.videoEnabled,
    pendingDesiredEnabled: pendingMedia.cam,
    localMuted: localCamMuted,
  });
  const sharing = rtkConnected ? session.self.screenShareEnabled : Boolean(previewScreenShareTrack);

  // Preview mode has no RealtimeKit client, so the pre-join's own mic/camera
  // intent is what the dock toggles must change.
  useEffect(() => {
    if (preview?.micMuted !== undefined) setLocalMicMuted(preview.micMuted);
  }, [preview?.micMuted]);
  useEffect(() => {
    if (preview?.camMuted !== undefined) setLocalCamMuted(preview.camMuted);
  }, [preview?.camMuted]);

  // ---- Replay a mute/camera decision made while the room was connecting ----
  // Before the SDK connects there is no `meeting.self` to call, so a toggle only
  // moved the local label. Without this the server's `audioMuted` / `videoMuted`
  // snapshot won at connect time and the microphone switched itself back on.
  const setAudioEnabled = rtk.setAudioEnabled;
  const setVideoEnabled = rtk.setVideoEnabled;
  useEffect(() => {
    const replay = resolvePendingMediaReplay({
      connected: rtkConnected,
      pending: pendingMedia,
      sdkAudioEnabled: session.self.audioEnabled,
      sdkVideoEnabled: session.self.videoEnabled,
    });
    if (replay.applyMic !== null) {
      // Keep the pre-join fallback in step with what we just asked the SDK for.
      setLocalMicMuted(!replay.applyMic);
      void setAudioEnabled(replay.applyMic);
    }
    if (replay.applyCam !== null) {
      setLocalCamMuted(!replay.applyCam);
      void setVideoEnabled(replay.applyCam);
    }
    // Only drop the intent once the SDK actually reports the user's choice: the
    // dock label reads the SDK while no intent is pending, so clearing it early
    // made the button flip back until the round-trip landed.
    setPendingMedia((prev) =>
      settlePendingMediaIntent(prev, {
        micSettled: replay.micSettled,
        camSettled: replay.camSettled,
      }),
    );
  }, [
    rtkConnected,
    pendingMedia,
    session.self.audioEnabled,
    session.self.videoEnabled,
    setAudioEnabled,
    setVideoEnabled,
  ]);

  const selfRole = (session.roster.find((row) => row.isSelf)?.role ?? "participant") as MeetingRole;

  // Workspace-level gates for the host menu items.
  const [capabilities, setCapabilities] = useState<MeetingsCapabilities | null>(null);
  useEffect(() => {
    if (selfRole !== "host" && selfRole !== "cohost") return;
    let cancelled = false;
    void towerRpc.meetings
      .capabilities()
      .then((caps) => {
        if (!cancelled) setCapabilities(caps);
      })
      .catch(() => {
        // Capabilities are advisory: a failure leaves the host actions enabled.
      });
    return () => {
      cancelled = true;
    };
  }, [selfRole]);

  // ---- Transcript viewer (Recordings & Transcripts drawer tab) ----
  const [transcript, setTranscript] = useState<TranscriptModalState | null>(null);
  const [transcriptCopied, setTranscriptCopied] = useState(false);
  const openTranscript = useCallback(
    async (recordingId: string) => {
      setTranscriptCopied(false);
      setTranscript({
        recordingId,
        loading: true,
        error: null,
        status: null,
        language: null,
        text: null,
        summary: null,
      });
      try {
        const data = await towerRpc.meetings.rooms.recordings.transcript({
          id: roomId,
          recordingId,
        });
        setTranscript({
          recordingId,
          loading: false,
          error: data.error ?? null,
          status: data.status,
          language: data.language,
          text: data.text,
          summary: data.summary,
        });
      } catch (err) {
        setTranscript({
          recordingId,
          loading: false,
          error: getOrpcErrorMessage(err, "Unable to load recording transcript."),
          status: null,
          language: null,
          text: null,
          summary: null,
        });
      }
    },
    [roomId],
  );

  const handleLeave = useCallback(async () => {
    if (leaving) return;
    setLeaving(true);
    try {
      if (onLeave) {
        await onLeave();
        return;
      }
      await actions.leave();
      onLeft?.();
    } finally {
      setLeaving(false);
    }
  }, [actions, leaving, onLeft, onLeave]);

  const participants = useMemo(() => {
    const base = meetingRoomStageParticipants(session);
    // Preview mode (RealtimeKit not configured / not connected yet): render the
    // local camera preview track as your own tile instead of a blank avatar.
    if (rtkConnected || !previewVideoTrack || !base.self) return base;
    return {
      ...base,
      self: { ...base.self, videoTrack: previewVideoTrack, videoEnabled: !camMuted },
    };
  }, [session, rtkConnected, previewVideoTrack, camMuted]);

  const activeScreenShare =
    rtk.activeScreenShare ??
    (previewScreenShareTrack
      ? {
          participantId: session.tokenState.participantId ?? "self",
          participantName: participants.self?.displayName ?? "You",
          isSelf: true,
          videoTrack: previewScreenShareTrack,
          audioTrack: null,
        }
      : null);

  const chat = useMemo(() => {
    const guestParticipantId = session.tokenState.participantId;
    const authorId =
      currentUserId ??
      (isGuest && guestParticipantId ? `guest:${guestParticipantId}` : session.tokenState.userId) ??
      null;
    return meetingRoomChatProps(session, {
      currentAuthorId: authorId,
      isGuest: isGuest ? true : undefined,
      onOpenInMessages: onOpenChatChannel,
    });
  }, [session, currentUserId, isGuest, onOpenChatChannel]);

  const recordingsSlot = (
    <MeetingRecordingsPanel
      tone="theater"
      roomId={roomId}
      items={session.recordings.items}
      loading={session.recordings.loading}
      error={session.recordings.error}
      transcribingId={session.recordings.transcribingId}
      canTranscribe={Boolean(capabilities?.transcriptionGloballyEnabled && capabilities?.aiBound)}
      onRefresh={() => void actions.loadRecordings()}
      onOpenTranscript={(recordingId) => void openTranscript(recordingId)}
      onTranscribe={(recordingId) => void actions.transcribeRecording(recordingId)}
    />
  );

  // Keep the unread counter honest (only an open chat drawer marks messages
  // read) and load recordings the first time that drawer tab is shown.
  const setChatViewOpen = actions.setChatViewOpen;
  const loadRecordings = actions.loadRecordings;
  const handleDrawerChange = useCallback(
    (tab: "chat" | "people" | "recordings" | null) => {
      setChatViewOpen(tab === "chat");
      if (tab === "recordings") void loadRecordings();
    },
    [setChatViewOpen, loadRecordings],
  );

  const mediaNotice =
    rtk.error ?? rtk.screenShareError ?? preview?.error ?? session.participantsError ?? null;

  return (
    <>
      <MeetingRoomTheater
        roomTitle={roomTitle}
        participants={participants}
        activeScreenShare={activeScreenShare}
        consent={session.consent}
        role={selfRole}
        chat={chat}
        roster={session.roster}
        pendingAdmissions={session.pendingAdmissions}
        onAdmit={(participantId) => void actions.admitGuest(participantId)}
        onDeny={(participantId) => void actions.denyGuest(participantId)}
        onMuteParticipant={(participantId) => void actions.muteParticipant(participantId)}
        onRemoveParticipant={(participantId) => void actions.removeParticipant(participantId)}
        moderatingKey={theaterModeratingKey(session.moderatingKey)}
        recordingsSlot={recordingsSlot}
        devices={{
          cameras: rtk.devices.cameras,
          microphones: rtk.devices.microphones,
          speakers: rtk.devices.speakers,
          selectedCameraId: rtk.devices.selectedCameraId,
          selectedMicrophoneId: rtk.devices.selectedMicrophoneId,
          selectedSpeakerId: rtk.devices.selectedSpeakerId,
          switchingDevice: rtk.switchingDevice,
          onSelectCamera: (deviceId) => void rtk.setCameraDevice(deviceId),
          onSelectMicrophone: (deviceId) => void rtk.setMicrophoneDevice(deviceId),
          onSelectSpeaker: (deviceId) => void rtk.setSpeakerDevice(deviceId),
          onRefreshDevices: () => void rtk.refreshDevices(),
        }}
        media={{
          micMuted,
          camMuted,
          sharing,
          onToggleMic: () => {
            const nextEnabled = micMuted;
            setLocalMicMuted(!nextEnabled);
            if (rtkConnected) {
              void rtk.setAudioEnabled(nextEnabled);
              return;
            }
            // Not connected yet: remember the intent so the SDK does not undo it
            // the moment it connects.
            setPendingMedia((prev) => recordPendingMediaIntent(prev, { mic: nextEnabled }));
            preview?.onToggleMic?.();
          },
          onToggleCamera: () => {
            const nextEnabled = camMuted;
            setLocalCamMuted(!nextEnabled);
            if (rtkConnected) {
              void rtk.setVideoEnabled(nextEnabled);
              return;
            }
            setPendingMedia((prev) => recordPendingMediaIntent(prev, { cam: nextEnabled }));
            preview?.onToggleCamera?.();
          },
          onToggleShare: () => {
            if (rtkConnected) {
              void rtk.toggleScreenShare();
              return;
            }
            preview?.onToggleScreenShare?.();
          },
          onStopSharing: () => {
            if (rtkConnected) {
              void rtk.toggleScreenShare();
              return;
            }
            preview?.onStopScreenShare?.();
          },
        }}
        hostActions={{
          roomLocked: session.roomLocked,
          recording: session.roomRecording,
          transcription: session.roomTranscription,
          recordingSupported: capabilities ? capabilities.recordingSupported : undefined,
          transcriptionSupported: capabilities
            ? capabilities.transcriptionGloballyEnabled
            : undefined,
          onToggleRecord: () => void actions.toggleRecording(),
          onToggleTranscription: () => void actions.toggleTranscription(),
          onToggleLock: () => void actions.toggleLock(),
          onCopyLink: onCopyGuestLink,
          linkCopied,
          onEndMeetingForAll: () => void actions.endMeetingForAll(),
        }}
        onDockCall={onDockCall}
        onLeave={() => void handleLeave()}
        leaving={leaving}
        toasts={session.toasts}
        onDismissToast={actions.dismissToast}
        connectionState={session.connectionState}
        autoplayBlocked={rtk.autoplayBlocked}
        onUnlockAudio={() => void rtk.unlockAudio()}
        mediaNotice={mediaNotice}
        sinkId={rtk.devices.selectedSpeakerId}
        audioUnlockNonce={rtk.audioUnlockNonce}
        onAutoplayBlocked={rtk.reportAutoplayBlocked}
        audioSinksMode={audioSinksMode}
        activeSpeakerId={rtk.activeSpeakerId}
        onDrawerChange={handleDrawerChange}
      />

      <Modal
        open={transcript !== null}
        onClose={() => setTranscript(null)}
        title="Meeting Recording Transcript"
        description="Saved transcript for this meeting recording."
        size="md"
        footer={
          <div className="flex w-full flex-wrap items-center justify-between gap-2">
            <div>
              {transcript?.text && (
                <Button
                  variant="outline"
                  size="touch"
                  onClick={() => {
                    if (!transcript.text) return;
                    void navigator.clipboard?.writeText(transcript.text).catch(() => {});
                    setTranscriptCopied(true);
                    window.setTimeout(() => setTranscriptCopied(false), 2400);
                  }}
                >
                  {transcriptCopied ? (
                    <Check className="size-4 text-state-success" aria-hidden="true" />
                  ) : (
                    <Copy className="size-4" aria-hidden="true" />
                  )}
                  <span>{transcriptCopied ? "Copied Transcript" : "Copy Transcript"}</span>
                </Button>
              )}
            </div>
            <Button variant="outline" size="touch" onClick={() => setTranscript(null)}>
              Close
            </Button>
          </div>
        }
      >
        {transcript?.loading ? (
          <div role="status" className="space-y-2.5 py-2">
            <span className="sr-only">Loading recording transcript…</span>
            {[0, 1, 2].map((idx) => (
              <div
                key={idx}
                aria-hidden="true"
                className="h-4 w-full animate-pulse rounded bg-muted motion-reduce:animate-none"
              />
            ))}
          </div>
        ) : transcript?.error ? (
          <div
            role="alert"
            className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2.5 text-xs font-medium text-destructive"
          >
            {transcript.error}
          </div>
        ) : (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              {transcript?.status && <Badge tone="info">{transcript.status}</Badge>}
              {transcript?.language && (
                <Badge tone="neutral">Language: {transcript.language}</Badge>
              )}
            </div>
            {transcript?.summary && (
              <div className="rounded-lg border border-border bg-muted/35 p-3">
                <p className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                  Summary
                </p>
                <p className="mt-1 whitespace-pre-wrap text-xs text-foreground">
                  {transcript.summary}
                </p>
              </div>
            )}
            <div className="max-h-96 overflow-y-auto rounded-lg border border-border bg-background p-3.5">
              {transcript?.text ? (
                <p className="whitespace-pre-wrap text-sm leading-relaxed text-foreground">
                  {transcript.text}
                </p>
              ) : (
                <p className="text-xs text-muted-foreground">
                  Transcript text is not available yet for this recording.
                </p>
              )}
            </div>
          </div>
        )}
      </Modal>
    </>
  );
}
