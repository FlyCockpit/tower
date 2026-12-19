import { AlertCircle, Volume2 } from "lucide-react";
import { useCallback, useMemo, useState } from "react";
import { meetingConsentWording } from "../../lib/meeting-session-state.ts";
import type {
  RealtimeActiveScreenShare,
  RealtimeConnectionState,
} from "../hooks/useRealtimeMeeting.ts";
import {
  MeetingControlDock,
  type MeetingHostActions,
  type MeetingRole,
} from "./MeetingControlDock.tsx";
import type { MeetingDevicesState, MeetingSwitchingDevice } from "./MeetingDevicesPopover.tsx";
import {
  type MeetingDrawerParticipant,
  type MeetingDrawerTab,
  type MeetingPendingAdmission,
  type MeetingRoomChatProps,
  MeetingRoomDrawer,
} from "./MeetingRoomDrawer.tsx";
import {
  MeetingRoomStage,
  type MeetingStageParticipant,
  type MeetingViewMode,
} from "./MeetingRoomStage.tsx";
import { MeetingRoomToastStack, type MeetingToast } from "./MeetingRoomToastStack.tsx";

export type {
  MeetingHostActions,
  MeetingRole,
} from "./MeetingControlDock.tsx";
export type {
  MeetingDrawerParticipant,
  MeetingDrawerTab,
  MeetingPendingAdmission,
  MeetingRoomChatProps,
} from "./MeetingRoomDrawer.tsx";
export type { MeetingStageParticipant, MeetingViewMode } from "./MeetingRoomStage.tsx";
export type { MeetingToast } from "./MeetingRoomToastStack.tsx";

export interface MeetingTheaterMedia {
  micMuted: boolean;
  camMuted: boolean;
  sharing: boolean;
  onToggleMic: () => void;
  onToggleCamera: () => void;
  onToggleShare: () => void;
  onStopSharing?: () => void;
}

export interface MeetingTheaterDevices extends MeetingDevicesState {
  switchingDevice?: MeetingSwitchingDevice;
  onSelectCamera: (deviceId: string) => void;
  onSelectMicrophone: (deviceId: string) => void;
  onSelectSpeaker: (deviceId: string) => void;
  onRefreshDevices: () => void;
}

export interface MeetingRoomTheaterProps {
  roomTitle: string;
  /** Self + remote participants (video/audio/screen-share tracks included). */
  participants: {
    self: MeetingStageParticipant | null;
    remotes: MeetingStageParticipant[];
  };
  activeScreenShare: RealtimeActiveScreenShare | null;
  consent: { recording: boolean; transcription: boolean };
  role: MeetingRole;
  chat: MeetingRoomChatProps;
  roster: MeetingDrawerParticipant[];
  pendingAdmissions?: MeetingPendingAdmission[];
  onAdmit?: (admissionId: string) => void;
  onDeny?: (admissionId: string) => void;
  onMuteParticipant?: (participantId: string) => void;
  onRemoveParticipant?: (participantId: string) => void;
  moderatingKey?: string | null;
  recordingsSlot?: React.ReactNode;
  devices: MeetingTheaterDevices;
  media: MeetingTheaterMedia;
  hostActions: MeetingHostActions;
  /** In-workspace only. Guests get no dock action. */
  onDockCall?: () => void;
  onLeave: () => void;
  leaving?: boolean;
  toasts: MeetingToast[];
  onDismissToast?: (toastId: string) => void;
  connectionState: RealtimeConnectionState;
  autoplayBlocked?: boolean;
  onUnlockAudio?: () => void;
  mediaNotice?: string | null;
  sinkId?: string | null;
  audioUnlockNonce?: number;
  onAutoplayBlocked?: () => void;
  /**
   * `external` means the caller renders ONE persistent audio sink set for the
   * whole call (the workspace shell does, so Dock Call — which unmounts this
   * theater — cannot silence the room or force a fresh autoplay attempt).
   */
  audioSinksMode?: "mount" | "external";
  activeSpeakerId?: string | null;
  initialDrawer?: MeetingDrawerTab | null;
  onDrawerChange?: (tab: MeetingDrawerTab | null) => void;
  viewMode?: MeetingViewMode;
  onViewModeChange?: (mode: MeetingViewMode) => void;
}

const CONNECTION_LABELS: Record<RealtimeConnectionState, string> = {
  idle: "Not connected",
  connecting: "Connecting…",
  connected: "Connected",
  error: "Connection problem",
};

/**
 * The theater owns the drawer, so the host menu's "Recordings & Transcripts"
 * item opens the recordings tab unless the caller wired its own handler.
 * Exported for tests (no jsdom here, so the popover cannot be clicked open).
 */
export function resolveTheaterHostActions(
  hostActions: MeetingHostActions,
  openRecordings: () => void,
): MeetingHostActions {
  return {
    ...hostActions,
    onOpenRecordings: hostActions.onOpenRecordings ?? openRecordings,
  };
}

/**
 * Full-viewport dark "theater" meeting room shared by the signed-in workspace
 * host and the public guest flow. Purely presentational: every piece of data
 * comes in through props, so both callers can drive it from their own session.
 *
 * Always-dark surfaces are hardcoded (not theme tokens) because the room is
 * rendered as a full-bleed cinema overlay regardless of the app theme.
 */
export function MeetingRoomTheater({
  roomTitle,
  participants,
  activeScreenShare,
  consent,
  role,
  chat,
  roster,
  pendingAdmissions = [],
  onAdmit,
  onDeny,
  onMuteParticipant,
  onRemoveParticipant,
  moderatingKey = null,
  recordingsSlot,
  devices,
  media,
  hostActions,
  onDockCall,
  onLeave,
  leaving = false,
  toasts,
  onDismissToast,
  connectionState,
  autoplayBlocked = false,
  onUnlockAudio,
  mediaNotice = null,
  sinkId = null,
  audioUnlockNonce = 0,
  onAutoplayBlocked,
  audioSinksMode = "mount",
  activeSpeakerId = null,
  initialDrawer = null,
  onDrawerChange,
  viewMode = "auto",
  onViewModeChange,
}: MeetingRoomTheaterProps) {
  const [drawerTab, setDrawerTab] = useState<MeetingDrawerTab | null>(initialDrawer);

  const updateDrawer = useCallback(
    (next: MeetingDrawerTab | null) => {
      setDrawerTab(next);
      onDrawerChange?.(next);
    },
    [onDrawerChange],
  );

  const stageParticipants = useMemo(() => {
    const list: MeetingStageParticipant[] = [];
    if (participants.self) list.push({ ...participants.self, isSelf: true });
    for (const remote of participants.remotes) list.push({ ...remote, isSelf: false });
    return list;
  }, [participants]);

  const participantCount = stageParticipants.length;
  const pendingCount = pendingAdmissions.length;
  const showConsent = consent.recording || consent.transcription;

  const resolvedHostActions = useMemo<MeetingHostActions>(
    () => resolveTheaterHostActions(hostActions, () => updateDrawer("recordings")),
    [hostActions, updateDrawer],
  );

  // One wording source shared with the docked call banner: docking hides this
  // pill, and the disclosure must not change sentence when it moves.
  const consentWording = meetingConsentWording(consent) ?? "";

  return (
    <div
      data-theater-room
      className="fixed inset-0 z-50 flex h-svh flex-col overflow-hidden bg-[#070a0f] text-[#e7eefb]"
    >
      <header className="relative z-20 flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[#161d27] bg-[#070a0f]/95 px-3 py-1.5">
        <div className="flex min-w-0 items-center gap-2">
          <h1 className="min-w-0 max-w-[38vw] truncate text-xs font-semibold text-[#c6d5ea] sm:max-w-none sm:text-sm">
            {roomTitle}
          </h1>
          {showConsent && (
            <div
              role="status"
              aria-live="polite"
              data-consent-banner="theater"
              className="flex max-w-full min-w-0 items-center gap-2 rounded-xl border border-[#7f2d34] bg-[#2a1216] px-2.5 py-1 text-[11px] font-semibold text-[#ff9aa2] sm:rounded-full"
            >
              <span
                className="size-2 shrink-0 animate-pulse rounded-full bg-[#ff5c66] motion-reduce:animate-none"
                aria-hidden="true"
              />
              {/* Consent wording is a legal notice: wrap it instead of truncating
                  so the full sentence stays readable on narrow viewports. */}
              <span className="min-w-0 leading-snug">{consentWording}</span>
              {consent.recording && (
                <span
                  data-consent-chip="recording"
                  className="hidden shrink-0 rounded border border-[#7f2d34] px-1 text-[10px] uppercase tracking-wide sm:inline"
                >
                  REC
                </span>
              )}
              {consent.transcription && (
                <span
                  data-consent-chip="transcription"
                  className="hidden shrink-0 rounded border border-[#8a6b1f] px-1 text-[10px] text-[#e8c76a] sm:inline"
                >
                  AI
                </span>
              )}
            </div>
          )}
        </div>

        <div className="flex min-w-0 items-center gap-2">
          {mediaNotice && (
            <span
              data-media-notice
              className="hidden max-w-[28ch] truncate text-[11px] text-[#8ba0bd] sm:inline"
            >
              {mediaNotice}
            </span>
          )}
          <span
            data-connection-state={connectionState}
            className="flex items-center gap-1.5 rounded-full border border-[#1d2530] bg-[#0b1119] px-2.5 py-1 text-[11px] font-medium text-[#9fb0c9]"
          >
            <AlertCircle
              className={`size-3.5 shrink-0 ${
                connectionState === "connected"
                  ? "text-[#4ade80]"
                  : connectionState === "error"
                    ? "text-[#ff9aa2]"
                    : "text-[#e8c76a]"
              }`}
              aria-hidden="true"
            />
            <span>{CONNECTION_LABELS[connectionState]}</span>
            <span className="hidden tabular-nums sm:inline">
              · {participantCount} participant{participantCount === 1 ? "" : "s"}
            </span>
          </span>
        </div>
      </header>

      {autoplayBlocked && (
        <div
          role="status"
          data-autoplay-prompt
          className="pointer-events-auto absolute left-1/2 top-14 z-40 flex max-w-[calc(100%-1.5rem)] -translate-x-1/2 flex-wrap items-center justify-center gap-2 rounded-2xl border border-[#2b3644] bg-[#0e141d]/98 px-3 py-2 text-xs font-medium text-[#e7eefb] shadow-xl shadow-black/60"
        >
          <Volume2 className="size-4 shrink-0 text-[#9fc0ff]" aria-hidden="true" />
          <span>Your browser paused call audio until you interact with the page.</span>
          <button
            type="button"
            data-enable-audio
            onClick={() => onUnlockAudio?.()}
            className="flex min-h-11 items-center gap-1.5 rounded-lg bg-[#2f6bff] px-3 text-xs font-semibold text-white transition-colors duration-150 hover:bg-[#2559d6] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#9fc0ff] motion-reduce:transition-none"
          >
            <Volume2 className="size-3.5" aria-hidden="true" />
            <span>Enable call audio</span>
          </button>
        </div>
      )}

      <div className="relative flex min-h-0 flex-1 flex-col">
        <MeetingRoomStage
          participants={stageParticipants}
          participantCount={participantCount}
          activeScreenShare={activeScreenShare}
          viewMode={viewMode}
          onViewModeChange={onViewModeChange}
          sinkId={sinkId}
          audioUnlockNonce={audioUnlockNonce}
          onAutoplayBlocked={onAutoplayBlocked}
          audioSinksMode={audioSinksMode}
          onStopSharing={media.onStopSharing ?? media.onToggleShare}
          onMuteParticipant={onMuteParticipant}
          onRemoveParticipant={onRemoveParticipant}
          moderatingKey={moderatingKey}
          activeSpeakerId={activeSpeakerId}
        />

        {/* Toasts float over the top-left of the stage band — never in flow, never
            over the dock, and capped in width so they can never reach the
            top-right stage controls, so arriving events cannot reflow the stage
            or block controls. */}
        <div className="pointer-events-none absolute left-0 top-3 z-30 max-w-[calc(100%-6.5rem)] sm:max-w-full">
          <MeetingRoomToastStack toasts={toasts} onDismiss={onDismissToast} />
        </div>

        {/* The drawer is scoped to the stage band (not the whole viewport) so the
            header/consent pill stay readable and the dock band below is never
            covered: the last roster/admission rows stay reachable at any scroll. */}
        <MeetingRoomDrawer
          open={drawerTab !== null}
          tab={drawerTab ?? "chat"}
          onTabChange={(next) => updateDrawer(next)}
          onClose={() => updateDrawer(null)}
          chat={chat}
          roster={roster}
          pendingAdmissions={pendingAdmissions}
          onAdmit={onAdmit}
          onDeny={onDeny}
          onMuteParticipant={onMuteParticipant}
          onRemoveParticipant={onRemoveParticipant}
          moderatingKey={moderatingKey}
          recordingsSlot={recordingsSlot}
          role={role}
        />
      </div>

      <MeetingControlDock
        media={{
          micMuted: media.micMuted,
          camMuted: media.camMuted,
          sharing: media.sharing,
          onToggleMic: media.onToggleMic,
          onToggleCamera: media.onToggleCamera,
          onToggleShare: media.onToggleShare,
        }}
        role={role}
        chat={{
          unreadCount: chat.unreadCount ?? 0,
          open: drawerTab === "chat",
          onToggle: () => updateDrawer(drawerTab === "chat" ? null : "chat"),
        }}
        people={{
          pendingCount,
          open: drawerTab === "people",
          onToggle: () => updateDrawer(drawerTab === "people" ? null : "people"),
        }}
        devices={devices}
        hostActions={resolvedHostActions}
        onDockCall={onDockCall}
        onLeave={onLeave}
        leaving={leaving}
      />
    </div>
  );
}
