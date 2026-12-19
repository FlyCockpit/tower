import {
  ChevronDown,
  Copy,
  Disc,
  FileText,
  Lock,
  LockOpen,
  MessageSquare,
  Mic,
  MicOff,
  Minimize2,
  MonitorUp,
  PhoneOff,
  ShieldCheck,
  SlidersHorizontal,
  Users,
  Video,
  VideoOff,
  X,
} from "lucide-react";
import { type ReactNode, useCallback, useEffect, useId, useRef, useState } from "react";
import {
  MeetingDevicesPopover,
  type MeetingDevicesState,
  type MeetingSwitchingDevice,
} from "./MeetingDevicesPopover.tsx";

export type MeetingRole = "host" | "cohost" | "participant" | "guest";

export interface MeetingHostActions {
  roomLocked: boolean;
  recording: boolean;
  transcription: boolean;
  recordingSupported?: boolean;
  transcriptionSupported?: boolean;
  onToggleRecord?: () => void;
  onToggleTranscription?: () => void;
  onToggleLock?: () => void;
  onCopyLink?: () => void;
  linkCopied?: boolean;
  onEndMeetingForAll?: () => void;
  onOpenRecordings?: () => void;
}

export interface MeetingControlDockProps {
  media: {
    micMuted: boolean;
    camMuted: boolean;
    sharing: boolean;
    onToggleMic: () => void;
    onToggleCamera: () => void;
    onToggleShare: () => void;
  };
  role: MeetingRole;
  chat: { unreadCount: number; open: boolean; onToggle: () => void };
  people: { pendingCount: number; open: boolean; onToggle: () => void };
  devices: MeetingDevicesState & {
    switchingDevice?: MeetingSwitchingDevice;
    onSelectCamera: (deviceId: string) => void;
    onSelectMicrophone: (deviceId: string) => void;
    onSelectSpeaker: (deviceId: string) => void;
    onRefreshDevices: () => void;
  };
  hostActions: MeetingHostActions;
  /** Present for in-workspace calls; absent for guests (nothing to dock to). */
  onDockCall?: () => void;
  onLeave: () => void;
  leaving?: boolean;
  shortcutsEnabled?: boolean;
  /**
   * Renders the "End meeting for all" confirmation popover already open.
   * Test harness only (no jsdom in this repo, so click sequences cannot be
   * exercised); production callers never pass this.
   */
  defaultEndConfirmOpen?: boolean;
}

const ICON_BUTTON =
  "relative flex min-h-11 min-w-11 items-center justify-center gap-2 rounded-xl px-3 text-xs font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] disabled:cursor-not-allowed disabled:opacity-50 motion-reduce:transition-none";

function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  const tag = target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  return Boolean(target.closest("[contenteditable='true']"));
}

interface DockButtonProps {
  label: string;
  shortcut?: string;
  onClick: () => void;
  pressed?: boolean;
  tone?: "neutral" | "active" | "danger";
  badge?: number;
  badgeTone?: "primary" | "warning";
  icon: ReactNode;
  expanded?: boolean;
  controls?: string;
  disabled?: boolean;
  extraData?: string;
}

function DockButton({
  label,
  shortcut,
  onClick,
  pressed,
  tone = "neutral",
  badge = 0,
  badgeTone = "primary",
  icon,
  expanded,
  controls,
  disabled,
  extraData,
}: DockButtonProps) {
  const tooltipId = useId();
  const toneClass =
    tone === "danger"
      ? "bg-[#b3261e] text-white hover:bg-[#8f1d17]"
      : tone === "active"
        ? "bg-[#2f6bff] text-white hover:bg-[#2559d6]"
        : pressed
          ? "bg-[#1b2735] text-white hover:bg-[#22303f]"
          : "text-[#dbe6f5] hover:bg-white/10 hover:text-white";

  return (
    <div className="group/btn relative flex">
      <button
        type="button"
        data-dock-button={extraData ?? label}
        aria-pressed={pressed}
        aria-expanded={expanded}
        // Only reference the popover while it exists: pointing `aria-controls`
        // at an unmounted element is an ARIA violation for assistive tech.
        aria-controls={expanded ? controls : undefined}
        aria-label={shortcut ? `${label} (${shortcut})` : label}
        aria-describedby={tooltipId}
        disabled={disabled}
        onClick={onClick}
        className={`${ICON_BUTTON} ${toneClass}`}
      >
        {icon}
        <span className="hidden lg:not-sr-only lg:inline">{label}</span>
        {badge > 0 && (
          <span
            data-dock-badge={extraData ?? label}
            className={`absolute -right-0.5 -top-0.5 flex min-w-4 items-center justify-center rounded-full px-1 text-[10px] font-semibold leading-4 ${
              badgeTone === "warning" ? "bg-[#e0a800] text-black" : "bg-[#2f6bff] text-white"
            }`}
          >
            {badge}
          </span>
        )}
      </button>
      <span
        id={tooltipId}
        role="tooltip"
        data-dock-tooltip
        className="pointer-events-none absolute bottom-[calc(100%+0.5rem)] left-1/2 z-50 hidden -translate-x-1/2 whitespace-nowrap rounded-md border border-[#2b3644] bg-[#0b1119] px-2 py-1 text-[11px] font-medium text-[#e7eefb] shadow-lg shadow-black/50 group-hover/btn:block group-focus-within/btn:block"
      >
        {label}
        {shortcut ? ` · ${shortcut}` : ""}
      </span>
    </div>
  );
}

/**
 * Centered floating pill dock at the bottom of the theater. Owns the keyboard
 * shortcuts (M mic, V camera) and the Devices popover + host menu.
 */
export function MeetingControlDock({
  media,
  role,
  chat,
  people,
  devices,
  hostActions,
  onDockCall,
  onLeave,
  leaving = false,
  shortcutsEnabled = true,
  defaultEndConfirmOpen = false,
}: MeetingControlDockProps) {
  const [devicesOpen, setDevicesOpen] = useState(false);
  const [hostMenuOpen, setHostMenuOpen] = useState(false);
  const [confirmEndOpen, setConfirmEndOpen] = useState(defaultEndConfirmOpen);
  const hostMenuRef = useRef<HTMLDivElement | null>(null);
  const confirmRef = useRef<HTMLDivElement | null>(null);

  const isHost = role === "host" || role === "cohost";

  const mediaRef = useRef(media);
  mediaRef.current = media;

  useEffect(() => {
    if (!shortcutsEnabled) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return;
      if (isTypingTarget(event.target)) return;
      const key = event.key.toLowerCase();
      if (key === "m") {
        event.preventDefault();
        mediaRef.current.onToggleMic();
      } else if (key === "v") {
        event.preventDefault();
        mediaRef.current.onToggleCamera();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [shortcutsEnabled]);

  useEffect(() => {
    if (!hostMenuOpen && !confirmEndOpen) return;
    const onPointerDown = (event: PointerEvent) => {
      const target = event.target as Element | null;
      if (!target) return;
      if (hostMenuRef.current?.contains(target)) return;
      if (confirmRef.current?.contains(target)) return;
      setHostMenuOpen(false);
      setConfirmEndOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setHostMenuOpen(false);
        setConfirmEndOpen(false);
      }
    };
    window.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [hostMenuOpen, confirmEndOpen]);

  const toggleEndConfirm = useCallback(() => {
    setConfirmEndOpen((open) => !open);
  }, []);

  const hostMenuItems: Array<{
    key: string;
    label: string;
    icon: ReactNode;
    onClick?: () => void;
    active?: boolean;
    disabled?: boolean;
  }> = [
    {
      key: "record",
      label: hostActions.recording ? "Stop recording" : "Record meeting",
      icon: <Disc className="size-3.5" aria-hidden="true" />,
      onClick: hostActions.onToggleRecord,
      active: hostActions.recording,
      disabled: !hostActions.onToggleRecord || hostActions.recordingSupported === false,
    },
    {
      key: "transcription",
      label: hostActions.transcription ? "Stop AI transcription" : "Start AI transcription",
      icon: <FileText className="size-3.5" aria-hidden="true" />,
      onClick: hostActions.onToggleTranscription,
      active: hostActions.transcription,
      disabled: !hostActions.onToggleTranscription || hostActions.transcriptionSupported === false,
    },
    {
      key: "lock",
      label: hostActions.roomLocked ? "Unlock room" : "Lock room",
      icon: hostActions.roomLocked ? (
        <LockOpen className="size-3.5" aria-hidden="true" />
      ) : (
        <Lock className="size-3.5" aria-hidden="true" />
      ),
      onClick: hostActions.onToggleLock,
      active: hostActions.roomLocked,
      disabled: !hostActions.onToggleLock,
    },
    {
      key: "copy-link",
      label: hostActions.linkCopied ? "Link copied" : "Copy guest link",
      icon: <Copy className="size-3.5" aria-hidden="true" />,
      onClick: hostActions.onCopyLink,
      disabled: !hostActions.onCopyLink,
    },
    {
      key: "recordings",
      label: "Recordings & Transcripts",
      icon: <FileText className="size-3.5" aria-hidden="true" />,
      onClick: hostActions.onOpenRecordings,
      disabled: !hostActions.onOpenRecordings,
    },
  ];

  return (
    <div
      data-control-dock
      // z-50 keeps this stacking context above the drawer (z-40) so the Devices
      // popover, host menu, end-meeting confirm and audio prompt stay clickable
      // even while a drawer is open.
      className="relative z-50 flex shrink-0 justify-center px-3 pb-[max(0.75rem,env(safe-area-inset-bottom))] pt-1"
    >
      <div className="relative flex max-w-full flex-wrap items-center justify-center gap-1 overflow-visible rounded-2xl border border-[#222c39] bg-[#0b1119]/95 p-1.5 shadow-2xl shadow-black/70 backdrop-blur-sm">
        {/* Devices popover — anchored to the pill so it never overflows the viewport */}
        <MeetingDevicesPopover
          open={devicesOpen}
          id="theater-devices-popover"
          devices={devices}
          switchingDevice={devices.switchingDevice}
          onSelectCamera={devices.onSelectCamera}
          onSelectMicrophone={devices.onSelectMicrophone}
          onSelectSpeaker={devices.onSelectSpeaker}
          onRefreshDevices={devices.onRefreshDevices}
          onClose={() => setDevicesOpen(false)}
        />
        <div data-devices-toggle className="flex">
          <DockButton
            label="Devices"
            extraData="devices"
            icon={<SlidersHorizontal className="size-4" aria-hidden="true" />}
            expanded={devicesOpen}
            controls="theater-devices-popover"
            onClick={() => setDevicesOpen((open) => !open)}
          />
        </div>

        <DockButton
          label={media.micMuted ? "Unmute" : "Mute"}
          shortcut="M"
          extraData="mic"
          pressed={media.micMuted}
          tone={media.micMuted ? "danger" : "neutral"}
          icon={
            media.micMuted ? (
              <MicOff className="size-4" aria-hidden="true" />
            ) : (
              <Mic className="size-4" aria-hidden="true" />
            )
          }
          onClick={media.onToggleMic}
        />

        <DockButton
          label={media.camMuted ? "Start camera" : "Stop camera"}
          shortcut="V"
          extraData="camera"
          pressed={media.camMuted}
          tone={media.camMuted ? "danger" : "neutral"}
          icon={
            media.camMuted ? (
              <VideoOff className="size-4" aria-hidden="true" />
            ) : (
              <Video className="size-4" aria-hidden="true" />
            )
          }
          onClick={media.onToggleCamera}
        />

        <DockButton
          label={media.sharing ? "Stop sharing" : "Share screen"}
          extraData="share"
          pressed={media.sharing}
          tone={media.sharing ? "active" : "neutral"}
          icon={<MonitorUp className="size-4" aria-hidden="true" />}
          onClick={media.onToggleShare}
        />

        <DockButton
          label="Chat"
          extraData="chat"
          pressed={chat.open}
          badge={chat.unreadCount}
          expanded={chat.open}
          icon={<MessageSquare className="size-4" aria-hidden="true" />}
          onClick={chat.onToggle}
        />

        <DockButton
          label="People"
          extraData="people"
          pressed={people.open}
          badge={people.pendingCount}
          badgeTone="warning"
          expanded={people.open}
          icon={<Users className="size-4" aria-hidden="true" />}
          onClick={people.onToggle}
        />

        {isHost && (
          <div ref={hostMenuRef} className="relative flex">
            <DockButton
              label="Host"
              extraData="host"
              expanded={hostMenuOpen}
              icon={<ShieldCheck className="size-4" aria-hidden="true" />}
              onClick={() => setHostMenuOpen((open) => !open)}
            />
            {hostMenuOpen && (
              <div
                data-host-menu
                role="menu"
                aria-label="Host tools"
                className="absolute bottom-[calc(100%+0.5rem)] right-0 z-50 w-[min(15rem,calc(100vw-1.5rem))] overflow-hidden rounded-2xl border border-[#222c39] bg-[#0b1119]/98 p-1.5 shadow-2xl shadow-black/60"
              >
                {hostMenuItems.map((item) => (
                  <button
                    key={item.key}
                    type="button"
                    role="menuitemcheckbox"
                    aria-checked={Boolean(item.active)}
                    data-host-action={item.key}
                    disabled={item.disabled}
                    onClick={() => {
                      setHostMenuOpen(false);
                      item.onClick?.();
                    }}
                    className={`flex min-h-11 w-full items-center gap-2 rounded-lg px-2.5 text-left text-xs font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] disabled:cursor-not-allowed disabled:opacity-45 motion-reduce:transition-none ${
                      item.active
                        ? "bg-[#2a1216] text-[#ff9aa2]"
                        : "text-[#dbe6f5] hover:bg-white/10 hover:text-white"
                    }`}
                  >
                    {item.icon}
                    <span className="min-w-0 truncate">{item.label}</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {onDockCall && (
          <DockButton
            label="Dock Call"
            extraData="dock"
            icon={<Minimize2 className="size-4" aria-hidden="true" />}
            onClick={onDockCall}
          />
        )}

        <span className="mx-1 h-8 w-px shrink-0 bg-[#222c39]" aria-hidden="true" />

        <DockButton
          label={leaving ? "Leaving…" : "Leave"}
          extraData="leave"
          tone="danger"
          disabled={leaving}
          icon={<PhoneOff className="size-4" aria-hidden="true" />}
          onClick={onLeave}
        />

        {isHost && hostActions.onEndMeetingForAll && (
          // The confirmation popover lives inside `confirmRef` so the outside
          // pointer-down handler recognises it: if it were a sibling, the first
          // pointerdown on "End meeting for all" would unmount the popover
          // before its click handler could ever fire.
          <div ref={confirmRef} className="relative flex">
            <DockButton
              label="End meeting for all"
              extraData="end-for-all"
              tone="danger"
              expanded={confirmEndOpen}
              icon={<ChevronDown className="size-4" aria-hidden="true" />}
              onClick={toggleEndConfirm}
            />
            {confirmEndOpen && (
              <div
                data-end-meeting-confirm
                role="alertdialog"
                aria-label="End meeting for everyone"
                className="absolute bottom-[calc(100%+0.5rem)] right-0 z-50 w-[min(16rem,calc(100vw-1.5rem))] rounded-2xl border border-[#7f2d34] bg-[#14090b] p-3 shadow-2xl shadow-black/70"
              >
                <p className="text-xs font-semibold text-[#ffd8dc]">End meeting for everyone?</p>
                <p className="mt-1 text-[11px] text-[#c9a3a8]">
                  Every participant is disconnected. This cannot be undone.
                </p>
                <div className="mt-2.5 flex items-center justify-end gap-1.5">
                  <button
                    type="button"
                    data-end-meeting-cancel
                    onClick={() => setConfirmEndOpen(false)}
                    className="flex min-h-11 items-center gap-1 rounded-lg px-2.5 text-[11px] font-medium text-[#dbe6f5] transition-colors duration-150 hover:bg-white/10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] motion-reduce:transition-none"
                  >
                    <X className="size-3.5" aria-hidden="true" />
                    <span>Cancel</span>
                  </button>
                  <button
                    type="button"
                    data-end-meeting-confirm-button
                    onClick={() => {
                      setConfirmEndOpen(false);
                      hostActions.onEndMeetingForAll?.();
                    }}
                    className="flex min-h-11 items-center gap-1 rounded-lg bg-[#b3261e] px-3 text-[11px] font-semibold text-white transition-colors duration-150 hover:bg-[#8f1d17] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#ffb4ab] motion-reduce:transition-none"
                  >
                    <PhoneOff className="size-3.5" aria-hidden="true" />
                    <span>End meeting for all</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
