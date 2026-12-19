import {
  ArrowLeftRight,
  Eye,
  EyeOff,
  FlipHorizontal,
  Maximize2,
  MicOff,
  Minimize2,
  MonitorUp,
  PictureInPicture2,
  Pin,
  PinOff,
  UserX,
} from "lucide-react";
import {
  type CSSProperties,
  type ReactNode,
  type PointerEvent as ReactPointerEvent,
  type RefObject,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { type RealtimeActiveScreenShare, TrackVideo } from "../hooks/useRealtimeMeeting.ts";
import { meetingRemoteAudioSinks, RemoteAudioSinks } from "./MeetingRoomAudioSinks.tsx";

export type MeetingStageLayout = "self-share" | "remote-share" | "split-1to1" | "pip-1to1" | "grid";

export type MeetingViewMode = "auto" | "pip" | "split";

export interface MeetingStageParticipant {
  id: string;
  displayName: string;
  isSelf?: boolean;
  role?: "host" | "cohost" | "participant" | "guest";
  videoTrack: MediaStreamTrack | null;
  audioTrack: MediaStreamTrack | null;
  screenShareTrack?: MediaStreamTrack | null;
  videoEnabled?: boolean;
  audioEnabled?: boolean;
  screenSharing?: boolean;
  canModerate?: boolean;
}

export interface ResolveMeetingStageLayoutArgs {
  /** Total participants in the room, including yourself. */
  participantCount: number;
  hasRemoteScreenShare: boolean;
  hasSelfScreenShare: boolean;
  viewMode?: MeetingViewMode;
}

/**
 * Pure layout resolver for the theater stage.
 *
 * Precedence: remote screen share (spotlight) > own screen share (calm pill +
 * participant grid) > 1:1 (PiP or side-by-side split) > auto-fit grid for 3+.
 */
export function resolveMeetingStageLayout({
  participantCount,
  hasRemoteScreenShare,
  hasSelfScreenShare,
  viewMode = "auto",
}: ResolveMeetingStageLayoutArgs): MeetingStageLayout {
  if (hasRemoteScreenShare) return "remote-share";
  if (hasSelfScreenShare) return "self-share";
  if (participantCount >= 3) return "grid";
  return viewMode === "split" ? "split-1to1" : "pip-1to1";
}

export interface MeetingRoomStageProps {
  participants: MeetingStageParticipant[];
  activeScreenShare: RealtimeActiveScreenShare | null;
  /** Total participant count including yourself (defaults to `participants.length`). */
  participantCount?: number;
  viewMode?: MeetingViewMode;
  onViewModeChange?: (mode: MeetingViewMode) => void;
  sinkId?: string | null;
  audioUnlockNonce?: number;
  onAutoplayBlocked?: () => void;
  /**
   * `mount` (default) renders this stage's own hidden audio sinks. `external`
   * means the caller already renders one persistent sink set for the whole call
   * (the workspace shell does, so docking cannot detach the <audio> elements and
   * the browser never sees a fresh unprompted element after undocking).
   */
  audioSinksMode?: "mount" | "external";
  onStopSharing?: () => void;
  onMuteParticipant?: (participantId: string) => void;
  onRemoveParticipant?: (participantId: string) => void;
  moderatingKey?: string | null;
  activeSpeakerId?: string | null;
}

const SURFACE = "bg-[#0c121b]";
const TILE_RING_ACTIVE = "ring-2 ring-[#5b8cff] ring-offset-2 ring-offset-[#070a0f]";
const GRID_STYLE = {
  gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, var(--tile-min)), 1fr))",
  gridAutoRows: "minmax(0, 1fr)",
  "--tile-min": "15rem",
} as CSSProperties;

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "?";
  return parts
    .map((part) => part[0] ?? "")
    .join("")
    .slice(0, 2)
    .toUpperCase();
}

function hasLiveVideo(participant: MeetingStageParticipant): boolean {
  return participant.videoEnabled !== false && Boolean(participant.videoTrack);
}

/**
 * Name shown on a tile's pill. The session falls back to "You" when it has no
 * display name yet, so appending "(You)" blindly rendered the nonsense
 * "You (You)".
 */
export function selfLabel(displayName: string, isSelf?: boolean): string {
  const name = displayName.trim();
  if (!isSelf) return name;
  if (name.length === 0) return "You";
  if (name.toLowerCase() === "you") return name;
  return `${name} (You)`;
}

interface StageTileProps {
  participant: MeetingStageParticipant;
  objectFit?: "cover" | "contain";
  isActiveSpeaker?: boolean;
  canModerate?: boolean;
  moderatingKey?: string | null;
  onMute?: (participantId: string) => void;
  onRemove?: (participantId: string) => void;
  onTogglePin?: (participantId: string) => void;
  /** Whole-tile activation (filmstrip click-to-pin focus). */
  onActivate?: (participantId: string) => void;
  activateLabel?: string;
  pinned?: boolean;
  compact?: boolean;
  /**
   * How the tile is positioned inside its parent. `flow` (default) stays a
   * shrink-wrapped flex/grid child. `fill` lays the tile out over its parent
   * (`absolute inset-0`) and MUST NOT also emit `relative`, otherwise Tailwind
   * v4 emits `.relative` after `.absolute` at equal specificity and the tile
   * collapses to zero height.
   */
  position?: "flow" | "fill";
  className?: string;
}

/** Exported for tests: the pinned-share tile relies on `position="fill"`. */
export function StageTile({
  participant,
  objectFit = "cover",
  isActiveSpeaker = false,
  canModerate = false,
  moderatingKey = null,
  onMute,
  onRemove,
  onTogglePin,
  onActivate,
  activateLabel,
  pinned = false,
  compact = false,
  position = "flow",
  className = "",
}: StageTileProps) {
  const showVideo = hasLiveVideo(participant);
  const muted = participant.audioEnabled === false;
  // Compact tiles (the share filmstrip) are ~130px wide: three 44px target
  // buttons cannot fit, so only the pin action stays on the tile. Mute and
  // Remove for those participants remain in the People drawer.
  const showModeration =
    canModerate &&
    !participant.isSelf &&
    (compact ? Boolean(onTogglePin) : Boolean(onMute || onRemove || onTogglePin));

  return (
    <div
      data-tile
      data-compact={compact ? "true" : undefined}
      data-participant-id={participant.id}
      data-pinned={pinned ? "true" : undefined}
      className={`group ${
        position === "fill" ? "absolute inset-0" : "relative"
      } flex min-h-0 min-w-0 items-center justify-center overflow-hidden rounded-xl border border-[#1d2530] ${SURFACE} ${
        isActiveSpeaker ? TILE_RING_ACTIVE : ""
      } ${className}`}
    >
      {showVideo ? (
        <TrackVideo
          track={participant.videoTrack ?? null}
          muted
          ariaLabel={`${participant.displayName} video`}
          className={`absolute inset-0 size-full ${
            objectFit === "cover" ? "object-cover" : "object-contain"
          }`}
        />
      ) : (
        <div
          className={`flex flex-col items-center justify-center gap-2 ${compact ? "p-1" : "p-3"}`}
        >
          <div
            className={`flex items-center justify-center rounded-full bg-[#1a2431] font-semibold text-[#a9c2ff] ${
              compact ? "size-7 text-[10px]" : "size-16 text-lg"
            }`}
          >
            {getInitials(participant.displayName)}
          </div>
          {!compact && (
            <p className="max-w-full truncate text-sm text-[#c6d5ea]">{participant.displayName}</p>
          )}
        </div>
      )}

      {/* Whole-tile activation for click-to-pin focus in the share filmstrip. */}
      {onActivate && (
        <button
          type="button"
          data-tile-activate
          aria-label={activateLabel ?? `Focus ${participant.displayName}`}
          onClick={(event) => {
            event.stopPropagation();
            onActivate(participant.id);
          }}
          className="absolute inset-0 z-0 cursor-pointer rounded-xl focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff]"
        />
      )}

      {/* Bottom-left name + mute pill */}
      <div
        data-name-pill
        className={`pointer-events-none absolute z-10 flex max-w-[calc(100%-1rem)] items-center gap-1.5 rounded-full bg-black/65 px-2 py-1 text-[11px] font-medium text-white backdrop-blur-sm ${
          compact ? "bottom-1 left-1" : "bottom-2 left-2"
        }`}
      >
        <span className="min-w-0 truncate">
          {selfLabel(participant.displayName, participant.isSelf)}
        </span>
        {muted && (
          <MicOff
            className="size-3 shrink-0 text-[#ff9aa2]"
            aria-hidden="true"
            data-muted-indicator
          />
        )}
        {participant.screenSharing && (
          <MonitorUp className="size-3 shrink-0 text-[#9fc0ff]" aria-hidden="true" />
        )}
      </div>

      {/* Hover / keyboard-focus only moderation controls — never intercept touch taps */}
      {showModeration && (
        <div
          data-moderation-controls
          className="pointer-events-none absolute right-2 top-2 z-20 flex items-center gap-1 opacity-0 transition-opacity duration-150 focus-within:pointer-events-auto focus-within:opacity-100 group-hover:pointer-events-auto group-hover:opacity-100 motion-reduce:transition-none"
        >
          {!compact && onMute && (
            <button
              type="button"
              data-moderation-action="mute"
              aria-label={`Mute ${participant.displayName}`}
              disabled={moderatingKey === `mute:${participant.id}`}
              onClick={(event) => {
                event.stopPropagation();
                onMute(participant.id);
              }}
              className="flex size-11 items-center justify-center rounded-full bg-black/70 text-white transition-colors duration-150 hover:bg-black/90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] disabled:opacity-60 motion-reduce:transition-none"
            >
              <MicOff className="size-4" aria-hidden="true" />
            </button>
          )}
          {onTogglePin && (
            <button
              type="button"
              data-moderation-action="pin"
              aria-label={
                pinned ? `Unpin ${participant.displayName}` : `Pin ${participant.displayName}`
              }
              aria-pressed={pinned}
              onClick={(event) => {
                event.stopPropagation();
                onTogglePin(participant.id);
              }}
              className="flex size-11 items-center justify-center rounded-full bg-black/70 text-white transition-colors duration-150 hover:bg-black/90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] motion-reduce:transition-none"
            >
              {pinned ? (
                <PinOff className="size-4" aria-hidden="true" />
              ) : (
                <Pin className="size-4" aria-hidden="true" />
              )}
            </button>
          )}
          {onRemove && !compact && (
            <button
              type="button"
              data-moderation-action="remove"
              aria-label={`Remove ${participant.displayName} from the meeting`}
              disabled={moderatingKey === `remove:${participant.id}`}
              onClick={(event) => {
                event.stopPropagation();
                onRemove(participant.id);
              }}
              className="flex size-11 items-center justify-center rounded-full bg-black/70 text-[#ff9aa2] transition-colors duration-150 hover:bg-[#3a1216] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] disabled:opacity-60 motion-reduce:transition-none"
            >
              <UserX className="size-4" aria-hidden="true" />
            </button>
          )}
        </div>
      )}
    </div>
  );
}

function MirrorToggle({
  mirrored,
  onToggle,
  className,
}: {
  mirrored: boolean;
  onToggle: () => void;
  className?: string;
}) {
  return (
    <button
      type="button"
      data-mirror-toggle
      aria-pressed={mirrored}
      aria-label={mirrored ? "Turn off self-view mirroring" : "Mirror your self-view"}
      onPointerDown={(event) => event.stopPropagation()}
      onClick={(event) => {
        event.stopPropagation();
        onToggle();
      }}
      className={`flex size-11 items-center justify-center rounded-full bg-black/70 text-white transition-colors duration-150 hover:bg-black/90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] motion-reduce:transition-none ${className ?? ""}`}
    >
      <FlipHorizontal className="size-3.5" aria-hidden="true" />
    </button>
  );
}

interface DraggableSelfViewProps {
  participant: MeetingStageParticipant;
  stageRef: RefObject<HTMLDivElement | null>;
}

/** Corner self-view PiP: mirrored preview, mirror toggle, pointer-drag inside stage bounds. */
function DraggableSelfView({ participant, stageRef }: DraggableSelfViewProps) {
  const [mirrored, setMirrored] = useState(true);
  const [offset, setOffset] = useState({ x: 0, y: 0 });
  const pipRef = useRef<HTMLDivElement | null>(null);
  const dragState = useRef<{
    pointerId: number;
    startX: number;
    startY: number;
    originX: number;
    originY: number;
    minDx: number;
    maxDx: number;
    minDy: number;
    maxDy: number;
  } | null>(null);

  const onPointerDown = useCallback(
    (event: ReactPointerEvent<HTMLDivElement>) => {
      const target = event.target as Element | null;
      if (target?.closest("button")) return;
      const pip = pipRef.current;
      const stage = stageRef.current;
      if (!pip || !stage) return;
      const pipRect = pip.getBoundingClientRect();
      const stageRect = stage.getBoundingClientRect();
      const baseLeft = pipRect.left - offset.x;
      const baseTop = pipRect.top - offset.y;
      dragState.current = {
        pointerId: event.pointerId,
        startX: event.clientX,
        startY: event.clientY,
        originX: offset.x,
        originY: offset.y,
        minDx: stageRect.left + 8 - baseLeft,
        maxDx: stageRect.right - 8 - (baseLeft + pipRect.width),
        minDy: stageRect.top + 8 - baseTop,
        maxDy: stageRect.bottom - 8 - (baseTop + pipRect.height),
      };
      event.currentTarget.setPointerCapture?.(event.pointerId);
    },
    [offset.x, offset.y, stageRef],
  );

  const onPointerMove = useCallback((event: ReactPointerEvent<HTMLDivElement>) => {
    const drag = dragState.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    const nextX = drag.originX + (event.clientX - drag.startX);
    const nextY = drag.originY + (event.clientY - drag.startY);
    setOffset({
      x: Math.min(Math.max(nextX, drag.minDx), drag.maxDx),
      y: Math.min(Math.max(nextY, drag.minDy), drag.maxDy),
    });
  }, []);

  const endDrag = useCallback((event: ReactPointerEvent<HTMLDivElement>) => {
    if (dragState.current?.pointerId !== event.pointerId) return;
    dragState.current = null;
    event.currentTarget.releasePointerCapture?.(event.pointerId);
  }, []);

  return (
    <div
      ref={pipRef}
      data-self-view
      data-self-view-mirrored={mirrored ? "true" : "false"}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={endDrag}
      onPointerCancel={endDrag}
      style={{ transform: `translate(${offset.x}px, ${offset.y}px)` }}
      className="absolute bottom-4 right-4 z-20 flex aspect-video w-[clamp(6.5rem,22vw,15rem)] touch-none select-none items-center justify-center overflow-hidden rounded-xl border border-[#2b3644] bg-[#0c121b] shadow-xl shadow-black/60"
    >
      {hasLiveVideo(participant) ? (
        <TrackVideo
          track={participant.videoTrack ?? null}
          muted
          ariaLabel="Your camera preview"
          className={`absolute inset-0 size-full object-cover ${mirrored ? "scale-x-[-1]" : ""}`}
        />
      ) : (
        <div className="flex size-10 items-center justify-center rounded-full bg-[#1a2431] text-xs font-semibold text-[#a9c2ff]">
          {getInitials(participant.displayName)}
        </div>
      )}
      <span
        data-name-pill
        className="pointer-events-none absolute bottom-1 left-1 max-w-[calc(100%-0.5rem)] truncate rounded-full bg-black/65 px-2 py-0.5 text-[10px] font-medium text-white"
      >
        {participant.displayName} (You)
      </span>
      <MirrorToggle
        mirrored={mirrored}
        onToggle={() => setMirrored((value) => !value)}
        className="absolute right-1 top-1 z-20"
      />
    </div>
  );
}

/** Side-by-side self tile (split 1:1 view) with its own mirror toggle. */
function SelfSplitTile({ participant }: { participant: MeetingStageParticipant }) {
  const [mirrored, setMirrored] = useState(true);
  return (
    <div
      data-self-view
      data-self-view-mirrored={mirrored ? "true" : "false"}
      className="relative flex h-full min-h-0 w-full items-center justify-center overflow-hidden rounded-xl border border-[#2b3644] bg-[#0c121b]"
    >
      {hasLiveVideo(participant) ? (
        <TrackVideo
          track={participant.videoTrack ?? null}
          muted
          ariaLabel="Your camera preview"
          className={`absolute inset-0 size-full object-cover ${mirrored ? "scale-x-[-1]" : ""}`}
        />
      ) : (
        <div className="flex flex-col items-center gap-2 p-4 text-center">
          <div className="flex size-16 items-center justify-center rounded-full bg-[#1a2431] text-lg font-semibold text-[#a9c2ff]">
            {getInitials(participant.displayName)}
          </div>
          <p className="max-w-full truncate text-sm text-[#c6d5ea]">
            {participant.displayName} (You)
          </p>
        </div>
      )}
      <span
        data-name-pill
        className="pointer-events-none absolute bottom-2 left-2 z-10 max-w-[calc(100%-1rem)] truncate rounded-full bg-black/65 px-2 py-1 text-[11px] font-medium text-white"
      >
        {participant.displayName} (You)
      </span>
      <MirrorToggle
        mirrored={mirrored}
        onToggle={() => setMirrored((value) => !value)}
        className="absolute right-2 top-2 z-20"
      />
    </div>
  );
}

/**
 * Full-bleed theater stage: 1:1 PiP/split layouts, auto-fit grid for 3+, a
 * screen-share spotlight for remote shares, and a calm "you are sharing" state
 * for your own share (your own share track is never mirrored back onto the stage).
 */
export function MeetingRoomStage({
  participants,
  activeScreenShare,
  participantCount,
  viewMode = "auto",
  onViewModeChange,
  sinkId = null,
  audioUnlockNonce = 0,
  onAutoplayBlocked,
  onStopSharing,
  onMuteParticipant,
  onRemoveParticipant,
  moderatingKey = null,
  activeSpeakerId = null,
  audioSinksMode = "mount",
}: MeetingRoomStageProps) {
  const stageRef = useRef<HTMLDivElement | null>(null);
  const shareWrapRef = useRef<HTMLDivElement | null>(null);
  const [filmstripOpen, setFilmstripOpen] = useState(true);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [selfSharePreviewOpen, setSelfSharePreviewOpen] = useState(false);
  const [pinnedParticipantId, setPinnedParticipantId] = useState<string | null>(null);

  const self = useMemo(
    () => participants.find((participant) => participant.isSelf) ?? null,
    [participants],
  );
  const remotes = useMemo(
    () => participants.filter((participant) => !participant.isSelf),
    [participants],
  );

  const [internalViewMode, setInternalViewMode] = useState<MeetingViewMode>(viewMode);
  const effectiveViewMode = onViewModeChange ? viewMode : internalViewMode;

  const totalCount = participantCount ?? participants.length;
  const hasRemoteScreenShare = Boolean(activeScreenShare && !activeScreenShare.isSelf);
  const hasSelfScreenShare = Boolean(activeScreenShare?.isSelf);
  const layout = resolveMeetingStageLayout({
    participantCount: totalCount,
    hasRemoteScreenShare,
    hasSelfScreenShare,
    viewMode: effectiveViewMode,
  });

  const pinned = useMemo(
    () => remotes.find((participant) => participant.id === pinnedParticipantId) ?? null,
    [remotes, pinnedParticipantId],
  );

  useEffect(() => {
    if (typeof document === "undefined") return;
    const onFullscreenChange = () => setIsFullscreen(Boolean(document.fullscreenElement));
    document.addEventListener("fullscreenchange", onFullscreenChange);
    return () => document.removeEventListener("fullscreenchange", onFullscreenChange);
  }, []);

  const toggleFullscreen = useCallback(async () => {
    const target = shareWrapRef.current;
    if (!target || typeof document === "undefined") return;
    try {
      if (document.fullscreenElement) {
        await document.exitFullscreen?.();
        return;
      }
      await target.requestFullscreen?.();
    } catch {
      // Browser policy can reject fullscreen without a trusted gesture; ignore.
    }
  }, []);

  const togglePin = useCallback((participantId: string) => {
    setPinnedParticipantId((current) => (current === participantId ? null : participantId));
  }, []);

  const toggleViewMode = useCallback(() => {
    const next: MeetingViewMode = layout === "split-1to1" ? "pip" : "split";
    if (onViewModeChange) {
      onViewModeChange(next);
      return;
    }
    setInternalViewMode(next);
  }, [layout, onViewModeChange]);

  /**
   * All remote audio lives here, at the stage root, so collapsing the filmstrip
   * or switching layouts never detaches a playing <audio> element. The workspace
   * owns these itself (see `audioSinksMode="external"`) so that docking — which
   * unmounts this whole stage — does not detach them either.
   */
  const audioSinks =
    audioSinksMode === "external" ? null : (
      <RemoteAudioSinks
        sinks={meetingRemoteAudioSinks({ participants, activeScreenShare })}
        sinkId={sinkId}
        audioUnlockNonce={audioUnlockNonce}
        onAutoplayBlocked={onAutoplayBlocked}
      />
    );

  const canModerate = Boolean(onMuteParticipant || onRemoveParticipant);

  const grid = (
    <div
      data-stage-grid
      className="grid min-h-0 flex-1 content-stretch gap-3 overflow-hidden p-3"
      style={GRID_STYLE}
    >
      {participants.map((participant) => (
        <StageTile
          key={participant.id}
          participant={participant}
          canModerate={canModerate && participant.canModerate !== false}
          moderatingKey={moderatingKey}
          onMute={onMuteParticipant}
          onRemove={onRemoveParticipant}
          isActiveSpeaker={activeSpeakerId === participant.id}
          className="h-full w-full"
        />
      ))}
    </div>
  );

  let stageBody: ReactNode;

  if (layout === "remote-share" && activeScreenShare) {
    stageBody = (
      <div className="flex min-h-0 flex-1 flex-col-reverse sm:flex-row-reverse">
        <div
          data-filmstrip
          data-filmstrip-collapsed={filmstripOpen ? "false" : "true"}
          className={`shrink-0 gap-2 overflow-auto border-[#1d2530] bg-[#080d14] p-2 sm:w-40 sm:flex-col sm:border-l ${
            filmstripOpen ? "flex max-h-28 flex-row sm:max-h-none" : "hidden"
          }`}
        >
          {/* Every camera (yours included) is demoted to the filmstrip while a
              remote share is on stage, so nobody disappears from the room. */}
          {participants.map((participant) => (
            <StageTile
              key={participant.id}
              participant={participant}
              compact
              pinned={pinned?.id === participant.id}
              onTogglePin={participant.isSelf ? undefined : togglePin}
              onActivate={
                participant.isSelf
                  ? undefined
                  : (participantId) => {
                      setPinnedParticipantId((current) =>
                        current === participantId ? null : participantId,
                      );
                    }
              }
              activateLabel={
                pinned?.id === participant.id
                  ? `Return to ${activeScreenShare.participantName}'s shared screen`
                  : `Focus ${participant.displayName}`
              }
              canModerate={canModerate && participant.canModerate !== false}
              moderatingKey={moderatingKey}
              onMute={onMuteParticipant}
              onRemove={onRemoveParticipant}
              className="aspect-video w-32 shrink-0 sm:w-full"
            />
          ))}
        </div>

        <div ref={shareWrapRef} className="relative min-h-0 min-w-0 flex-1 overflow-hidden">
          {pinned ? (
            <StageTile
              participant={pinned}
              position="fill"
              className="rounded-none border-0"
              pinned
              onTogglePin={togglePin}
              canModerate={canModerate && pinned.canModerate !== false}
              moderatingKey={moderatingKey}
              onMute={onMuteParticipant}
              onRemove={onRemoveParticipant}
            />
          ) : (
            <>
              <TrackVideo
                track={activeScreenShare.videoTrack}
                muted
                ariaLabel={`${activeScreenShare.participantName} shared screen`}
                className="absolute inset-0 size-full object-contain"
              />
              <div
                data-presenter-badge
                className="pointer-events-none absolute bottom-3 left-3 z-10 flex max-w-[calc(100%-1.5rem)] items-center gap-2 rounded-full bg-black/70 px-3 py-1.5 text-xs font-medium text-white backdrop-blur-sm"
              >
                <MonitorUp className="size-3.5 shrink-0 text-[#9fc0ff]" aria-hidden="true" />
                <span className="min-w-0 truncate">
                  {activeScreenShare.participantName} is presenting
                </span>
              </div>
            </>
          )}

          <div className="absolute right-3 top-3 z-10 flex items-center gap-2">
            {pinned && (
              <button
                type="button"
                data-unpin-share
                onClick={() => setPinnedParticipantId(null)}
                className="flex min-h-11 items-center gap-1.5 rounded-full bg-black/70 px-3 text-xs font-medium text-white transition-colors duration-150 hover:bg-black/90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] motion-reduce:transition-none"
              >
                <MonitorUp className="size-3.5" aria-hidden="true" />
                <span>Back to shared screen</span>
              </button>
            )}
            <button
              type="button"
              data-filmstrip-toggle
              aria-expanded={filmstripOpen}
              aria-label={filmstripOpen ? "Hide participant strip" : "Show participant strip"}
              onClick={() => setFilmstripOpen((open) => !open)}
              className="flex size-11 items-center justify-center rounded-full bg-black/70 text-white transition-colors duration-150 hover:bg-black/90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] motion-reduce:transition-none"
            >
              {filmstripOpen ? (
                <EyeOff className="size-4" aria-hidden="true" />
              ) : (
                <Eye className="size-4" aria-hidden="true" />
              )}
            </button>
            <button
              type="button"
              data-fullscreen-toggle
              aria-pressed={isFullscreen}
              aria-label={isFullscreen ? "Exit fullscreen" : "View shared screen in fullscreen"}
              onClick={() => void toggleFullscreen()}
              className="flex size-11 items-center justify-center rounded-full bg-black/70 text-white transition-colors duration-150 hover:bg-black/90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] motion-reduce:transition-none"
            >
              {isFullscreen ? (
                <Minimize2 className="size-4" aria-hidden="true" />
              ) : (
                <Maximize2 className="size-4" aria-hidden="true" />
              )}
            </button>
          </div>
        </div>
      </div>
    );
  } else if (layout === "self-share" && activeScreenShare) {
    stageBody = (
      <div className="flex min-h-0 flex-1 flex-col">
        <div
          data-self-share-pill
          className="mx-3 mt-3 flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-[#2b3644] bg-[#0e141d] px-3 py-2"
        >
          <div className="flex min-w-0 items-center gap-2">
            <MonitorUp className="size-4 shrink-0 text-[#9fc0ff]" aria-hidden="true" />
            <span className="min-w-0 truncate text-xs font-semibold text-[#e7eefb]">
              You are sharing your screen
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              data-self-share-preview-toggle
              aria-expanded={selfSharePreviewOpen}
              onClick={() => setSelfSharePreviewOpen((open) => !open)}
              className="flex min-h-11 items-center gap-1.5 rounded-lg border border-[#2b3644] px-3 text-xs font-medium text-[#c6d5ea] transition-colors duration-150 hover:bg-white/10 hover:text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] motion-reduce:transition-none"
            >
              {selfSharePreviewOpen ? (
                <EyeOff className="size-3.5" aria-hidden="true" />
              ) : (
                <Eye className="size-3.5" aria-hidden="true" />
              )}
              <span>{selfSharePreviewOpen ? "Hide preview" : "Preview"}</span>
            </button>
            {onStopSharing && (
              <button
                type="button"
                data-stop-sharing
                onClick={onStopSharing}
                className="flex min-h-11 items-center gap-1.5 rounded-lg bg-[#b3261e] px-3.5 text-xs font-semibold text-white transition-colors duration-150 hover:bg-[#8f1d17] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#ffb4ab] motion-reduce:transition-none"
              >
                <MonitorUp className="size-3.5" aria-hidden="true" />
                <span>Stop Sharing</span>
              </button>
            )}
          </div>
        </div>

        {selfSharePreviewOpen && (
          <div
            data-self-share-preview
            className="relative mx-3 mt-3 aspect-video max-h-56 w-[min(20rem,calc(100%-1.5rem))] overflow-hidden rounded-xl border border-[#2b3644] bg-black"
          >
            <TrackVideo
              track={activeScreenShare.videoTrack}
              muted
              ariaLabel="Your shared screen preview"
              className="absolute inset-0 size-full object-contain"
            />
          </div>
        )}

        {remotes.length > 0 ? (
          <div
            data-stage-grid
            className="grid min-h-0 flex-1 content-stretch gap-3 overflow-hidden p-3"
            style={GRID_STYLE}
          >
            {remotes.map((participant) => (
              <StageTile
                key={participant.id}
                participant={participant}
                canModerate={canModerate && participant.canModerate !== false}
                moderatingKey={moderatingKey}
                onMute={onMuteParticipant}
                onRemove={onRemoveParticipant}
                isActiveSpeaker={activeSpeakerId === participant.id}
                className="h-full w-full"
              />
            ))}
          </div>
        ) : (
          <div
            data-stage-empty
            className="flex min-h-0 flex-1 flex-col items-center justify-center gap-2 p-6 text-center text-sm text-[#8ba0bd]"
          >
            <MonitorUp className="size-6 text-[#2f6bff]" aria-hidden="true" />
            <p>Your screen is live for everyone in the meeting.</p>
          </div>
        )}
      </div>
    );
  } else if (layout === "split-1to1" && self && remotes[0]) {
    const remote = pinned ?? remotes[0];
    stageBody = (
      <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 overflow-hidden p-3 sm:grid-cols-2">
        <StageTile
          participant={remote}
          canModerate={canModerate && remote.canModerate !== false}
          moderatingKey={moderatingKey}
          onMute={onMuteParticipant}
          onRemove={onRemoveParticipant}
          isActiveSpeaker={activeSpeakerId === remote.id}
          className="h-full w-full"
        />
        <SelfSplitTile participant={self} />
      </div>
    );
  } else if (layout === "pip-1to1" && remotes[0]) {
    const remote = pinned ?? remotes[0];
    stageBody = (
      <div className="relative flex min-h-0 flex-1 items-stretch justify-stretch overflow-hidden p-3">
        <div
          data-stage-focus
          className="relative flex min-h-0 w-full min-w-0 flex-1 items-stretch justify-stretch overflow-hidden"
        >
          <StageTile
            participant={remote}
            canModerate={canModerate && remote.canModerate !== false}
            moderatingKey={moderatingKey}
            onMute={onMuteParticipant}
            onRemove={onRemoveParticipant}
            isActiveSpeaker={activeSpeakerId === remote.id}
            className="h-full w-full flex-1"
          />
        </div>
        {self && <DraggableSelfView participant={self} stageRef={stageRef} />}
      </div>
    );
  } else {
    stageBody = grid;
  }

  const showViewToggle = Boolean(
    (layout === "pip-1to1" || layout === "split-1to1") && remotes[0] && self,
  );

  return (
    <div
      ref={stageRef}
      data-stage
      data-stage-layout={layout}
      className="relative flex min-h-0 flex-1 flex-col overflow-hidden bg-[#070a0f]"
    >
      {audioSinks}
      {showViewToggle && (
        <div className="pointer-events-none absolute bottom-3 left-1/2 z-30 -translate-x-1/2">
          <button
            type="button"
            data-view-mode-toggle
            aria-label={
              layout === "split-1to1"
                ? "Switch to picture-in-picture view"
                : "Switch to side-by-side view"
            }
            onClick={toggleViewMode}
            className="pointer-events-auto flex min-h-11 items-center gap-1.5 rounded-full border border-[#2b3644] bg-black/70 px-3 text-xs font-medium text-white transition-colors duration-150 hover:bg-black/90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] motion-reduce:transition-none"
          >
            {layout === "split-1to1" ? (
              <PictureInPicture2 className="size-4" aria-hidden="true" />
            ) : (
              <ArrowLeftRight className="size-4" aria-hidden="true" />
            )}
            <span>{layout === "split-1to1" ? "Picture in picture" : "Side by side"}</span>
          </button>
        </div>
      )}
      {stageBody}
      {layout === "grid" && participants.length === 0 && (
        <p className="sr-only">Waiting for participants to join.</p>
      )}
    </div>
  );
}
