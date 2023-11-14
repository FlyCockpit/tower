import type { ChatMessageView } from "@tower/contracts";
import { FileText, MessageSquare, MicOff, UserCheck, Users, UserX, X } from "lucide-react";
import { type ReactNode, useEffect, useRef } from "react";
import { type MeetingChatChannelSummary, MeetingChatPanel } from "./MeetingChatPanel.tsx";

export type MeetingDrawerTab = "chat" | "people" | "recordings";

export interface MeetingDrawerParticipant {
  id: string;
  displayName: string;
  role?: "host" | "cohost" | "participant" | "guest";
  isSelf?: boolean;
  canModerate?: boolean;
  muted?: boolean;
  /** Backend participant id used by the moderation endpoints. */
  serverParticipantId?: string | null;
}

export interface MeetingPendingAdmission {
  id: string;
  displayName: string;
  role?: string;
  joinedAt?: string;
}

export interface MeetingRoomChatProps {
  messages: ChatMessageView[];
  channel: MeetingChatChannelSummary | null;
  loading: boolean;
  error: string | null;
  sending: boolean;
  currentAuthorId?: string | null;
  isGuest?: boolean;
  onSendMessage: (body: string) => Promise<boolean>;
  onRefresh: () => void;
  onOpenInMessages?: (slug: string) => void;
  unreadCount?: number;
}

export interface MeetingRoomDrawerProps {
  open: boolean;
  tab: MeetingDrawerTab;
  onTabChange: (tab: MeetingDrawerTab) => void;
  onClose: () => void;
  chat: MeetingRoomChatProps;
  roster: MeetingDrawerParticipant[];
  pendingAdmissions?: MeetingPendingAdmission[];
  onAdmit?: (admissionId: string) => void;
  onDeny?: (admissionId: string) => void;
  onMuteParticipant?: (participantId: string) => void;
  onRemoveParticipant?: (participantId: string) => void;
  moderatingKey?: string | null;
  recordingsSlot?: ReactNode;
  /**
   * Viewer role in the room. Recordings & transcripts are a workspace artifact:
   * an admitted guest can never read them (the oRPC endpoint answers 401 for a
   * guest identity), so the tab is hidden rather than offered and then failing.
   */
  role?: "host" | "cohost" | "participant" | "guest";
}

const TAB_LABELS: Record<MeetingDrawerTab, string> = {
  chat: "Chat",
  people: "People",
  recordings: "Recordings & Transcripts",
};

const TAB_ICONS: Record<MeetingDrawerTab, typeof MessageSquare> = {
  chat: MessageSquare,
  people: Users,
  recordings: FileText,
};

function formatRoleLabel(role: string | undefined): string {
  if (!role) return "Participant";
  if (role === "cohost") return "Co-host";
  return role.charAt(0).toUpperCase() + role.slice(1);
}

/**
 * Right slide-over (~340px) holding Chat, Participants/Waiting Room and
 * Recordings & Transcripts so the floating dock never gets cramped.
 *
 * The panel stacks above the stage but leaves the dock reachable: the panel is
 * anchored to the right edge and the dock sits above it in z-order.
 */
export function MeetingRoomDrawer({
  open,
  tab,
  onTabChange,
  onClose,
  chat,
  roster,
  pendingAdmissions = [],
  onAdmit,
  onDeny,
  onMuteParticipant,
  onRemoveParticipant,
  moderatingKey = null,
  recordingsSlot,
  role,
}: MeetingRoomDrawerProps) {
  const canViewRecordings = role !== "guest";
  const tabs: MeetingDrawerTab[] = canViewRecordings
    ? ["chat", "people", "recordings"]
    : ["chat", "people"];
  const panelRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        onCloseRef.current();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open]);

  if (!open) return null;

  const otherParticipants = roster.filter((participant) => !participant.isSelf);

  return (
    // Scoped to the stage band (`absolute inset-0` of the stage wrapper, which is
    // sized to the space between the header and the dock band): the drawer can
    // never paint over the consent pill, the dock, or the last roster rows. Its
    // z-index sits above every in-stage overlay (stage controls are z-30) so the
    // dimmed backdrop covers them too.
    <div className="absolute inset-0 z-40 flex justify-end" data-drawer-root>
      {/* Backdrop closes the drawer; the control dock stays reachable below. */}
      <button
        type="button"
        data-drawer-backdrop
        aria-label="Close side panel"
        onClick={onClose}
        className="absolute inset-0 cursor-default bg-black/45"
      />
      <aside
        ref={panelRef}
        data-meeting-drawer
        data-drawer-tab={tab}
        aria-label={`${TAB_LABELS[tab]} panel`}
        className="relative flex h-full w-[340px] max-w-[85vw] flex-col border-l border-[#1d2530] bg-[#0b1119] shadow-2xl shadow-black/60"
      >
        <header className="flex shrink-0 items-center gap-1 border-b border-[#1d2530] px-2 py-1.5">
          {tabs.map((value) => {
            const Icon = TAB_ICONS[value];
            const active = tab === value;
            const badge =
              value === "chat"
                ? (chat.unreadCount ?? 0)
                : value === "people"
                  ? pendingAdmissions.length
                  : 0;
            return (
              <button
                key={value}
                type="button"
                data-drawer-tab-button={value}
                aria-pressed={active}
                aria-label={TAB_LABELS[value]}
                onClick={() => onTabChange(value)}
                className={`flex min-h-11 flex-1 items-center justify-center gap-1.5 rounded-lg px-2 text-xs font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] motion-reduce:transition-none ${
                  active
                    ? "bg-[#1b2735] text-white"
                    : "text-[#9fb0c9] hover:bg-white/5 hover:text-white"
                }`}
              >
                <Icon className="size-4 shrink-0" aria-hidden="true" />
                <span className="sr-only sm:not-sr-only sm:truncate">
                  {value === "recordings" ? "Recordings" : TAB_LABELS[value]}
                </span>
                {badge > 0 && (
                  <span
                    data-drawer-tab-badge={value}
                    className="rounded-full bg-[#2f6bff] px-1.5 text-[10px] font-semibold text-white"
                  >
                    {badge}
                  </span>
                )}
              </button>
            );
          })}
          <button
            type="button"
            data-drawer-close
            aria-label="Close side panel"
            onClick={onClose}
            className="flex size-11 shrink-0 items-center justify-center rounded-lg text-[#9fb0c9] transition-colors duration-150 hover:bg-white/10 hover:text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] motion-reduce:transition-none"
          >
            <X className="size-4" aria-hidden="true" />
          </button>
        </header>

        <div className="min-h-0 flex-1 overflow-y-auto">
          {tab === "chat" && (
            <div className="flex h-full min-h-0 flex-col" data-drawer-panel="chat">
              <MeetingChatPanel
                id="theater-meeting-chat"
                messages={chat.messages}
                channel={chat.channel}
                loading={chat.loading}
                error={chat.error}
                sending={chat.sending}
                currentAuthorId={chat.currentAuthorId}
                isGuest={chat.isGuest}
                onSendMessage={chat.onSendMessage}
                onRefresh={chat.onRefresh}
                onOpenInMessages={chat.onOpenInMessages}
                onClose={onClose}
              />
            </div>
          )}

          {tab === "people" && (
            <div className="space-y-3 p-3" data-drawer-panel="people">
              {pendingAdmissions.length > 0 && (
                <section className="space-y-2" data-waiting-room>
                  <h2 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-[#8ba0bd]">
                    <Users className="size-3.5" aria-hidden="true" />
                    <span>Waiting Room ({pendingAdmissions.length})</span>
                  </h2>
                  {pendingAdmissions.map((guest) => (
                    <div
                      key={guest.id}
                      data-admission-row
                      className="flex items-center justify-between gap-2 rounded-lg border border-[#1d2530] bg-[#0e141d] px-2.5 py-2"
                    >
                      <div className="min-w-0">
                        <p className="truncate text-xs font-medium text-[#e7eefb]">
                          {guest.displayName}
                        </p>
                        <p className="truncate text-[10px] text-[#8ba0bd]">
                          {formatRoleLabel(guest.role)}
                        </p>
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        <button
                          type="button"
                          data-admission-admit
                          disabled={moderatingKey === `admit:${guest.id}`}
                          onClick={() => onAdmit?.(guest.id)}
                          className="flex min-h-11 items-center gap-1 rounded-lg bg-[#2f6bff] px-2.5 text-[11px] font-semibold text-white transition-colors duration-150 hover:bg-[#2559d6] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#9fc0ff] disabled:opacity-60 motion-reduce:transition-none"
                        >
                          <UserCheck className="size-3.5" aria-hidden="true" />
                          <span>Admit</span>
                        </button>
                        <button
                          type="button"
                          data-admission-deny
                          disabled={moderatingKey === `deny:${guest.id}`}
                          onClick={() => onDeny?.(guest.id)}
                          className="flex min-h-11 items-center gap-1 rounded-lg border border-[#7f2d34] px-2.5 text-[11px] font-semibold text-[#ff9aa2] transition-colors duration-150 hover:bg-[#3a1216] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#ffb4ab] disabled:opacity-60 motion-reduce:transition-none"
                        >
                          <UserX className="size-3.5" aria-hidden="true" />
                          <span>Deny</span>
                        </button>
                      </div>
                    </div>
                  ))}
                </section>
              )}

              <section className="space-y-2">
                <h2 className="text-[11px] font-semibold uppercase tracking-wide text-[#8ba0bd]">
                  In this meeting ({roster.length})
                </h2>
                {roster.length === 0 && (
                  <p className="text-xs text-[#8ba0bd]">No one else is here yet.</p>
                )}
                {roster.map((participant) => (
                  <div
                    key={participant.id}
                    data-roster-row
                    className="flex items-center justify-between gap-2 rounded-lg border border-[#1d2530] bg-[#0e141d] px-2.5 py-2"
                  >
                    <div className="min-w-0">
                      <p className="truncate text-xs font-medium text-[#e7eefb]">
                        {participant.displayName}
                        {participant.isSelf ? " (You)" : ""}
                      </p>
                      <p className="flex items-center gap-1 truncate text-[10px] text-[#8ba0bd]">
                        <span>{formatRoleLabel(participant.role)}</span>
                        {participant.muted && (
                          <MicOff className="size-3 text-[#ff9aa2]" aria-hidden="true" />
                        )}
                      </p>
                    </div>
                    {!participant.isSelf &&
                      participant.canModerate &&
                      participant.serverParticipantId && (
                        <div className="flex shrink-0 items-center gap-1">
                          {onMuteParticipant && (
                            <button
                              type="button"
                              data-roster-mute
                              disabled={moderatingKey === `mute:${participant.serverParticipantId}`}
                              onClick={() => {
                                if (participant.serverParticipantId) {
                                  onMuteParticipant(participant.serverParticipantId);
                                }
                              }}
                              className="flex min-h-11 items-center gap-1 rounded-lg border border-[#2b3644] px-2.5 text-[11px] font-medium text-[#c6d5ea] transition-colors duration-150 hover:bg-white/10 hover:text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#5b8cff] disabled:opacity-60 motion-reduce:transition-none"
                            >
                              <MicOff className="size-3.5" aria-hidden="true" />
                              <span>Mute</span>
                            </button>
                          )}
                          {onRemoveParticipant && (
                            <button
                              type="button"
                              data-roster-remove
                              disabled={
                                moderatingKey === `remove:${participant.serverParticipantId}`
                              }
                              onClick={() => {
                                if (participant.serverParticipantId) {
                                  onRemoveParticipant(participant.serverParticipantId);
                                }
                              }}
                              className="flex min-h-11 items-center gap-1 rounded-lg border border-[#7f2d34] px-2.5 text-[11px] font-medium text-[#ff9aa2] transition-colors duration-150 hover:bg-[#3a1216] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#ffb4ab] disabled:opacity-60 motion-reduce:transition-none"
                            >
                              <UserX className="size-3.5" aria-hidden="true" />
                              <span>Remove</span>
                            </button>
                          )}
                        </div>
                      )}
                  </div>
                ))}
              </section>

              {otherParticipants.length === 0 && pendingAdmissions.length === 0 && (
                <p className="text-xs text-[#8ba0bd]">
                  Share the meeting link to invite more people.
                </p>
              )}
            </div>
          )}

          {tab === "recordings" && canViewRecordings && (
            <div className="p-3" data-drawer-panel="recordings">
              {recordingsSlot ?? (
                <p className="text-xs text-[#8ba0bd]">Recordings and transcripts appear here.</p>
              )}
            </div>
          )}
        </div>
      </aside>
    </div>
  );
}
