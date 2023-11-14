import {
  type AgentIdentityView,
  type AgentVisibilityMode,
  CHAT_MEDIA_LIMITS,
  type ChatAttachmentView,
  type ChatChannelKind,
  type ChatChannelView,
  type ChatMessageView,
} from "@tower/contracts";
import { Badge, Button, cn, Disclosure, Input, Modal, Select, Switch, Textarea } from "@tower/ui";
import {
  Archive,
  ArrowDown,
  Bot,
  Check,
  CornerDownRight,
  Edit3,
  Hash,
  Headphones,
  Loader2,
  Lock,
  MessageSquare,
  MoreHorizontal,
  Paperclip,
  Pin,
  Plus,
  Radio,
  Send,
  Settings2,
  ShieldCheck,
  SmilePlus,
  Trash2,
  Upload,
  UserPlus,
  Users,
  X,
} from "lucide-react";
import {
  type ClipboardEvent,
  type DragEvent,
  lazy,
  type ReactNode,
  Suspense,
  type SyntheticEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { buildWorkspacePath, isModifiedLinkClick } from "../../lib/workspace-routes.ts";
import { getOrpcErrorMessage, towerRpc } from "../lib/orpc-client.ts";
import {
  ChatImageLightbox,
  formatBytes,
  MessageAttachments,
  probeImageDimensions,
  StagedAttachmentTray,
  type StagedChatAttachment,
} from "./ChatAttachments.tsx";
import { EmojiPickerPopover } from "./EmojiPickerPopover.tsx";
import { PrincipalAutocomplete, type PrincipalOption } from "./PrincipalAutocomplete.tsx";

const LazyChatMarkdown = lazy(() =>
  import("./ChatMarkdown.tsx").then((m) => ({ default: m.ChatMarkdown })),
);

function ChatMessageBody({ content }: { content: string }) {
  return (
    <Suspense
      fallback={
        <p className="mt-1 break-words whitespace-pre-wrap text-sm leading-relaxed text-foreground">
          {content}
        </p>
      }
    >
      <LazyChatMarkdown content={content} />
    </Suspense>
  );
}

function resizeAutoTextarea(el: HTMLTextAreaElement | null, maxHeightPx = 144) {
  if (!el) return;
  el.style.height = "auto";
  el.style.height = `${Math.min(el.scrollHeight, maxHeightPx)}px`;
}

const ADMIN_ROLES = new Set(["owner", "admin", "super_admin"]);

type ReactionItem = ChatMessageView["reactions"][number];
type ChatMessageExtended = ChatMessageView & {
  pinned?: boolean;
  editedAt?: string | null;
  attachments?: ChatAttachmentView[];
  alsoSendToChannel?: boolean;
};
type ChatChannelExtended = ChatChannelView & {
  description?: string;
  archived?: boolean;
  postingPolicy?: "all" | "moderators";
};

interface ChannelMemberItem {
  channelId: string;
  userId: string;
  role: "owner" | "moderator" | "member";
  muted: boolean;
  joinedAt: string;
  email: string;
  displayName: string;
}

interface DirectoryUserOption {
  id: string;
  email: string;
  displayName: string;
  role: string;
}

interface CurrentUserIdentity {
  id: string;
  role: string;
}

type PendingDestructiveAction =
  | { kind: "delete-message"; msg: ChatMessageExtended }
  | { kind: "delete-reply"; msg: ChatMessageExtended }
  | { kind: "remove-member"; member: ChannelMemberItem }
  | {
      kind: "remove-agent";
      channelId: string;
      channelLabel: string;
      agentId: string;
      handle: string;
    };

function formatChannelLabel(channel: Pick<ChatChannelView, "name" | "kind">): string {
  return channel.kind === "dm" ? channel.name : `#${channel.name}`;
}

const SPACE_FOCUS_IGNORE_SELECTOR =
  'input, textarea, select, button, a, summary, [contenteditable="true"], [contenteditable=""], [role="button"], [role="link"], [role="checkbox"], [role="switch"], [role="tab"], [role="menuitem"], [role="option"], [role="combobox"]';

function isEditableOrInteractiveElement(node: EventTarget | null): boolean {
  if (!(node instanceof Element)) return false;
  if (node instanceof HTMLElement && node.isContentEditable) return true;
  return node.closest(SPACE_FOCUS_IGNORE_SELECTOR) !== null;
}

function formatAgentVisibility(visibility: AgentVisibilityMode): string {
  return visibility === "all-messages" ? "all messages" : "mentions only";
}

function ChatSidePanel({
  isOverlay,
  label,
  children,
}: {
  isOverlay: boolean;
  label: string;
  children: ReactNode;
}) {
  const className =
    "relative z-10 flex h-full w-full max-w-md flex-col border-s border-border bg-card shadow-xl xl:max-w-none xl:shadow-none";
  if (isOverlay) {
    return (
      <div role="dialog" aria-modal="true" aria-label={label} className={className}>
        {children}
      </div>
    );
  }
  return (
    <aside aria-label={label} className={className}>
      {children}
    </aside>
  );
}

function revokePreviewUrls(items: StagedChatAttachment[]) {
  if (typeof URL === "undefined") return;
  for (const item of items) {
    if (item.previewUrl) {
      URL.revokeObjectURL(item.previewUrl);
    }
  }
}

function getMessagePreviewSnippet(msg: ChatMessageExtended): string {
  const trimmed = msg.body.trim();
  if (trimmed.length > 0) {
    return trimmed.length > 80 ? `${trimmed.slice(0, 80)}…` : trimmed;
  }
  const count = msg.attachments?.length ?? 0;
  if (count === 1) {
    return msg.attachments?.[0]?.filename ?? "1 attachment";
  }
  if (count > 1) {
    return `${count} attachments`;
  }
  return "Thread message";
}

function isMessagePinned(msg: ChatMessageExtended, overrides: Record<string, boolean>): boolean {
  if (Object.hasOwn(overrides, msg.id)) {
    return Boolean(overrides[msg.id]);
  }
  return Boolean(msg.pinned);
}

function slugifyChannelName(name: string): string {
  return name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
}

function getInitials(name: string): string {
  return name
    .split(" ")
    .filter(Boolean)
    .map((n) => n[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();
}

function toggleReactionList(base: ReactionItem[], emoji: string): ReactionItem[] {
  const existing = base.find((r) => r.emoji === emoji);
  if (existing) {
    if (existing.reactedByMe) {
      const nextCount = existing.count - 1;
      if (nextCount <= 0) {
        return base.filter((r) => r.emoji !== emoji);
      }
      return base.map((r) =>
        r.emoji === emoji ? { ...r, count: nextCount, reactedByMe: false } : r,
      );
    }
    return base.map((r) =>
      r.emoji === emoji ? { ...r, count: r.count + 1, reactedByMe: true } : r,
    );
  }
  return [...base, { emoji, count: 1, reactedByMe: true }];
}

function parseChatWsEnvelope(raw: unknown): Record<string, unknown> | null {
  if (typeof raw !== "string" || raw === "pong" || raw === "ping") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const rec = parsed as Record<string, unknown>;
  if (rec.event && typeof rec.event === "object" && !Array.isArray(rec.event)) {
    return rec.event as Record<string, unknown>;
  }
  return rec;
}

function findChannelByParam(
  list: ChatChannelExtended[],
  param: string | undefined,
): ChatChannelExtended | undefined {
  if (!param) return undefined;
  const lower = param.toLowerCase();
  return list.find(
    (c) => c.slug.toLowerCase() === lower || c.id === param || c.name.toLowerCase() === lower,
  );
}

interface ChatViewProps {
  channels: ChatChannelView[];
  messagesByChannel: Record<string, ChatMessageView[]>;
  agents: AgentIdentityView[];
  activeChannelSlug?: string;
  onSelectChannelSlug?: (slug: string) => void;
  onSendMessage: (channelId: string, body: string) => Promise<void>;
  onInviteAgent: (
    channelId: string,
    agentId: string,
    visibility: AgentVisibilityMode,
  ) => Promise<void>;
  onRemoveAgent: (channelId: string, agentId: string) => Promise<void>;
  onStartHuddle: (channel: ChatChannelView) => Promise<void>;
  onJoinMeeting: (meetingId: string) => void;
  onOpenAgents?: () => void;
  onChannelMessagesLoaded?: (channelId: string, messages: ChatMessageView[]) => void;
  onNotify?: (message: string, tone?: "success" | "error" | "info" | "warning") => void;
  currentUserId?: string;
  currentUserRole?: string;
}

export function ChatView({
  channels,
  messagesByChannel,
  agents,
  activeChannelSlug,
  onSelectChannelSlug,
  onSendMessage,
  onInviteAgent,
  onRemoveAgent,
  onStartHuddle,
  onJoinMeeting,
  onOpenAgents,
  onChannelMessagesLoaded,
  onNotify,
  currentUserId,
  currentUserRole,
}: ChatViewProps) {
  const [localChannels, setLocalChannels] = useState<ChatChannelExtended[]>([]);
  const [channelOverrides, setChannelOverrides] = useState<
    Record<string, Partial<ChatChannelExtended>>
  >({});

  const mergedChannels = useMemo<ChatChannelExtended[]>(() => {
    const byId = new Map<string, ChatChannelExtended>();
    for (const ch of channels) {
      byId.set(ch.id, { ...ch, ...(channelOverrides[ch.id] ?? {}) });
    }
    for (const ch of localChannels) {
      if (!byId.has(ch.id)) {
        byId.set(ch.id, { ...ch, ...(channelOverrides[ch.id] ?? {}) });
      }
    }
    return [...byId.values()];
  }, [channels, localChannels, channelOverrides]);

  const [activeChannelId, setActiveChannelId] = useState(() => {
    const matched = findChannelByParam(channels, activeChannelSlug);
    return matched?.id ?? channels[0]?.id ?? "ch_general";
  });
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [startingHuddle, setStartingHuddle] = useState(false);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [selectedAgentId, setSelectedAgentId] = useState(agents[0]?.id ?? "");
  const [visibility, setVisibility] = useState<AgentVisibilityMode>("mention-only");
  const [invitingAgent, setInvitingAgent] = useState(false);
  const [inviteError, setInviteError] = useState<string | null>(null);
  const [openMoreMenuMsgId, setOpenMoreMenuMsgId] = useState<string | null>(null);
  const [pendingConfirm, setPendingConfirm] = useState<PendingDestructiveAction | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [confirmError, setConfirmError] = useState<string | null>(null);
  const [isXlViewport, setIsXlViewport] = useState(() =>
    typeof window !== "undefined" ? window.matchMedia("(min-width: 1280px)").matches : true,
  );
  const messagesScrollRef = useRef<HTMLDivElement | null>(null);
  const isNearBottomRef = useRef(true);
  const [scrolledUp, setScrolledUp] = useState(false);
  const composerRef = useRef<HTMLTextAreaElement | null>(null);
  const threadComposerRef = useRef<HTMLTextAreaElement | null>(null);
  const mainFileInputRef = useRef<HTMLInputElement | null>(null);
  const threadFileInputRef = useRef<HTMLInputElement | null>(null);

  // Staged media attachments, drag-and-drop overlay, and image lightbox state
  const [stagedAttachments, setStagedAttachments] = useState<StagedChatAttachment[]>([]);
  const [threadStagedAttachments, setThreadStagedAttachments] = useState<StagedChatAttachment[]>(
    [],
  );
  const [lightboxAttachment, setLightboxAttachment] = useState<ChatAttachmentView | null>(null);
  const [isDragActive, setIsDragActive] = useState(false);
  const dragDepthRef = useRef(0);
  const stagedAttachmentsRef = useRef<StagedChatAttachment[]>(stagedAttachments);
  stagedAttachmentsRef.current = stagedAttachments;
  const threadStagedAttachmentsRef = useRef<StagedChatAttachment[]>(threadStagedAttachments);
  threadStagedAttachmentsRef.current = threadStagedAttachments;
  const activeChannelIdRef = useRef<string>(activeChannelId);
  activeChannelIdRef.current = activeChannelId;

  // Revoke any object URLs on unmount
  useEffect(() => {
    return () => {
      revokePreviewUrls(stagedAttachmentsRef.current);
      revokePreviewUrls(threadStagedAttachmentsRef.current);
    };
  }, []);

  // Preload the lazy Markdown renderer chunk as soon as Chat mounts
  useEffect(() => {
    void import("./ChatMarkdown.tsx");
  }, []);

  // Reset auto-growing composer height whenever the draft is cleared
  useEffect(() => {
    if (draft === "" && composerRef.current) {
      composerRef.current.style.height = "auto";
    }
  }, [draft]);

  // Keep activeChannelId synchronized when route activeChannelSlug changes (deep link / popstate)
  useEffect(() => {
    if (!activeChannelSlug) return;
    const matched = findChannelByParam(mergedChannels, activeChannelSlug);
    if (matched && matched.id !== activeChannelId) {
      setActiveChannelId(matched.id);
      setActiveThreadRootId(null);
      setThreadAlsoSendToChannel(false);
      setMembersOpen(false);
      setMembersError(null);
      setPickerMessageId(null);
      setOpenMoreMenuMsgId(null);
      setShowPinnedOnly(false);
      setIsDragActive(false);
      dragDepthRef.current = 0;
      revokePreviewUrls(stagedAttachmentsRef.current);
      revokePreviewUrls(threadStagedAttachmentsRef.current);
      setStagedAttachments([]);
      setThreadStagedAttachments([]);
    }
  }, [activeChannelSlug, mergedChannels, activeChannelId]);

  // Track >= xl viewport so side panels expose modal dialog semantics only when overlaid (< xl)
  useEffect(() => {
    if (typeof window === "undefined") return;
    const mq = window.matchMedia("(min-width: 1280px)");
    const sync = () => setIsXlViewport(mq.matches);
    sync();
    mq.addEventListener("change", sync);
    return () => mq.removeEventListener("change", sync);
  }, []);

  // Human Channel Members drawer state
  const [membersOpen, setMembersOpen] = useState(false);
  const [addMemberOpen, setAddMemberOpen] = useState(false);
  const membersInitChannelRef = useRef<string | null>(null);
  const [channelMembers, setChannelMembers] = useState<ChannelMemberItem[]>([]);
  const [membersLoading, setMembersLoading] = useState(false);
  const [membersError, setMembersError] = useState<string | null>(null);
  const [directoryUsers, setDirectoryUsers] = useState<DirectoryUserOption[]>([]);
  const [directoryUsersLoading, setDirectoryUsersLoading] = useState(false);
  const [newMemberUserId, setNewMemberUserId] = useState("");
  const [newMemberRole, setNewMemberRole] = useState<"member" | "moderator" | "owner">("member");
  const [addingMember, setAddingMember] = useState(false);
  const [removingMemberId, setRemovingMemberId] = useState<string | null>(null);

  // Channel Settings / Edit & Archive modal state
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsAdvancedOpen, setSettingsAdvancedOpen] = useState(false);
  const [settingsName, setSettingsName] = useState("");
  const [settingsTopic, setSettingsTopic] = useState("");
  const [settingsDescription, setSettingsDescription] = useState("");
  const [settingsArchived, setSettingsArchived] = useState(false);
  const [settingsPostingPolicy, setSettingsPostingPolicy] = useState<"all" | "moderators">("all");
  const [settingsSaving, setSettingsSaving] = useState(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);

  // Current user identity (for edit/delete authorization & per-user reactions)
  const [currentUser, setCurrentUser] = useState<CurrentUserIdentity | null>(() =>
    currentUserId ? { id: currentUserId, role: currentUserRole ?? "user" } : null,
  );
  const currentUserRef = useRef<CurrentUserIdentity | null>(currentUser);
  currentUserRef.current = currentUser;
  const membersOpenRef = useRef(membersOpen);
  membersOpenRef.current = membersOpen;
  const baselineReactionsByMsgIdRef = useRef<Map<string, ReactionItem[]>>(new Map());

  // Create Channel Modal state
  const [createChannelOpen, setCreateChannelOpen] = useState(false);
  const [createAdvancedOpen, setCreateAdvancedOpen] = useState(false);
  const [newChannelName, setNewChannelName] = useState("");
  const [newChannelSlug, setNewChannelSlug] = useState("");
  const [slugManuallyEdited, setSlugManuallyEdited] = useState(false);
  const [newChannelKind, setNewChannelKind] = useState<ChatChannelKind>("public");
  const [newChannelTopic, setNewChannelTopic] = useState("");
  const [creatingChannel, setCreatingChannel] = useState(false);
  const [createChannelError, setCreateChannelError] = useState<string | null>(null);

  // Lazy per-channel message history cache (COST-02: workspace snapshot hydrates only the first channel)
  const [loadedMessagesByChannel, setLoadedMessagesByChannel] = useState<
    Record<string, ChatMessageExtended[]>
  >({});
  const [loadingChannelId, setLoadingChannelId] = useState<string | null>(null);
  const fetchedChannelIdsRef = useRef<Set<string>>(new Set());
  const onChannelMessagesLoadedRef = useRef(onChannelMessagesLoaded);
  onChannelMessagesLoadedRef.current = onChannelMessagesLoaded;

  // Thread Panel state
  const [activeThreadRootId, setActiveThreadRootId] = useState<string | null>(null);
  const [threadDraft, setThreadDraft] = useState("");
  const [threadAlsoSendToChannel, setThreadAlsoSendToChannel] = useState(false);
  const [threadSending, setThreadSending] = useState(false);
  const [threadRepliesByRoot, setThreadRepliesByRoot] = useState<
    Record<string, ChatMessageExtended[]>
  >({});
  const [loadingThreadId, setLoadingThreadId] = useState<string | null>(null);

  // Interactive Reactions, Pins, Edits & Deletes state
  const [reactionOverrides, setReactionOverrides] = useState<Record<string, ReactionItem[]>>({});
  const [pickerMessageId, setPickerMessageId] = useState<string | null>(null);
  const [pinnedMessageIds, setPinnedMessageIds] = useState<Record<string, boolean>>({});
  const [showPinnedOnly, setShowPinnedOnly] = useState(false);
  const [editedMessagesById, setEditedMessagesById] = useState<
    Record<string, { body: string; editedAt: string }>
  >({});
  const [deletedMessageIds, setDeletedMessageIds] = useState<Set<string>>(() => new Set());
  const [editingMessageId, setEditingMessageId] = useState<string | null>(null);
  const [editingDraft, setEditingDraft] = useState("");
  const [editingSaving, setEditingSaving] = useState(false);
  const [deletingMessageId, setDeletingMessageId] = useState<string | null>(null);

  // Live Channel WebSocket state
  const [channelWsState, setChannelWsState] = useState<"offline" | "connecting" | "connected">(
    "offline",
  );

  // Hydrate current user identity if not passed as props
  useEffect(() => {
    if (currentUserId) {
      setCurrentUser({ id: currentUserId, role: currentUserRole ?? "user" });
      return;
    }
    let cancelled = false;
    void fetch("/api/v1/auth/me", { headers: { Accept: "application/json" } })
      .then(async (res) => {
        if (!res.ok || cancelled) return;
        const data = (await res.json()) as { user?: { id?: string; role?: string } };
        if (data.user?.id && !cancelled) {
          setCurrentUser({ id: data.user.id, role: data.user.role ?? "user" });
        }
      })
      .catch(() => {
        // Ignore offline/preview fallback
      });
    return () => {
      cancelled = true;
    };
  }, [currentUserId, currentUserRole]);

  const activeChannel = mergedChannels.find((c) => c.id === activeChannelId) ?? mergedChannels[0];
  const activeChannelKey = activeChannel?.id ?? null;
  activeChannelIdRef.current = activeChannelKey ?? activeChannelId;
  const hasWorkspaceChannelMessages =
    activeChannelKey !== null && Object.hasOwn(messagesByChannel, activeChannelKey);

  const regularChannels = useMemo(
    () => mergedChannels.filter((c) => c.kind !== "dm"),
    [mergedChannels],
  );
  const dmChannels = useMemo(() => mergedChannels.filter((c) => c.kind === "dm"), [mergedChannels]);

  // Filter out agents already added to the active channel
  const availableAgents = useMemo(() => {
    if (!activeChannel) return agents;
    const activeIds = new Set(activeChannel.agents.map((a) => a.agentId));
    return agents.filter((a) => !activeIds.has(a.id));
  }, [agents, activeChannel]);

  // Keep selectedAgentId synchronized with available agents
  useEffect(() => {
    setSelectedAgentId((prev) => {
      if (prev && availableAgents.some((a) => a.id === prev)) return prev;
      return availableAgents[0]?.id ?? "";
    });
  }, [availableAgents]);

  const hasAnyModalOpen =
    settingsOpen ||
    inviteOpen ||
    createChannelOpen ||
    pendingConfirm !== null ||
    lightboxAttachment !== null;

  // Escape closes mobile message menu, Thread drawer, or Members drawer when no modal/picker/inline-edit sits above it
  useEffect(() => {
    if (!activeThreadRootId && !membersOpen && !openMoreMenuMsgId) return;
    function handleKeyDown(e: KeyboardEvent) {
      if (e.key !== "Escape" || e.defaultPrevented) return;
      if (hasAnyModalOpen || pickerMessageId !== null || editingMessageId !== null) return;
      if (openMoreMenuMsgId) {
        e.preventDefault();
        setOpenMoreMenuMsgId(null);
        return;
      }
      if (activeThreadRootId) {
        e.preventDefault();
        setActiveThreadRootId(null);
        return;
      }
      if (membersOpen) {
        e.preventDefault();
        setMembersOpen(false);
      }
    }
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [
    activeThreadRootId,
    membersOpen,
    openMoreMenuMsgId,
    hasAnyModalOpen,
    pickerMessageId,
    editingMessageId,
  ]);

  // Spacebar focuses the active message or thread composer when no modal, popover, or interactive control is focused
  useEffect(() => {
    function handleSpaceFocus(e: KeyboardEvent) {
      if (e.key !== " " || e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey || e.repeat) {
        return;
      }
      if (
        hasAnyModalOpen ||
        pickerMessageId !== null ||
        openMoreMenuMsgId !== null ||
        editingMessageId !== null ||
        activeChannel?.archived
      ) {
        return;
      }
      if (
        document.querySelector(
          '[role="dialog"][aria-modal="true"]:not([aria-label="Thread replies"])',
        )
      ) {
        return;
      }
      if (
        isEditableOrInteractiveElement(e.target) ||
        isEditableOrInteractiveElement(document.activeElement)
      ) {
        return;
      }
      const targetComposer =
        activeThreadRootId && threadComposerRef.current
          ? threadComposerRef.current
          : composerRef.current;
      if (!targetComposer) return;
      e.preventDefault();
      targetComposer.focus();
    }
    window.addEventListener("keydown", handleSpaceFocus);
    return () => window.removeEventListener("keydown", handleSpaceFocus);
  }, [
    hasAnyModalOpen,
    pickerMessageId,
    openMoreMenuMsgId,
    editingMessageId,
    activeChannel?.archived,
    activeThreadRootId,
  ]);

  // ---- Channel Human Members Loaders & Mutations ----
  const loadChannelMembers = useCallback(async (channelId: string) => {
    setMembersLoading(true);
    setMembersError(null);
    try {
      const res = await fetch(`/api/v1/chat/channels/${encodeURIComponent(channelId)}/members`, {
        headers: { Accept: "application/json" },
      });
      const data = (await res.json().catch(() => null)) as {
        members?: ChannelMemberItem[];
        error?: string;
      } | null;
      if (!res.ok) {
        setMembersError(data?.error ?? "Couldn't load channel members. Try reopening the panel.");
        setChannelMembers([]);
        return;
      }
      const list = Array.isArray(data?.members) ? data.members : [];
      setChannelMembers(list);
      if (membersInitChannelRef.current !== channelId) {
        membersInitChannelRef.current = channelId;
        setAddMemberOpen(list.length === 0);
      }
    } catch {
      setMembersError("Network error while loading channel members. Check your connection.");
    } finally {
      setMembersLoading(false);
    }
  }, []);

  const loadDirectoryUsers = useCallback(async () => {
    setDirectoryUsersLoading(true);
    try {
      const res = await fetch("/api/v1/directory", {
        headers: { Accept: "application/json" },
      });
      if (!res.ok) return;
      const data = (await res.json()) as { users?: DirectoryUserOption[] };
      if (Array.isArray(data.users)) {
        setDirectoryUsers(data.users);
      }
    } catch {
      // Directory lookup is best-effort
    } finally {
      setDirectoryUsersLoading(false);
    }
  }, []);

  const availableMemberOptions = useMemo<PrincipalOption[]>(() => {
    const memberIds = new Set(channelMembers.map((m) => m.userId));
    return directoryUsers
      .filter((u) => !memberIds.has(u.id))
      .map((u) => ({
        id: u.id,
        label: u.displayName,
        secondary: u.email,
      }));
  }, [directoryUsers, channelMembers]);

  useEffect(() => {
    if (!membersOpen || !activeChannelKey) {
      membersInitChannelRef.current = null;
      return;
    }
    void loadChannelMembers(activeChannelKey);
    if (directoryUsers.length === 0) {
      void loadDirectoryUsers();
    }
  }, [
    membersOpen,
    activeChannelKey,
    loadChannelMembers,
    directoryUsers.length,
    loadDirectoryUsers,
  ]);

  // COST-02: Lazily load newest channel history on channel switch when not yet hydrated
  useEffect(() => {
    if (!activeChannelKey) return;
    if (hasWorkspaceChannelMessages || fetchedChannelIdsRef.current.has(activeChannelKey)) {
      return;
    }

    let cancelled = false;
    const channelId = activeChannelKey;
    setLoadingChannelId(channelId);

    void towerRpc.chat.messages
      .list({ channelId, limit: 25 })
      .then((data) => {
        if (cancelled || !Array.isArray(data.messages)) return;
        const fetched = data.messages as unknown as ChatMessageExtended[];
        fetchedChannelIdsRef.current.add(channelId);
        setLoadedMessagesByChannel((prev) => ({
          ...prev,
          [channelId]: fetched,
        }));
        onChannelMessagesLoadedRef.current?.(channelId, fetched);
      })
      .catch(() => {
        // Offline / preview fallback
      })
      .finally(() => {
        if (!cancelled) {
          setLoadingChannelId((current) => (current === channelId ? null : current));
        }
      });

    return () => {
      cancelled = true;
    };
  }, [activeChannelKey, hasWorkspaceChannelMessages]);

  // Live Channel WebSocket (/ws/chat/:channelId) with safe probe, auto-reconnect, and graceful fallback
  useEffect(() => {
    if (!activeChannelKey || typeof window === "undefined" || typeof WebSocket === "undefined") {
      setChannelWsState("offline");
      return;
    }

    let disposed = false;
    let ws: WebSocket | null = null;
    let heartbeatTimer: number | null = null;
    let reconnectTimer: number | null = null;
    let attempt = 0;
    let openedOnce = false;
    const channelId = activeChannelKey;

    const clearTimers = () => {
      if (heartbeatTimer !== null) {
        window.clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
    };

    const scheduleReconnect = () => {
      if (disposed) return;
      if (!openedOnce && attempt >= 3) {
        setChannelWsState("offline");
        return;
      }
      const delay = Math.min(1000 * 2 ** attempt, 30_000);
      attempt += 1;
      setChannelWsState("connecting");
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = null;
        if (!disposed) connect();
      }, delay);
    };

    const handleWsEvent = (evt: Record<string, unknown>) => {
      const eventType = typeof evt.type === "string" ? evt.type : "";
      if (!eventType || eventType === "presence.update") return;

      if (eventType === "message.created" && evt.message && typeof evt.message === "object") {
        const incoming = evt.message as ChatMessageExtended;
        if (!incoming.id || incoming.channelId !== channelId) return;
        if (incoming.threadRootId) {
          const rootId = incoming.threadRootId;
          setThreadRepliesByRoot((prev) => {
            const existing = prev[rootId] ?? [];
            if (existing.some((m) => m.id === incoming.id)) return prev;
            const next = [...existing, incoming].sort(
              (a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt),
            );
            return { ...prev, [rootId]: next };
          });
          if (incoming.alsoSendToChannel) {
            setLoadedMessagesByChannel((prev) => {
              const existing = prev[channelId] ?? [];
              if (existing.some((m) => m.id === incoming.id)) return prev;
              const next = [...existing, incoming].sort(
                (a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt),
              );
              return { ...prev, [channelId]: next };
            });
          }
        } else {
          setLoadedMessagesByChannel((prev) => {
            const existing = prev[channelId] ?? [];
            if (existing.some((m) => m.id === incoming.id)) return prev;
            const next = [...existing, incoming].sort(
              (a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt),
            );
            return { ...prev, [channelId]: next };
          });
        }
        return;
      }

      if (eventType === "message.edited" && evt.message && typeof evt.message === "object") {
        const edited = evt.message as ChatMessageExtended;
        if (!edited.id || typeof edited.body !== "string") return;
        setEditedMessagesById((prev) => ({
          ...prev,
          [edited.id]: {
            body: edited.body,
            editedAt: edited.editedAt ?? new Date().toISOString(),
          },
        }));
        return;
      }

      if (eventType === "message.deleted" && typeof evt.messageId === "string") {
        const msgId = evt.messageId;
        setDeletedMessageIds((prev) => {
          if (prev.has(msgId)) return prev;
          const next = new Set(prev);
          next.add(msgId);
          return next;
        });
        return;
      }

      if (eventType === "message.reaction" && typeof evt.messageId === "string") {
        const msgId = evt.messageId;
        const myId = currentUserRef.current?.id ?? null;
        const actorId = typeof evt.actorId === "string" ? evt.actorId : null;
        const action = evt.action === "add" || evt.action === "remove" ? evt.action : null;
        const targetEmoji = typeof evt.emoji === "string" ? evt.emoji : null;
        const targetCount = typeof evt.count === "number" ? evt.count : null;
        const isMe = Boolean(myId && actorId && actorId === myId);

        setReactionOverrides((prev) => {
          const existing = prev[msgId] ?? baselineReactionsByMsgIdRef.current.get(msgId) ?? [];
          const prevReactedMap = new Map(existing.map((r) => [r.emoji, Boolean(r.reactedByMe)]));

          if (Array.isArray(evt.reactions)) {
            const next: ReactionItem[] = [];
            for (const rawItem of evt.reactions) {
              if (!rawItem || typeof rawItem !== "object") continue;
              const item = rawItem as { emoji?: unknown; count?: unknown };
              if (
                typeof item.emoji !== "string" ||
                typeof item.count !== "number" ||
                item.count <= 0
              ) {
                continue;
              }
              let reactedByMe = prevReactedMap.get(item.emoji) ?? false;
              if (targetEmoji && item.emoji === targetEmoji && isMe && action) {
                reactedByMe = action === "add";
              }
              next.push({ emoji: item.emoji, count: item.count, reactedByMe });
            }
            return { ...prev, [msgId]: next };
          }

          if (targetEmoji) {
            const existingItem = existing.find((r) => r.emoji === targetEmoji);
            const prevReacted = existingItem?.reactedByMe ?? false;
            const nextReacted = isMe && action ? action === "add" : prevReacted;
            const nextCount =
              targetCount !== null
                ? targetCount
                : action === "add"
                  ? (existingItem?.count ?? 0) + 1
                  : Math.max(0, (existingItem?.count ?? 0) - 1);

            if (nextCount <= 0) {
              return { ...prev, [msgId]: existing.filter((r) => r.emoji !== targetEmoji) };
            }
            if (existingItem) {
              return {
                ...prev,
                [msgId]: existing.map((r) =>
                  r.emoji === targetEmoji
                    ? { ...r, count: nextCount, reactedByMe: nextReacted }
                    : r,
                ),
              };
            }
            return {
              ...prev,
              [msgId]: [
                ...existing,
                { emoji: targetEmoji, count: nextCount, reactedByMe: nextReacted },
              ],
            };
          }

          return prev;
        });
        return;
      }

      if (
        eventType === "message.pinned" &&
        typeof evt.messageId === "string" &&
        typeof evt.pinned === "boolean"
      ) {
        const msgId = evt.messageId;
        const pinned = evt.pinned;
        setPinnedMessageIds((prev) => ({ ...prev, [msgId]: pinned }));
        return;
      }

      if (eventType === "channel.updated" && evt.channel && typeof evt.channel === "object") {
        const updatedCh = evt.channel as Partial<ChatChannelExtended>;
        setChannelOverrides((prev) => ({
          ...prev,
          [channelId]: { ...(prev[channelId] ?? {}), ...updatedCh },
        }));
        return;
      }

      if (
        (eventType === "channel.member_added" || eventType === "channel.member_removed") &&
        membersOpenRef.current
      ) {
        void loadChannelMembers(channelId);
      }
    };

    const connect = () => {
      if (disposed) return;
      clearTimers();
      setChannelWsState("connecting");

      const wsProto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = `${wsProto}//${window.location.host}/ws/chat/${encodeURIComponent(channelId)}`;
      try {
        ws = new WebSocket(wsUrl);
      } catch {
        setChannelWsState("offline");
        return;
      }

      ws.onopen = () => {
        if (disposed) {
          try {
            ws?.close(1000, "Unmounted");
          } catch {
            // Ignore
          }
          return;
        }
        openedOnce = true;
        attempt = 0;
        setChannelWsState("connected");
        heartbeatTimer = window.setInterval(() => {
          if (ws?.readyState === WebSocket.OPEN) {
            try {
              ws.send("ping");
            } catch {
              // Ignore transient send error
            }
          }
        }, 30_000);
      };

      ws.onmessage = (event) => {
        if (disposed) return;
        const parsed = parseChatWsEnvelope(event.data);
        if (parsed) {
          handleWsEvent(parsed);
        }
      };

      ws.onerror = () => {
        // Silent fallback — never emit uncaught errors in headless/preview browsers
      };

      ws.onclose = (closeEvent) => {
        clearTimers();
        if (disposed) return;
        if (closeEvent.code === 4001) {
          setChannelWsState("offline");
          return;
        }
        scheduleReconnect();
      };
    };

    // Probe /api/health before upgrading WebSocket so environments without DO WS stay silent
    void fetch("/api/health", { credentials: "same-origin" })
      .then((res) => (res.ok ? (res.json() as Promise<{ realtimeWs?: boolean }>) : null))
      .then((health) => {
        if (disposed) return;
        if (health?.realtimeWs === true) {
          connect();
        } else {
          setChannelWsState("offline");
        }
      })
      .catch(() => {
        if (!disposed) setChannelWsState("offline");
      });

    return () => {
      disposed = true;
      clearTimers();
      if (ws) {
        ws.onopen = null;
        ws.onmessage = null;
        ws.onerror = null;
        ws.onclose = null;
        try {
          ws.close(1000, "Switched channel");
        } catch {
          // Ignore close error
        }
        ws = null;
      }
    };
  }, [activeChannelKey, loadChannelMembers]);

  const rawChannelMessages = (() => {
    if (!activeChannelKey) return [];
    const cached = loadedMessagesByChannel[activeChannelKey] ?? [];
    const fromWorkspace = (messagesByChannel[activeChannelKey] ?? []) as ChatMessageExtended[];
    const byId = new Map<string, ChatMessageExtended>();
    for (const item of cached) {
      byId.set(item.id, item);
    }
    for (const item of fromWorkspace) {
      byId.set(item.id, item);
    }
    return [...byId.values()]
      .filter((item) => !deletedMessageIds.has(item.id))
      .map((item) => {
        const edited = editedMessagesById[item.id];
        return edited ? { ...item, body: edited.body, editedAt: edited.editedAt } : item;
      })
      .sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));
  })();

  // Keep baseline reaction map fresh for WS reaction delta reconciliation
  const nextBaselineReactions = new Map<string, ReactionItem[]>();
  for (const m of rawChannelMessages) {
    nextBaselineReactions.set(m.id, m.reactions);
  }
  for (const replies of Object.values(threadRepliesByRoot)) {
    for (const r of replies) {
      nextBaselineReactions.set(r.id, r.reactions);
    }
  }
  baselineReactionsByMsgIdRef.current = nextBaselineReactions;

  const streamMessages = rawChannelMessages.filter(
    (m) => !m.threadRootId || Boolean(m.alsoSendToChannel),
  );
  const rawMessagesById = new Map<string, ChatMessageExtended>();
  for (const m of rawChannelMessages) {
    rawMessagesById.set(m.id, m);
  }
  const pinnedCount = streamMessages.filter((m) => isMessagePinned(m, pinnedMessageIds)).length;
  const visibleMessages = showPinnedOnly
    ? streamMessages.filter((m) => isMessagePinned(m, pinnedMessageIds))
    : streamMessages;

  const activeThreadRoot =
    activeThreadRootId !== null ? (rawMessagesById.get(activeThreadRootId) ?? null) : null;

  // Reset thread composer toggle and staged thread attachments when switching threads
  const prevThreadRootIdRef = useRef<string | null>(activeThreadRootId);
  useEffect(() => {
    if (prevThreadRootIdRef.current !== activeThreadRootId) {
      prevThreadRootIdRef.current = activeThreadRootId;
      setThreadAlsoSendToChannel(false);
      revokePreviewUrls(threadStagedAttachmentsRef.current);
      setThreadStagedAttachments([]);
    }
  }, [activeThreadRootId]);

  // Hydrate server-persisted thread replies when opening a thread
  useEffect(() => {
    if (!activeChannel || !activeThreadRootId) return;
    let cancelled = false;
    const channelId = activeChannel.id;
    const rootId = activeThreadRootId;

    setLoadingThreadId(rootId);
    void fetch(
      `/api/v1/chat/channels/${encodeURIComponent(channelId)}/messages?threadRootId=${encodeURIComponent(rootId)}`,
    )
      .then(async (res) => {
        if (!res.ok || cancelled) return;
        const data = (await res.json()) as { messages?: ChatMessageExtended[] };
        if (!Array.isArray(data.messages) || cancelled) return;
        const fetched = data.messages.filter((m) => m.threadRootId === rootId);
        if (fetched.length === 0) return;
        setThreadRepliesByRoot((prev) => {
          const existing = prev[rootId] ?? [];
          const byId = new Map<string, ChatMessageExtended>();
          for (const item of [...fetched, ...existing]) {
            byId.set(item.id, item);
          }
          const merged = [...byId.values()].sort(
            (a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt),
          );
          return { ...prev, [rootId]: merged };
        });
      })
      .catch(() => {
        // Fallback to local replies seamlessly when offline or in preview mode
      })
      .finally(() => {
        if (!cancelled) {
          setLoadingThreadId((current) => (current === rootId ? null : current));
        }
      });

    return () => {
      cancelled = true;
    };
  }, [activeChannel, activeThreadRootId]);

  function getMessageReactions(msg: ChatMessageView): ReactionItem[] {
    return reactionOverrides[msg.id] ?? msg.reactions;
  }

  function canEditMessage(msg: ChatMessageView): boolean {
    if (!currentUser) return false;
    return msg.authorId === currentUser.id || msg.authorId === "self";
  }

  function canDeleteMessage(msg: ChatMessageView): boolean {
    if (!currentUser) return false;
    return (
      msg.authorId === currentUser.id ||
      msg.authorId === "self" ||
      ADMIN_ROLES.has(currentUser.role)
    );
  }

  async function handleCreateChannel(e: SyntheticEvent) {
    e.preventDefault();
    if (creatingChannel) return;

    const name = newChannelName.trim();
    const slug = (newChannelSlug.trim() || slugifyChannelName(name)).toLowerCase();
    if (!name) {
      setCreateChannelError("Channel name is required.");
      return;
    }
    if (!/^[a-z0-9][a-z0-9-]{1,63}$/.test(slug)) {
      setCreateAdvancedOpen(true);
      setCreateChannelError(
        "URL slug must be at least 2 characters using lowercase letters, numbers, and hyphens.",
      );
      return;
    }

    setCreatingChannel(true);
    setCreateChannelError(null);
    try {
      let created: ChatChannelView | undefined;
      if (newChannelKind === "dm") {
        const res = await fetch("/api/v1/chat/channels", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name,
            slug,
            kind: newChannelKind,
            topic: newChannelTopic.trim(),
          }),
        });
        const data = (await res.json().catch(() => null)) as {
          channel?: ChatChannelView;
          error?: string;
        } | null;

        if (!res.ok) {
          setCreateChannelError(
            data?.error ?? "Couldn't create the channel. Check the details and try again.",
          );
          return;
        }
        created = data?.channel;
      } else {
        const trimmedTopic = newChannelTopic.trim();
        const data = await towerRpc.chat.channels.create({
          name,
          slug,
          isPrivate: newChannelKind === "private",
          ...(trimmedTopic ? { description: trimmedTopic } : {}),
        });
        created = data.channel as unknown as ChatChannelView | undefined;
      }

      if (created && typeof created.id === "string") {
        const channelToAdd = created;
        setLocalChannels((prev) => [...prev, channelToAdd]);
        handleSelectChannel(channelToAdd.id, channelToAdd.slug);
      }
      setCreateChannelOpen(false);
      setCreateAdvancedOpen(false);
      setNewChannelName("");
      setNewChannelSlug("");
      setSlugManuallyEdited(false);
      setNewChannelKind("public");
      setNewChannelTopic("");
      onNotify?.(
        newChannelKind === "dm" ? `Created direct message ${name}.` : `Created channel #${slug}.`,
        "success",
      );
    } catch (err) {
      setCreateChannelError(
        getOrpcErrorMessage(
          err,
          "Couldn't create the channel. Check your connection and try again.",
        ),
      );
    } finally {
      setCreatingChannel(false);
    }
  }

  function startEditMessage(msg: ChatMessageView) {
    setEditingMessageId(msg.id);
    setEditingDraft(msg.body);
  }

  function cancelEditMessage() {
    setEditingMessageId(null);
    setEditingDraft("");
  }

  async function saveEditMessage(msg: ChatMessageView) {
    if (!activeChannel || editingSaving) return;
    const nextBody = editingDraft.trim();
    if (!nextBody) return;
    if (nextBody === msg.body) {
      cancelEditMessage();
      return;
    }

    setEditingSaving(true);
    try {
      const res = await fetch(
        `/api/v1/chat/channels/${encodeURIComponent(activeChannel.id)}/messages/${encodeURIComponent(msg.id)}`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ body: nextBody }),
        },
      );
      const data = (await res.json().catch(() => null)) as {
        message?: ChatMessageExtended;
        error?: string;
      } | null;

      if (!res.ok) {
        onNotify?.(data?.error ?? "Couldn't save your edit. Try again.", "error");
        return;
      }

      const editedAt = data?.message?.editedAt ?? new Date().toISOString();
      setEditedMessagesById((prev) => ({
        ...prev,
        [msg.id]: { body: data?.message?.body ?? nextBody, editedAt },
      }));
      cancelEditMessage();
      onNotify?.("Message updated.", "success");
    } catch {
      onNotify?.("Couldn't save your edit. Check your connection and try again.", "error");
    } finally {
      setEditingSaving(false);
    }
  }

  async function handleDeleteMessage(msg: ChatMessageView): Promise<boolean> {
    if (!activeChannel || deletingMessageId === msg.id) return false;
    setDeletingMessageId(msg.id);
    try {
      const res = await fetch(
        `/api/v1/chat/channels/${encodeURIComponent(activeChannel.id)}/messages/${encodeURIComponent(msg.id)}`,
        { method: "DELETE" },
      );
      if (!res.ok) {
        const err = (await res.json().catch(() => null)) as { error?: string } | null;
        const errMsg = err?.error ?? "Couldn't delete this message. Try again.";
        setConfirmError(errMsg);
        onNotify?.(errMsg, "error");
        return false;
      }

      setDeletedMessageIds((prev) => new Set(prev).add(msg.id));
      if (activeThreadRootId === msg.id) {
        setActiveThreadRootId(null);
      }
      if (editingMessageId === msg.id) {
        cancelEditMessage();
      }
      onNotify?.(msg.threadRootId ? "Reply deleted." : "Message deleted.", "success");
      return true;
    } catch {
      const errMsg = "Couldn't delete this message. Check your connection and try again.";
      setConfirmError(errMsg);
      onNotify?.(errMsg, "error");
      return false;
    } finally {
      setDeletingMessageId(null);
    }
  }

  async function handleToggleReaction(msg: ChatMessageView, emoji: string) {
    const previousReactions = reactionOverrides[msg.id] ?? msg.reactions;
    const optimisticReactions = toggleReactionList(previousReactions, emoji);

    setReactionOverrides((prev) => ({
      ...prev,
      [msg.id]: optimisticReactions,
    }));
    setPickerMessageId(null);

    try {
      const res = await fetch(`/api/v1/chat/messages/${encodeURIComponent(msg.id)}/reactions`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ emoji }),
      });

      if (res.ok) {
        const data = (await res.json().catch(() => null)) as {
          reactions?: ReactionItem[];
          message?: { reactions?: ReactionItem[] };
        } | null;
        const authoritative = data?.reactions ?? data?.message?.reactions;
        if (Array.isArray(authoritative)) {
          setReactionOverrides((prev) => ({ ...prev, [msg.id]: authoritative }));
        }
        return;
      }

      if (res.status !== 404 && res.status !== 503) {
        const errData = (await res.json().catch(() => null)) as { error?: string } | null;
        setReactionOverrides((prev) => ({ ...prev, [msg.id]: previousReactions }));
        onNotify?.(errData?.error ?? "Unable to update reaction.", "error");
      }
    } catch {
      // Keep optimistic reaction in offline/preview mode
    }
  }

  async function handleTogglePin(msg: ChatMessageExtended) {
    const currentlyPinned = isMessagePinned(msg, pinnedMessageIds);
    const nextPinned = !currentlyPinned;

    setPinnedMessageIds((prev) => ({ ...prev, [msg.id]: nextPinned }));

    try {
      const res = await fetch(`/api/v1/chat/messages/${encodeURIComponent(msg.id)}/pin`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pinned: nextPinned }),
      });

      if (res.ok) {
        const data = (await res.json().catch(() => null)) as {
          pinned?: boolean;
          message?: { pinned?: boolean };
        } | null;
        const authoritative =
          typeof data?.pinned === "boolean"
            ? data.pinned
            : typeof data?.message?.pinned === "boolean"
              ? data.message.pinned
              : nextPinned;
        setPinnedMessageIds((prev) => ({ ...prev, [msg.id]: authoritative }));
        onNotify?.(authoritative ? "Message pinned." : "Message unpinned.", "success");
        return;
      }

      if (res.status !== 404 && res.status !== 503) {
        const errData = (await res.json().catch(() => null)) as { error?: string } | null;
        setPinnedMessageIds((prev) => ({ ...prev, [msg.id]: currentlyPinned }));
        onNotify?.(errData?.error ?? "Unable to update pin status.", "error");
      }
    } catch {
      // Keep optimistic pin state in offline/preview mode
    }
  }

  function getThreadReplies(rootId: string): ChatMessageExtended[] {
    const fromWorkspace = rawChannelMessages.filter((m) => m.threadRootId === rootId);
    const fromLocal = threadRepliesByRoot[rootId] ?? [];
    const byId = new Map<string, ChatMessageExtended>();
    for (const item of [...fromWorkspace, ...fromLocal]) {
      if (deletedMessageIds.has(item.id)) continue;
      const edited = editedMessagesById[item.id];
      byId.set(item.id, edited ? { ...item, body: edited.body, editedAt: edited.editedAt } : item);
    }
    return [...byId.values()].sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));
  }

  function getDisplayedReplyCount(msg: ChatMessageView): number {
    const replies = getThreadReplies(msg.id);
    return Math.max(msg.replyCount, replies.length);
  }

  function handleSelectChannel(channelId: string, explicitSlug?: string) {
    setActiveChannelId(channelId);
    setActiveThreadRootId(null);
    setThreadAlsoSendToChannel(false);
    setMembersOpen(false);
    setMembersError(null);
    setPickerMessageId(null);
    setOpenMoreMenuMsgId(null);
    setShowPinnedOnly(false);
    setIsDragActive(false);
    dragDepthRef.current = 0;
    revokePreviewUrls(stagedAttachmentsRef.current);
    revokePreviewUrls(threadStagedAttachmentsRef.current);
    setStagedAttachments([]);
    setThreadStagedAttachments([]);
    cancelEditMessage();
    const matched = mergedChannels.find((c) => c.id === channelId);
    const nextSlug = explicitSlug || matched?.slug || channelId;
    if (nextSlug) {
      onSelectChannelSlug?.(nextSlug);
    }
  }

  // ---- Chat Media Attachment Staging & Upload ----
  const uploadSingleStagedFile = useCallback(
    async (channelId: string, target: "main" | "thread", localId: string, file: File) => {
      const setTarget = target === "main" ? setStagedAttachments : setThreadStagedAttachments;
      try {
        const dims = await probeImageDimensions(file);
        const formData = new FormData();
        formData.append("file", file, file.name || "attachment");
        if (dims) {
          formData.append("width", String(dims.width));
          formData.append("height", String(dims.height));
        }

        const res = await fetch(
          `/api/v1/chat/channels/${encodeURIComponent(channelId)}/attachments`,
          {
            method: "POST",
            body: formData,
          },
        );
        const data = (await res.json().catch(() => null)) as {
          attachment?: ChatAttachmentView;
          error?: string;
        } | null;

        if (activeChannelIdRef.current !== channelId) return;

        if (!res.ok || !data?.attachment) {
          const message = data?.error ?? "Unable to upload attachment.";
          setTarget((prev) =>
            prev.map((item) =>
              item.localId === localId ? { ...item, status: "error", error: message } : item,
            ),
          );
          onNotify?.(message, "error");
          return;
        }

        const uploaded = data.attachment;
        setTarget((prev) =>
          prev.map((item) =>
            item.localId === localId
              ? { ...item, status: "ready", error: undefined, attachment: uploaded }
              : item,
          ),
        );
      } catch {
        if (activeChannelIdRef.current !== channelId) return;
        const message = "Network error while uploading attachment.";
        setTarget((prev) =>
          prev.map((item) =>
            item.localId === localId ? { ...item, status: "error", error: message } : item,
          ),
        );
        onNotify?.(message, "error");
      }
    },
    [onNotify],
  );

  const uploadChatFiles = useCallback(
    (incomingFiles: File[], target: "main" | "thread") => {
      if (!activeChannel || activeChannel.archived || incomingFiles.length === 0) return;
      const channelId = activeChannel.id;
      const currentList =
        target === "main" ? stagedAttachmentsRef.current : threadStagedAttachmentsRef.current;
      const remainingSlots = Math.max(
        0,
        CHAT_MEDIA_LIMITS.maxAttachmentsPerMessage - currentList.length,
      );

      if (remainingSlots <= 0) {
        onNotify?.(
          `You can attach up to ${CHAT_MEDIA_LIMITS.maxAttachmentsPerMessage} files per message.`,
          "warning",
        );
        return;
      }

      if (incomingFiles.length > remainingSlots) {
        onNotify?.(
          `Only the first ${remainingSlots} ${remainingSlots === 1 ? "file was" : "files were"} added (max ${CHAT_MEDIA_LIMITS.maxAttachmentsPerMessage} per message).`,
          "warning",
        );
      }

      const accepted: StagedChatAttachment[] = [];
      for (const file of incomingFiles.slice(0, remainingSlots)) {
        if (file.size <= 0) {
          onNotify?.(`"${file.name || "File"}" is empty and cannot be uploaded.`, "error");
          continue;
        }
        if (file.size > CHAT_MEDIA_LIMITS.maxAttachmentBytes) {
          onNotify?.(
            `"${file.name || "File"}" exceeds the ${formatBytes(CHAT_MEDIA_LIMITS.maxAttachmentBytes)} limit.`,
            "error",
          );
          continue;
        }
        const localId = `staged_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
        const previewUrl =
          file.type.startsWith("image/") &&
          file.type !== "image/svg+xml" &&
          typeof URL !== "undefined"
            ? URL.createObjectURL(file)
            : null;
        accepted.push({
          localId,
          file,
          filename: file.name || "attachment",
          sizeBytes: file.size,
          previewUrl,
          status: "uploading",
        });
      }

      if (accepted.length === 0) return;

      const setTarget = target === "main" ? setStagedAttachments : setThreadStagedAttachments;
      setTarget((prev) => [...prev, ...accepted]);
      for (const item of accepted) {
        void uploadSingleStagedFile(channelId, target, item.localId, item.file);
      }
    },
    [activeChannel, onNotify, uploadSingleStagedFile],
  );

  function handleRemoveStaged(target: "main" | "thread", localId: string) {
    const setTarget = target === "main" ? setStagedAttachments : setThreadStagedAttachments;
    setTarget((prev) => {
      const targetItem = prev.find((item) => item.localId === localId);
      if (targetItem?.previewUrl && typeof URL !== "undefined") {
        URL.revokeObjectURL(targetItem.previewUrl);
      }
      return prev.filter((item) => item.localId !== localId);
    });
  }

  function handleRetryStaged(target: "main" | "thread", localId: string) {
    if (!activeChannel) return;
    const list =
      target === "main" ? stagedAttachmentsRef.current : threadStagedAttachmentsRef.current;
    const item = list.find((entry) => entry.localId === localId);
    if (!item) return;
    const setTarget = target === "main" ? setStagedAttachments : setThreadStagedAttachments;
    setTarget((prev) =>
      prev.map((entry) =>
        entry.localId === localId ? { ...entry, status: "uploading", error: undefined } : entry,
      ),
    );
    void uploadSingleStagedFile(activeChannel.id, target, localId, item.file);
  }

  function handleComposerPaste(e: ClipboardEvent<HTMLTextAreaElement>, target: "main" | "thread") {
    const clipboard = e.clipboardData;
    if (!clipboard) return;
    const files: File[] = [];
    if (clipboard.files && clipboard.files.length > 0) {
      for (const file of Array.from(clipboard.files)) {
        files.push(file);
      }
    } else if (clipboard.items && clipboard.items.length > 0) {
      for (const item of Array.from(clipboard.items)) {
        if (item.kind === "file") {
          const file = item.getAsFile();
          if (file) files.push(file);
        }
      }
    }
    if (files.length > 0) {
      e.preventDefault();
      uploadChatFiles(files, target);
    }
  }

  function hasDraggedFiles(e: DragEvent<HTMLElement>): boolean {
    const types = e.dataTransfer?.types;
    if (!types) return false;
    return Array.from(types).includes("Files");
  }

  function handleConversationDragEnter(e: DragEvent<HTMLElement>) {
    if (!activeChannel || activeChannel.archived || !hasDraggedFiles(e)) return;
    e.preventDefault();
    dragDepthRef.current += 1;
    setIsDragActive(true);
  }

  function handleConversationDragOver(e: DragEvent<HTMLElement>) {
    if (!activeChannel || activeChannel.archived || !hasDraggedFiles(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "copy";
  }

  function handleConversationDragLeave(e: DragEvent<HTMLElement>) {
    if (!hasDraggedFiles(e)) return;
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) {
      setIsDragActive(false);
    }
  }

  function handleConversationDrop(e: DragEvent<HTMLElement>) {
    if (!hasDraggedFiles(e)) return;
    e.preventDefault();
    dragDepthRef.current = 0;
    setIsDragActive(false);
    if (!activeChannel || activeChannel.archived) return;
    const files = Array.from(e.dataTransfer?.files ?? []);
    if (files.length > 0) {
      uploadChatFiles(files, "main");
    }
  }

  async function handleAddChannelMember(e: SyntheticEvent) {
    e.preventDefault();
    if (!activeChannel || addingMember) return;
    const userId = newMemberUserId.trim();
    if (!userId) {
      setMembersError("Select a workspace user or enter a user ID.");
      return;
    }

    setAddingMember(true);
    setMembersError(null);
    try {
      const res = await fetch(
        `/api/v1/chat/channels/${encodeURIComponent(activeChannel.id)}/members`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ userId, role: newMemberRole }),
        },
      );
      const data = (await res.json().catch(() => null)) as {
        members?: ChannelMemberItem[];
        error?: string;
      } | null;
      if (!res.ok) {
        setMembersError(data?.error ?? "Unable to add member to channel.");
        return;
      }
      if (Array.isArray(data?.members)) {
        setChannelMembers(data.members);
      } else {
        await loadChannelMembers(activeChannel.id);
      }
      setNewMemberUserId("");
      setNewMemberRole("member");
      onNotify?.(`Added member to #${activeChannel.name}.`, "success");
    } catch {
      setMembersError("Network error while adding channel member.");
    } finally {
      setAddingMember(false);
    }
  }

  async function handleRemoveChannelMember(userId: string): Promise<boolean> {
    if (!activeChannel || removingMemberId) return false;
    setRemovingMemberId(userId);
    setMembersError(null);
    try {
      const res = await fetch(
        `/api/v1/chat/channels/${encodeURIComponent(activeChannel.id)}/members/${encodeURIComponent(userId)}`,
        { method: "DELETE" },
      );
      if (!res.ok) {
        const err = (await res.json().catch(() => null)) as { error?: string } | null;
        const errMsg = err?.error ?? "Couldn't remove this member. Try again.";
        setMembersError(errMsg);
        setConfirmError(errMsg);
        return false;
      }
      setChannelMembers((prev) => prev.filter((m) => m.userId !== userId));
      onNotify?.(`Removed member from #${activeChannel.name}.`, "success");
      return true;
    } catch {
      const errMsg = "Couldn't remove this member. Check your connection and try again.";
      setMembersError(errMsg);
      setConfirmError(errMsg);
      return false;
    } finally {
      setRemovingMemberId(null);
    }
  }

  async function handleConfirmDestructive() {
    if (!pendingConfirm || confirmBusy) return;
    setConfirmBusy(true);
    setConfirmError(null);
    try {
      if (pendingConfirm.kind === "delete-message" || pendingConfirm.kind === "delete-reply") {
        const ok = await handleDeleteMessage(pendingConfirm.msg);
        if (ok) setPendingConfirm(null);
      } else if (pendingConfirm.kind === "remove-member") {
        const ok = await handleRemoveChannelMember(pendingConfirm.member.userId);
        if (ok) setPendingConfirm(null);
      } else if (pendingConfirm.kind === "remove-agent") {
        await onRemoveAgent(pendingConfirm.channelId, pendingConfirm.agentId);
        setPendingConfirm(null);
      }
    } catch (err) {
      setConfirmError(
        err instanceof Error && err.message
          ? err.message
          : "Couldn't complete this action. Check your connection and try again.",
      );
    } finally {
      setConfirmBusy(false);
    }
  }

  async function handleInviteAgentSubmit() {
    if (!activeChannel || !selectedAgentId || invitingAgent) return;
    setInvitingAgent(true);
    setInviteError(null);
    try {
      await onInviteAgent(activeChannel.id, selectedAgentId, visibility);
      setInviteOpen(false);
    } catch (err) {
      setInviteError(
        err instanceof Error && err.message
          ? err.message
          : "Couldn't add the agent to this channel. Check your connection and try again.",
      );
    } finally {
      setInvitingAgent(false);
    }
  }

  async function handleStartHuddleClick(channel: ChatChannelView) {
    if (startingHuddle) return;
    setStartingHuddle(true);
    try {
      await onStartHuddle(channel);
    } catch (err) {
      onNotify?.(
        err instanceof Error && err.message
          ? err.message
          : "Couldn't start a video huddle. Check your connection and try again.",
        "error",
      );
    } finally {
      setStartingHuddle(false);
    }
  }

  function openChannelSettingsModal(channel: ChatChannelExtended) {
    setSettingsName(channel.name);
    setSettingsTopic(channel.topic ?? "");
    setSettingsDescription(channel.description ?? "");
    setSettingsArchived(Boolean(channel.archived));
    setSettingsPostingPolicy(channel.postingPolicy ?? "all");
    setSettingsError(null);
    setSettingsAdvancedOpen(false);
    setSettingsOpen(true);
  }

  async function handleSaveChannelSettings(e: SyntheticEvent) {
    e.preventDefault();
    if (!activeChannel || settingsSaving) return;
    const trimmedName = settingsName.trim();
    if (!trimmedName) {
      setSettingsError("Channel name is required.");
      return;
    }

    setSettingsSaving(true);
    setSettingsError(null);
    try {
      const res = await fetch(`/api/v1/chat/channels/${encodeURIComponent(activeChannel.id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: trimmedName,
          topic: settingsTopic.trim(),
          description: settingsDescription.trim(),
          archived: settingsArchived,
          postingPolicy: settingsPostingPolicy,
        }),
      });
      const data = (await res.json().catch(() => null)) as {
        channel?: Partial<ChatChannelExtended>;
        error?: string;
      } | null;
      if (!res.ok) {
        setSettingsError(data?.error ?? "Couldn't update channel settings. Try again.");
        return;
      }

      const patch: Partial<ChatChannelExtended> = {
        ...(data?.channel ?? {}),
        name: data?.channel?.name ?? trimmedName,
        topic: data?.channel?.topic ?? settingsTopic.trim(),
        description: data?.channel?.description ?? settingsDescription.trim(),
        archived: data?.channel?.archived ?? settingsArchived,
        postingPolicy: data?.channel?.postingPolicy ?? settingsPostingPolicy,
      };
      setChannelOverrides((prev) => ({
        ...prev,
        [activeChannel.id]: { ...(prev[activeChannel.id] ?? {}), ...patch },
      }));
      setSettingsOpen(false);
      onNotify?.(
        patch.archived
          ? `Archived #${patch.name ?? activeChannel.name}.`
          : `Updated settings for #${patch.name ?? activeChannel.name}.`,
        "success",
      );
    } catch {
      setSettingsError("Couldn't update channel settings. Check your connection and try again.");
    } finally {
      setSettingsSaving(false);
    }
  }

  const readyMainAttachments = stagedAttachments.filter(
    (item): item is StagedChatAttachment & { attachment: ChatAttachmentView } =>
      item.status === "ready" && Boolean(item.attachment),
  );
  const hasMainUploading = stagedAttachments.some((item) => item.status === "uploading");
  const canSubmitMain =
    !sending && !hasMainUploading && (draft.trim().length > 0 || readyMainAttachments.length > 0);

  const readyThreadAttachments = threadStagedAttachments.filter(
    (item): item is StagedChatAttachment & { attachment: ChatAttachmentView } =>
      item.status === "ready" && Boolean(item.attachment),
  );
  const hasThreadUploading = threadStagedAttachments.some((item) => item.status === "uploading");
  const canSubmitThread =
    !threadSending &&
    !hasThreadUploading &&
    (threadDraft.trim().length > 0 || readyThreadAttachments.length > 0);

  async function handleSubmit(e: SyntheticEvent) {
    e.preventDefault();
    if (!activeChannel || sending || hasMainUploading) return;
    const body = draft.trim();
    const attachmentIds = readyMainAttachments.map((item) => item.attachment.id);
    if (!body && attachmentIds.length === 0) return;

    const channelId = activeChannel.id;
    setSending(true);
    try {
      const data = await towerRpc.chat.messages.send({
        channelId,
        body,
        ...(attachmentIds.length > 0 ? { attachmentIds } : {}),
      });
      const persisted = data.message as unknown as ChatMessageExtended | undefined;
      if (persisted && typeof persisted.id === "string") {
        setLoadedMessagesByChannel((prev) => {
          const existing = prev[channelId] ?? [];
          if (existing.some((m) => m.id === persisted.id)) return prev;
          const next = [...existing, persisted].sort(
            (a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt),
          );
          return { ...prev, [channelId]: next };
        });
        const mergedById = new Map<string, ChatMessageView>();
        for (const item of [
          ...(messagesByChannel[channelId] ?? []),
          ...(loadedMessagesByChannel[channelId] ?? []),
          persisted,
        ]) {
          mergedById.set(item.id, item);
        }
        onChannelMessagesLoadedRef.current?.(
          channelId,
          [...mergedById.values()].sort(
            (a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt),
          ),
        );
      }
      setDraft("");
      revokePreviewUrls(stagedAttachmentsRef.current);
      setStagedAttachments([]);
      isNearBottomRef.current = true;
      setScrolledUp(false);
      requestAnimationFrame(() => {
        const el = messagesScrollRef.current;
        if (el) el.scrollTop = el.scrollHeight;
      });
    } catch (err) {
      if (attachmentIds.length === 0 && !(err instanceof Error && "status" in err)) {
        try {
          await onSendMessage(channelId, body);
          setDraft("");
          isNearBottomRef.current = true;
          setScrolledUp(false);
          requestAnimationFrame(() => {
            const el = messagesScrollRef.current;
            if (el) el.scrollTop = el.scrollHeight;
          });
          return;
        } catch {
          // Fall through to notification
        }
      }
      onNotify?.(
        getOrpcErrorMessage(
          err,
          "Couldn't send your message. Check your connection and try again.",
        ),
        "error",
      );
    } finally {
      setSending(false);
    }
  }

  async function handleThreadSubmit(e: SyntheticEvent) {
    e.preventDefault();
    if (
      !activeChannel ||
      activeChannel.archived ||
      !activeThreadRoot ||
      threadSending ||
      hasThreadUploading
    ) {
      return;
    }
    const body = threadDraft.trim();
    const attachmentIds = readyThreadAttachments.map((item) => item.attachment.id);
    const attachments = readyThreadAttachments.map((item) => item.attachment);
    if (!body && attachmentIds.length === 0) return;

    const channelId = activeChannel.id;
    const rootId = activeThreadRoot.id;
    const alsoSend = threadAlsoSendToChannel;
    const optimisticId = `local_reply_${Date.now()}`;
    const optimisticReply: ChatMessageExtended = {
      id: optimisticId,
      channelId,
      threadRootId: rootId,
      authorId: currentUser?.id ?? "self",
      authorName: "You",
      authorHandle: "you",
      authorType: "human",
      body,
      attachments,
      alsoSendToChannel: alsoSend,
      reactions: [],
      replyCount: 0,
      createdAt: new Date().toISOString(),
    };

    setThreadDraft("");
    setThreadAlsoSendToChannel(false);
    setThreadSending(true);
    setThreadRepliesByRoot((prev) => ({
      ...prev,
      [rootId]: [...(prev[rootId] ?? []), optimisticReply],
    }));
    if (alsoSend) {
      setLoadedMessagesByChannel((prev) => ({
        ...prev,
        [channelId]: [...(prev[channelId] ?? []), optimisticReply].sort(
          (a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt),
        ),
      }));
    }

    try {
      const data = await towerRpc.chat.messages.send({
        channelId,
        body,
        parentMessageId: rootId,
        alsoSendToChannel: alsoSend,
        ...(attachmentIds.length > 0 ? { attachmentIds } : {}),
      });
      revokePreviewUrls(threadStagedAttachmentsRef.current);
      setThreadStagedAttachments([]);
      const persisted = data.message as unknown as ChatMessageExtended | undefined;
      if (persisted && typeof persisted.id === "string") {
        setThreadRepliesByRoot((prev) => {
          const withoutOptimistic = (prev[rootId] ?? []).filter(
            (item) => item.id !== optimisticId && item.id !== persisted.id,
          );
          const next = [...withoutOptimistic, persisted].sort(
            (a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt),
          );
          return { ...prev, [rootId]: next };
        });

        if (alsoSend || persisted.alsoSendToChannel) {
          setLoadedMessagesByChannel((prev) => {
            const withoutOptimistic = (prev[channelId] ?? []).filter(
              (item) => item.id !== optimisticId && item.id !== persisted.id,
            );
            const next = [...withoutOptimistic, persisted].sort(
              (a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt),
            );
            return { ...prev, [channelId]: next };
          });
          const mergedById = new Map<string, ChatMessageView>();
          for (const item of [
            ...(messagesByChannel[channelId] ?? []),
            ...(loadedMessagesByChannel[channelId] ?? []).filter(
              (entry) => entry.id !== optimisticId,
            ),
            persisted,
          ]) {
            mergedById.set(item.id, item);
          }
          onChannelMessagesLoadedRef.current?.(
            channelId,
            [...mergedById.values()].sort(
              (a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt),
            ),
          );
        }
      }
    } catch (err) {
      setThreadRepliesByRoot((prev) => ({
        ...prev,
        [rootId]: (prev[rootId] ?? []).filter((item) => item.id !== optimisticId),
      }));
      if (alsoSend) {
        setLoadedMessagesByChannel((prev) => ({
          ...prev,
          [channelId]: (prev[channelId] ?? []).filter((item) => item.id !== optimisticId),
        }));
      }
      setThreadDraft((current) => (current.trim().length === 0 ? body : current));
      if (alsoSend) {
        setThreadAlsoSendToChannel(true);
      }
      onNotify?.(
        getOrpcErrorMessage(
          err,
          "Couldn't send your reply — your draft was restored. Check your connection and try again.",
        ),
        "error",
      );
    } finally {
      setThreadSending(false);
    }
  }

  const activeThreadReplies = activeThreadRoot ? getThreadReplies(activeThreadRoot.id) : [];

  useEffect(() => {
    if (threadDraft === "" && threadComposerRef.current) {
      threadComposerRef.current.style.height = "auto";
    }
  }, [threadDraft]);

  const scrollToLatest = useCallback((behavior: ScrollBehavior = "auto") => {
    const el = messagesScrollRef.current;
    if (!el) return;
    isNearBottomRef.current = true;
    setScrolledUp(false);
    if (behavior === "smooth") {
      el.scrollTo({ top: el.scrollHeight, behavior: "smooth" });
    } else {
      el.scrollTop = el.scrollHeight;
    }
  }, []);

  // Jump to latest when switching channels
  useEffect(() => {
    if (!activeChannelKey) return;
    isNearBottomRef.current = true;
    setScrolledUp(false);
    const frame = requestAnimationFrame(() => {
      const el = messagesScrollRef.current;
      if (el) el.scrollTop = el.scrollHeight;
    });
    return () => cancelAnimationFrame(frame);
  }, [activeChannelKey]);

  // Keep pinned to latest when new messages arrive only if user hasn't scrolled up
  const latestVisibleMessageId = visibleMessages[visibleMessages.length - 1]?.id ?? null;
  useEffect(() => {
    if (!latestVisibleMessageId || !isNearBottomRef.current) return;
    const frame = requestAnimationFrame(() => {
      const el = messagesScrollRef.current;
      if (el && isNearBottomRef.current) {
        el.scrollTop = el.scrollHeight;
      }
    });
    return () => cancelAnimationFrame(frame);
  }, [latestVisibleMessageId]);

  const handleMessagesScroll = useCallback(() => {
    const el = messagesScrollRef.current;
    if (!el) return;
    const distanceFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
    const nearBottom = distanceFromBottom < 80;
    isNearBottomRef.current = nearBottom;
    setScrolledUp(distanceFromBottom > 180);
  }, []);

  const createPreviewSlug = (
    newChannelSlug.trim() || slugifyChannelName(newChannelName)
  ).toLowerCase();
  const createChannelTypeHint =
    newChannelKind === "public"
      ? "Anyone in the workspace can view and join this channel."
      : newChannelKind === "private"
        ? "Only invited members and workspace admins can view this channel."
        : "Creates a private 1:1 or agent direct message room. Invite participants after creating.";

  const settingsAdvancedSummary = [
    settingsPostingPolicy === "moderators" ? "Moderators only" : "All members",
    settingsDescription.trim() ? "Description set" : null,
  ]
    .filter(Boolean)
    .join(" · ");

  const activeWasArchived = Boolean(activeChannel?.archived);
  const settingsSubmitLabel = settingsSaving
    ? "Saving…"
    : !activeWasArchived && settingsArchived
      ? "Archive Channel"
      : activeWasArchived && !settingsArchived
        ? "Unarchive & Save"
        : "Save Channel";

  return (
    <div className="flex h-full min-h-0 min-w-0 flex-1 flex-col overflow-hidden rounded-xl border border-border bg-card lg:grid lg:grid-cols-[240px_1fr]">
      {/* Channel & DM Sidebar */}
      <aside
        aria-label="Channels and direct messages"
        className="flex shrink-0 min-w-0 flex-row items-center gap-1.5 border-b border-border bg-sidebar/60 p-2.5 lg:min-h-0 lg:flex-col lg:items-stretch lg:gap-0 lg:overflow-y-auto lg:border-e lg:border-b-0 lg:p-3"
      >
        <div className="hidden items-center justify-between gap-2 px-1 pb-1.5 lg:flex">
          <p className="px-1 text-xs font-medium text-muted-foreground">Channels</p>
          <Button
            variant="ghost"
            size="icon-touch"
            aria-label="Create channel"
            title="Create channel"
            onClick={() => {
              setCreateChannelError(null);
              setCreateAdvancedOpen(false);
              setCreateChannelOpen(true);
            }}
          >
            <Plus className="size-4" aria-hidden="true" />
          </Button>
        </div>

        <div className="flex min-w-0 flex-1 flex-nowrap items-center gap-1.5 overflow-x-auto [scrollbar-width:none] lg:flex-none lg:flex-col lg:items-stretch lg:gap-1 lg:overflow-x-visible [&::-webkit-scrollbar]:hidden">
          {regularChannels.map((ch) => {
            const channelSlug = ch.slug || ch.id;
            const channelHref = buildWorkspacePath({
              section: "chat",
              chatChannel: channelSlug,
            });
            const isActive = ch.id === activeChannel?.id;
            return (
              <a
                key={ch.id}
                href={channelHref}
                aria-current={isActive ? "page" : undefined}
                title={ch.archived ? `${ch.name} (archived)` : ch.name}
                onClick={(e) => {
                  if (isModifiedLinkClick(e)) return;
                  e.preventDefault();
                  handleSelectChannel(ch.id, channelSlug);
                }}
                className={cn(
                  "flex min-h-11 shrink-0 cursor-pointer items-center justify-between gap-2 rounded-lg border px-2.5 text-sm font-medium whitespace-nowrap no-underline transition-colors duration-150 lg:border-transparent",
                  isActive
                    ? "border-primary/30 bg-sidebar-accent text-primary lg:border-transparent"
                    : "border-border/70 bg-card/80 text-muted-foreground hover:bg-muted hover:text-foreground lg:bg-transparent",
                  ch.archived && !isActive && "opacity-75",
                )}
              >
                <span className="flex items-center gap-1.5 truncate lg:gap-2">
                  {ch.kind === "private" ? (
                    <Lock className="size-3.5 shrink-0" aria-hidden="true" />
                  ) : (
                    <Hash className="size-3.5 shrink-0" aria-hidden="true" />
                  )}
                  <span className="truncate">{ch.name}</span>
                </span>
                <span className="flex shrink-0 items-center gap-1">
                  {ch.archived && (
                    <Archive className="size-3 shrink-0 text-muted-foreground" aria-hidden="true" />
                  )}
                  {ch.unreadCount > 0 && !isActive && (
                    <span className="inline-flex min-w-5 items-center justify-center rounded-full bg-primary/15 px-1.5 py-0.5 text-[11px] font-semibold tabular-nums text-primary">
                      {ch.unreadCount > 99 ? "99+" : ch.unreadCount}
                      <span className="sr-only"> unread</span>
                    </span>
                  )}
                  {ch.activeHuddleId && (
                    <Headphones
                      className="size-3.5 shrink-0 text-state-success"
                      aria-label="Active huddle"
                    />
                  )}
                </span>
              </a>
            );
          })}

          {/* Mobile & Tablet (< lg) Agent DMs in horizontal strip */}
          {dmChannels.length > 0 && (
            <>
              {regularChannels.length > 0 && (
                <span className="h-5 w-px shrink-0 bg-border lg:hidden" aria-hidden="true" />
              )}
              {dmChannels.map((ch) => {
                const channelSlug = ch.slug || ch.id;
                const channelHref = buildWorkspacePath({
                  section: "chat",
                  chatChannel: channelSlug,
                });
                const isActive = ch.id === activeChannel?.id;
                return (
                  <a
                    key={`mobile-dm-${ch.id}`}
                    href={channelHref}
                    aria-current={isActive ? "page" : undefined}
                    title={ch.archived ? `${ch.name} (archived)` : `${ch.name} (direct message)`}
                    onClick={(e) => {
                      if (isModifiedLinkClick(e)) return;
                      e.preventDefault();
                      handleSelectChannel(ch.id, channelSlug);
                    }}
                    className={cn(
                      "flex min-h-11 shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 text-sm font-medium whitespace-nowrap no-underline transition-colors duration-150 lg:hidden",
                      isActive
                        ? "border-primary/30 bg-sidebar-accent text-primary"
                        : "border-border/70 bg-card/80 text-muted-foreground hover:bg-muted hover:text-foreground",
                      ch.archived && !isActive && "opacity-75",
                    )}
                  >
                    <Bot className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
                    <span className="truncate">{ch.name}</span>
                    {ch.archived && (
                      <Archive
                        className="size-3 shrink-0 text-muted-foreground"
                        aria-hidden="true"
                      />
                    )}
                    {ch.unreadCount > 0 && !isActive && (
                      <span className="inline-flex min-w-5 items-center justify-center rounded-full bg-primary/15 px-1.5 py-0.5 text-[11px] font-semibold tabular-nums text-primary">
                        {ch.unreadCount > 99 ? "99+" : ch.unreadCount}
                        <span className="sr-only"> unread</span>
                      </span>
                    )}
                    {ch.activeHuddleId && (
                      <Headphones
                        className="size-3.5 shrink-0 text-state-success"
                        aria-label="Active huddle"
                      />
                    )}
                  </a>
                );
              })}
            </>
          )}
        </div>

        <Button
          variant="outline"
          size="icon-touch"
          className="shrink-0 lg:hidden"
          aria-label="Create channel"
          title="Create channel"
          onClick={() => {
            setCreateChannelError(null);
            setCreateAdvancedOpen(false);
            setCreateChannelOpen(true);
          }}
        >
          <Plus className="size-4" aria-hidden="true" />
        </Button>

        {dmChannels.length > 0 && (
          <>
            <p className="mt-4 hidden px-2 pb-1.5 text-xs font-medium text-muted-foreground lg:block">
              Agent DMs
            </p>
            <div className="mt-1 hidden flex-col gap-1 lg:flex">
              {dmChannels.map((ch) => {
                const channelSlug = ch.slug || ch.id;
                const channelHref = buildWorkspacePath({
                  section: "chat",
                  chatChannel: channelSlug,
                });
                const isActive = ch.id === activeChannel?.id;
                return (
                  <a
                    key={ch.id}
                    href={channelHref}
                    aria-current={isActive ? "page" : undefined}
                    title={ch.archived ? `${ch.name} (archived)` : ch.name}
                    onClick={(e) => {
                      if (isModifiedLinkClick(e)) return;
                      e.preventDefault();
                      handleSelectChannel(ch.id, channelSlug);
                    }}
                    className={cn(
                      "flex min-h-11 cursor-pointer items-center justify-between gap-2 rounded-lg px-2.5 text-sm font-medium no-underline transition-colors duration-150",
                      isActive
                        ? "bg-sidebar-accent text-primary"
                        : "text-muted-foreground hover:bg-muted hover:text-foreground",
                      ch.archived && !isActive && "opacity-75",
                    )}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <Bot className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
                      <span className="truncate">{ch.name}</span>
                    </span>
                    <span className="flex shrink-0 items-center gap-1">
                      {ch.archived && (
                        <Archive
                          className="size-3 shrink-0 text-muted-foreground"
                          aria-hidden="true"
                        />
                      )}
                      {ch.unreadCount > 0 && !isActive && (
                        <span className="inline-flex min-w-5 items-center justify-center rounded-full bg-primary/15 px-1.5 py-0.5 text-[11px] font-semibold tabular-nums text-primary">
                          {ch.unreadCount > 99 ? "99+" : ch.unreadCount}
                          <span className="sr-only"> unread</span>
                        </span>
                      )}
                      {ch.activeHuddleId && (
                        <Headphones
                          className="size-3.5 shrink-0 text-state-success"
                          aria-label="Active huddle"
                        />
                      )}
                    </span>
                  </a>
                );
              })}
            </div>
          </>
        )}
      </aside>

      {/* Active Conversation Stream + Optional Right Thread Panel, or Zero-Channels Empty State */}
      {!activeChannel ? (
        <section
          aria-label="Conversation"
          className="flex min-h-0 min-w-0 flex-1 flex-col items-center justify-center gap-3 p-6 text-center"
        >
          <img
            src="/logos/chat.webp"
            alt=""
            width={56}
            height={56}
            className="size-14 object-contain opacity-90"
          />
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-foreground">No channels yet</h2>
            <p className="max-w-sm text-xs text-muted-foreground">
              Create your first channel to message teammates or invite an AI agent.
            </p>
          </div>
          <Button
            variant="primary"
            size="touch"
            onClick={() => {
              setCreateChannelError(null);
              setCreateAdvancedOpen(false);
              setCreateChannelOpen(true);
            }}
          >
            <Plus className="size-4" aria-hidden="true" />
            <span>Create Channel</span>
          </Button>
        </section>
      ) : (
        <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
          <section
            aria-label="Conversation"
            onDragEnter={handleConversationDragEnter}
            onDragOver={handleConversationDragOver}
            onDragLeave={handleConversationDragLeave}
            onDrop={handleConversationDrop}
            className="relative flex min-h-0 min-w-0 flex-1 flex-col"
          >
            {isDragActive && !activeChannel.archived && (
              <div className="pointer-events-none absolute inset-2 z-30 flex flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed border-primary bg-background/90 p-6 text-center backdrop-blur-xs">
                <div className="flex size-12 items-center justify-center rounded-full bg-accent text-primary">
                  <Upload className="size-6" aria-hidden="true" />
                </div>
                <p className="text-sm font-semibold text-foreground">
                  Drop files to upload to {formatChannelLabel(activeChannel)}
                </p>
                <p className="text-xs tabular-nums text-muted-foreground">
                  Up to {formatBytes(CHAT_MEDIA_LIMITS.maxAttachmentBytes)} each · Max{" "}
                  {CHAT_MEDIA_LIMITS.maxAttachmentsPerMessage} files per message
                </p>
              </div>
            )}
            {/* Channel Header */}
            <div className="flex shrink-0 flex-col gap-2 border-b border-border px-3 py-2.5 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between sm:px-4 sm:py-3">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-1.5 sm:gap-2">
                  <h2 className="truncate text-base font-semibold text-foreground">
                    {formatChannelLabel(activeChannel)}
                  </h2>
                  {activeChannel.kind === "private" && <Badge tone="neutral">Private</Badge>}
                  {activeChannel.archived && (
                    <Badge tone="warning">
                      <Archive className="size-3" aria-hidden="true" />
                      Archived
                    </Badge>
                  )}
                  {channelWsState === "connected" && (
                    <Badge tone="success">
                      <Radio className="size-3" aria-hidden="true" />
                      Live
                    </Badge>
                  )}
                  {activeChannel.agents.length === 0 && (
                    <Badge tone="neutral" title="No AI agents have access to this channel">
                      <ShieldCheck className="size-3" aria-hidden="true" />
                      Humans only
                    </Badge>
                  )}
                  {pinnedCount > 0 && (
                    <Button
                      variant={showPinnedOnly ? "secondary" : "ghost"}
                      size="sm"
                      onClick={() => setShowPinnedOnly((v) => !v)}
                      className={cn(
                        "h-auto min-h-11 shrink-0 whitespace-nowrap tabular-nums lg:min-h-9",
                        showPinnedOnly
                          ? "text-primary"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                    >
                      <Pin className="size-3.5" aria-hidden="true" />
                      <span>
                        {showPinnedOnly
                          ? `Showing Pinned (${pinnedCount})`
                          : `${pinnedCount} Pinned`}
                      </span>
                    </Button>
                  )}
                </div>
                {activeChannel.topic && (
                  <p className="truncate text-xs text-muted-foreground">{activeChannel.topic}</p>
                )}
                {activeChannel.description && (
                  <p className="truncate text-[11px] text-muted-foreground/85">
                    {activeChannel.description}
                  </p>
                )}
              </div>
              <div className="flex w-full min-w-0 flex-wrap items-center gap-1.5 sm:w-auto sm:gap-2">
                {activeChannel.kind !== "dm" && (
                  <Button
                    variant={membersOpen ? "secondary" : "ghost"}
                    size="sm"
                    title="Channel members"
                    className={cn(
                      "h-auto min-h-11 shrink-0 whitespace-nowrap lg:min-h-9",
                      !membersOpen && "text-muted-foreground hover:text-foreground",
                    )}
                    onClick={() => {
                      setMembersOpen((open) => {
                        const next = !open;
                        if (next) setActiveThreadRootId(null);
                        return next;
                      });
                    }}
                  >
                    <Users className="size-3.5" aria-hidden="true" />
                    <span>Members</span>
                  </Button>
                )}
                {activeChannel.kind !== "dm" && (
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-auto min-h-11 shrink-0 whitespace-nowrap text-muted-foreground hover:text-foreground lg:min-h-9"
                    aria-label="Channel settings"
                    title="Channel settings"
                    onClick={() => openChannelSettingsModal(activeChannel)}
                  >
                    <Settings2 className="size-3.5" aria-hidden="true" />
                    <span>Settings</span>
                  </Button>
                )}
                <Button
                  variant="ghost"
                  size="sm"
                  title="Add agent to channel"
                  className="h-auto min-h-11 shrink-0 whitespace-nowrap text-muted-foreground hover:text-foreground lg:min-h-9"
                  onClick={() => {
                    setInviteError(null);
                    setInviteOpen(true);
                  }}
                >
                  <UserPlus className="size-3.5" aria-hidden="true" />
                  <span>Add Agent</span>
                </Button>
                {activeChannel.activeHuddleId ? (
                  <Button
                    variant="primary"
                    size="sm"
                    className="h-auto min-h-11 shrink-0 whitespace-nowrap lg:min-h-9"
                    onClick={() => {
                      if (activeChannel.activeHuddleId) {
                        onJoinMeeting(activeChannel.activeHuddleId);
                      }
                    }}
                  >
                    <Headphones className="size-3.5" aria-hidden="true" />
                    <span>Join Huddle</span>
                  </Button>
                ) : (
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={startingHuddle}
                    className="h-auto min-h-11 shrink-0 whitespace-nowrap lg:min-h-9"
                    onClick={() => void handleStartHuddleClick(activeChannel)}
                  >
                    {startingHuddle ? (
                      <Loader2
                        className="size-3.5 animate-spin motion-reduce:animate-none"
                        aria-hidden="true"
                      />
                    ) : (
                      <Headphones className="size-3.5" aria-hidden="true" />
                    )}
                    <span>{startingHuddle ? "Starting…" : "Start Huddle"}</span>
                  </Button>
                )}
              </div>
            </div>

            {/* Explicit Agent Presence Disclosure Bar — Layer 1 whenever >= 1 agent has access */}
            {activeChannel.agents.length > 0 && (
              <div className="flex shrink-0 min-w-0 flex-wrap items-center gap-1.5 border-b border-border bg-muted/40 px-3 py-1.5 text-xs sm:px-4">
                <span className="flex shrink-0 items-center gap-1 whitespace-nowrap font-medium text-muted-foreground">
                  <Bot className="size-3.5 text-primary" aria-hidden="true" />
                  {activeChannel.kind === "dm" ? "Agents here:" : "Agents in channel:"}
                </span>
                {activeChannel.agents.map((ag) => {
                  const removeLabel =
                    activeChannel.kind === "dm"
                      ? `Remove @${ag.handle} from direct message`
                      : `Remove @${ag.handle} from channel`;
                  return (
                    <span
                      key={ag.agentId}
                      className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-primary/25 bg-accent ps-2 pe-1 py-0 text-xs font-medium text-foreground sm:py-0.5"
                    >
                      <span>@{ag.handle}</span>
                      <span className="text-[10px] text-muted-foreground">
                        ({ag.paused ? "paused" : formatAgentVisibility(ag.visibility)})
                      </span>
                      <button
                        type="button"
                        aria-label={removeLabel}
                        title={removeLabel}
                        onClick={() => {
                          setConfirmError(null);
                          setPendingConfirm({
                            kind: "remove-agent",
                            channelId: activeChannel.id,
                            channelLabel: formatChannelLabel(activeChannel),
                            agentId: ag.agentId,
                            handle: ag.handle,
                          });
                        }}
                        className="inline-flex -me-1 min-h-11 min-w-11 shrink-0 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors duration-150 hover:bg-destructive/10 hover:text-destructive focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring sm:min-h-7 sm:min-w-7"
                      >
                        <X className="size-3.5 sm:size-3" aria-hidden="true" />
                      </button>
                    </span>
                  );
                })}
              </div>
            )}

            {/* Messages + Floating Jump-to-Latest Overlay */}
            <div className="relative flex min-h-0 flex-1 flex-col">
              <div
                ref={messagesScrollRef}
                onScroll={handleMessagesScroll}
                data-overscroll-pane=""
                className="min-h-0 flex-1 space-y-1.5 overflow-y-auto overscroll-contain p-3 sm:p-4"
              >
                {loadingChannelId === activeChannel.id && visibleMessages.length === 0 ? (
                  <div role="status" className="space-y-4 py-2">
                    <span className="sr-only">Loading channel history…</span>
                    {[
                      { id: "msg-skel-1", nameW: "w-28", line1W: "w-11/12", line2W: "w-2/3" },
                      { id: "msg-skel-2", nameW: "w-36", line1W: "w-4/5", line2W: null },
                      { id: "msg-skel-3", nameW: "w-24", line1W: "w-full", line2W: "w-3/4" },
                      { id: "msg-skel-4", nameW: "w-32", line1W: "w-5/6", line2W: "w-1/2" },
                    ].map((skel) => (
                      <div key={skel.id} className="flex items-start gap-3 px-2.5 py-1.5">
                        <div className="size-9 shrink-0 animate-pulse rounded-lg bg-muted" />
                        <div className="min-w-0 flex-1 space-y-2 pt-0.5">
                          <div className="flex items-center gap-2">
                            <div
                              className={cn("h-3.5 animate-pulse rounded bg-muted", skel.nameW)}
                            />
                            <div className="h-3 w-14 animate-pulse rounded bg-muted/70" />
                          </div>
                          <div
                            className={cn("h-3.5 animate-pulse rounded bg-muted/85", skel.line1W)}
                          />
                          {skel.line2W && (
                            <div
                              className={cn("h-3.5 animate-pulse rounded bg-muted/65", skel.line2W)}
                            />
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : visibleMessages.length === 0 ? (
                  <div className="flex flex-col items-center justify-center gap-2 py-12 text-center">
                    <img
                      src="/logos/chat.webp"
                      alt=""
                      width={56}
                      height={56}
                      className="size-14 object-contain opacity-90"
                    />
                    <p className="text-sm font-medium text-foreground">
                      {showPinnedOnly ? "No pinned messages in this channel" : "No messages yet"}
                    </p>
                    {!showPinnedOnly && (
                      <p className="max-w-sm text-xs text-muted-foreground">
                        Send a message below to start the conversation. Mention any added agent with
                        @handle.
                      </p>
                    )}
                    {showPinnedOnly && (
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-auto min-h-11 sm:min-h-9"
                        onClick={() => setShowPinnedOnly(false)}
                      >
                        Show all messages
                      </Button>
                    )}
                  </div>
                ) : (
                  visibleMessages.map((msg) => {
                    const reactions = getMessageReactions(msg);
                    const replyCount = msg.threadRootId ? 0 : getDisplayedReplyCount(msg);
                    const isPinned = isMessagePinned(msg, pinnedMessageIds);
                    const isThreadOpen = activeThreadRootId === (msg.threadRootId ?? msg.id);
                    const isPickerOpen = pickerMessageId === msg.id;
                    const isEditing = editingMessageId === msg.id;
                    const isMoreOpen = openMoreMenuMsgId === msg.id;
                    const allowEdit = canEditMessage(msg);
                    const allowDelete = canDeleteMessage(msg);
                    const broadcastThreadRootId =
                      msg.threadRootId && msg.alsoSendToChannel ? msg.threadRootId : null;
                    const broadcastParent = broadcastThreadRootId
                      ? rawMessagesById.get(broadcastThreadRootId)
                      : undefined;
                    const hasBodyText = msg.body.trim().length > 0;
                    const msgAttachments = msg.attachments ?? [];

                    return (
                      <article
                        key={msg.id}
                        className={cn(
                          "group relative flex items-start gap-3 rounded-lg px-2.5 py-2 transition-colors duration-100",
                          isThreadOpen
                            ? "bg-accent/45 ring-1 ring-primary/30"
                            : isPinned
                              ? "bg-accent/25 ring-1 ring-primary/20"
                              : "hover:bg-muted/35",
                        )}
                      >
                        <div
                          className={cn(
                            "flex size-9 shrink-0 items-center justify-center rounded-lg text-xs font-semibold",
                            msg.authorType === "agent"
                              ? "bg-accent text-primary ring-1 ring-primary/25"
                              : "bg-secondary text-secondary-foreground",
                          )}
                        >
                          {msg.authorType === "agent" ? (
                            <Bot className="size-4" aria-hidden="true" />
                          ) : (
                            getInitials(msg.authorName)
                          )}
                        </div>

                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-foreground">
                              {msg.authorName}
                            </span>
                            <span className="text-xs text-muted-foreground">
                              @{msg.authorHandle}
                            </span>
                            {msg.authorType === "agent" && <Badge tone="primary">Agent</Badge>}
                            {msg.authorType === "guest" && <Badge tone="warning">Guest</Badge>}
                            {isPinned && (
                              <Badge tone="info">
                                <Pin className="size-3" aria-hidden="true" />
                                Pinned
                              </Badge>
                            )}
                            <span className="text-xs tabular-nums text-muted-foreground">
                              {new Date(msg.createdAt).toLocaleTimeString([], {
                                hour: "numeric",
                                minute: "2-digit",
                              })}
                            </span>
                            {msg.editedAt && (
                              <span className="text-[11px] text-muted-foreground">(edited)</span>
                            )}
                          </div>

                          {broadcastThreadRootId && (
                            <button
                              type="button"
                              onClick={() => {
                                setMembersOpen(false);
                                setActiveThreadRootId(broadcastThreadRootId);
                              }}
                              className="mt-1 inline-flex min-h-11 max-w-full cursor-pointer items-center gap-1.5 rounded-md border border-border/70 bg-muted/45 px-2.5 py-1 text-start text-xs text-muted-foreground transition-colors duration-150 hover:bg-accent hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring sm:min-h-8"
                            >
                              <CornerDownRight
                                className="size-3.5 shrink-0 text-primary"
                                aria-hidden="true"
                              />
                              <span className="shrink-0 font-medium text-primary">
                                Replied to a thread
                              </span>
                              {broadcastParent && (
                                <span className="truncate">
                                  · {broadcastParent.authorName}:{" "}
                                  {getMessagePreviewSnippet(broadcastParent)}
                                </span>
                              )}
                            </button>
                          )}

                          {isEditing ? (
                            <div className="mt-2 space-y-2">
                              <textarea
                                rows={2}
                                value={editingDraft}
                                aria-label="Edit message body"
                                onChange={(e) => {
                                  setEditingDraft(e.target.value);
                                  resizeAutoTextarea(e.currentTarget, 180);
                                }}
                                onKeyDown={(e) => {
                                  if (e.key === "Escape") {
                                    cancelEditMessage();
                                  } else if (
                                    e.key === "Enter" &&
                                    !e.shiftKey &&
                                    !e.nativeEvent.isComposing
                                  ) {
                                    e.preventDefault();
                                    void saveEditMessage(msg);
                                  }
                                }}
                                className="min-h-11 max-h-44 w-full resize-none rounded-lg border border-input bg-background px-3 py-2.5 text-base leading-relaxed text-foreground focus:border-ring focus:outline-none md:text-sm"
                              />
                              <div className="flex flex-wrap items-center gap-2">
                                <Button
                                  type="button"
                                  variant="primary"
                                  size="sm"
                                  className="h-auto min-h-11 sm:min-h-8"
                                  disabled={editingSaving || !editingDraft.trim()}
                                  onClick={() => void saveEditMessage(msg)}
                                >
                                  <Check className="size-3.5" aria-hidden="true" />
                                  <span>{editingSaving ? "Saving…" : "Save Edit"}</span>
                                </Button>
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="sm"
                                  className="h-auto min-h-11 sm:min-h-8"
                                  disabled={editingSaving}
                                  onClick={cancelEditMessage}
                                >
                                  Cancel
                                </Button>
                                <span className="hidden text-[11px] text-muted-foreground sm:inline">
                                  <kbd className="font-mono">Enter</kbd> to save ·{" "}
                                  <kbd className="font-mono">Esc</kbd> to cancel
                                </span>
                              </div>
                            </div>
                          ) : (
                            hasBodyText && <ChatMessageBody content={msg.body} />
                          )}

                          {msgAttachments.length > 0 && (
                            <MessageAttachments
                              attachments={msgAttachments}
                              onOpenLightbox={setLightboxAttachment}
                            />
                          )}

                          {/* Reaction Chips & Thread Reply Count */}
                          {(reactions.length > 0 || replyCount > 0) && (
                            <div className="mt-2 flex flex-wrap items-center gap-1.5">
                              {reactions.map((r) => (
                                <button
                                  key={r.emoji}
                                  type="button"
                                  aria-pressed={r.reactedByMe}
                                  aria-label={`Toggle ${r.emoji} reaction (${r.count})`}
                                  onClick={() => void handleToggleReaction(msg, r.emoji)}
                                  className={cn(
                                    "inline-flex min-h-11 cursor-pointer items-center gap-1 rounded-md border px-2 text-xs font-medium transition-colors duration-150 sm:min-h-7",
                                    r.reactedByMe
                                      ? "border-primary/40 bg-accent text-primary"
                                      : "border-border bg-muted/60 text-foreground hover:bg-muted",
                                  )}
                                >
                                  <span>{r.emoji}</span>
                                  <span className="tabular-nums">{r.count}</span>
                                </button>
                              ))}
                              {replyCount > 0 && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setMembersOpen(false);
                                    setActiveThreadRootId(msg.id);
                                  }}
                                  className="inline-flex min-h-11 cursor-pointer items-center gap-1 rounded-md px-2 text-xs font-medium text-primary transition-colors duration-150 hover:bg-accent sm:min-h-7"
                                >
                                  <MessageSquare className="size-3.5" aria-hidden="true" />
                                  <span className="tabular-nums">
                                    {replyCount} {replyCount === 1 ? "reply" : "replies"}
                                  </span>
                                </button>
                              )}
                            </div>
                          )}

                          {/* Message Quick Actions: React/Reply/Pin + More menu on < sm mobile; floating hover pill on sm+ */}
                          <div
                            className={cn(
                              "mt-1 flex flex-wrap items-center gap-0.5 sm:absolute sm:end-2 sm:top-1.5 sm:z-10 sm:mt-0 sm:flex-nowrap sm:rounded-lg sm:border sm:border-border sm:bg-card/95 sm:p-0.5 sm:shadow-xs sm:opacity-0 sm:transition-opacity sm:duration-100 sm:group-hover:opacity-100 sm:group-focus-within:opacity-100",
                              (isPickerOpen || isMoreOpen) && "sm:opacity-100",
                            )}
                          >
                            <EmojiPickerPopover
                              open={isPickerOpen}
                              onOpenChange={(nextOpen) => {
                                if (nextOpen) {
                                  setOpenMoreMenuMsgId(null);
                                  setPickerMessageId(msg.id);
                                } else {
                                  setPickerMessageId((current) =>
                                    current === msg.id ? null : current,
                                  );
                                }
                              }}
                              onSelect={(emoji) => void handleToggleReaction(msg, emoji)}
                              triggerAriaLabel="Add reaction"
                              triggerTitle="Add reaction"
                              triggerClassName="inline-flex min-h-11 cursor-pointer items-center gap-1 rounded-md px-2 text-xs font-medium text-muted-foreground transition-colors duration-150 hover:bg-accent hover:text-foreground sm:min-h-8"
                              triggerChildren={
                                <>
                                  <SmilePlus className="size-3.5" aria-hidden="true" />
                                  <span>React</span>
                                </>
                              }
                            />
                            <button
                              type="button"
                              title="Reply in thread"
                              onClick={() => {
                                setOpenMoreMenuMsgId(null);
                                setMembersOpen(false);
                                setActiveThreadRootId(msg.threadRootId ?? msg.id);
                              }}
                              className="inline-flex min-h-11 cursor-pointer items-center gap-1 rounded-md px-2 text-xs font-medium text-muted-foreground transition-colors duration-150 hover:bg-accent hover:text-foreground sm:min-h-8"
                            >
                              <MessageSquare className="size-3.5" aria-hidden="true" />
                              <span className="sm:hidden">Reply</span>
                              <span className="hidden sm:inline">Reply in thread</span>
                            </button>
                            <button
                              type="button"
                              aria-pressed={isPinned}
                              aria-label={isPinned ? "Unpin message" : "Pin message"}
                              title={isPinned ? "Unpin message" : "Pin message"}
                              onClick={() => {
                                setOpenMoreMenuMsgId(null);
                                void handleTogglePin(msg);
                              }}
                              className={cn(
                                "inline-flex min-h-11 cursor-pointer items-center gap-1 rounded-md px-2 text-xs font-medium transition-colors duration-150 sm:min-h-8",
                                isPinned
                                  ? "bg-accent text-primary"
                                  : "text-muted-foreground hover:bg-accent hover:text-foreground",
                              )}
                            >
                              <Pin className="size-3.5" aria-hidden="true" />
                              <span>{isPinned ? "Pinned" : "Pin"}</span>
                            </button>
                            {(allowEdit || allowDelete) && (
                              <button
                                type="button"
                                aria-label="More message actions"
                                title="More message actions"
                                aria-expanded={isMoreOpen}
                                onClick={() =>
                                  setOpenMoreMenuMsgId((current) =>
                                    current === msg.id ? null : msg.id,
                                  )
                                }
                                className={cn(
                                  "inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors duration-150 hover:bg-accent hover:text-foreground sm:hidden",
                                  isMoreOpen && "bg-accent text-foreground",
                                )}
                              >
                                <MoreHorizontal className="size-4" aria-hidden="true" />
                              </button>
                            )}
                            {allowEdit && (
                              <button
                                type="button"
                                aria-label="Edit message"
                                title="Edit message"
                                onClick={() => startEditMessage(msg)}
                                className="hidden min-h-8 cursor-pointer items-center gap-1 rounded-md px-2 text-xs font-medium text-muted-foreground transition-colors duration-150 hover:bg-accent hover:text-foreground sm:inline-flex"
                              >
                                <Edit3 className="size-3.5" aria-hidden="true" />
                                <span>Edit</span>
                              </button>
                            )}
                            {allowDelete && (
                              <button
                                type="button"
                                aria-label="Delete message"
                                title="Delete message"
                                disabled={deletingMessageId === msg.id}
                                onClick={() => {
                                  setConfirmError(null);
                                  setPendingConfirm({ kind: "delete-message", msg });
                                }}
                                className="hidden min-h-8 cursor-pointer items-center gap-1 rounded-md px-2 text-xs font-medium text-destructive transition-colors duration-150 hover:bg-destructive/10 disabled:opacity-50 sm:inline-flex"
                              >
                                <Trash2 className="size-3.5" aria-hidden="true" />
                                <span>Delete</span>
                              </button>
                            )}
                          </div>

                          {/* Mobile (< sm) expanded Edit / Delete row */}
                          {isMoreOpen && (allowEdit || allowDelete) && (
                            <div className="mt-1 flex flex-wrap items-center gap-1.5 rounded-lg border border-border bg-muted/40 p-1 sm:hidden">
                              {allowEdit && (
                                <button
                                  type="button"
                                  aria-label="Edit message"
                                  title="Edit message"
                                  onClick={() => {
                                    setOpenMoreMenuMsgId(null);
                                    startEditMessage(msg);
                                  }}
                                  className="inline-flex min-h-11 cursor-pointer items-center gap-1.5 rounded-md px-2.5 text-xs font-medium text-foreground transition-colors duration-150 hover:bg-accent"
                                >
                                  <Edit3 className="size-3.5" aria-hidden="true" />
                                  <span>Edit</span>
                                </button>
                              )}
                              {allowDelete && (
                                <button
                                  type="button"
                                  aria-label="Delete message"
                                  title="Delete message"
                                  disabled={deletingMessageId === msg.id}
                                  onClick={() => {
                                    setOpenMoreMenuMsgId(null);
                                    setConfirmError(null);
                                    setPendingConfirm({ kind: "delete-message", msg });
                                  }}
                                  className="inline-flex min-h-11 cursor-pointer items-center gap-1.5 rounded-md px-2.5 text-xs font-medium text-destructive transition-colors duration-150 hover:bg-destructive/10 disabled:opacity-50"
                                >
                                  <Trash2 className="size-3.5" aria-hidden="true" />
                                  <span>Delete</span>
                                </button>
                              )}
                            </div>
                          )}
                        </div>
                      </article>
                    );
                  })
                )}
              </div>

              {/* Jump to latest button when scrolled up reading history */}
              {scrolledUp && (
                <div className="pointer-events-none absolute inset-x-0 bottom-2.5 z-10 flex justify-center px-3">
                  <button
                    type="button"
                    onClick={() => scrollToLatest("smooth")}
                    className="pointer-events-auto inline-flex min-h-11 cursor-pointer items-center gap-1.5 rounded-full border border-border bg-card/95 px-3 text-xs font-medium text-foreground shadow-sm backdrop-blur-xs transition-colors duration-150 hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring sm:min-h-8"
                  >
                    <ArrowDown className="size-3.5 text-primary" aria-hidden="true" />
                    <span>Jump to latest</span>
                  </button>
                </div>
              )}
            </div>

            {/* Pinned Always-Visible Multiline Markdown Composer */}
            <form
              onSubmit={handleSubmit}
              className="shrink-0 border-t border-border bg-card p-2.5 sm:p-3"
            >
              {activeChannel.archived ? (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/40 px-3 py-2.5 text-xs text-muted-foreground">
                  <span className="flex items-center gap-2">
                    <Archive className="size-4 shrink-0" aria-hidden="true" />
                    <span>
                      This channel is archived. Unarchive it in Settings to post messages.
                    </span>
                  </span>
                  {activeChannel.kind !== "dm" && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-auto min-h-11 shrink-0 lg:min-h-9"
                      onClick={() => openChannelSettingsModal(activeChannel)}
                    >
                      Open Settings
                    </Button>
                  )}
                </div>
              ) : (
                <div>
                  <StagedAttachmentTray
                    items={stagedAttachments}
                    onRemove={(localId) => handleRemoveStaged("main", localId)}
                    onRetry={(localId) => handleRetryStaged("main", localId)}
                  />
                  <input
                    ref={mainFileInputRef}
                    type="file"
                    multiple
                    className="hidden"
                    onChange={(e) => {
                      const files = Array.from(e.target.files ?? []);
                      e.target.value = "";
                      if (files.length > 0) {
                        uploadChatFiles(files, "main");
                      }
                    }}
                  />
                  <div className="flex items-end gap-2">
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-touch"
                      aria-label="Attach files"
                      title="Attach files"
                      onClick={() => mainFileInputRef.current?.click()}
                    >
                      <Paperclip className="size-4" aria-hidden="true" />
                    </Button>
                    <textarea
                      ref={composerRef}
                      rows={1}
                      value={draft}
                      onChange={(e) => {
                        setDraft(e.target.value);
                        resizeAutoTextarea(e.currentTarget);
                      }}
                      onPaste={(e) => handleComposerPaste(e, "main")}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                          e.preventDefault();
                          e.currentTarget.form?.requestSubmit();
                        }
                      }}
                      placeholder={`Message ${formatChannelLabel(activeChannel)}…`}
                      aria-label="Message input"
                      className="min-h-11 max-h-36 min-w-0 flex-1 resize-none overflow-y-auto rounded-lg border border-input bg-background px-3.5 py-2.5 text-base leading-snug text-foreground placeholder:text-muted-foreground focus:border-ring focus:outline-none md:text-sm"
                    />
                    <Button
                      type="submit"
                      variant="primary"
                      size="touch"
                      className="shrink-0"
                      disabled={!canSubmitMain}
                    >
                      {sending ? (
                        <Loader2
                          className="size-4 animate-spin motion-reduce:animate-none"
                          aria-hidden="true"
                        />
                      ) : (
                        <Send className="size-4" aria-hidden="true" />
                      )}
                      <span>{sending ? "Sending…" : "Send"}</span>
                    </Button>
                  </div>
                  <p className="mt-1 text-[11px] text-muted-foreground sm:hidden">
                    Markdown and file attachments supported
                  </p>
                  <p className="mt-1 hidden text-[11px] text-muted-foreground sm:block">
                    Markdown supported · Paste or drop files ·{" "}
                    <kbd className="font-mono">Enter</kbd> to send ·{" "}
                    <kbd className="font-mono">Shift+Enter</kbd> for newline
                  </p>
                </div>
              )}
            </form>
          </section>

          {/* Threaded Replies Side-Panel (overlay drawer < xl, side column on xl:) */}
          {activeThreadRoot && (
            <div className="fixed inset-0 z-40 flex justify-end xl:static xl:z-auto xl:w-88 xl:shrink-0">
              <button
                type="button"
                aria-label="Close thread panel"
                title="Close thread panel"
                onClick={() => setActiveThreadRootId(null)}
                className="fixed inset-0 cursor-default bg-black/45 xl:hidden"
              />
              <ChatSidePanel isOverlay={!isXlViewport} label="Thread replies">
                <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border px-4 py-3">
                  <div className="min-w-0">
                    <h3 className="truncate text-sm font-semibold text-foreground">Thread</h3>
                    <p className="truncate text-xs text-muted-foreground">
                      {formatChannelLabel(activeChannel)}
                    </p>
                  </div>
                  <Button
                    variant="ghost"
                    size="icon-touch"
                    aria-label="Close thread panel"
                    title="Close thread panel"
                    onClick={() => setActiveThreadRootId(null)}
                  >
                    <X className="size-4" aria-hidden="true" />
                  </Button>
                </div>

                <div
                  data-overscroll-pane=""
                  className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain p-4"
                >
                  {/* Root Message */}
                  <div className="rounded-xl border border-border bg-muted/35 p-3">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-foreground">
                        {activeThreadRoot.authorName}
                      </span>
                      <span className="text-xs text-muted-foreground">
                        @{activeThreadRoot.authorHandle}
                      </span>
                      <span className="ms-auto text-xs tabular-nums text-muted-foreground">
                        {new Date(activeThreadRoot.createdAt).toLocaleTimeString([], {
                          hour: "numeric",
                          minute: "2-digit",
                        })}
                        {activeThreadRoot.editedAt ? " (edited)" : ""}
                      </span>
                    </div>
                    {activeThreadRoot.body.trim().length > 0 && (
                      <ChatMessageBody content={activeThreadRoot.body} />
                    )}
                    {(activeThreadRoot.attachments?.length ?? 0) > 0 && (
                      <MessageAttachments
                        attachments={activeThreadRoot.attachments ?? []}
                        onOpenLightbox={setLightboxAttachment}
                      />
                    )}
                  </div>

                  <div className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
                    <span>
                      {activeThreadReplies.length}{" "}
                      {activeThreadReplies.length === 1 ? "reply" : "replies"}
                    </span>
                    <span className="h-px flex-1 bg-border" aria-hidden="true" />
                  </div>

                  {loadingThreadId === activeThreadRoot.id && activeThreadReplies.length === 0 ? (
                    <p className="text-xs text-muted-foreground">Loading thread replies…</p>
                  ) : activeThreadReplies.length === 0 ? (
                    <p className="text-xs text-muted-foreground">
                      No replies yet. Start the thread conversation below.
                    </p>
                  ) : (
                    <div className="space-y-3">
                      {activeThreadReplies.map((reply) => {
                        const replyReactions = getMessageReactions(reply);
                        const isReplyEditing = editingMessageId === reply.id;
                        const isReplyPickerOpen = pickerMessageId === reply.id;
                        const replyAttachments = reply.attachments ?? [];
                        return (
                          <article key={reply.id} className="flex items-start gap-2.5">
                            <div
                              className={cn(
                                "flex size-8 shrink-0 items-center justify-center rounded-lg text-[11px] font-semibold",
                                reply.authorType === "agent"
                                  ? "bg-accent text-primary ring-1 ring-primary/25"
                                  : "bg-secondary text-secondary-foreground",
                              )}
                            >
                              {reply.authorType === "agent" ? (
                                <Bot className="size-3.5" aria-hidden="true" />
                              ) : (
                                getInitials(reply.authorName)
                              )}
                            </div>
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center justify-between gap-1.5">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="text-xs font-semibold text-foreground">
                                    {reply.authorName}
                                  </span>
                                  {reply.authorType === "agent" && (
                                    <Badge tone="primary">Agent</Badge>
                                  )}
                                  {reply.authorType === "guest" && (
                                    <Badge tone="warning">Guest</Badge>
                                  )}
                                  <span className="text-[11px] tabular-nums text-muted-foreground">
                                    {new Date(reply.createdAt).toLocaleTimeString([], {
                                      hour: "numeric",
                                      minute: "2-digit",
                                    })}
                                  </span>
                                  {reply.editedAt && (
                                    <span className="text-[10px] text-muted-foreground">
                                      (edited)
                                    </span>
                                  )}
                                  {reply.alsoSendToChannel && (
                                    <Badge tone="neutral">Also sent to channel</Badge>
                                  )}
                                </div>
                                <div className="flex items-center gap-1">
                                  <EmojiPickerPopover
                                    open={isReplyPickerOpen}
                                    onOpenChange={(nextOpen) => {
                                      if (nextOpen) {
                                        setPickerMessageId(reply.id);
                                      } else {
                                        setPickerMessageId((current) =>
                                          current === reply.id ? null : current,
                                        );
                                      }
                                    }}
                                    onSelect={(emoji) => void handleToggleReaction(reply, emoji)}
                                    triggerAriaLabel="Add reaction to reply"
                                    triggerTitle="Add reaction"
                                    triggerClassName="inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground sm:min-h-7 sm:min-w-7"
                                    triggerChildren={
                                      <SmilePlus className="size-3.5" aria-hidden="true" />
                                    }
                                  />
                                  {canEditMessage(reply) && (
                                    <button
                                      type="button"
                                      aria-label="Edit thread reply"
                                      title="Edit thread reply"
                                      onClick={() => startEditMessage(reply)}
                                      className="inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground sm:min-h-7 sm:min-w-7"
                                    >
                                      <Edit3 className="size-3" aria-hidden="true" />
                                    </button>
                                  )}
                                  {canDeleteMessage(reply) && (
                                    <button
                                      type="button"
                                      aria-label="Delete thread reply"
                                      title="Delete thread reply"
                                      disabled={deletingMessageId === reply.id}
                                      onClick={() => {
                                        setConfirmError(null);
                                        setPendingConfirm({ kind: "delete-reply", msg: reply });
                                      }}
                                      className="inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded text-destructive transition-colors duration-150 hover:bg-destructive/10 sm:min-h-7 sm:min-w-7"
                                    >
                                      <Trash2 className="size-3" aria-hidden="true" />
                                    </button>
                                  )}
                                </div>
                              </div>

                              {isReplyEditing ? (
                                <div className="mt-1.5 space-y-1.5">
                                  <textarea
                                    rows={2}
                                    value={editingDraft}
                                    aria-label="Edit reply body"
                                    onChange={(e) => {
                                      setEditingDraft(e.target.value);
                                      resizeAutoTextarea(e.currentTarget, 144);
                                    }}
                                    onKeyDown={(e) => {
                                      if (e.key === "Escape") cancelEditMessage();
                                      if (
                                        e.key === "Enter" &&
                                        !e.shiftKey &&
                                        !e.nativeEvent.isComposing
                                      ) {
                                        e.preventDefault();
                                        void saveEditMessage(reply);
                                      }
                                    }}
                                    className="min-h-11 max-h-36 w-full resize-none rounded-lg border border-input bg-background px-2.5 py-2 text-base leading-relaxed text-foreground md:text-sm"
                                  />
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    <Button
                                      type="button"
                                      variant="primary"
                                      size="sm"
                                      className="h-auto min-h-11 sm:min-h-8"
                                      disabled={editingSaving || !editingDraft.trim()}
                                      onClick={() => void saveEditMessage(reply)}
                                    >
                                      <Check className="size-3.5" aria-hidden="true" />
                                      <span>{editingSaving ? "Saving…" : "Save Edit"}</span>
                                    </Button>
                                    <Button
                                      type="button"
                                      variant="outline"
                                      size="sm"
                                      className="h-auto min-h-11 sm:min-h-8"
                                      disabled={editingSaving}
                                      onClick={cancelEditMessage}
                                    >
                                      Cancel
                                    </Button>
                                  </div>
                                  <p className="hidden text-[11px] text-muted-foreground sm:block">
                                    <kbd className="font-mono">Enter</kbd> to save ·{" "}
                                    <kbd className="font-mono">Esc</kbd> to cancel
                                  </p>
                                </div>
                              ) : (
                                reply.body.trim().length > 0 && (
                                  <ChatMessageBody content={reply.body} />
                                )
                              )}

                              {replyAttachments.length > 0 && (
                                <MessageAttachments
                                  attachments={replyAttachments}
                                  onOpenLightbox={setLightboxAttachment}
                                />
                              )}

                              {replyReactions.length > 0 && (
                                <div className="mt-1.5 flex flex-wrap gap-1">
                                  {replyReactions.map((r) => (
                                    <button
                                      key={r.emoji}
                                      type="button"
                                      aria-pressed={r.reactedByMe}
                                      aria-label={`Toggle ${r.emoji} reaction (${r.count})`}
                                      onClick={() => void handleToggleReaction(reply, r.emoji)}
                                      className={cn(
                                        "inline-flex min-h-11 cursor-pointer items-center gap-1 rounded-md border px-2 text-xs transition-colors duration-150 sm:min-h-7 sm:px-1.5",
                                        r.reactedByMe
                                          ? "border-primary/40 bg-accent text-primary"
                                          : "border-border bg-muted/60 text-foreground hover:bg-muted",
                                      )}
                                    >
                                      <span>{r.emoji}</span>
                                      <span className="tabular-nums">{r.count}</span>
                                    </button>
                                  ))}
                                </div>
                              )}
                            </div>
                          </article>
                        );
                      })}
                    </div>
                  )}
                </div>

                <form
                  onSubmit={handleThreadSubmit}
                  className="shrink-0 border-t border-border bg-card p-3"
                >
                  {activeChannel.archived ? (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/40 px-3 py-2.5 text-xs text-muted-foreground">
                      <span className="flex items-center gap-2">
                        <Archive className="size-4 shrink-0" aria-hidden="true" />
                        <span>This channel is archived. Unarchive it in Settings to reply.</span>
                      </span>
                      {activeChannel.kind !== "dm" && (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="h-auto min-h-11 shrink-0 lg:min-h-9"
                          onClick={() => openChannelSettingsModal(activeChannel)}
                        >
                          Open Settings
                        </Button>
                      )}
                    </div>
                  ) : (
                    <>
                      <StagedAttachmentTray
                        items={threadStagedAttachments}
                        onRemove={(localId) => handleRemoveStaged("thread", localId)}
                        onRetry={(localId) => handleRetryStaged("thread", localId)}
                      />
                      <input
                        ref={threadFileInputRef}
                        type="file"
                        multiple
                        className="hidden"
                        onChange={(e) => {
                          const files = Array.from(e.target.files ?? []);
                          e.target.value = "";
                          if (files.length > 0) {
                            uploadChatFiles(files, "thread");
                          }
                        }}
                      />
                      <div className="flex items-end gap-2">
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-touch"
                          aria-label="Attach files to thread reply"
                          title="Attach files"
                          onClick={() => threadFileInputRef.current?.click()}
                        >
                          <Paperclip className="size-4" aria-hidden="true" />
                        </Button>
                        <textarea
                          ref={threadComposerRef}
                          rows={1}
                          value={threadDraft}
                          onChange={(e) => {
                            setThreadDraft(e.target.value);
                            resizeAutoTextarea(e.currentTarget, 120);
                          }}
                          onPaste={(e) => handleComposerPaste(e, "thread")}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                              e.preventDefault();
                              e.currentTarget.form?.requestSubmit();
                            }
                          }}
                          placeholder="Reply in thread…"
                          aria-label="Thread reply input"
                          className="min-h-11 max-h-32 min-w-0 flex-1 resize-none overflow-y-auto rounded-lg border border-input bg-background px-3 py-2.5 text-base leading-snug text-foreground placeholder:text-muted-foreground focus:border-ring focus:outline-none md:text-sm"
                        />
                        <Button
                          type="submit"
                          variant="primary"
                          size="icon-touch"
                          aria-label={threadSending ? "Sending reply…" : "Send reply"}
                          title={threadSending ? "Sending reply…" : "Send reply"}
                          disabled={!canSubmitThread}
                        >
                          {threadSending ? (
                            <Loader2
                              className="size-4 animate-spin motion-reduce:animate-none"
                              aria-hidden="true"
                            />
                          ) : (
                            <Send className="size-4" aria-hidden="true" />
                          )}
                        </Button>
                      </div>
                      <label className="mt-1.5 inline-flex min-h-11 cursor-pointer items-center gap-2 text-xs text-muted-foreground select-none hover:text-foreground lg:min-h-8">
                        <input
                          type="checkbox"
                          checked={threadAlsoSendToChannel}
                          onChange={(e) => setThreadAlsoSendToChannel(e.target.checked)}
                          className="size-4 rounded border-input accent-primary"
                        />
                        <span>
                          {activeChannel.kind === "dm"
                            ? "Also send to direct message"
                            : `Also send to #${activeChannel.name}`}
                        </span>
                      </label>
                    </>
                  )}
                </form>
              </ChatSidePanel>
            </div>
          )}

          {/* Channel Members Side-Panel */}
          {membersOpen && activeChannel.kind !== "dm" && (
            <div className="fixed inset-0 z-40 flex justify-end xl:static xl:z-auto xl:w-88 xl:shrink-0">
              <button
                type="button"
                aria-label="Close members panel"
                title="Close members panel"
                onClick={() => setMembersOpen(false)}
                className="fixed inset-0 cursor-default bg-black/45 xl:hidden"
              />
              <ChatSidePanel isOverlay={!isXlViewport} label="Channel members">
                <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border px-4 py-3">
                  <div className="min-w-0">
                    <h3 className="truncate text-sm font-semibold text-foreground">
                      Channel Members
                    </h3>
                    <p className="truncate text-xs text-muted-foreground">
                      #{activeChannel.name} · {channelMembers.length}{" "}
                      {channelMembers.length === 1 ? "member" : "members"}
                    </p>
                  </div>
                  <Button
                    variant="ghost"
                    size="icon-touch"
                    aria-label="Close members panel"
                    title="Close members panel"
                    onClick={() => setMembersOpen(false)}
                  >
                    <X className="size-4" aria-hidden="true" />
                  </Button>
                </div>

                <div
                  data-overscroll-pane=""
                  className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain p-4"
                >
                  {membersError && (
                    <div
                      role="alert"
                      className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
                    >
                      {membersError}
                    </div>
                  )}

                  {/* Layer 1: Existing Channel Members List */}
                  <div className="space-y-2">
                    <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                      Members
                    </h4>
                    {membersLoading && channelMembers.length === 0 ? (
                      <p className="text-xs text-muted-foreground">Loading channel members…</p>
                    ) : channelMembers.length === 0 ? (
                      <p className="text-xs text-muted-foreground">
                        No members added yet. Add a workspace member below to grant access.
                      </p>
                    ) : (
                      <div className="space-y-2">
                        {channelMembers.map((member) => (
                          <div
                            key={member.userId}
                            className="flex items-center justify-between gap-2 rounded-lg border border-border bg-background px-3 py-2"
                          >
                            <div className="flex min-w-0 items-center gap-2.5">
                              <div className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-secondary text-[11px] font-semibold text-secondary-foreground">
                                {getInitials(member.displayName || member.email)}
                              </div>
                              <div className="min-w-0">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="truncate text-xs font-semibold text-foreground">
                                    {member.displayName}
                                  </span>
                                  <Badge tone={member.role === "member" ? "neutral" : "primary"}>
                                    {member.role}
                                  </Badge>
                                </div>
                                <p className="truncate text-[11px] text-muted-foreground">
                                  {member.email}
                                </p>
                              </div>
                            </div>
                            <Button
                              variant="ghost"
                              size="sm"
                              className="h-auto min-h-11 shrink-0 text-destructive lg:min-h-9"
                              aria-label={`Remove ${member.displayName} from channel`}
                              disabled={removingMemberId === member.userId}
                              onClick={() => {
                                setConfirmError(null);
                                setPendingConfirm({ kind: "remove-member", member });
                              }}
                            >
                              <Trash2 className="size-3.5" aria-hidden="true" />
                              <span>
                                {removingMemberId === member.userId ? "Removing…" : "Remove"}
                              </span>
                            </Button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Layer 2: Add Workspace Member Disclosure */}
                  <Disclosure
                    label="Add workspace member"
                    summary={
                      directoryUsersLoading
                        ? "Loading…"
                        : `${availableMemberOptions.length} available`
                    }
                    open={addMemberOpen}
                    onOpenChange={setAddMemberOpen}
                  >
                    <form onSubmit={handleAddChannelMember} className="space-y-3">
                      <PrincipalAutocomplete
                        label="Workspace user"
                        placeholder="Search users by name or email…"
                        options={availableMemberOptions}
                        value={newMemberUserId}
                        onChange={setNewMemberUserId}
                        loading={directoryUsersLoading}
                        emptyMessage="No available workspace users to add."
                        required
                      />
                      <Select
                        label="Channel role"
                        hint="Members post and read. Moderators can post in moderator-only channels. Owners manage members and settings."
                        value={newMemberRole}
                        onChange={(e) =>
                          setNewMemberRole(e.target.value as "member" | "moderator" | "owner")
                        }
                      >
                        <option value="member">Member</option>
                        <option value="moderator">Moderator</option>
                        <option value="owner">Owner</option>
                      </Select>
                      <div className="flex justify-end">
                        <Button
                          type="submit"
                          variant="primary"
                          size="touch"
                          disabled={addingMember || !newMemberUserId.trim()}
                        >
                          <UserPlus className="size-4" aria-hidden="true" />
                          <span>{addingMember ? "Adding…" : "Add Member"}</span>
                        </Button>
                      </div>
                    </form>
                  </Disclosure>
                </div>
              </ChatSidePanel>
            </div>
          )}

          {/* Channel Settings / Edit & Archive Modal */}
          <Modal
            open={settingsOpen}
            onClose={() => setSettingsOpen(false)}
            title={`Channel Settings · #${activeChannel.name}`}
            description="Update channel details, posting permissions, or archive state."
            size="sm"
            footer={
              <>
                <Button
                  variant="outline"
                  size="touch"
                  onClick={() => setSettingsOpen(false)}
                  disabled={settingsSaving}
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  form="channel-settings-form"
                  variant="primary"
                  size="touch"
                  disabled={settingsSaving}
                >
                  <span>{settingsSubmitLabel}</span>
                </Button>
              </>
            }
          >
            <form
              id="channel-settings-form"
              onSubmit={handleSaveChannelSettings}
              className="space-y-3"
            >
              {settingsError && (
                <div
                  role="alert"
                  className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
                >
                  {settingsError}
                </div>
              )}

              <Input
                label="Channel name"
                required
                value={settingsName}
                onChange={(e) => setSettingsName(e.target.value)}
              />

              <Input
                label="Topic"
                placeholder="Short summary shown in the channel header…"
                value={settingsTopic}
                onChange={(e) => setSettingsTopic(e.target.value)}
              />

              <Disclosure
                label="Description & posting permissions"
                summary={settingsAdvancedSummary}
                open={settingsAdvancedOpen}
                onOpenChange={setSettingsAdvancedOpen}
              >
                <div className="space-y-3">
                  <Textarea
                    label="Description"
                    rows={3}
                    placeholder="Detailed purpose, guidelines, or escalation instructions…"
                    value={settingsDescription}
                    onChange={(e) => setSettingsDescription(e.target.value)}
                  />

                  <Select
                    label="Posting policy"
                    hint="Choose who can send new messages. Limit to moderators and admins for announcement channels."
                    value={settingsPostingPolicy}
                    onChange={(e) =>
                      setSettingsPostingPolicy(e.target.value as "all" | "moderators")
                    }
                  >
                    <option value="all">All channel members can post</option>
                    <option value="moderators">Moderators and admins only</option>
                  </Select>
                </div>
              </Disclosure>

              {/* High-stakes Archive toggle stays on Layer 1 */}
              <div
                className={cn(
                  "rounded-lg border p-3 transition-colors duration-150",
                  settingsArchived
                    ? "border-state-warning/40 bg-state-warning/10"
                    : "border-border bg-muted/35",
                )}
              >
                <Switch
                  checked={settingsArchived}
                  onCheckedChange={setSettingsArchived}
                  label="Archive channel"
                  description="Locks this channel to read-only for everyone. Past messages stay readable and you can unarchive anytime."
                />
              </div>
            </form>
          </Modal>

          {/* Add Agent Modal */}
          <Modal
            open={inviteOpen}
            onClose={() => {
              if (!invitingAgent) setInviteOpen(false);
            }}
            title={`Add Agent to ${formatChannelLabel(activeChannel)}`}
            description="Agents can only read channels you add them to. Choose an agent and decide which messages it can see."
            size="sm"
            footer={
              <>
                <Button
                  variant="outline"
                  size="touch"
                  disabled={invitingAgent}
                  onClick={() => setInviteOpen(false)}
                >
                  Cancel
                </Button>
                {availableAgents.length > 0 && (
                  <Button
                    variant="primary"
                    size="touch"
                    disabled={!selectedAgentId || invitingAgent}
                    onClick={() => void handleInviteAgentSubmit()}
                  >
                    {invitingAgent ? (
                      <Loader2
                        className="size-4 animate-spin motion-reduce:animate-none"
                        aria-hidden="true"
                      />
                    ) : (
                      <Plus className="size-4" aria-hidden="true" />
                    )}
                    <span>{invitingAgent ? "Adding…" : "Add Agent"}</span>
                  </Button>
                )}
              </>
            }
          >
            <div className="space-y-3">
              {inviteError && (
                <div
                  role="alert"
                  className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
                >
                  {inviteError}
                </div>
              )}

              {agents.length === 0 ? (
                <div className="space-y-3 rounded-lg border border-dashed border-border bg-muted/30 p-4 text-center">
                  <div className="mx-auto flex size-10 items-center justify-center rounded-xl bg-accent text-primary">
                    <Bot className="size-5" aria-hidden="true" />
                  </div>
                  <div className="space-y-1">
                    <p className="text-sm font-semibold text-foreground">No workspace agents yet</p>
                    <p className="text-xs text-muted-foreground">
                      Create an AI agent first before adding one to this channel.
                    </p>
                  </div>
                  <a
                    href={buildWorkspacePath({ section: "agents" })}
                    onClick={(e) => {
                      if (isModifiedLinkClick(e)) return;
                      e.preventDefault();
                      setInviteOpen(false);
                      onOpenAgents?.();
                    }}
                    className="inline-flex min-h-11 items-center justify-center gap-2 rounded-lg border border-border bg-card px-3.5 text-sm font-medium text-foreground no-underline shadow-2xs transition-colors duration-150 hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring dark:shadow-none"
                  >
                    <Bot className="size-4" aria-hidden="true" />
                    <span>Open Agents</span>
                  </a>
                </div>
              ) : availableAgents.length === 0 ? (
                <div className="space-y-3 rounded-lg border border-dashed border-border bg-muted/30 p-4 text-center">
                  <div className="mx-auto flex size-10 items-center justify-center rounded-xl bg-accent text-primary">
                    <Bot className="size-5" aria-hidden="true" />
                  </div>
                  <div className="space-y-1">
                    <p className="text-sm font-semibold text-foreground">
                      All workspace agents are already here
                    </p>
                    <p className="text-xs text-muted-foreground">
                      Every agent in this workspace is already in{" "}
                      {formatChannelLabel(activeChannel)}. Create another agent or remove an
                      existing one from the channel bar.
                    </p>
                  </div>
                  <a
                    href={buildWorkspacePath({ section: "agents" })}
                    onClick={(e) => {
                      if (isModifiedLinkClick(e)) return;
                      e.preventDefault();
                      setInviteOpen(false);
                      onOpenAgents?.();
                    }}
                    className="inline-flex min-h-11 items-center justify-center gap-2 rounded-lg border border-border bg-card px-3.5 text-sm font-medium text-foreground no-underline shadow-2xs transition-colors duration-150 hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring dark:shadow-none"
                  >
                    <Bot className="size-4" aria-hidden="true" />
                    <span>Open Agents</span>
                  </a>
                </div>
              ) : (
                <>
                  <Select
                    label="Agent"
                    value={selectedAgentId}
                    onChange={(e) => setSelectedAgentId(e.target.value)}
                    disabled={invitingAgent}
                  >
                    {availableAgents.map((ag) => (
                      <option key={ag.id} value={ag.id}>
                        {ag.displayName} (@{ag.handle})
                      </option>
                    ))}
                  </Select>

                  <Select
                    label="Message access"
                    hint="Recommended: start with Mentions only so the agent replies only when @mentioned. You can remove an agent anytime from the channel bar."
                    value={visibility}
                    onChange={(e) => setVisibility(e.target.value as AgentVisibilityMode)}
                    disabled={invitingAgent}
                  >
                    <option value="mention-only">Mentions only (replies when @mentioned)</option>
                    <option value="all-messages">All messages in this channel</option>
                  </Select>
                </>
              )}
            </div>
          </Modal>
        </div>
      )}

      {/* Create Channel Modal */}
      <Modal
        open={createChannelOpen}
        onClose={() => setCreateChannelOpen(false)}
        title="Create Channel"
        description="Create a public channel, invite-only private channel, or direct message room."
        size="sm"
        footer={
          <>
            <Button
              variant="outline"
              size="touch"
              onClick={() => setCreateChannelOpen(false)}
              disabled={creatingChannel}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              form="create-channel-form"
              variant="primary"
              size="touch"
              disabled={creatingChannel}
            >
              <Plus className="size-4" aria-hidden="true" />
              <span>{creatingChannel ? "Creating…" : "Create Channel"}</span>
            </Button>
          </>
        }
      >
        <form id="create-channel-form" onSubmit={handleCreateChannel} className="space-y-3">
          {createChannelError && (
            <div
              role="alert"
              className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
            >
              {createChannelError}
            </div>
          )}

          <Input
            label="Channel name"
            required
            placeholder="e.g. Incident Response"
            value={newChannelName}
            onChange={(e) => {
              const val = e.target.value;
              setNewChannelName(val);
              if (!slugManuallyEdited) {
                setNewChannelSlug(slugifyChannelName(val));
              }
            }}
          />

          <Select
            label="Channel type"
            hint={createChannelTypeHint}
            value={newChannelKind}
            onChange={(e) => setNewChannelKind(e.target.value as ChatChannelKind)}
          >
            <option value="public">Public channel</option>
            <option value="private">Private channel</option>
            <option value="dm">Direct message room</option>
          </Select>

          <Disclosure
            label="URL slug & topic"
            summary={
              createPreviewSlug
                ? newChannelTopic.trim()
                  ? `/chat/${createPreviewSlug} · Topic set`
                  : `/chat/${createPreviewSlug}`
                : "Auto-generated from name"
            }
            open={createAdvancedOpen}
            onOpenChange={setCreateAdvancedOpen}
          >
            <div className="space-y-3">
              <Input
                label="URL slug"
                required
                placeholder="incident-response"
                hint="Used in links like /chat/incident-response. Lowercase letters, numbers, and hyphens only."
                value={newChannelSlug}
                onChange={(e) => {
                  setSlugManuallyEdited(true);
                  setNewChannelSlug(e.target.value.toLowerCase());
                }}
              />

              <Input
                label="Topic"
                placeholder="Optional channel purpose or guidelines…"
                value={newChannelTopic}
                onChange={(e) => setNewChannelTopic(e.target.value)}
              />
            </div>
          </Disclosure>
        </form>
      </Modal>

      {/* Shared Destructive Confirmation Modal */}
      <Modal
        open={pendingConfirm !== null}
        onClose={() => {
          if (!confirmBusy) {
            setPendingConfirm(null);
            setConfirmError(null);
          }
        }}
        title={
          pendingConfirm?.kind === "delete-message"
            ? "Delete message?"
            : pendingConfirm?.kind === "delete-reply"
              ? "Delete thread reply?"
              : pendingConfirm?.kind === "remove-member"
                ? `Remove ${pendingConfirm.member.displayName} from ${activeChannel ? formatChannelLabel(activeChannel) : "channel"}?`
                : pendingConfirm?.kind === "remove-agent"
                  ? `Remove @${pendingConfirm.handle} from ${pendingConfirm.channelLabel}?`
                  : "Confirm action"
        }
        description={
          pendingConfirm?.kind === "delete-message"
            ? "This permanently removes the message for everyone in this channel."
            : pendingConfirm?.kind === "delete-reply"
              ? "This permanently removes this reply from the thread for everyone."
              : pendingConfirm?.kind === "remove-member"
                ? "They will lose access to this channel until re-added."
                : pendingConfirm?.kind === "remove-agent"
                  ? "This agent will immediately stop reading and replying here until re-added."
                  : undefined
        }
        size="sm"
        footer={
          <>
            <Button
              variant="outline"
              size="touch"
              disabled={confirmBusy}
              onClick={() => {
                setPendingConfirm(null);
                setConfirmError(null);
              }}
            >
              Cancel
            </Button>
            <Button
              variant="destructive"
              size="touch"
              disabled={confirmBusy}
              onClick={() => void handleConfirmDestructive()}
            >
              {confirmBusy && (
                <Loader2
                  className="size-4 animate-spin motion-reduce:animate-none"
                  aria-hidden="true"
                />
              )}
              <span>
                {pendingConfirm?.kind === "delete-message"
                  ? confirmBusy
                    ? "Deleting…"
                    : "Delete Message"
                  : pendingConfirm?.kind === "delete-reply"
                    ? confirmBusy
                      ? "Deleting…"
                      : "Delete Reply"
                    : pendingConfirm?.kind === "remove-member"
                      ? confirmBusy
                        ? "Removing…"
                        : "Remove Member"
                      : pendingConfirm?.kind === "remove-agent"
                        ? confirmBusy
                          ? "Removing…"
                          : "Remove Agent"
                        : "Confirm"}
              </span>
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {confirmError && (
            <div
              role="alert"
              className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
            >
              {confirmError}
            </div>
          )}

          {(pendingConfirm?.kind === "delete-message" ||
            pendingConfirm?.kind === "delete-reply") && (
            <div className="rounded-lg border border-border bg-muted/35 p-3 text-xs text-muted-foreground">
              <p className="font-medium text-foreground">{pendingConfirm.msg.authorName}</p>
              <p className="mt-1 line-clamp-3 break-words">
                {getMessagePreviewSnippet(pendingConfirm.msg)}
              </p>
            </div>
          )}

          {pendingConfirm?.kind === "remove-member" && (
            <div className="rounded-lg border border-border bg-muted/35 p-3 text-xs text-muted-foreground">
              <p className="font-medium text-foreground">{pendingConfirm.member.displayName}</p>
              <p className="mt-0.5 truncate">{pendingConfirm.member.email}</p>
            </div>
          )}

          {pendingConfirm?.kind === "remove-agent" && (
            <div className="rounded-lg border border-border bg-muted/35 p-3 text-xs text-muted-foreground">
              <p className="font-medium text-foreground">@{pendingConfirm.handle}</p>
              <p className="mt-0.5">
                Access will be revoked immediately for {pendingConfirm.channelLabel}.
              </p>
            </div>
          )}
        </div>
      </Modal>

      {/* Image Lightbox Modal */}
      <ChatImageLightbox
        attachment={lightboxAttachment}
        onClose={() => setLightboxAttachment(null)}
      />
    </div>
  );
}
