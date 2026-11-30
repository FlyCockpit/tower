import type {
  AgentIdentityView,
  AgentVisibilityMode,
  ChatChannelView,
  ChatMessageView,
} from "@tower/contracts";
import { Badge, Button, cn, Modal, Select } from "@tower/ui";
import {
  Bot,
  Hash,
  Headphones,
  Lock,
  MessageSquare,
  Pin,
  Plus,
  Send,
  SmilePlus,
  UserPlus,
  X,
} from "lucide-react";
import { Fragment, useEffect, useRef, useState } from "react";

const QUICK_REACTIONS = ["👍", "🚀", "✅", "👀"] as const;

type ReactionItem = ChatMessageView["reactions"][number];
type ChatMessageWithPin = ChatMessageView & { pinned?: boolean };

function isMessagePinned(msg: ChatMessageWithPin, overrides: Record<string, boolean>): boolean {
  if (Object.hasOwn(overrides, msg.id)) {
    return Boolean(overrides[msg.id]);
  }
  return Boolean(msg.pinned);
}

function renderFormattedBody(text: string) {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`|@[a-z0-9][a-z0-9_-]*)/gi);
  return parts.map((part, idx) => {
    const key = `${idx}-${part.slice(0, 12)}`;
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
      return (
        <strong key={key} className="font-semibold text-foreground">
          {part.slice(2, -2)}
        </strong>
      );
    }
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
      return (
        <code
          key={key}
          className="rounded bg-muted px-1.5 py-0.5 font-mono text-[0.82em] text-foreground"
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    if (part.startsWith("@") && part.length > 1) {
      return (
        <span key={key} className="rounded bg-accent px-1 py-0.5 font-medium text-primary">
          {part}
        </span>
      );
    }
    return <Fragment key={key}>{part}</Fragment>;
  });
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

interface ChatViewProps {
  channels: ChatChannelView[];
  messagesByChannel: Record<string, ChatMessageView[]>;
  agents: AgentIdentityView[];
  onSendMessage: (channelId: string, body: string) => Promise<void>;
  onInviteAgent: (
    channelId: string,
    agentId: string,
    visibility: AgentVisibilityMode,
  ) => Promise<void>;
  onRemoveAgent: (channelId: string, agentId: string) => Promise<void>;
  onStartHuddle: (channel: ChatChannelView) => Promise<void>;
  onJoinMeeting: (meetingId: string) => void;
  onChannelMessagesLoaded?: (channelId: string, messages: ChatMessageView[]) => void;
  onNotify?: (message: string, tone?: "success" | "error" | "info" | "warning") => void;
}

export function ChatView({
  channels,
  messagesByChannel,
  agents,
  onSendMessage,
  onInviteAgent,
  onRemoveAgent,
  onStartHuddle,
  onJoinMeeting,
  onChannelMessagesLoaded,
  onNotify,
}: ChatViewProps) {
  const [activeChannelId, setActiveChannelId] = useState(channels[0]?.id ?? "ch_general");
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [selectedAgentId, setSelectedAgentId] = useState(agents[0]?.id ?? "");
  const [visibility, setVisibility] = useState<AgentVisibilityMode>("mention-only");

  // Lazy per-channel message history cache (COST-02: workspace snapshot hydrates only the first channel)
  const [loadedMessagesByChannel, setLoadedMessagesByChannel] = useState<
    Record<string, ChatMessageView[]>
  >({});
  const [loadingChannelId, setLoadingChannelId] = useState<string | null>(null);
  const fetchedChannelIdsRef = useRef<Set<string>>(new Set());
  const onChannelMessagesLoadedRef = useRef(onChannelMessagesLoaded);
  onChannelMessagesLoadedRef.current = onChannelMessagesLoaded;

  // Thread Panel state
  const [activeThreadRootId, setActiveThreadRootId] = useState<string | null>(null);
  const [threadDraft, setThreadDraft] = useState("");
  const [threadSending, setThreadSending] = useState(false);
  const [threadRepliesByRoot, setThreadRepliesByRoot] = useState<Record<string, ChatMessageView[]>>(
    {},
  );
  const [loadingThreadId, setLoadingThreadId] = useState<string | null>(null);

  // Interactive Reactions & Pins state
  const [reactionOverrides, setReactionOverrides] = useState<Record<string, ReactionItem[]>>({});
  const [pickerMessageId, setPickerMessageId] = useState<string | null>(null);
  const [pinnedMessageIds, setPinnedMessageIds] = useState<Record<string, boolean>>({});
  const [showPinnedOnly, setShowPinnedOnly] = useState(false);

  const activeChannel = channels.find((c) => c.id === activeChannelId) ?? channels[0];
  const activeChannelKey = activeChannel?.id ?? null;
  const hasWorkspaceChannelMessages =
    activeChannelKey !== null && Object.hasOwn(messagesByChannel, activeChannelKey);

  // COST-02: Lazily load newest channel history on channel switch when not yet hydrated
  useEffect(() => {
    if (!activeChannelKey) return;
    if (hasWorkspaceChannelMessages || fetchedChannelIdsRef.current.has(activeChannelKey)) {
      return;
    }

    let cancelled = false;
    const channelId = activeChannelKey;
    setLoadingChannelId(channelId);

    void fetch(`/api/v1/chat/channels/${encodeURIComponent(channelId)}/messages?limit=25`)
      .then(async (res) => {
        if (!res.ok || cancelled) return;
        const data = (await res.json()) as { messages?: ChatMessageView[] };
        if (!Array.isArray(data.messages) || cancelled) return;
        const fetched = data.messages;
        fetchedChannelIdsRef.current.add(channelId);
        setLoadedMessagesByChannel((prev) => ({
          ...prev,
          [channelId]: fetched,
        }));
        onChannelMessagesLoadedRef.current?.(channelId, fetched);
      })
      .catch(() => {
        // Offline / preview fallback: leave empty state gracefully without crashing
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

  const rawChannelMessages = (() => {
    if (!activeChannelKey) return [];
    const cached = loadedMessagesByChannel[activeChannelKey] ?? [];
    const fromWorkspace = messagesByChannel[activeChannelKey] ?? [];
    if (cached.length === 0) return fromWorkspace;
    if (fromWorkspace.length === 0) return cached;
    const byId = new Map<string, ChatMessageView>();
    for (const item of cached) {
      byId.set(item.id, item);
    }
    for (const item of fromWorkspace) {
      byId.set(item.id, item);
    }
    return [...byId.values()].sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));
  })();

  const streamMessages = rawChannelMessages.filter((m) => !m.threadRootId);
  const pinnedCount = streamMessages.filter((m) =>
    isMessagePinned(m as ChatMessageWithPin, pinnedMessageIds),
  ).length;
  const visibleMessages = showPinnedOnly
    ? streamMessages.filter((m) => isMessagePinned(m as ChatMessageWithPin, pinnedMessageIds))
    : streamMessages;

  const activeThreadRoot =
    activeThreadRootId !== null
      ? (streamMessages.find((m) => m.id === activeThreadRootId) ?? null)
      : null;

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
        const data = (await res.json()) as { messages?: ChatMessageView[] };
        if (!Array.isArray(data.messages) || cancelled) return;
        const fetched = data.messages.filter((m) => m.threadRootId === rootId);
        if (fetched.length === 0) return;
        setThreadRepliesByRoot((prev) => {
          const existing = prev[rootId] ?? [];
          const byId = new Map<string, ChatMessageView>();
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

  async function handleTogglePin(msg: ChatMessageWithPin) {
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

  function getThreadReplies(rootId: string): ChatMessageView[] {
    const fromWorkspace = rawChannelMessages.filter((m) => m.threadRootId === rootId);
    const fromLocal = threadRepliesByRoot[rootId] ?? [];
    const byId = new Map<string, ChatMessageView>();
    for (const item of [...fromWorkspace, ...fromLocal]) {
      byId.set(item.id, item);
    }
    return [...byId.values()].sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));
  }

  function getDisplayedReplyCount(msg: ChatMessageView): number {
    const replies = getThreadReplies(msg.id);
    return Math.max(msg.replyCount, replies.length);
  }

  function handleSelectChannel(channelId: string) {
    setActiveChannelId(channelId);
    setActiveThreadRootId(null);
    setPickerMessageId(null);
    setShowPinnedOnly(false);
  }

  async function handleSubmit(e: React.SyntheticEvent) {
    e.preventDefault();
    if (!activeChannel || !draft.trim() || sending) return;
    setSending(true);
    try {
      await onSendMessage(activeChannel.id, draft.trim());
      setDraft("");
    } finally {
      setSending(false);
    }
  }

  async function handleThreadSubmit(e: React.SyntheticEvent) {
    e.preventDefault();
    if (!activeChannel || !activeThreadRoot || !threadDraft.trim() || threadSending) return;
    const body = threadDraft.trim();
    const rootId = activeThreadRoot.id;
    const optimisticId = `local_reply_${Date.now()}`;
    const optimisticReply: ChatMessageView = {
      id: optimisticId,
      channelId: activeChannel.id,
      threadRootId: rootId,
      authorId: "self",
      authorName: "You",
      authorHandle: "you",
      authorType: "human",
      body,
      reactions: [],
      replyCount: 0,
      createdAt: new Date().toISOString(),
    };

    setThreadDraft("");
    setThreadSending(true);
    setThreadRepliesByRoot((prev) => ({
      ...prev,
      [rootId]: [...(prev[rootId] ?? []), optimisticReply],
    }));

    try {
      const res = await fetch(
        `/api/v1/chat/channels/${encodeURIComponent(activeChannel.id)}/messages`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ body, threadRootId: rootId }),
        },
      );
      if (res.ok) {
        const data = (await res.json()) as { message?: ChatMessageView };
        if (data.message) {
          const persisted = data.message;
          setThreadRepliesByRoot((prev) => ({
            ...prev,
            [rootId]: (prev[rootId] ?? []).map((item) =>
              item.id === optimisticId ? persisted : item,
            ),
          }));
        }
      }
    } catch {
      // Optimistic local reply remains visible cleanly
    } finally {
      setThreadSending(false);
    }
  }

  const activeThreadReplies = activeThreadRoot ? getThreadReplies(activeThreadRoot.id) : [];

  return (
    <div className="grid h-full min-h-0 min-w-0 flex-1 grid-cols-1 overflow-hidden rounded-xl border border-border bg-card lg:grid-cols-[240px_1fr]">
      {/* Channel & DM Sidebar */}
      <aside
        aria-label="Channels and direct messages"
        className="flex min-h-0 min-w-0 flex-col border-b border-border bg-sidebar/60 p-3 lg:border-e lg:border-b-0"
      >
        <p className="px-2 pb-1.5 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Channels
        </p>
        <div className="flex gap-1 overflow-x-auto lg:flex-col">
          {channels
            .filter((c) => c.kind !== "dm")
            .map((ch) => (
              <button
                key={ch.id}
                type="button"
                onClick={() => handleSelectChannel(ch.id)}
                className={cn(
                  "flex min-h-11 shrink-0 cursor-pointer items-center justify-between gap-2 rounded-lg px-2.5 text-sm font-medium transition-colors duration-150",
                  ch.id === activeChannel?.id
                    ? "bg-sidebar-accent text-primary"
                    : "text-muted-foreground hover:bg-muted hover:text-foreground",
                )}
              >
                <span className="flex items-center gap-2 truncate">
                  {ch.kind === "private" ? (
                    <Lock className="size-3.5 shrink-0" aria-hidden="true" />
                  ) : (
                    <Hash className="size-3.5 shrink-0" aria-hidden="true" />
                  )}
                  <span className="truncate">{ch.name}</span>
                </span>
                {ch.activeHuddleId && (
                  <Headphones
                    className="size-3.5 shrink-0 text-state-success"
                    aria-label="Active huddle"
                  />
                )}
              </button>
            ))}
        </div>

        <p className="mt-4 hidden px-2 pb-1.5 text-xs font-semibold uppercase tracking-wide text-muted-foreground lg:block">
          Agent DMs
        </p>
        <div className="mt-1 hidden flex-col gap-1 lg:flex">
          {channels
            .filter((c) => c.kind === "dm")
            .map((ch) => (
              <button
                key={ch.id}
                type="button"
                onClick={() => handleSelectChannel(ch.id)}
                className={cn(
                  "flex min-h-11 cursor-pointer items-center gap-2 rounded-lg px-2.5 text-sm font-medium transition-colors duration-150",
                  ch.id === activeChannel?.id
                    ? "bg-sidebar-accent text-primary"
                    : "text-muted-foreground hover:bg-muted hover:text-foreground",
                )}
              >
                <Bot className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
                <span className="truncate">{ch.name}</span>
              </button>
            ))}
        </div>
      </aside>

      {/* Active Conversation Stream + Optional Right Thread Panel */}
      {activeChannel && (
        <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
          <section aria-label="Conversation" className="flex min-h-0 min-w-0 flex-1 flex-col">
            {/* Room Header */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="truncate text-base font-semibold text-foreground">
                    {activeChannel.kind === "dm" ? activeChannel.name : `#${activeChannel.name}`}
                  </h2>
                  {activeChannel.kind === "private" && <Badge tone="neutral">Private</Badge>}
                  {pinnedCount > 0 && (
                    <button
                      type="button"
                      onClick={() => setShowPinnedOnly((v) => !v)}
                      className={cn(
                        "inline-flex min-h-7 cursor-pointer items-center gap-1 rounded-md border px-2 text-xs font-medium transition-colors duration-150",
                        showPinnedOnly
                          ? "border-primary/35 bg-accent text-primary"
                          : "border-border bg-muted/60 text-muted-foreground hover:text-foreground",
                      )}
                    >
                      <Pin className="size-3" aria-hidden="true" />
                      <span>
                        {showPinnedOnly
                          ? `Showing Pinned (${pinnedCount})`
                          : `${pinnedCount} Pinned`}
                      </span>
                    </button>
                  )}
                </div>
                <p className="truncate text-xs text-muted-foreground">{activeChannel.topic}</p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button variant="outline" size="sm" onClick={() => setInviteOpen(true)}>
                  <UserPlus className="size-3.5" aria-hidden="true" />
                  <span>Add Agent</span>
                </Button>
                {activeChannel.activeHuddleId ? (
                  <Button
                    variant="primary"
                    size="sm"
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
                    onClick={() => void onStartHuddle(activeChannel)}
                  >
                    <Headphones className="size-3.5" aria-hidden="true" />
                    <span>Start Huddle</span>
                  </Button>
                )}
              </div>
            </div>

            {/* Explicit Agent Presence Disclosure Bar */}
            <div className="flex flex-wrap items-center gap-2 border-b border-border bg-muted/40 px-4 py-2 text-xs">
              <span className="flex items-center gap-1 font-medium text-muted-foreground">
                <Bot className="size-3.5 text-primary" aria-hidden="true" />
                Agents in room:
              </span>
              {activeChannel.agents.length === 0 ? (
                <span className="text-muted-foreground">None (default-deny — humans only)</span>
              ) : (
                activeChannel.agents.map((ag) => (
                  <span
                    key={ag.agentId}
                    className="inline-flex items-center gap-1.5 rounded-md border border-primary/25 bg-accent px-2 py-0.5 text-xs font-medium text-foreground"
                  >
                    <span>@{ag.handle}</span>
                    <span className="text-[10px] text-muted-foreground">
                      ({ag.paused ? "paused" : ag.visibility})
                    </span>
                    <button
                      type="button"
                      aria-label={`Remove @${ag.handle} from room`}
                      onClick={() => void onRemoveAgent(activeChannel.id, ag.agentId)}
                      className="cursor-pointer rounded text-muted-foreground hover:text-destructive"
                    >
                      <X className="size-3" aria-hidden="true" />
                    </button>
                  </span>
                ))
              )}
            </div>

            {/* Messages */}
            <div className="min-h-0 flex-1 space-y-3 overflow-y-auto overscroll-contain p-4">
              {loadingChannelId === activeChannel.id && visibleMessages.length === 0 ? (
                <div className="flex flex-col items-center justify-center gap-2 py-12 text-center">
                  <MessageSquare className="size-8 text-muted-foreground" aria-hidden="true" />
                  <p className="text-sm font-medium text-muted-foreground">
                    Loading channel history…
                  </p>
                </div>
              ) : visibleMessages.length === 0 ? (
                <div className="flex flex-col items-center justify-center gap-2 py-12 text-center">
                  <img
                    src="/logos/chat.webp"
                    alt=""
                    width={56}
                    height={56}
                    className="size-14 object-contain"
                  />
                  <p className="text-sm font-medium text-foreground">
                    {showPinnedOnly ? "No pinned messages in this channel" : "No messages yet"}
                  </p>
                  {showPinnedOnly && (
                    <Button variant="outline" size="sm" onClick={() => setShowPinnedOnly(false)}>
                      Show all messages
                    </Button>
                  )}
                </div>
              ) : (
                visibleMessages.map((msg) => {
                  const reactions = getMessageReactions(msg);
                  const replyCount = getDisplayedReplyCount(msg);
                  const isPinned = isMessagePinned(msg as ChatMessageWithPin, pinnedMessageIds);
                  const isThreadOpen = activeThreadRootId === msg.id;
                  const isPickerOpen = pickerMessageId === msg.id;

                  return (
                    <article
                      key={msg.id}
                      className={cn(
                        "flex items-start gap-3 rounded-xl border p-3 transition-colors duration-150",
                        isThreadOpen
                          ? "border-primary/35 bg-accent/45"
                          : isPinned
                            ? "border-primary/25 bg-accent/25"
                            : "border-transparent hover:border-border hover:bg-muted/35",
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
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-foreground">
                              {msg.authorName}
                            </span>
                            <span className="text-xs text-muted-foreground">
                              @{msg.authorHandle}
                            </span>
                            {msg.authorType === "agent" && <Badge tone="primary">Agent</Badge>}
                            {isPinned && (
                              <Badge tone="info">
                                <Pin className="size-3" aria-hidden="true" />
                                Pinned
                              </Badge>
                            )}
                            <span className="text-xs text-muted-foreground">
                              {new Date(msg.createdAt).toLocaleTimeString([], {
                                hour: "numeric",
                                minute: "2-digit",
                              })}
                            </span>
                          </div>

                          {/* Compact Message Quick Actions */}
                          <div className="flex flex-wrap items-center gap-1">
                            <button
                              type="button"
                              onClick={() =>
                                setPickerMessageId((current) =>
                                  current === msg.id ? null : msg.id,
                                )
                              }
                              aria-label="Add reaction"
                              aria-expanded={isPickerOpen}
                              className="inline-flex min-h-8 cursor-pointer items-center gap-1 rounded-md border border-border bg-background px-2 text-xs font-medium text-muted-foreground transition-colors duration-150 hover:bg-accent hover:text-foreground"
                            >
                              <SmilePlus className="size-3.5" aria-hidden="true" />
                              <span>+ React</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => setActiveThreadRootId(msg.id)}
                              className="inline-flex min-h-8 cursor-pointer items-center gap-1 rounded-md border border-border bg-background px-2 text-xs font-medium text-muted-foreground transition-colors duration-150 hover:bg-accent hover:text-foreground"
                            >
                              <MessageSquare className="size-3.5" aria-hidden="true" />
                              <span>Reply in thread</span>
                            </button>
                            <button
                              type="button"
                              aria-pressed={isPinned}
                              aria-label={isPinned ? "Unpin message" : "Pin message"}
                              onClick={() => void handleTogglePin(msg as ChatMessageWithPin)}
                              className={cn(
                                "inline-flex min-h-8 cursor-pointer items-center gap-1 rounded-md border px-2 text-xs font-medium transition-colors duration-150",
                                isPinned
                                  ? "border-primary/35 bg-accent text-primary"
                                  : "border-border bg-background text-muted-foreground hover:bg-accent hover:text-foreground",
                              )}
                            >
                              <Pin className="size-3.5" aria-hidden="true" />
                              <span>{isPinned ? "Pinned" : "Pin"}</span>
                            </button>
                          </div>
                        </div>

                        <p className="mt-1 break-words whitespace-pre-wrap text-sm leading-relaxed text-foreground">
                          {renderFormattedBody(msg.body)}
                        </p>

                        {/* Quick Emoji Picker */}
                        {isPickerOpen && (
                          <div
                            role="toolbar"
                            aria-label="Quick reactions"
                            className="mt-2 inline-flex flex-wrap items-center gap-1 rounded-lg border border-border bg-card p-1 shadow-xs"
                          >
                            {QUICK_REACTIONS.map((emoji) => (
                              <button
                                key={emoji}
                                type="button"
                                aria-label={`React with ${emoji}`}
                                onClick={() => void handleToggleReaction(msg, emoji)}
                                className="inline-flex min-h-9 min-w-9 cursor-pointer items-center justify-center rounded-md text-base transition-colors duration-150 hover:bg-accent"
                              >
                                {emoji}
                              </button>
                            ))}
                          </div>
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
                                  "inline-flex min-h-8 cursor-pointer items-center gap-1 rounded-md border px-2 text-xs font-medium transition-colors duration-150",
                                  r.reactedByMe
                                    ? "border-primary/40 bg-accent text-primary"
                                    : "border-border bg-muted/60 text-foreground hover:bg-muted",
                                )}
                              >
                                <span>{r.emoji}</span>
                                <span>{r.count}</span>
                              </button>
                            ))}
                            {replyCount > 0 && (
                              <button
                                type="button"
                                onClick={() => setActiveThreadRootId(msg.id)}
                                className="inline-flex min-h-8 cursor-pointer items-center gap-1 rounded-md px-2 text-xs font-medium text-primary transition-colors duration-150 hover:bg-accent"
                              >
                                <MessageSquare className="size-3.5" aria-hidden="true" />
                                <span>
                                  {replyCount} {replyCount === 1 ? "reply" : "replies"}
                                </span>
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

            {/* Composer */}
            <form onSubmit={handleSubmit} className="border-t border-border p-3">
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  value={draft}
                  onChange={(e) => setDraft(e.target.value)}
                  placeholder={`Message ${activeChannel.kind === "dm" ? activeChannel.name : `#${activeChannel.name}`} (mention @triage-bot to wake an agent)...`}
                  aria-label="Message input"
                  className="min-h-11 min-w-0 flex-1 rounded-lg border border-input bg-background px-3.5 text-sm text-foreground placeholder:text-muted-foreground focus:border-ring focus:outline-none"
                />
                <Button
                  type="submit"
                  variant="primary"
                  size="touch"
                  disabled={!draft.trim() || sending}
                >
                  <Send className="size-4" aria-hidden="true" />
                  <span>Send</span>
                </Button>
              </div>
            </form>
          </section>

          {/* Threaded Replies Side-Panel (overlay drawer < xl, side column on xl:) */}
          {activeThreadRoot && (
            <div className="fixed inset-0 z-40 flex justify-end xl:static xl:z-auto xl:w-96 xl:shrink-0">
              <button
                type="button"
                aria-label="Close thread panel"
                onClick={() => setActiveThreadRootId(null)}
                className="fixed inset-0 cursor-default bg-black/45 xl:hidden"
              />
              <aside
                aria-label="Thread replies"
                className="relative z-10 flex h-full w-full max-w-md flex-col border-s border-border bg-card shadow-xl xl:max-w-none xl:shadow-none"
              >
                <div className="flex items-center justify-between gap-2 border-b border-border px-4 py-3">
                  <div className="min-w-0">
                    <h3 className="truncate text-sm font-semibold text-foreground">Thread</h3>
                    <p className="truncate text-xs text-muted-foreground">
                      {activeChannel.kind === "dm" ? activeChannel.name : `#${activeChannel.name}`}
                    </p>
                  </div>
                  <Button
                    variant="ghost"
                    size="icon-touch"
                    aria-label="Close thread panel"
                    onClick={() => setActiveThreadRootId(null)}
                  >
                    <X className="size-4" aria-hidden="true" />
                  </Button>
                </div>

                <div className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain p-4">
                  {/* Root Message */}
                  <div className="rounded-xl border border-border bg-muted/35 p-3">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-foreground">
                        {activeThreadRoot.authorName}
                      </span>
                      <span className="text-xs text-muted-foreground">
                        @{activeThreadRoot.authorHandle}
                      </span>
                      <span className="ms-auto text-xs text-muted-foreground">
                        {new Date(activeThreadRoot.createdAt).toLocaleTimeString([], {
                          hour: "numeric",
                          minute: "2-digit",
                        })}
                      </span>
                    </div>
                    <p className="mt-1.5 break-words whitespace-pre-wrap text-sm leading-relaxed text-foreground">
                      {renderFormattedBody(activeThreadRoot.body)}
                    </p>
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
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="text-xs font-semibold text-foreground">
                                  {reply.authorName}
                                </span>
                                <span className="text-[11px] text-muted-foreground">
                                  {new Date(reply.createdAt).toLocaleTimeString([], {
                                    hour: "numeric",
                                    minute: "2-digit",
                                  })}
                                </span>
                              </div>
                              <p className="mt-0.5 break-words whitespace-pre-wrap text-sm leading-relaxed text-foreground">
                                {renderFormattedBody(reply.body)}
                              </p>
                              {replyReactions.length > 0 && (
                                <div className="mt-1.5 flex flex-wrap gap-1">
                                  {replyReactions.map((r) => (
                                    <button
                                      key={r.emoji}
                                      type="button"
                                      aria-pressed={r.reactedByMe}
                                      onClick={() => void handleToggleReaction(reply, r.emoji)}
                                      className={cn(
                                        "inline-flex min-h-7 cursor-pointer items-center gap-1 rounded-md border px-1.5 text-xs transition-colors duration-150",
                                        r.reactedByMe
                                          ? "border-primary/40 bg-accent text-primary"
                                          : "border-border bg-muted/60 text-foreground",
                                      )}
                                    >
                                      <span>{r.emoji}</span>
                                      <span>{r.count}</span>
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

                <form onSubmit={handleThreadSubmit} className="border-t border-border p-3">
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      value={threadDraft}
                      onChange={(e) => setThreadDraft(e.target.value)}
                      placeholder="Reply in thread…"
                      aria-label="Thread reply input"
                      className="min-h-11 min-w-0 flex-1 rounded-lg border border-input bg-background px-3 text-sm text-foreground placeholder:text-muted-foreground focus:border-ring focus:outline-none"
                    />
                    <Button
                      type="submit"
                      variant="primary"
                      size="touch"
                      disabled={!threadDraft.trim() || threadSending}
                    >
                      <Send className="size-4" aria-hidden="true" />
                      <span>Reply</span>
                    </Button>
                  </div>
                </form>
              </aside>
            </div>
          )}

          {/* Add Agent Modal */}
          <Modal
            open={inviteOpen}
            onClose={() => setInviteOpen(false)}
            title={`Add Agent to #${activeChannel.name}`}
            description="Agents have zero ambient access. Choose which agent identity joins this room and whether it reads only @mentions or all messages."
            size="sm"
            footer={
              <>
                <Button variant="outline" size="touch" onClick={() => setInviteOpen(false)}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  size="touch"
                  disabled={!selectedAgentId}
                  onClick={async () => {
                    await onInviteAgent(activeChannel.id, selectedAgentId, visibility);
                    setInviteOpen(false);
                  }}
                >
                  <Plus className="size-4" aria-hidden="true" />
                  <span>Grant Access</span>
                </Button>
              </>
            }
          >
            <div className="space-y-3">
              <Select
                label="Agent identity"
                value={selectedAgentId}
                onChange={(e) => setSelectedAgentId(e.target.value)}
              >
                {agents.map((ag) => (
                  <option key={ag.id} value={ag.id}>
                    {ag.displayName} (@{ag.handle})
                  </option>
                ))}
              </Select>

              <Select
                label="Visibility mode"
                value={visibility}
                onChange={(e) => setVisibility(e.target.value as AgentVisibilityMode)}
              >
                <option value="mention-only">Mention-only (wakes only on @handle)</option>
                <option value="all-messages">All messages in this room</option>
              </Select>
            </div>
          </Modal>
        </div>
      )}
    </div>
  );
}
