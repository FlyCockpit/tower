import type { ChatMessageView } from "@tower/contracts";
import { Badge, Button, cn } from "@tower/ui";
import { Bot, ExternalLink, MessageSquare, RefreshCw, Send, X } from "lucide-react";
import { type KeyboardEvent, type SyntheticEvent, useEffect, useRef, useState } from "react";

export interface MeetingChatChannelSummary {
  id: string;
  slug: string;
  name: string;
  kind: "public" | "private" | "dm";
}

export interface MeetingChatPanelProps {
  id?: string;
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
  onClose?: () => void;
}

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "?";
  return parts
    .map((p) => p[0] ?? "")
    .join("")
    .slice(0, 2)
    .toUpperCase();
}

export function MeetingChatPanel({
  id = "meeting-chat-panel",
  messages,
  channel,
  loading,
  error,
  sending,
  currentAuthorId,
  isGuest = false,
  onSendMessage,
  onRefresh,
  onOpenInMessages,
  onClose,
}: MeetingChatPanelProps) {
  const [draft, setDraft] = useState("");
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const lastMessageId = messages[messages.length - 1]?.id ?? null;

  useEffect(() => {
    const el = scrollRef.current;
    if (!el || !lastMessageId) return;
    el.scrollTop = el.scrollHeight;
  }, [lastMessageId]);

  async function submitDraft() {
    const trimmed = draft.trim();
    if (!trimmed || sending) return;
    const ok = await onSendMessage(trimmed);
    if (ok) {
      setDraft("");
    }
  }

  function handleSubmit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    void submitDraft();
  }

  function handleKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      void submitDraft();
    }
  }

  return (
    <section
      id={id}
      aria-label="Meeting chat"
      className="flex flex-col border-t border-border bg-muted/20"
    >
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-card/70 px-4 py-2.5">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <MessageSquare className="size-4 shrink-0 text-primary" aria-hidden="true" />
          <span className="text-xs font-semibold text-foreground">Meeting Chat</span>
          {channel ? (
            <Badge tone={channel.kind === "dm" ? "info" : "neutral"}>
              {channel.kind === "dm" ? "Direct Message" : `Messages · ${channel.name}`}
            </Badge>
          ) : (
            <Badge tone="neutral">Saves to Messages on first message</Badge>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {!isGuest && channel && onOpenInMessages ? (
            <Button
              variant="outline"
              size="sm"
              className="min-h-11"
              onClick={() => onOpenInMessages(channel.slug)}
            >
              <ExternalLink className="size-3.5" aria-hidden="true" />
              <span>Open in Messages</span>
            </Button>
          ) : null}
          <Button
            variant="ghost"
            size="sm"
            className="min-h-11"
            disabled={loading}
            aria-label="Refresh meeting chat"
            onClick={onRefresh}
          >
            <RefreshCw className="size-3.5" aria-hidden="true" />
            <span className="sr-only sm:not-sr-only">Refresh</span>
          </Button>
          {onClose ? (
            <Button
              variant="ghost"
              size="icon-touch"
              aria-label="Close meeting chat"
              onClick={onClose}
            >
              <X className="size-4" aria-hidden="true" />
            </Button>
          ) : null}
        </div>
      </div>

      {error ? (
        <div
          role="alert"
          className="border-b border-destructive/25 bg-destructive/10 px-4 py-2 text-xs font-medium text-destructive"
        >
          {error}
        </div>
      ) : null}

      {/* Messages List */}
      <div ref={scrollRef} className="max-h-72 min-h-32 space-y-2.5 overflow-y-auto px-4 py-3">
        {loading && messages.length === 0 ? (
          <p className="py-6 text-center text-xs text-muted-foreground">Loading meeting chat…</p>
        ) : messages.length === 0 ? (
          <p className="py-6 text-center text-xs text-muted-foreground">
            {isGuest
              ? "No messages yet. Messages sent here are shared with participants while you are in the call."
              : "No messages yet. Send the first message to start a conversation that stays in Messages after the call."}
          </p>
        ) : (
          messages.map((msg) => {
            const isSelf = Boolean(currentAuthorId && msg.authorId === currentAuthorId);
            return (
              <article
                key={msg.id}
                className={cn(
                  "flex items-start gap-2.5 rounded-lg border px-3 py-2",
                  isSelf ? "border-primary/25 bg-accent/35" : "border-border bg-card",
                )}
              >
                <div
                  className={cn(
                    "flex size-7 shrink-0 items-center justify-center rounded-md text-[11px] font-semibold",
                    msg.authorType === "agent"
                      ? "bg-accent text-primary ring-1 ring-primary/25"
                      : msg.authorType === "guest"
                        ? "bg-muted text-muted-foreground ring-1 ring-border"
                        : "bg-secondary text-secondary-foreground",
                  )}
                >
                  {msg.authorType === "agent" ? (
                    <Bot className="size-3.5" aria-hidden="true" />
                  ) : (
                    getInitials(msg.authorName)
                  )}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-xs font-semibold text-foreground">{msg.authorName}</span>
                    {msg.authorType === "guest" ? <Badge tone="warning">Guest</Badge> : null}
                    {msg.authorType === "agent" ? <Badge tone="primary">Agent</Badge> : null}
                    {isSelf ? <Badge tone="neutral">You</Badge> : null}
                    <span className="text-[11px] tabular-nums text-muted-foreground">
                      {new Date(msg.createdAt).toLocaleTimeString([], {
                        hour: "numeric",
                        minute: "2-digit",
                      })}
                    </span>
                  </div>
                  <p className="mt-1 whitespace-pre-wrap break-words text-sm text-foreground">
                    {msg.body}
                  </p>
                </div>
              </article>
            );
          })
        )}
      </div>

      {/* Composer */}
      <form
        onSubmit={handleSubmit}
        className="flex items-end gap-2 border-t border-border bg-card/80 px-4 py-2.5"
      >
        <label htmlFor={`${id}-input`} className="sr-only">
          Message to meeting chat
        </label>
        <textarea
          id={`${id}-input`}
          rows={1}
          maxLength={4000}
          disabled={sending}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder="Message everyone in this meeting… (Enter to send)"
          className="min-h-11 max-h-28 flex-1 resize-y rounded-lg border border-border bg-background px-3 py-2.5 text-sm text-foreground placeholder:text-muted-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
        />
        <Button
          type="submit"
          variant="primary"
          size="touch"
          disabled={sending || draft.trim().length === 0}
        >
          <Send className="size-4" aria-hidden="true" />
          <span>{sending ? "Sending…" : "Send"}</span>
        </Button>
      </form>
    </section>
  );
}
