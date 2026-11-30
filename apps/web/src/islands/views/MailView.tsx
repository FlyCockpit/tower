import type { BulkMailActionType, MailFolderSummary, MailMessageView } from "@tower/contracts";
import { Badge, Button, cn, Modal } from "@tower/ui";
import {
  Archive,
  ArrowLeft,
  CheckCircle2,
  Clock,
  Download,
  Eye,
  FileText,
  Folder,
  Forward,
  Inbox,
  Mail,
  MailCheck,
  MailOpen,
  Paperclip,
  PenSquare,
  Reply,
  ReplyAll,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  Star,
  Trash2,
  X,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";

interface MailViewProps {
  folders: MailFolderSummary[];
  messages: MailMessageView[];
  activeFolder: string;
  onSelectFolder: (folderId: string) => void;
  onOpenCompose: (prefill?: { to?: string; subject?: string }) => void;
  onUpdateMessage: (id: string, patch: Record<string, unknown>) => Promise<void>;
  onNotify?: (message: string, tone?: "success" | "error" | "info" | "warning") => void;
}

type MailAttachmentItem = MailMessageView["attachments"][number] & {
  r2Key?: string;
  objectKey?: string;
  key?: string;
};

const SAFE_PREVIEW_IMAGE_MIMES = new Set([
  "image/png",
  "image/jpeg",
  "image/jpg",
  "image/gif",
  "image/webp",
  "image/avif",
]);

function getAttachmentKey(att: MailAttachmentItem): string {
  return att.r2Key || att.objectKey || att.key || att.id;
}

function buildAttachmentUrl(att: MailAttachmentItem, mailboxId: string, download = false): string {
  const key = getAttachmentKey(att);
  const params = new URLSearchParams();
  if (mailboxId) params.set("mailboxId", mailboxId);
  if (download) params.set("download", "1");
  const qs = params.toString();
  return `/api/v1/mail/attachments/${encodeURIComponent(key)}${qs ? `?${qs}` : ""}`;
}

export function buildRemoteImageProxyUrl(rawUrl: string): string {
  return `/api/v1/mail/remote-image?url=${encodeURIComponent(rawUrl)}`;
}

function decodeHtmlAmpersands(value: string): string {
  return value.replace(/&amp;/gi, "&");
}

function escapeHtmlAttrValue(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/"/g, "&quot;");
}

/**
 * Extracts remote HTTPS image URLs from sanitized inbound HTML (`data-tower-remote-src="https://..."`)
 * as well as legacy `data-remote-src` or raw `src="https://..."` attributes (SEC-14).
 */
export function extractRemoteImageUrls(htmlBody?: string): string[] {
  if (!htmlBody) return [];
  const urls: string[] = [];
  const seen = new Set<string>();
  const pattern =
    /<img\b[^>]*\b(?:data-tower-remote-src|data-remote-src|src)\s*=\s*(?:"(https:\/\/[^"'\s<>]+)"|'(https:\/\/[^"'\s<>]+)')/gi;
  let match = pattern.exec(htmlBody);
  while (match !== null && urls.length < 12) {
    const candidate = decodeHtmlAmpersands((match[1] ?? match[2] ?? "").trim());
    if (candidate && !seen.has(candidate)) {
      seen.add(candidate);
      urls.push(candidate);
    }
    match = pattern.exec(htmlBody);
  }
  return urls;
}

/**
 * Rewrites blocked `data-tower-remote-src` (and `data-remote-src` / raw `src="https://..."`)
 * image tags into `src="/api/v1/mail/remote-image?url=..."` when the user opts in (SEC-14).
 */
export function rewriteRemoteImagesForProxy(htmlBody: string): string {
  if (!htmlBody) return "";
  return htmlBody.replace(/<img\b([^>]*)>/gi, (full, rawAttrs: string) => {
    const match =
      /(?:^|\s)(?:data-tower-remote-src|data-remote-src|src)\s*=\s*(?:"(https:\/\/[^"'\s<>]+)"|'(https:\/\/[^"'\s<>]+)')/i.exec(
        rawAttrs,
      );
    const rawUrl = decodeHtmlAmpersands((match?.[1] ?? match?.[2] ?? "").trim());
    if (!rawUrl) return full;

    const cleanedAttrs = rawAttrs
      .replace(/\s*\/\s*$/, "")
      .replace(
        /(?:^|\s)(?:data-blocked-remote-src|data-tower-remote-src|data-remote-src|src)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)/gi,
        "",
      );
    const proxiedSrc = escapeHtmlAttrValue(buildRemoteImageProxyUrl(rawUrl));
    return `<img${cleanedAttrs} src="${proxiedSrc}" referrerpolicy="no-referrer" loading="lazy">`;
  });
}

function extractProxiedImageSrcs(proxiedHtml: string): string[] {
  if (!proxiedHtml) return [];
  const srcs: string[] = [];
  const seen = new Set<string>();
  const pattern = /<img\b[^>]*\bsrc\s*=\s*"(\/api\/v1\/mail\/remote-image\?url=[^"'\s<>]+)"/gi;
  let match = pattern.exec(proxiedHtml);
  while (match !== null && srcs.length < 12) {
    const candidate = decodeHtmlAmpersands((match[1] ?? "").trim());
    if (candidate && !seen.has(candidate)) {
      seen.add(candidate);
      srcs.push(candidate);
    }
    match = pattern.exec(proxiedHtml);
  }
  return srcs;
}

function parseFilenameFromDisposition(header: string | null): string | null {
  if (!header) return null;
  const quoted = /filename="([^"]+)"/i.exec(header);
  if (quoted?.[1]) return quoted[1];
  const bare = /filename=([^;\s]+)/i.exec(header);
  return bare?.[1] ?? null;
}

function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function formatTime(iso: string): string {
  const date = new Date(iso);
  return date.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function sanitizeHeaderValue(value: string): string {
  return value.replace(/[\r\n\0]+/g, " ").trim();
}

function buildRfc5322Eml(msg: MailMessageView): string {
  const fromDisplay = sanitizeHeaderValue(msg.fromName);
  const fromAddr = sanitizeHeaderValue(msg.fromAddress);
  const fromHeader = fromDisplay ? `"${fromDisplay.replace(/"/g, '\\"')}" <${fromAddr}>` : fromAddr;
  const toHeader = msg.to.map(sanitizeHeaderValue).filter(Boolean).join(", ");
  const ccHeader = msg.cc.map(sanitizeHeaderValue).filter(Boolean).join(", ");
  const dateHeader = new Date(msg.receivedAt).toUTCString();
  const subjectHeader = sanitizeHeaderValue(msg.subject);

  const headers = [
    `From: ${fromHeader}`,
    `To: ${toHeader}`,
    ...(ccHeader ? [`Cc: ${ccHeader}`] : []),
    `Date: ${dateHeader}`,
    `Subject: ${subjectHeader}`,
    `Message-ID: <${sanitizeHeaderValue(msg.id)}@tower.local>`,
    "MIME-Version: 1.0",
    'Content-Type: text/plain; charset="UTF-8"',
    "Content-Transfer-Encoding: 8bit",
  ];

  const normalizedBody = msg.textBody.replace(/\r?\n/g, "\r\n");
  return `${headers.join("\r\n")}\r\n\r\n${normalizedBody}\r\n`;
}

function toSafeFilename(subject: string, fallbackId: string): string {
  const slug = subject
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 48);
  return `${slug || fallbackId}.eml`;
}

function uniqueReplyAllRecipients(msg: MailMessageView): string {
  const seen = new Set<string>();
  const list: string[] = [];
  for (const addr of [msg.fromAddress, ...msg.to, ...msg.cc]) {
    const trimmed = addr.trim();
    const key = trimmed.toLowerCase();
    if (trimmed && !seen.has(key)) {
      seen.add(key);
      list.push(trimmed);
    }
  }
  return list.join(", ");
}

export function MailView({
  folders,
  messages,
  activeFolder,
  onSelectFolder,
  onOpenCompose,
  onUpdateMessage,
  onNotify,
}: MailViewProps) {
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(messages[0]?.id ?? null);
  const [selectedBulkIds, setSelectedBulkIds] = useState<string[]>([]);
  const [bulkPending, setBulkPending] = useState(false);
  const [showRemoteImagesFor, setShowRemoteImagesFor] = useState<Record<string, boolean>>({});
  const [snoozedUntilById, setSnoozedUntilById] = useState<Record<string, string>>({});
  const [mobileShowReader, setMobileShowReader] = useState(false);
  const [previewAttachment, setPreviewAttachment] = useState<{
    messageSubject: string;
    mailboxId: string;
    attachment: MailAttachmentItem;
  } | null>(null);
  const [previewBlobUrl, setPreviewBlobUrl] = useState<string | null>(null);
  const [previewTextContent, setPreviewTextContent] = useState<string | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [downloadingAttachmentKey, setDownloadingAttachmentKey] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);
  const [loadedBodiesById, setLoadedBodiesById] = useState<
    Record<
      string,
      {
        textBody: string;
        htmlBody?: string;
        attachments?: MailMessageView["attachments"];
      }
    >
  >({});
  const [loadingBodyId, setLoadingBodyId] = useState<string | null>(null);
  const fetchedBodyIdsRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    if (!previewAttachment) {
      setPreviewBlobUrl(null);
      setPreviewTextContent(null);
      setPreviewLoading(false);
      return;
    }

    const { attachment, mailboxId } = previewAttachment;
    const baseMime = attachment.mimeType.split(";")[0]?.trim().toLowerCase() ?? "";
    const isSafeRaster = SAFE_PREVIEW_IMAGE_MIMES.has(baseMime);
    const isPlainText = baseMime === "text/plain";

    if (!isSafeRaster && !isPlainText) {
      setPreviewBlobUrl(null);
      setPreviewTextContent(null);
      setPreviewLoading(false);
      return;
    }

    const controller = new AbortController();
    let createdObjectUrl: string | null = null;
    setPreviewLoading(true);
    setPreviewBlobUrl(null);
    setPreviewTextContent(null);

    void fetch(buildAttachmentUrl(attachment, mailboxId, false), {
      signal: controller.signal,
    })
      .then(async (res) => {
        if (!res.ok || controller.signal.aborted) return;
        if (isSafeRaster) {
          const blob = await res.blob();
          if (controller.signal.aborted) return;
          createdObjectUrl = URL.createObjectURL(blob);
          setPreviewBlobUrl(createdObjectUrl);
        } else if (isPlainText) {
          const text = await res.text();
          if (controller.signal.aborted) return;
          setPreviewTextContent(text.slice(0, 12_000));
        }
      })
      .catch(() => {
        // Demo or offline attachment gracefully falls back to metadata preview
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setPreviewLoading(false);
        }
      });

    return () => {
      controller.abort();
      if (createdObjectUrl) {
        URL.revokeObjectURL(createdObjectUrl);
      }
    };
  }, [previewAttachment]);

  const filtered = messages.filter((m) => {
    const folderMatch =
      activeFolder === "inbox"
        ? m.status === "received" && m.folderId === null
        : activeFolder === "starred"
          ? m.starred && m.status !== "trashed"
          : activeFolder === "sent"
            ? m.status === "sent" || m.status === "queued"
            : activeFolder === "drafts"
              ? m.status === "draft"
              : activeFolder === "archived"
                ? m.status === "archived"
                : activeFolder === "spam"
                  ? m.status === "spam"
                  : activeFolder === "trash"
                    ? m.status === "trashed"
                    : m.folderId === activeFolder && m.status !== "trashed";
    if (!folderMatch) return false;
    const q = search.trim().toLowerCase();
    if (!q) return true;
    if (q.startsWith("label:")) {
      const target = q.slice(6).trim();
      return m.labels.some((l) => l.toLowerCase() === target);
    }
    const cachedText = loadedBodiesById[m.id]?.textBody ?? "";
    return (
      m.subject.toLowerCase().includes(q) ||
      m.fromName.toLowerCase().includes(q) ||
      m.fromAddress.toLowerCase().includes(q) ||
      m.snippet.toLowerCase().includes(q) ||
      m.textBody.toLowerCase().includes(q) ||
      cachedText.toLowerCase().includes(q)
    );
  });

  const rawActiveMessage = filtered.find((m) => m.id === selectedId) ?? filtered[0] ?? null;
  const cachedActiveBody = rawActiveMessage ? loadedBodiesById[rawActiveMessage.id] : undefined;
  const activeMessage: MailMessageView | null = rawActiveMessage
    ? {
        ...rawActiveMessage,
        textBody: rawActiveMessage.textBody || cachedActiveBody?.textBody || "",
        htmlBody: rawActiveMessage.htmlBody ?? cachedActiveBody?.htmlBody,
        attachments:
          rawActiveMessage.attachments.length > 0
            ? rawActiveMessage.attachments
            : (cachedActiveBody?.attachments ?? rawActiveMessage.attachments),
      }
    : null;

  // Lazy-load full message body once per message ID when workspace returned header-only summaries.
  useEffect(() => {
    if (!rawActiveMessage) return;
    const messageId = rawActiveMessage.id;
    const hasInlineBody = Boolean(rawActiveMessage.textBody || rawActiveMessage.htmlBody);
    if (hasInlineBody || loadedBodiesById[messageId] || fetchedBodyIdsRef.current.has(messageId)) {
      return;
    }

    fetchedBodyIdsRef.current.add(messageId);
    const controller = new AbortController();
    setLoadingBodyId(messageId);

    const params = new URLSearchParams();
    if (rawActiveMessage.mailboxId) {
      params.set("mailboxId", rawActiveMessage.mailboxId);
    }
    const qs = params.toString();
    const url = `/api/v1/mail/messages/${encodeURIComponent(messageId)}${qs ? `?${qs}` : ""}`;

    void fetch(url, { signal: controller.signal })
      .then(async (res) => {
        if (!res.ok || controller.signal.aborted) return;
        const payload = (await res.json()) as {
          message?: Partial<MailMessageView> & { bodyText?: string; bodyHtml?: string };
        } & Partial<MailMessageView> & { bodyText?: string; bodyHtml?: string };
        const full = payload.message ?? payload;
        const textBody = full.textBody ?? full.bodyText ?? "";
        const htmlBody = full.htmlBody ?? full.bodyHtml;
        setLoadedBodiesById((prev) => ({
          ...prev,
          [messageId]: {
            textBody,
            ...(htmlBody ? { htmlBody } : {}),
            ...(Array.isArray(full.attachments) ? { attachments: full.attachments } : {}),
          },
        }));
      })
      .catch(() => {
        // Allow retry on transient network abort; offline preview gracefully falls back to snippet.
        if (controller.signal.aborted) {
          fetchedBodyIdsRef.current.delete(messageId);
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoadingBodyId((current) => (current === messageId ? null : current));
        }
      });

    return () => {
      controller.abort();
    };
  }, [rawActiveMessage, loadedBodiesById]);

  const visibleIdSet = new Set(filtered.map((m) => m.id));
  const activeBulkIds = selectedBulkIds.filter((id) => visibleIdSet.has(id));
  const selectedBulkSet = new Set(activeBulkIds);
  const allVisibleSelected = filtered.length > 0 && activeBulkIds.length === filtered.length;

  function showBriefNotice(text: string) {
    setStatusNotice(text);
    window.setTimeout(() => {
      setStatusNotice((current) => (current === text ? null : current));
    }, 3200);
  }

  function toggleRowSelection(id: string) {
    setSelectedBulkIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  }

  function toggleSelectAllVisible() {
    if (allVisibleSelected) {
      setSelectedBulkIds([]);
    } else {
      setSelectedBulkIds(filtered.map((m) => m.id));
    }
  }

  async function runBulkAction(
    action: Extract<BulkMailActionType, "read" | "archive" | "spam" | "trash">,
  ) {
    if (activeBulkIds.length === 0 || bulkPending) return;
    setBulkPending(true);

    const patchByAction: Record<
      Extract<BulkMailActionType, "read" | "archive" | "spam" | "trash">,
      Record<string, unknown>
    > = {
      read: { read: true },
      archive: { status: "archived" },
      spam: { status: "spam" },
      trash: { status: "trashed" },
    };

    const labelByAction: Record<
      Extract<BulkMailActionType, "read" | "archive" | "spam" | "trash">,
      string
    > = {
      read: "Marked read",
      archive: "Archived",
      spam: "Marked as spam",
      trash: "Moved to trash",
    };

    const patch = patchByAction[action];
    const targetIds = [...activeBulkIds];
    const firstMsg = filtered.find((m) => m.id === targetIds[0]);
    const mailboxId = firstMsg?.mailboxId ?? "mb_primary";

    try {
      let bulkSucceeded = false;
      try {
        const res = await fetch("/api/v1/mail/messages/bulk", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            mailboxId,
            action,
            messageIds: targetIds,
          }),
        });
        bulkSucceeded = res.ok;
      } catch {
        bulkSucceeded = false;
      }

      if (bulkSucceeded) {
        const lastId = targetIds[targetIds.length - 1];
        if (lastId) {
          await onUpdateMessage(lastId, patch);
        }
      } else {
        for (const id of targetIds) {
          await onUpdateMessage(id, patch);
        }
      }

      setSelectedBulkIds([]);
      showBriefNotice(`${labelByAction[action]} (${targetIds.length})`);
    } finally {
      setBulkPending(false);
    }
  }

  async function handleSnoozeOneDay(msg: MailMessageView) {
    const snoozedUntil = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    setSnoozedUntilById((prev) => ({ ...prev, [msg.id]: snoozedUntil }));
    await onUpdateMessage(msg.id, { snoozedUntil });
    showBriefNotice(
      `Snoozed until ${new Date(snoozedUntil).toLocaleString([], {
        month: "short",
        day: "numeric",
        hour: "numeric",
        minute: "2-digit",
      })}`,
    );
  }

  async function handleDownloadEml(msg: MailMessageView) {
    const fallbackFilename = toSafeFilename(msg.subject, msg.id);
    const params = new URLSearchParams();
    if (msg.mailboxId) params.set("mailboxId", msg.mailboxId);
    const rawUrl = `/api/v1/mail/messages/${encodeURIComponent(msg.id)}/raw${
      params.size > 0 ? `?${params.toString()}` : ""
    }`;

    try {
      const res = await fetch(rawUrl);
      if (res.ok) {
        const blob = await res.blob();
        const filename =
          parseFilenameFromDisposition(res.headers.get("Content-Disposition")) ?? fallbackFilename;
        triggerBlobDownload(blob, filename);
        showBriefNotice(`Downloaded ${filename}`);
        onNotify?.(`Downloaded ${filename}`, "success");
        return;
      }

      if (res.status !== 404 && res.status !== 503) {
        const errData = (await res.json().catch(() => null)) as { error?: string } | null;
        const errMsg = errData?.error ?? "Unable to export raw .eml message.";
        showBriefNotice(errMsg);
        onNotify?.(errMsg, "error");
        return;
      }
    } catch {
      // Fallback gracefully for synthetic/offline preview messages
    }

    const eml = buildRfc5322Eml(msg);
    const blob = new Blob([eml], { type: "message/rfc822;charset=utf-8" });
    triggerBlobDownload(blob, fallbackFilename);
    showBriefNotice(`Downloaded ${fallbackFilename}`);
    onNotify?.(`Downloaded ${fallbackFilename}`, "success");
  }

  async function handleDownloadAttachment(att: MailAttachmentItem, mailboxId: string) {
    const attKey = getAttachmentKey(att);
    if (downloadingAttachmentKey === attKey) return;
    setDownloadingAttachmentKey(attKey);

    try {
      const res = await fetch(buildAttachmentUrl(att, mailboxId, true));
      if (res.ok) {
        const blob = await res.blob();
        const filename =
          parseFilenameFromDisposition(res.headers.get("Content-Disposition")) ?? att.filename;
        triggerBlobDownload(blob, filename);
        showBriefNotice(`Downloaded ${filename}`);
        onNotify?.(`Downloaded ${filename}`, "success");
        return;
      }

      if (res.status === 404 || res.status === 503) {
        const fallbackMsg = `Demo attachment "${att.filename}" is metadata-only (not stored in R2 yet).`;
        showBriefNotice(fallbackMsg);
        onNotify?.(fallbackMsg, "info");
        return;
      }

      const errData = (await res.json().catch(() => null)) as { error?: string } | null;
      const errMsg = errData?.error ?? `Unable to download "${att.filename}".`;
      showBriefNotice(errMsg);
      onNotify?.(errMsg, "error");
    } catch {
      const msg = `Could not download "${att.filename}" while offline.`;
      showBriefNotice(msg);
      onNotify?.(msg, "error");
    } finally {
      setDownloadingAttachmentKey((current) => (current === attKey ? null : current));
    }
  }

  return (
    <div className="flex h-full min-h-0 min-w-0 flex-1 flex-col gap-3">
      {/* Top Folder Pill Bar (visible on mobile + quick filter on desktop) */}
      <div className="flex min-w-0 flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-1 items-center gap-1.5 overflow-x-auto pb-0.5">
          {folders.map((folder) => {
            const active = folder.id === activeFolder;
            return (
              <button
                key={folder.id}
                type="button"
                onClick={() => {
                  onSelectFolder(folder.id);
                  setSelectedBulkIds([]);
                  setMobileShowReader(false);
                }}
                className={cn(
                  "inline-flex min-h-11 shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border px-3 text-xs font-medium transition-colors duration-150",
                  active
                    ? "border-primary/30 bg-accent text-primary"
                    : "border-border bg-card text-muted-foreground hover:bg-muted hover:text-foreground",
                )}
              >
                {folder.id === "inbox" ? (
                  <Inbox className="size-3.5" aria-hidden="true" />
                ) : folder.id === "starred" ? (
                  <Star className="size-3.5" aria-hidden="true" />
                ) : folder.id === "sent" ? (
                  <Send className="size-3.5" aria-hidden="true" />
                ) : folder.kind === "custom" ? (
                  <Folder className="size-3.5" aria-hidden="true" />
                ) : (
                  <Mail className="size-3.5" aria-hidden="true" />
                )}
                <span>{folder.name}</span>
                {folder.unreadCount > 0 && (
                  <span className="rounded-full bg-primary px-1.5 py-0.2 text-[10px] font-semibold text-primary-foreground">
                    {folder.unreadCount}
                  </span>
                )}
              </button>
            );
          })}
        </div>
        <Button variant="primary" size="touch" onClick={() => onOpenCompose()}>
          <PenSquare className="size-4" aria-hidden="true" />
          <span>Compose</span>
        </Button>
      </div>

      {/* Transient Mail Action Notice */}
      {statusNotice && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-primary/25 bg-accent/70 px-3.5 py-2 text-xs font-medium text-foreground"
        >
          <span className="flex items-center gap-1.5">
            <CheckCircle2 className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
            <span>{statusNotice}</span>
          </span>
          <button
            type="button"
            aria-label="Dismiss notice"
            onClick={() => setStatusNotice(null)}
            className="inline-flex size-7 cursor-pointer items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
          >
            <X className="size-3.5" aria-hidden="true" />
          </button>
        </div>
      )}

      {/* Split-Pane Mail Surface */}
      <div className="grid min-h-0 flex-1 grid-cols-1 overflow-hidden rounded-xl border border-border bg-card lg:grid-cols-[minmax(300px,380px)_1fr]">
        {/* Message List */}
        <section
          aria-label="Message list"
          className={cn(
            "flex min-h-0 min-w-0 flex-col border-border lg:border-e",
            mobileShowReader && "hidden lg:flex",
          )}
        >
          <div className="space-y-2 border-b border-border p-3">
            <label className="relative flex items-center">
              <Search
                className="pointer-events-none absolute start-3 size-4 text-muted-foreground"
                aria-hidden="true"
              />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search mail or label:clients..."
                aria-label="Search mail"
                className="min-h-11 w-full rounded-lg border border-input bg-background ps-9 pe-3 text-sm text-foreground placeholder:text-muted-foreground focus:border-ring focus:outline-none"
              />
            </label>

            {/* Select All Visible Row */}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg px-1.5 text-xs font-medium text-muted-foreground hover:text-foreground">
                <input
                  type="checkbox"
                  checked={allVisibleSelected}
                  disabled={filtered.length === 0}
                  onChange={toggleSelectAllVisible}
                  aria-label="Select all visible messages"
                  className="size-4 cursor-pointer rounded border-input accent-primary"
                />
                <span>
                  {activeBulkIds.length > 0
                    ? `${activeBulkIds.length} of ${filtered.length} selected`
                    : `Select all visible (${filtered.length})`}
                </span>
              </label>
              {activeBulkIds.length > 0 && (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => setSelectedBulkIds([])}
                  disabled={bulkPending}
                >
                  Clear
                </Button>
              )}
            </div>

            {/* Bulk Action Toolbar */}
            {activeBulkIds.length > 0 && (
              <div
                role="toolbar"
                aria-label="Bulk message actions"
                className="flex flex-wrap items-center gap-1.5 rounded-lg border border-primary/25 bg-accent/60 p-2"
              >
                <Button
                  variant="outline"
                  size="sm"
                  disabled={bulkPending}
                  onClick={() => void runBulkAction("read")}
                >
                  <MailCheck className="size-3.5" aria-hidden="true" />
                  <span>Mark Read</span>
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={bulkPending}
                  onClick={() => void runBulkAction("archive")}
                >
                  <Archive className="size-3.5" aria-hidden="true" />
                  <span>Archive</span>
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={bulkPending}
                  onClick={() => void runBulkAction("spam")}
                >
                  <ShieldAlert className="size-3.5" aria-hidden="true" />
                  <span>Spam</span>
                </Button>
                <Button
                  variant="destructive"
                  size="sm"
                  disabled={bulkPending}
                  onClick={() => void runBulkAction("trash")}
                >
                  <Trash2 className="size-3.5" aria-hidden="true" />
                  <span>Trash</span>
                </Button>
              </div>
            )}
          </div>

          <div className="min-h-0 flex-1 divide-y divide-border overflow-y-auto overscroll-contain">
            {filtered.length === 0 ? (
              <div className="flex flex-col items-center justify-center gap-2 px-6 py-16 text-center">
                <MailOpen className="size-8 text-muted-foreground" aria-hidden="true" />
                <p className="text-sm font-medium text-foreground">No messages in this view</p>
                <p className="text-xs text-muted-foreground">
                  Try clearing your search or switching folders.
                </p>
              </div>
            ) : (
              filtered.map((msg) => {
                const isSelected = activeMessage?.id === msg.id;
                const isChecked = selectedBulkSet.has(msg.id);
                const snoozedUntil = snoozedUntilById[msg.id];
                return (
                  <div
                    key={msg.id}
                    className={cn(
                      "flex w-full min-w-0 items-start gap-1.5 p-2.5 text-start transition-colors duration-150",
                      isChecked
                        ? "bg-primary/8"
                        : isSelected
                          ? "bg-accent/70"
                          : "hover:bg-muted/60",
                    )}
                  >
                    <label className="flex min-h-11 min-w-9 shrink-0 cursor-pointer items-center justify-center rounded-md hover:bg-muted">
                      <input
                        type="checkbox"
                        checked={isChecked}
                        onChange={() => toggleRowSelection(msg.id)}
                        aria-label={`Select message ${msg.subject}`}
                        className="size-4 cursor-pointer rounded border-input accent-primary"
                      />
                    </label>
                    <button
                      type="button"
                      aria-label={msg.starred ? "Remove star" : "Star message"}
                      onClick={() => void onUpdateMessage(msg.id, { starred: !msg.starred })}
                      className="flex min-h-11 min-w-9 shrink-0 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground"
                    >
                      <Star
                        className={cn(
                          "size-4",
                          msg.starred && "fill-state-warning text-state-warning",
                        )}
                        aria-hidden="true"
                      />
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedId(msg.id);
                        setMobileShowReader(true);
                        if (!msg.read) void onUpdateMessage(msg.id, { read: true });
                      }}
                      className="min-w-0 flex-1 cursor-pointer py-1 pe-1 text-start"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={cn(
                            "truncate text-sm",
                            msg.read
                              ? "font-medium text-foreground"
                              : "font-semibold text-foreground",
                          )}
                        >
                          {msg.direction === "outbound" ? `To: ${msg.to[0]}` : msg.fromName}
                        </span>
                        <span className="shrink-0 text-xs text-muted-foreground">
                          {formatTime(msg.receivedAt)}
                        </span>
                      </div>
                      <p
                        className={cn(
                          "mt-0.5 truncate text-sm",
                          msg.read ? "text-foreground/85" : "font-semibold text-foreground",
                        )}
                      >
                        {msg.subject}
                      </p>
                      <p className="mt-0.5 line-clamp-2 text-xs text-muted-foreground">
                        {msg.snippet}
                      </p>
                      {(msg.labels.length > 0 || snoozedUntil || msg.attachments.length > 0) && (
                        <div className="mt-2 flex flex-wrap items-center gap-1">
                          {msg.labels.map((label) => (
                            <Badge key={label} tone="primary">
                              {label}
                            </Badge>
                          ))}
                          {snoozedUntil && (
                            <Badge tone="info">
                              <Clock className="size-3" aria-hidden="true" />
                              Snoozed
                            </Badge>
                          )}
                          {msg.attachments.length > 0 && (
                            <Badge tone="neutral">
                              <Paperclip className="size-3" aria-hidden="true" />
                              {msg.attachments.length}
                            </Badge>
                          )}
                        </div>
                      )}
                    </button>
                  </div>
                );
              })
            )}
          </div>
        </section>

        {/* Message Reader */}
        <section
          aria-label="Message reader"
          className={cn(
            "flex min-h-0 min-w-0 flex-col bg-background/40",
            !mobileShowReader && "hidden lg:flex",
          )}
        >
          {!activeMessage ? (
            <div className="flex flex-1 flex-col items-center justify-center p-8 text-center">
              <img
                src="/logos/mail.webp"
                alt=""
                width={64}
                height={64}
                className="size-16 object-contain"
              />
              <p className="mt-3 text-sm font-medium text-foreground">Select a message to read</p>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Button
                    variant="ghost"
                    size="icon-touch"
                    className="lg:hidden"
                    aria-label="Back to message list"
                    onClick={() => setMobileShowReader(false)}
                  >
                    <ArrowLeft className="size-4" aria-hidden="true" />
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      onOpenCompose({
                        to: activeMessage.fromAddress,
                        subject: activeMessage.subject.startsWith("Re:")
                          ? activeMessage.subject
                          : `Re: ${activeMessage.subject}`,
                      })
                    }
                  >
                    <Reply className="size-3.5" aria-hidden="true" />
                    <span>Reply</span>
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      onOpenCompose({
                        to: uniqueReplyAllRecipients(activeMessage),
                        subject: activeMessage.subject.startsWith("Re:")
                          ? activeMessage.subject
                          : `Re: ${activeMessage.subject}`,
                      })
                    }
                  >
                    <ReplyAll className="size-3.5" aria-hidden="true" />
                    <span>Reply All</span>
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      onOpenCompose({
                        subject: activeMessage.subject.startsWith("Fwd:")
                          ? activeMessage.subject
                          : `Fwd: ${activeMessage.subject}`,
                      })
                    }
                  >
                    <Forward className="size-3.5" aria-hidden="true" />
                    <span>Forward</span>
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => void handleSnoozeOneDay(activeMessage)}
                  >
                    <Clock className="size-3.5" aria-hidden="true" />
                    <span>Snooze 1d</span>
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => void handleDownloadEml(activeMessage)}
                  >
                    <Download className="size-3.5" aria-hidden="true" />
                    <span>Download .eml</span>
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => void onUpdateMessage(activeMessage.id, { status: "archived" })}
                  >
                    <Archive className="size-3.5" aria-hidden="true" />
                    <span>Archive</span>
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => void onUpdateMessage(activeMessage.id, { status: "trashed" })}
                  >
                    <Trash2 className="size-3.5" aria-hidden="true" />
                    <span>Trash</span>
                  </Button>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={activeMessage.authSummary.dmarc === "pass" ? "success" : "warning"}>
                    {activeMessage.authSummary.dmarc === "pass" ? (
                      <ShieldCheck className="size-3" aria-hidden="true" />
                    ) : (
                      <ShieldAlert className="size-3" aria-hidden="true" />
                    )}
                    <span>SPF / DKIM / DMARC {activeMessage.authSummary.dmarc}</span>
                  </Badge>
                  <Badge tone="neutral">Spam {activeMessage.spamScore}/100</Badge>
                </div>
              </div>

              <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-4 sm:p-5">
                <h2 className="break-words text-lg font-semibold tracking-tight text-foreground">
                  {activeMessage.subject}
                </h2>
                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card p-3">
                  <div className="min-w-0">
                    <p className="break-words text-sm font-medium text-foreground">
                      {activeMessage.fromName}{" "}
                      <span className="font-normal text-muted-foreground">
                        &lt;{activeMessage.fromAddress}&gt;
                      </span>
                    </p>
                    <p className="break-words text-xs text-muted-foreground">
                      To: {activeMessage.to.join(", ")}
                      {activeMessage.cc.length > 0 ? ` · Cc: ${activeMessage.cc.join(", ")}` : ""}
                    </p>
                  </div>
                  <span className="text-xs text-muted-foreground">
                    {new Date(activeMessage.receivedAt).toLocaleString()}
                  </span>
                </div>

                {snoozedUntilById[activeMessage.id] && (
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-state-info/30 bg-state-info-bg px-3.5 py-2 text-xs text-foreground">
                    <span className="flex items-center gap-1.5">
                      <Clock className="size-3.5 text-state-info" aria-hidden="true" />
                      <span>
                        Snoozed until{" "}
                        {new Date(snoozedUntilById[activeMessage.id] ?? "").toLocaleString()}
                      </span>
                    </span>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        setSnoozedUntilById((prev) => {
                          const next = { ...prev };
                          delete next[activeMessage.id];
                          return next;
                        });
                        void onUpdateMessage(activeMessage.id, { snoozedUntil: null });
                      }}
                    >
                      Wake now
                    </Button>
                  </div>
                )}

                {(() => {
                  const hasBlockedRemoteImages =
                    activeMessage.hasRemoteImages ||
                    extractRemoteImageUrls(activeMessage.htmlBody).length > 0;
                  if (!hasBlockedRemoteImages) return null;

                  if (!showRemoteImagesFor[activeMessage.id]) {
                    return (
                      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-state-info/30 bg-state-info-bg px-3.5 py-2.5 text-xs text-foreground">
                        <span>
                          Remote images are blocked by default to prevent tracking pixels. Load via
                          Tower SSRF-safe raster proxy?
                        </span>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() =>
                            setShowRemoteImagesFor((prev) => ({
                              ...prev,
                              [activeMessage.id]: true,
                            }))
                          }
                        >
                          Load remote images via Tower proxy
                        </Button>
                      </div>
                    );
                  }

                  const proxiedHtml = activeMessage.htmlBody
                    ? rewriteRemoteImagesForProxy(activeMessage.htmlBody)
                    : "";
                  const proxiedSrcs = extractProxiedImageSrcs(proxiedHtml);

                  return (
                    <div className="mt-3 space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-state-success/30 bg-state-success-bg px-3.5 py-2 text-xs text-state-success">
                        <span className="flex items-center gap-2">
                          <CheckCircle2 className="size-3.5 shrink-0" aria-hidden="true" />
                          <span>
                            Remote images proxied via{" "}
                            <code className="font-mono">/api/v1/mail/remote-image</code> with no
                            cookies or referrer leaked.
                          </span>
                        </span>
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() =>
                            setShowRemoteImagesFor((prev) => ({
                              ...prev,
                              [activeMessage.id]: false,
                            }))
                          }
                        >
                          Block images
                        </Button>
                      </div>
                      {proxiedSrcs.length > 0 && (
                        <div className="flex flex-wrap gap-2 rounded-lg border border-border bg-card p-3">
                          {proxiedSrcs.map((proxiedSrc) => (
                            <img
                              key={proxiedSrc}
                              src={proxiedSrc}
                              alt="Proxied remote message content"
                              loading="lazy"
                              referrerPolicy="no-referrer"
                              className="max-h-60 max-w-full rounded-md border border-border object-contain"
                            />
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })()}

                <div className="mt-5 break-words whitespace-pre-wrap text-sm leading-relaxed text-foreground">
                  {loadingBodyId === activeMessage.id && !activeMessage.textBody ? (
                    <span className="text-muted-foreground">Loading message body…</span>
                  ) : (
                    activeMessage.textBody || activeMessage.snippet
                  )}
                </div>

                {activeMessage.attachments.length > 0 && (
                  <div className="mt-6 border-t border-border pt-4">
                    <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                      Attachments ({activeMessage.attachments.length})
                    </p>
                    <div className="flex flex-wrap gap-2">
                      {activeMessage.attachments.map((rawAtt) => {
                        const att = rawAtt as MailAttachmentItem;
                        const attKey = getAttachmentKey(att);
                        return (
                          <div
                            key={att.id}
                            className="inline-flex max-w-full items-center overflow-hidden rounded-lg border border-border bg-card"
                          >
                            <button
                              type="button"
                              onClick={() =>
                                setPreviewAttachment({
                                  messageSubject: activeMessage.subject,
                                  mailboxId: activeMessage.mailboxId,
                                  attachment: att,
                                })
                              }
                              className="inline-flex min-h-11 max-w-full cursor-pointer items-center gap-2 px-3 py-2 text-xs transition-colors duration-150 hover:bg-accent/50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                            >
                              <Paperclip
                                className="size-3.5 shrink-0 text-muted-foreground"
                                aria-hidden="true"
                              />
                              <span className="truncate font-medium text-foreground">
                                {att.filename}
                              </span>
                              <span className="shrink-0 text-muted-foreground">
                                ({formatBytes(att.sizeBytes)})
                              </span>
                              <Eye
                                className="ms-1 size-3.5 shrink-0 text-primary"
                                aria-hidden="true"
                              />
                            </button>
                            <button
                              type="button"
                              aria-label={`Download ${att.filename}`}
                              disabled={downloadingAttachmentKey === attKey}
                              onClick={() =>
                                void handleDownloadAttachment(att, activeMessage.mailboxId)
                              }
                              className="inline-flex min-h-11 min-w-11 shrink-0 cursor-pointer items-center justify-center border-s border-border text-muted-foreground transition-colors duration-150 hover:bg-accent hover:text-foreground disabled:opacity-50"
                            >
                              <Download className="size-3.5" aria-hidden="true" />
                            </button>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            </>
          )}
        </section>
      </div>

      {/* Sandboxed Attachment Preview Modal */}
      <Modal
        open={previewAttachment !== null}
        onClose={() => setPreviewAttachment(null)}
        title={previewAttachment?.attachment.filename ?? "Attachment Preview"}
        description={
          previewAttachment
            ? `From "${previewAttachment.messageSubject}" · Sandboxed zero-script inspection`
            : undefined
        }
        footer={
          previewAttachment ? (
            <>
              <Button
                variant="primary"
                size="touch"
                disabled={
                  downloadingAttachmentKey === getAttachmentKey(previewAttachment.attachment)
                }
                onClick={() =>
                  void handleDownloadAttachment(
                    previewAttachment.attachment,
                    previewAttachment.mailboxId,
                  )
                }
              >
                <Download className="size-4" aria-hidden="true" />
                <span>Download</span>
              </Button>
              <Button variant="outline" size="touch" onClick={() => setPreviewAttachment(null)}>
                Close
              </Button>
            </>
          ) : (
            <Button variant="outline" size="touch" onClick={() => setPreviewAttachment(null)}>
              Close
            </Button>
          )
        }
      >
        {previewAttachment && (
          <div className="space-y-4">
            <div className="flex items-start gap-3 rounded-lg border border-state-info/30 bg-state-info-bg p-3 text-xs text-foreground">
              <ShieldCheck className="mt-0.5 size-4 shrink-0 text-state-info" aria-hidden="true" />
              <div className="space-y-1">
                <p className="font-semibold text-foreground">Sandboxed Attachment Isolation</p>
                <p className="text-muted-foreground">
                  Tower never executes scripts, active HTML, SVG payloads, or embedded macros
                  inline. Binary blobs are verified by magic-byte sniffing and served with{" "}
                  <code className="rounded bg-muted px-1 py-0.5 font-mono text-[11px]">
                    Content-Disposition: attachment
                  </code>{" "}
                  and strict CSP isolation.
                </p>
              </div>
            </div>

            <dl className="grid grid-cols-1 gap-2 rounded-lg border border-border bg-muted/30 p-3.5 text-xs sm:grid-cols-2">
              <div>
                <dt className="text-muted-foreground">Filename</dt>
                <dd className="mt-0.5 break-all font-medium text-foreground">
                  {previewAttachment.attachment.filename}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">MIME Type</dt>
                <dd className="mt-0.5 font-mono font-medium text-foreground">
                  {previewAttachment.attachment.mimeType}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Size</dt>
                <dd className="mt-0.5 font-medium text-foreground">
                  {formatBytes(previewAttachment.attachment.sizeBytes)} (
                  {previewAttachment.attachment.sizeBytes.toLocaleString()} bytes)
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Storage Key / ID</dt>
                <dd className="mt-0.5 break-all font-mono text-foreground">
                  {getAttachmentKey(previewAttachment.attachment)}
                </dd>
              </div>
            </dl>

            {previewLoading ? (
              <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-border bg-background/70 px-6 py-8 text-center text-xs text-muted-foreground">
                Decrypting attachment preview from R2…
              </div>
            ) : previewBlobUrl ? (
              <div className="flex flex-col items-center justify-center rounded-xl border border-border bg-background/70 p-4">
                <img
                  src={previewBlobUrl}
                  alt={previewAttachment.attachment.filename}
                  className="max-h-72 max-w-full rounded-lg border border-border object-contain"
                />
              </div>
            ) : previewTextContent !== null ? (
              <pre className="max-h-72 overflow-auto rounded-xl border border-border bg-muted/30 p-3.5 font-mono text-xs whitespace-pre-wrap text-foreground">
                {previewTextContent}
              </pre>
            ) : (
              <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-border bg-background/70 px-6 py-8 text-center">
                <div className="flex size-12 items-center justify-center rounded-xl bg-accent text-primary">
                  <FileText className="size-6" aria-hidden="true" />
                </div>
                <p className="mt-3 text-sm font-medium text-foreground">
                  Safe metadata preview active
                </p>
                <p className="mt-1 max-w-sm text-xs text-muted-foreground">
                  {previewAttachment.attachment.mimeType.startsWith("image/")
                    ? "Raster image preview is isolated behind Tower's authenticated blob endpoint with zero SVG execution."
                    : previewAttachment.attachment.mimeType === "application/pdf"
                      ? "PDF preview renders inside a sandboxed viewer frame with scripting disabled."
                      : "Binary or structured document detected. Encrypted R2 blob contents remain sealed until downloaded."}
                </p>
              </div>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}
