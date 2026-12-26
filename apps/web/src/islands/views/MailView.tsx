import type {
  BulkMailActionType,
  MailFolderSummary,
  MailLabelView,
  MailMessageView,
} from "@tower/contracts";
import { Badge, Button, cn, Modal } from "@tower/ui";
import {
  AlertTriangle,
  Archive,
  ArrowLeft,
  Ban,
  Calendar,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  Download,
  ExternalLink,
  Eye,
  FileCode2,
  FileText,
  Folder,
  FolderInput,
  Forward,
  Inbox,
  Keyboard,
  Loader2,
  Mail,
  MailCheck,
  MailOpen,
  MapPin,
  MessagesSquare,
  MoreHorizontal,
  Paperclip,
  PenSquare,
  Plus,
  Reply,
  ReplyAll,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  Star,
  Tag,
  Trash2,
  Undo2,
  User,
  UserPlus,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { buildWorkspacePath, isModifiedLinkClick } from "../../lib/workspace-routes.ts";
import { getOrpcErrorMessage, towerRpc } from "../lib/orpc-client.ts";
import { planVerticalScrollChain, type ScrollMetrics } from "../lib/scroll-chain.ts";

export interface ComposePrefill {
  to?: string;
  cc?: string;
  bcc?: string;
  subject?: string;
  text?: string;
  html?: string;
  fromAddress?: string;
  inReplyTo?: string;
  references?: string[];
  draftId?: string;
  draftVersion?: number;
  attachmentIds?: string[];
  scheduledAt?: string;
}

export interface PendingSendJob {
  jobId: string;
  messageId?: string;
  subject: string;
  to: string[];
  scheduledAt?: string | null;
  status: "pending" | "scheduled";
}

export interface MailViewProps {
  folders: MailFolderSummary[];
  messages: MailMessageView[];
  activeFolder: string;
  activeMailboxId?: string;
  onSelectFolder: (folderId: string) => void;
  onOpenCompose: (prefill?: ComposePrefill) => void;
  onUpdateMessage: (id: string, patch: Record<string, unknown>) => Promise<void>;
  onRefreshMail?: () => Promise<void>;
  onNotify?: (message: string, tone?: "success" | "error" | "info" | "warning") => void;
  dark?: boolean;
  conversationViewEnabled?: boolean;
  keyboardShortcutsEnabled?: boolean;
  onToggleConversationView?: (enabled: boolean) => void;
  hasMore?: boolean;
  loadingMore?: boolean;
  onLoadMore?: () => Promise<void> | void;
  pendingSendJobs?: PendingSendJob[];
  onSendJobCancelled?: (jobId: string, draftId?: string) => void;
  /** SSR/test hook: open the message with this id on first render. */
  initialSelectedId?: string | null;
}

type MailMessageWithJob = MailMessageView & {
  sendJobId?: string | null;
  jobId?: string | null;
};

interface MailCalendarInvite {
  uid: string;
  summary: string;
  description: string;
  startsAt: string;
  endsAt: string;
  organizer: { name?: string; email: string } | null;
  location: string;
  method: string;
  currentStatus: "accepted" | "tentative" | "declined" | "pending";
}

type MailAttachmentItem = MailMessageView["attachments"][number] & {
  r2Key?: string;
  objectKey?: string;
  key?: string;
};

interface SavedDraftItem {
  id: string;
  mailboxId: string;
  fromAddress?: string;
  to: string[];
  cc: string[];
  bcc: string[];
  subject: string;
  textBody?: string;
  text?: string;
  htmlBody?: string | null;
  html?: string;
  inReplyTo?: string | null;
  references?: string[];
  attachmentIds?: string[];
  scheduledAt?: string | null;
  version?: number;
  revision?: number;
  updatedAt: string;
}

const SEARCH_OPERATORS = [
  "from:",
  "to:",
  "subject:",
  "is:unread",
  "has:attachment",
  "after:",
  "before:",
  "-term",
] as const;

const SAFE_PREVIEW_IMAGE_MIMES = new Set([
  "image/png",
  "image/jpeg",
  "image/jpg",
  "image/gif",
  "image/webp",
  "image/avif",
]);

const SAFE_RASTER_DATA_URI_RE =
  /^data:image\/(?:png|jpeg|jpg|gif|webp|avif);base64,[A-Za-z0-9+/=]+$/i;

function isSafeRasterDataUri(uri: string): boolean {
  return SAFE_RASTER_DATA_URI_RE.test(uri.trim());
}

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

function escapeHtmlText(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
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
 * Strips `srcset`, `background`, and `poster` attributes and neutralizes CSS `url(...)`,
 * `image-set(...)`, and `@import` rules so no unconsented network requests can fire from HTML mail.
 */
function stripRemoteMediaAttributesAndCssUrls(htmlBody: string): string {
  if (!htmlBody) return "";
  let sanitized = htmlBody.replace(
    /<([a-z][a-z0-9-]*)\b([^>]*)>/gi,
    (_full, tag: string, attrs: string) => {
      const cleanedAttrs = attrs
        .replace(/\s+(?:srcset|background|poster)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)/gi, "")
        .replace(
          /(\sstyle\s*=\s*)(?:"([^"]*)"|'([^']*)')/gi,
          (_styleFull, prefix: string, dq?: string, sq?: string) => {
            const rawCss = dq ?? sq ?? "";
            const safeCss = rawCss
              .replace(/\b(?:url|image-set)\s*\([^)]*\)/gi, "none")
              .replace(/@import\b[^;]*(?:;|$)/gi, "");
            return `${prefix}"${escapeHtmlAttrValue(safeCss)}"`;
          },
        );
      return `<${tag}${cleanedAttrs}>`;
    },
  );
  sanitized = sanitized.replace(
    /(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi,
    (_full, open: string, css: string, close: string) => {
      const safeCss = css
        .replace(/\b(?:url|image-set)\s*\([^)]*\)/gi, "none")
        .replace(/@import\b[^;]*(?:;|$)/gi, "");
      return `${open}${safeCss}${close}`;
    },
  );
  return sanitized;
}

/**
 * Rewrites blocked `data-tower-remote-src` (and `data-remote-src` / raw `src="https://..."`)
 * image tags into `src="/api/v1/mail/remote-image?url=..."` when the user opts in (SEC-14).
 */
export function rewriteRemoteImagesForProxy(htmlBody: string): string {
  if (!htmlBody) return "";
  return stripRemoteMediaAttributesAndCssUrls(htmlBody).replace(
    /<img\b([^>]*)>/gi,
    (full, rawAttrs: string) => {
      const match =
        /(?:^|\s)(?:data-tower-remote-src|data-remote-src|src)\s*=\s*(?:"(https:\/\/[^"'\s<>]+)"|'(https:\/\/[^"'\s<>]+)')/i.exec(
          rawAttrs,
        );
      const rawUrl = decodeHtmlAmpersands((match?.[1] ?? match?.[2] ?? "").trim());
      if (!rawUrl) return full;

      const cleanedAttrs = rawAttrs
        .replace(/\s*\/\s*$/, "")
        .replace(
          /(?:^|\s)(?:data-blocked-remote-src|data-tower-remote-src|data-remote-src|src|srcset)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)/gi,
          "",
        );
      const proxiedSrc = escapeHtmlAttrValue(buildRemoteImageProxyUrl(rawUrl));
      return `<img${cleanedAttrs} src="${proxiedSrc}" referrerpolicy="no-referrer" loading="lazy">`;
    },
  );
}

function extractImgAttrValue(rawAttrs: string, attrName: string): string {
  const re = new RegExp(
    `(?:^|\\s)${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>\\x60]+))`,
    "i",
  );
  const m = re.exec(rawAttrs);
  return decodeHtmlAmpersands((m?.[1] ?? m?.[2] ?? m?.[3] ?? "").trim());
}

function isTrashFolder(folderId: string): boolean {
  return folderId === "trashed" || folderId === "trash";
}

function isArchiveFolder(folderId: string): boolean {
  return folderId === "archived" || folderId === "archive";
}

function normalizeContentId(raw?: string | null): string {
  if (!raw) return "";
  return raw
    .trim()
    .replace(/^cid:/i, "")
    .replace(/^<+|>+$/g, "")
    .trim()
    .toLowerCase();
}

export function extractCidReferences(htmlBody?: string): string[] {
  if (!htmlBody) return [];
  const cids: string[] = [];
  const seen = new Set<string>();
  const pattern =
    /<img\b[^>]*\bsrc\s*=\s*(?:"(cid:[^"'\s<>]+)"|'(cid:[^"'\s<>]+)'|(cid:[^\s"'=<>`]+))/gi;
  let match = pattern.exec(htmlBody);
  while (match !== null && cids.length < 24) {
    const raw = decodeHtmlAmpersands((match[1] ?? match[2] ?? match[3] ?? "").trim());
    const normalized = normalizeContentId(raw);
    if (normalized && !seen.has(normalized)) {
      seen.add(normalized);
      cids.push(normalized);
    }
    match = pattern.exec(htmlBody);
  }
  return cids;
}

function hasCalendarAttachment(msg: MailMessageView): boolean {
  return msg.attachments.some((att) => {
    const mime = att.mimeType.split(";")[0]?.trim().toLowerCase() ?? "";
    const name = att.filename.trim().toLowerCase();
    return mime === "text/calendar" || mime === "application/ics" || name.endsWith(".ics");
  });
}

function formatInviteRange(startsAt: string, endsAt: string): string {
  const start = new Date(startsAt);
  const end = new Date(endsAt);
  if (Number.isNaN(start.getTime())) return startsAt;
  const datePart = start.toLocaleDateString([], {
    weekday: "short",
    month: "short",
    day: "numeric",
    year: "numeric",
  });
  const startTime = start.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  if (Number.isNaN(end.getTime())) return `${datePart} · ${startTime}`;
  const sameDay = start.toDateString() === end.toDateString();
  const endTime = end.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  if (sameDay) {
    return `${datePart} · ${startTime} – ${endTime}`;
  }
  const endDate = end.toLocaleDateString([], { month: "short", day: "numeric", year: "numeric" });
  return `${datePart} ${startTime} – ${endDate} ${endTime}`;
}

function inlineProxiedImageDataUris(
  htmlBody: string,
  dataUriByRemoteUrl: Record<string, string>,
  cidDataUriById: Record<string, string>,
): string {
  if (!htmlBody) return "";
  return htmlBody.replace(/<img\b([^>]*)>/gi, (_full, rawAttrs: string) => {
    const existingSrc = extractImgAttrValue(rawAttrs, "src");
    const remoteMatch =
      /(?:^|\s)(?:data-tower-remote-src|data-remote-src|src)\s*=\s*(?:"(https:\/\/[^"'\s<>]+)"|'(https:\/\/[^"'\s<>]+)')/i.exec(
        rawAttrs,
      );
    const rawUrl = decodeHtmlAmpersands((remoteMatch?.[1] ?? remoteMatch?.[2] ?? "").trim());
    const cleanedAttrs = rawAttrs
      .replace(/\s*\/\s*$/, "")
      .replace(
        /(?:^|\s)(?:data-blocked-remote-src|data-tower-remote-src|data-remote-src|src|srcset)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)/gi,
        "",
      );

    if (existingSrc && /^cid:/i.test(existingSrc)) {
      const cidKey = normalizeContentId(existingSrc);
      const cidDataUri = cidDataUriById[cidKey];
      if (cidDataUri && isSafeRasterDataUri(cidDataUri)) {
        return `<img${cleanedAttrs} src="${escapeHtmlAttrValue(cidDataUri)}" loading="lazy">`;
      }
      return `<img${cleanedAttrs} alt="[Inline image]">`;
    }

    if (rawUrl) {
      const candidateDataUri = dataUriByRemoteUrl[rawUrl];
      if (candidateDataUri && isSafeRasterDataUri(candidateDataUri)) {
        return `<img${cleanedAttrs} src="${escapeHtmlAttrValue(candidateDataUri)}" referrerpolicy="no-referrer" loading="lazy">`;
      }
      return `<img${cleanedAttrs} alt="[Loading proxied image]">`;
    }

    if (existingSrc && isSafeRasterDataUri(existingSrc)) {
      return `<img${cleanedAttrs} src="${escapeHtmlAttrValue(existingSrc)}" loading="lazy">`;
    }
    return `<img${cleanedAttrs} alt="[Image blocked]">`;
  });
}

function stripUnloadedRemoteImgSrcs(
  htmlBody: string,
  cidDataUriById: Record<string, string>,
): string {
  if (!htmlBody) return "";
  return htmlBody.replace(/<img\b([^>]*)>/gi, (_full, rawAttrs: string) => {
    const existingSrc = extractImgAttrValue(rawAttrs, "src");
    const cleaned = rawAttrs
      .replace(/\s*\/\s*$/, "")
      .replace(/(?:^|\s)(?:src|srcset)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)/gi, "");
    if (existingSrc && /^cid:/i.test(existingSrc)) {
      const cidKey = normalizeContentId(existingSrc);
      const cidDataUri = cidDataUriById[cidKey];
      if (cidDataUri && isSafeRasterDataUri(cidDataUri)) {
        return `<img${cleaned} src="${escapeHtmlAttrValue(cidDataUri)}" loading="lazy">`;
      }
      return `<img${cleaned} alt="[Inline image]">`;
    }
    if (existingSrc && isSafeRasterDataUri(existingSrc)) {
      return `<img${cleaned} src="${escapeHtmlAttrValue(existingSrc)}">`;
    }
    return `<img${cleaned} alt="[Remote image blocked]">`;
  });
}

/**
 * Wraps quoted <blockquote> sections in native zero-JS <details> disclosures so quoted threads
 * stay collapsible inside a script-free sandboxed iframe.
 */
function wrapCollapsibleHtmlQuotes(htmlBody: string): string {
  return htmlBody.replace(
    /<blockquote\b[^>]*>[\s\S]*?<\/blockquote>/gi,
    (match) =>
      `<details class="tower-quote"><summary class="tower-quote-summary">Show quoted text</summary>${match}</details>`,
  );
}

function buildSandboxedEmailSrcDoc(
  htmlBody: string,
  options: {
    dark: boolean;
    allowRemoteImages: boolean;
    dataUriByRemoteUrl: Record<string, string>;
    cidDataUriById?: Record<string, string>;
  },
): string {
  const scrubbedHtml = stripRemoteMediaAttributesAndCssUrls(htmlBody);
  const cidMap = options.cidDataUriById ?? {};
  const withImages = options.allowRemoteImages
    ? inlineProxiedImageDataUris(scrubbedHtml, options.dataUriByRemoteUrl, cidMap)
    : stripUnloadedRemoteImgSrcs(scrubbedHtml, cidMap);
  const processedBody = wrapCollapsibleHtmlQuotes(withImages);

  const bg = options.dark ? "#0e131a" : "#ffffff";
  const fg = options.dark ? "#e6edf3" : "#111827";
  const muted = options.dark ? "#94a3b8" : "#4b5563";
  const border = options.dark ? "#243041" : "#e5e7eb";
  const link = options.dark ? "#60a5fa" : "#2563eb";
  const quoteBg = options.dark ? "#131b26" : "#f8fafc";

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<base target="_blank">
<style>
  :root { color-scheme: ${options.dark ? "dark" : "light"}; }
  * { box-sizing: border-box; }
  html {
    margin: 0;
    padding: 0;
    overflow-x: auto;
    overflow-y: hidden;
  }
  html, body {
    background: ${bg};
    color: ${fg};
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 14px;
    line-height: 1.6;
    word-wrap: break-word;
    overflow-wrap: anywhere;
  }
  body { margin: 0; padding: 14px 16px; overflow-y: hidden; }
  a { color: ${link}; text-decoration: underline; }
  img { max-width: 100%; height: auto; border-radius: 6px; }
  table { max-width: 100%; border-collapse: collapse; }
  pre, code {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 12.5px;
    white-space: pre-wrap;
  }
  blockquote {
    margin: 8px 0;
    padding: 6px 12px;
    border-left: 3px solid ${border};
    color: ${muted};
    background: ${quoteBg};
    border-radius: 0 6px 6px 0;
  }
  details.tower-quote {
    margin: 12px 0 4px;
    border: 1px solid ${border};
    border-radius: 8px;
    padding: 4px 10px;
    background: ${quoteBg};
  }
  summary.tower-quote-summary {
    cursor: pointer;
    font-size: 12px;
    font-weight: 600;
    color: ${muted};
    user-select: none;
    padding: 4px 0;
  }
  hr { border: 0; border-top: 1px solid ${border}; margin: 12px 0; }
</style>
</head>
<body>${processedBody}</body>
</html>`;
}

function splitPlainTextQuotes(text: string): { mainText: string; quotedText: string | null } {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = (lines[i] ?? "").trim();
    const isQuoteLead =
      /^On .+ wrote:$/i.test(trimmed) ||
      /^-{3,}\s*Original Message\s*-{3,}$/i.test(trimmed) ||
      /^-{3,}\s*Forwarded message\s*-{3,}$/i.test(trimmed);
    if (isQuoteLead && i > 0) {
      return {
        mainText: lines.slice(0, i).join("\n").trimEnd(),
        quotedText: lines.slice(i).join("\n"),
      };
    }
    if (trimmed.startsWith(">") && i > 0) {
      const remaining = lines.slice(i);
      const mostlyQuoted = remaining.filter(
        (l) => l.trim().startsWith(">") || l.trim() === "",
      ).length;
      if (mostlyQuoted >= Math.max(1, Math.floor(remaining.length * 0.7))) {
        return {
          mainText: lines.slice(0, i).join("\n").trimEnd(),
          quotedText: remaining.join("\n"),
        };
      }
    }
  }
  return { mainText: text, quotedText: null };
}

function extractUnsubscribeUrl(header?: string | null): string | null {
  if (!header) return null;
  const matches = header.match(/<([^>]+)>/g);
  const candidates = matches
    ? matches.map((m) => m.slice(1, -1).trim())
    : header.split(",").map((s) => s.trim());

  for (const candidate of candidates) {
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return parsed.href;
      }
    } catch {
      // ignore invalid entries
    }
  }
  for (const candidate of candidates) {
    if (candidate.toLowerCase().startsWith("mailto:")) {
      return candidate;
    }
  }
  return null;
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

/**
 * A patch that moves a message off the open folder page (status/folder move or
 * a snooze), so a kept-open copy of it must be dropped.
 */
export function isMoveLikeMailPatch(patch: Record<string, unknown>): boolean {
  const status = patch.status;
  const statusMoves = typeof status === "string" && status !== "received" && status !== "sent";
  const folderMoves =
    (typeof patch.folderId === "string" && patch.folderId.length > 0) || patch.folderId === null;
  return statusMoves || folderMoves || "snoozedUntil" in patch;
}

/**
 * Stable identity of the folder/mailbox page a message was saved from. A
 * saved copy may only be restored while the sidebar context still matches
 * the page it was saved on; any folder or mailbox switch invalidates it
 * (refreshes land on the old page asynchronously, so the guard must be
 * captured synchronously at save time).
 */
export function mailSelectionContext(mailboxId: string, activeFolder: string): string {
  return `${mailboxId}:${activeFolder}`;
}

/** Snapshot of the open message to keep across a search, plus the folder/mailbox page it was saved on. */
export interface MailMessageSnapshot {
  message: MailMessageView;
  /** mailSelectionContext() of the page the message was saved on. */
  context: string;
}

/**
 * Resolve the open message for the current list results.
 * Order: the fresh list copy of the selected id → the full page copy of it
 * (while a kept-open snapshot still matches the page, e.g. a search that
 * hides the message) → the kept snapshot (last resort, keeps reading
 * position when the message left both lists) → the first result (today's
 * fallback). `null` keeps today's empty-folder behaviour.
 */
export function resolveMailActiveMessage(
  filtered: readonly MailMessageView[],
  messages: readonly MailMessageView[],
  selectedId: string | null,
  selectionContext: string,
  keptOpen: MailMessageSnapshot | null,
): MailMessageView | null {
  if (selectedId) {
    const inResults = filtered.find((m) => m.id === selectedId);
    if (inResults) return inResults;
  }
  // The kept-open snapshot only applies while the page it was saved on is
  // still current, so a folder/mailbox switch never revives it. It carries
  // the open message even while `selectedId` is null (folder entry and
  // post-move invalidation auto-show the first result without a user pick).
  if (keptOpen && keptOpen.context === selectionContext) {
    const wantedId = selectedId ?? keptOpen.message.id;
    const inResults = filtered.find((m) => m.id === wantedId);
    if (inResults) return inResults;
    const pageCopy = messages.find((m) => m.id === wantedId);
    if (pageCopy) return pageCopy;
    return keptOpen.message;
  }
  return filtered[0] ?? null;
}

/**
 * J/K shortcut target from the current open message. While the open message is
 * outside the results (idx -1) both keys start at the first result; otherwise
 * the step is clamped to the ends of the list.
 */
export function resolveMailShortcutTarget(
  filtered: readonly MailMessageView[],
  activeId: string | null | undefined,
  direction: "next" | "prev",
): MailMessageView | null {
  if (filtered.length === 0) return null;
  const idx = activeId ? filtered.findIndex((m) => m.id === activeId) : -1;
  if (idx === -1) return filtered[0];
  const nextIdx = direction === "next" ? idx + 1 : idx - 1;
  return filtered[Math.min(filtered.length - 1, Math.max(0, nextIdx))] ?? null;
}

/**
 * Snapshot a message as the one to keep open while searching, tagged with
 * the folder/mailbox page it was saved on. The snapshot is taken only from
 * explicit events — a user pick, or the moment a search starts — never from
 * whatever happens to be rendered, so a refresh for another page can never
 * be saved under the new page's context.
 */
export function snapshotForMessage(
  message: MailMessageView,
  selectionContext: string,
): MailMessageSnapshot {
  return { message, context: selectionContext };
}

/**
 * Whether starting a search should save the message currently open so it
 * stays open while the search narrows the results. Only the empty → non-empty
 * transition matters: edits while already searching must not re-snapshot
 * whatever the first result became, and clearing the search needs no save.
 */
export function keepsOpenSelectionWhenSearchStarts(
  previousSearch: string,
  nextSearch: string,
): boolean {
  return previousSearch.trim().length === 0 && nextSearch.trim().length > 0;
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
    `Message-ID: ${msg.rfcMessageId ? sanitizeHeaderValue(msg.rfcMessageId) : `<${sanitizeHeaderValue(msg.id)}@tower.local>`}`,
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

function uniqueReplyAllRecipients(msg: MailMessageView): { to: string; cc: string } {
  const toList = [msg.fromAddress.trim()].filter(Boolean);
  const seen = new Set(toList.map((a) => a.toLowerCase()));
  const ccList: string[] = [];
  for (const addr of [...msg.to, ...msg.cc]) {
    const trimmed = addr.trim();
    const key = trimmed.toLowerCase();
    if (trimmed && !seen.has(key)) {
      seen.add(key);
      ccList.push(trimmed);
    }
  }
  return { to: toList.join(", "), cc: ccList.join(", ") };
}

function buildReplyReferences(msg: MailMessageView): {
  inReplyTo?: string;
  references: string[];
} {
  const refs = new Set<string>(msg.references ?? []);
  if (msg.rfcMessageId) {
    refs.add(msg.rfcMessageId);
  }
  return {
    ...(msg.rfcMessageId ? { inReplyTo: msg.rfcMessageId } : {}),
    references: Array.from(refs),
  };
}

function buildReplyQuote(msg: MailMessageView): { text: string; html: string } {
  const dateLabel = new Date(msg.receivedAt).toLocaleString();
  const bodyText = msg.textBody || msg.snippet || "";
  const quotedLines = bodyText
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line) => `> ${line}`)
    .join("\n");
  const text = `\n\nOn ${dateLabel}, ${msg.fromName} <${msg.fromAddress}> wrote:\n${quotedLines}`;
  const html = `<p></p><blockquote><p>On ${escapeHtmlText(dateLabel)}, ${escapeHtmlText(msg.fromName)} &lt;${escapeHtmlText(msg.fromAddress)}&gt; wrote:</p><p>${escapeHtmlText(bodyText).replaceAll("\n", "<br>")}</p></blockquote>`;
  return { text, html };
}

function buildForwardQuote(msg: MailMessageView): { text: string; html: string } {
  const dateLabel = new Date(msg.receivedAt).toLocaleString();
  const bodyText = msg.textBody || msg.snippet || "";
  const text = [
    "",
    "",
    "---------- Forwarded message ----------",
    `From: ${msg.fromName} <${msg.fromAddress}>`,
    `Date: ${dateLabel}`,
    `Subject: ${msg.subject}`,
    `To: ${msg.to.join(", ")}`,
    "",
    bodyText,
  ].join("\n");
  const html = `<p></p><blockquote><p><strong>---------- Forwarded message ----------</strong><br>From: ${escapeHtmlText(msg.fromName)} &lt;${escapeHtmlText(msg.fromAddress)}&gt;<br>Date: ${escapeHtmlText(dateLabel)}<br>Subject: ${escapeHtmlText(msg.subject)}<br>To: ${escapeHtmlText(msg.to.join(", "))}</p><p>${escapeHtmlText(bodyText).replaceAll("\n", "<br>")}</p></blockquote>`;
  return { text, html };
}

function blobToDataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onloadend = () => {
      if (typeof reader.result === "string") resolve(reader.result);
      else reject(new Error("Failed to encode blob"));
    };
    reader.onerror = () => reject(reader.error ?? new Error("FileReader error"));
    reader.readAsDataURL(blob);
  });
}

function estimateIframeHeight(html: string): number {
  const approxLines = Math.max(4, Math.ceil(html.length / 110));
  return Math.min(480, Math.max(120, approxLines * 18));
}

function toScrollMetrics(el: HTMLElement): ScrollMetrics {
  return { scrollTop: el.scrollTop, scrollHeight: el.scrollHeight, clientHeight: el.clientHeight };
}

function SandboxedEmailFrame({
  title,
  srcDoc,
  initialHeight,
}: {
  title: string;
  srcDoc: string;
  initialHeight: number;
}) {
  const iframeRef = useRef<HTMLIFrameElement>(null);
  const [height, setHeight] = useState(initialHeight);

  useEffect(() => {
    setHeight(initialHeight);
  }, [initialHeight]);

  useEffect(() => {
    const iframe = iframeRef.current;
    if (!iframe) return;

    let resizeObserver: ResizeObserver | null = null;
    let detachDocListeners: (() => void) | null = null;

    const syncHeight = () => {
      try {
        const doc = iframe.contentDocument;
        if (!doc?.body || !doc.documentElement) return;
        const measured = Math.max(doc.body.scrollHeight, doc.documentElement.scrollHeight);
        if (measured > 0) {
          setHeight(Math.min(12_000, Math.max(72, Math.ceil(measured) + 4)));
        }
      } catch {
        // Fallback to estimated height if contentDocument is inaccessible
      }
    };

    const attachToDocument = () => {
      detachDocListeners?.();
      detachDocListeners = null;
      resizeObserver?.disconnect();
      resizeObserver = null;

      try {
        const doc = iframe.contentDocument;
        if (!doc?.body || !doc.documentElement) return;
        syncHeight();

        if (typeof ResizeObserver !== "undefined") {
          resizeObserver = new ResizeObserver(() => syncHeight());
          resizeObserver.observe(doc.body);
          resizeObserver.observe(doc.documentElement);
        }

        const onToggle = () => syncHeight();
        const onImgLoad = () => syncHeight();
        const onWheel = (event: WheelEvent) => {
          // Keep pinch-to-zoom and horizontal table scrolling native
          if (event.ctrlKey || event.metaKey) return;
          if (Math.abs(event.deltaX) > Math.abs(event.deltaY)) return;
          // If content exceeds the 12,000px safety cap, let the iframe scroll itself
          if (doc.documentElement.scrollHeight - iframe.clientHeight > 12) return;

          // Inner reader box first, then the page shell, so wheel deltas chain at the boundary
          // instead of trapping the gesture inside the message pane.
          const readerScroller = iframe.closest<HTMLElement>("[data-mail-reader-scroll]");
          const mainScroller = document.getElementById("main-content");
          const chain = [readerScroller, mainScroller].filter(
            (el): el is HTMLElement => el instanceof HTMLElement,
          );
          if (chain.length === 0) return;

          let deltaY = event.deltaY;
          if (event.deltaMode === 1) deltaY *= 16;
          else if (event.deltaMode === 2) deltaY *= chain[0].clientHeight;
          if (deltaY === 0) return;

          const plan = planVerticalScrollChain(chain.map(toScrollMetrics), deltaY);
          // Nothing downstream can move: leave the event alone so the browser chains outward.
          if (!plan.consumed) return;

          event.preventDefault();
          for (const step of plan.steps) {
            chain[step.index]?.scrollBy({
              top: step.delta,
              behavior: "instant" as ScrollBehavior,
            });
          }
        };

        doc.addEventListener("toggle", onToggle, true);
        doc.addEventListener("load", onImgLoad, true);
        doc.addEventListener("wheel", onWheel, { passive: false });

        detachDocListeners = () => {
          doc.removeEventListener("toggle", onToggle, true);
          doc.removeEventListener("load", onImgLoad, true);
          doc.removeEventListener("wheel", onWheel);
        };
      } catch {
        // Ignore if document is inaccessible
      }
    };

    iframe.addEventListener("load", attachToDocument);
    if (iframe.contentDocument?.readyState === "complete") {
      attachToDocument();
    }

    return () => {
      iframe.removeEventListener("load", attachToDocument);
      detachDocListeners?.();
      resizeObserver?.disconnect();
    };
  }, [srcDoc]);

  return (
    <iframe
      ref={iframeRef}
      sandbox="allow-same-origin allow-popups allow-popups-to-escape-sandbox"
      title={title}
      srcDoc={srcDoc}
      style={{ height: `${height}px` }}
      className="block w-full border-0 bg-background"
    />
  );
}

export function MailView({
  folders,
  messages,
  activeFolder,
  activeMailboxId,
  onSelectFolder,
  onOpenCompose,
  onUpdateMessage,
  onRefreshMail,
  onNotify,
  dark,
  conversationViewEnabled,
  keyboardShortcutsEnabled = true,
  onToggleConversationView,
  hasMore = false,
  loadingMore = false,
  onLoadMore,
  pendingSendJobs = [],
  onSendJobCancelled,
  /** SSR/test hook: open the message with this id on first render. */
  initialSelectedId,
}: MailViewProps) {
  const resolvedMailboxId = activeMailboxId || messages[0]?.mailboxId || "mb_primary";
  const [search, setSearch] = useState("");
  const [searchFocused, setSearchFocused] = useState(false);
  const [searchResults, setSearchResults] = useState<MailMessageView[] | null>(null);
  const [searchNextCursor, setSearchNextCursor] = useState<string | null>(null);
  const [searchLoading, setSearchLoading] = useState(false);
  const [searchLoadingMore, setSearchLoadingMore] = useState(false);
  const [searchError, setSearchError] = useState(false);

  const [selectedId, setSelectedId] = useState<string | null>(
    initialSelectedId ?? messages[0]?.id ?? null,
  );
  const [selectedBulkIds, setSelectedBulkIds] = useState<string[]>([]);
  const [bulkPending, setBulkPending] = useState(false);
  const [bulkFolderTarget, setBulkFolderTarget] = useState("");
  const [purgeConfirmOpen, setPurgeConfirmOpen] = useState(false);
  const [purgeTargetIds, setPurgeTargetIds] = useState<string[] | null>(null);
  const [purgeActionKind, setPurgeActionKind] = useState<"bulk" | "empty-trash" | "single">("bulk");
  const [purgingSingleId, setPurgingSingleId] = useState<string | null>(null);
  const [legalHoldWarning, setLegalHoldWarning] = useState<string | null>(null);

  const [showRemoteImagesFor, setShowRemoteImagesFor] = useState<Record<string, boolean>>({});
  const [proxiedDataUrisByMsg, setProxiedDataUrisByMsg] = useState<
    Record<string, Record<string, string>>
  >({});
  const [cidDataUrisByMsg, setCidDataUrisByMsg] = useState<Record<string, Record<string, string>>>(
    {},
  );
  const [viewModeByMsg, setViewModeByMsg] = useState<Record<string, "html" | "text">>({});
  const [expandedPlainQuotes, setExpandedPlainQuotes] = useState<Record<string, boolean>>({});

  const [conversationMode, setConversationMode] = useState(conversationViewEnabled ?? false);
  const [threadMessages, setThreadMessages] = useState<MailMessageView[] | null>(null);
  const [threadLoading, setThreadLoading] = useState(false);
  const [expandedThreadIds, setExpandedThreadIds] = useState<Record<string, boolean>>({});

  const [drafts, setDrafts] = useState<SavedDraftItem[]>([]);
  const [draftsLoading, setDraftsLoading] = useState(false);
  const [selectedDraftId, setSelectedDraftId] = useState<string | null>(null);
  const [deletingDraftId, setDeletingDraftId] = useState<string | null>(null);
  const [pendingDeleteDraft, setPendingDeleteDraft] = useState<SavedDraftItem | null>(null);

  const [spamPanelOpen, setSpamPanelOpen] = useState(false);
  const [unsubscribeModalUrl, setUnsubscribeModalUrl] = useState<string | null>(null);
  const [blockedSenders, setBlockedSenders] = useState<Record<string, boolean>>({});
  const [blockingSender, setBlockingSender] = useState(false);
  const [pendingBlockSender, setPendingBlockSender] = useState<MailMessageView | null>(null);

  const [moreMenuOpen, setMoreMenuOpen] = useState(false);
  const [labelPopoverOpen, setLabelPopoverOpen] = useState(false);
  const [mailboxLabels, setMailboxLabels] = useState<MailLabelView[]>([]);
  const [newLabelInput, setNewLabelInput] = useState("");

  // Inline Sender Contact Popover state
  const [senderPopoverMsgId, setSenderPopoverMsgId] = useState<string | null>(null);
  const [addingSenderContact, setAddingSenderContact] = useState(false);
  const [addedContactEmails, setAddedContactEmails] = useState<Record<string, boolean>>({});

  // Calendar Invite RSVP state
  const [rsvpByMessageId, setRsvpByMessageId] = useState<Record<string, MailCalendarInvite | null>>(
    {},
  );
  const [rsvpLoadingMsgId, setRsvpLoadingMsgId] = useState<string | null>(null);
  const [rsvpSubmittingStatus, setRsvpSubmittingStatus] = useState<
    "accepted" | "tentative" | "declined" | null
  >(null);

  // Cancel Scheduled / Pending Send state
  const [cancellingJobId, setCancellingJobId] = useState<string | null>(null);

  const [shortcutsModalOpen, setShortcutsModalOpen] = useState(false);

  const [snoozedUntilById, setSnoozedUntilById] = useState<Record<string, string>>({});
  const [mobileShowReader, setMobileShowReader] = useState(false);
  const [previewAttachment, setPreviewAttachment] = useState<{
    messageSubject: string;
    mailboxId: string;
    attachment: MailAttachmentItem;
  } | null>(null);
  const [previewBlobUrl, setPreviewBlobUrl] = useState<string | null>(null);
  const [previewPdfUrl, setPreviewPdfUrl] = useState<string | null>(null);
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
        spamReasons?: string[];
        listUnsubscribe?: string | null;
        rfcMessageId?: string | null;
        references?: string[];
      }
    >
  >({});
  const [loadingBodyId, setLoadingBodyId] = useState<string | null>(null);
  // Copy of the open message kept across a search so a search that excludes
  // it cannot replace it. Written only on a user pick (selectMessage) and at
  // the moment a search starts; cleared on folder/mailbox switches and
  // whenever the message is moved or purged.
  const keptOpenRef = useRef<MailMessageSnapshot | null>(null);
  const [keptOpen, setKeptOpen] = useState<MailMessageSnapshot | null>(null);
  // The message shown right before the search text became non-empty, so the
  // search-start effect can save exactly that copy. Written on every render.
  const preSearchMessageRef = useRef<MailMessageView | null>(null);
  const fetchedBodyIdsRef = useRef<Set<string>>(new Set());
  const attemptedRemoteImagesRef = useRef<Set<string>>(new Set());
  const attemptedCidImagesRef = useRef<Set<string>>(new Set());
  const fetchedRsvpIdsRef = useRef<Set<string>>(new Set());
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const moreMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (typeof conversationViewEnabled === "boolean") {
      setConversationMode(conversationViewEnabled);
    }
  }, [conversationViewEnabled]);

  const isDarkTheme =
    dark ??
    (typeof document !== "undefined" && document.documentElement.classList.contains("dark"));

  const isMessageSnoozed = useCallback(
    (m: MailMessageView): boolean => {
      const until = snoozedUntilById[m.id] ?? m.snoozedUntil;
      if (!until) return false;
      const ts = Date.parse(until);
      return Number.isFinite(ts) && ts > Date.now();
    },
    [snoozedUntilById],
  );

  const selectionContext = mailSelectionContext(resolvedMailboxId, activeFolder);

  // Context a message belongs to, derived from its own mailbox so a copy of a
  // message from another page is always tagged with that other page (never
  // with the page it happened to render on).
  const contextForMessage = useCallback(
    (msg: MailMessageView) =>
      mailSelectionContext(
        msg.mailboxId || activeMailboxId || messages[0]?.mailboxId || "mb_primary",
        activeFolder,
      ),
    [activeMailboxId, activeFolder, messages],
  );

  // Single entry point for changing the open message: keeps selectedId and
  // the kept-open snapshot in sync, tagged with the page the user picked on.
  const selectMessage = useCallback(
    (msg: MailMessageView) => {
      const snapshot = snapshotForMessage(msg, contextForMessage(msg));
      keptOpenRef.current = snapshot;
      setKeptOpen(snapshot);
      setSelectedId(msg.id);
    },
    [contextForMessage],
  );

  // Ensure Starred and Snoozed pills always appear in the folder rail with live counts
  const displayFolders = useMemo(() => {
    const result = [...folders];
    const hasStarred = result.some((f) => f.id === "starred");
    const hasSnoozed = result.some((f) => f.id === "snoozed");
    if (!hasStarred || !hasSnoozed) {
      const inboxIdx = result.findIndex((f) => f.id === "inbox");
      let insertAt = inboxIdx >= 0 ? inboxIdx + 1 : 0;
      if (!hasStarred) {
        const starredMsgs = messages.filter((m) => m.starred && m.status !== "trashed");
        result.splice(insertAt, 0, {
          id: "starred",
          name: "Starred",
          kind: "system",
          unreadCount: starredMsgs.filter((m) => !m.read).length,
          totalCount: starredMsgs.length,
        });
        insertAt += 1;
      } else {
        const starredIdx = result.findIndex((f) => f.id === "starred");
        if (starredIdx >= 0) insertAt = starredIdx + 1;
      }
      if (!hasSnoozed) {
        const snoozedMsgs = messages.filter((m) => m.status !== "trashed" && isMessageSnoozed(m));
        result.splice(insertAt, 0, {
          id: "snoozed",
          name: "Snoozed",
          kind: "system",
          unreadCount: snoozedMsgs.filter((m) => !m.read).length,
          totalCount: snoozedMsgs.length,
        });
      }
    }
    return result;
  }, [folders, messages, isMessageSnoozed]);

  const customFolders = useMemo(() => folders.filter((f) => f.kind === "custom"), [folders]);

  // Live FTS5 Search (debounced 250ms)
  useEffect(() => {
    const trimmed = search.trim();
    if (!trimmed) {
      setSearchResults(null);
      setSearchNextCursor(null);
      setSearchLoading(false);
      setSearchError(false);
      return;
    }

    const controller = new AbortController();
    setSearchLoading(true);
    setSearchError(false);

    const timer = window.setTimeout(() => {
      const params = new URLSearchParams({
        mailboxId: resolvedMailboxId,
        q: trimmed,
        includeBody: "false",
        limit: "50",
      });
      void fetch(`/api/v1/mail/messages?${params.toString()}`, {
        signal: controller.signal,
      })
        .then(async (res) => {
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          const data = (await res.json()) as {
            messages?: MailMessageView[];
            nextCursor?: string | null;
          };
          if (!controller.signal.aborted) {
            setSearchResults(Array.isArray(data.messages) ? data.messages : []);
            setSearchNextCursor(typeof data.nextCursor === "string" ? data.nextCursor : null);
            setSearchError(false);
          }
        })
        .catch(() => {
          if (!controller.signal.aborted) {
            setSearchError(true);
            setSearchResults(null);
            setSearchNextCursor(null);
          }
        })
        .finally(() => {
          if (!controller.signal.aborted) {
            setSearchLoading(false);
          }
        });
    }, 250);

    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [search, resolvedMailboxId]);

  const handleLoadMoreSearch = useCallback(async () => {
    const trimmed = search.trim();
    if (!trimmed || !searchNextCursor || searchLoadingMore) return;
    setSearchLoadingMore(true);
    try {
      const params = new URLSearchParams({
        mailboxId: resolvedMailboxId,
        q: trimmed,
        includeBody: "false",
        limit: "50",
        cursor: searchNextCursor,
      });
      const res = await fetch(`/api/v1/mail/messages?${params.toString()}`);
      if (!res.ok) return;
      const data = (await res.json()) as {
        messages?: MailMessageView[];
        nextCursor?: string | null;
      };
      const incoming = Array.isArray(data.messages) ? data.messages : [];
      setSearchResults((prev) => {
        const base = prev ?? [];
        const seen = new Set(base.map((m) => m.id));
        return [...base, ...incoming.filter((m) => !seen.has(m.id))];
      });
      setSearchNextCursor(typeof data.nextCursor === "string" ? data.nextCursor : null);
    } finally {
      setSearchLoadingMore(false);
    }
  }, [search, searchNextCursor, searchLoadingMore, resolvedMailboxId]);

  // Fetch saved drafts when Drafts folder is selected
  const fetchDrafts = useCallback(async () => {
    setDraftsLoading(true);
    try {
      const data = await towerRpc.mail.drafts.list();
      const list = Array.isArray(data.drafts) ? (data.drafts as unknown as SavedDraftItem[]) : [];
      setDrafts(list);
      setSelectedDraftId((curr) =>
        curr && list.some((d) => d.id === curr) ? curr : (list[0]?.id ?? null),
      );
    } catch {
      // offline fallback
    } finally {
      setDraftsLoading(false);
    }
  }, []);

  useEffect(() => {
    if (activeFolder !== "drafts") return;
    void fetchDrafts();
  }, [activeFolder, fetchDrafts]);

  // Fetch mailbox labels for Label Tagger popover
  useEffect(() => {
    if (!labelPopoverOpen) return;
    const controller = new AbortController();
    void fetch(`/api/v1/mail/labels?mailboxId=${encodeURIComponent(resolvedMailboxId)}`, {
      signal: controller.signal,
    })
      .then(async (res) => {
        if (!res.ok || controller.signal.aborted) return;
        const data = (await res.json()) as { labels?: MailLabelView[] };
        if (Array.isArray(data.labels)) {
          setMailboxLabels(data.labels);
        }
      })
      .catch(() => {
        // graceful fallback to labels on existing messages
      });
    return () => controller.abort();
  }, [labelPopoverOpen, resolvedMailboxId]);

  // Sandboxed attachment preview (raster images, PDF, plain text)
  useEffect(() => {
    if (!previewAttachment) {
      setPreviewBlobUrl(null);
      setPreviewPdfUrl(null);
      setPreviewTextContent(null);
      setPreviewLoading(false);
      return;
    }

    const { attachment, mailboxId } = previewAttachment;
    const baseMime = attachment.mimeType.split(";")[0]?.trim().toLowerCase() ?? "";
    const isSafeRaster = SAFE_PREVIEW_IMAGE_MIMES.has(baseMime);
    const isPdf = baseMime === "application/pdf";
    const isPlainText =
      baseMime === "text/plain" || baseMime === "text/csv" || baseMime === "application/json";

    if (!isSafeRaster && !isPdf && !isPlainText) {
      setPreviewBlobUrl(null);
      setPreviewPdfUrl(null);
      setPreviewTextContent(null);
      setPreviewLoading(false);
      return;
    }

    const controller = new AbortController();
    let createdObjectUrl: string | null = null;
    setPreviewLoading(true);
    setPreviewBlobUrl(null);
    setPreviewPdfUrl(null);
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
        } else if (isPdf) {
          const rawBlob = await res.blob();
          if (controller.signal.aborted) return;
          const pdfBlob = new Blob([rawBlob], { type: "application/pdf" });
          createdObjectUrl = URL.createObjectURL(pdfBlob);
          setPreviewPdfUrl(createdObjectUrl);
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

  const isDraftsView = activeFolder === "drafts" && search.trim().length === 0;

  const filtered = useMemo(() => {
    const q = search.trim();
    if (q.length > 0 && searchResults !== null && !searchError) {
      return searchResults;
    }

    return messages.filter((m) => {
      const folderMatch =
        q.length > 0
          ? true
          : activeFolder === "inbox"
            ? m.status === "received" && m.folderId === null && !isMessageSnoozed(m)
            : activeFolder === "starred"
              ? m.starred && m.status !== "trashed"
              : activeFolder === "snoozed"
                ? m.status !== "trashed" && isMessageSnoozed(m)
                : activeFolder === "sent"
                  ? m.status === "sent" || m.status === "queued"
                  : activeFolder === "drafts"
                    ? m.status === "draft"
                    : isArchiveFolder(activeFolder)
                      ? m.status === "archived"
                      : activeFolder === "spam"
                        ? m.status === "spam"
                        : isTrashFolder(activeFolder)
                          ? m.status === "trashed"
                          : m.folderId === activeFolder && m.status !== "trashed";
      if (!folderMatch) return false;
      const lowerQ = q.toLowerCase();
      if (!lowerQ) return true;
      if (lowerQ.startsWith("label:")) {
        const target = lowerQ.slice(6).trim();
        return m.labels.some((l) => l.toLowerCase() === target);
      }
      const cachedText = loadedBodiesById[m.id]?.textBody ?? "";
      return (
        m.subject.toLowerCase().includes(lowerQ) ||
        m.fromName.toLowerCase().includes(lowerQ) ||
        m.fromAddress.toLowerCase().includes(lowerQ) ||
        m.snippet.toLowerCase().includes(lowerQ) ||
        m.textBody.toLowerCase().includes(lowerQ) ||
        cachedText.toLowerCase().includes(lowerQ)
      );
    });
  }, [
    messages,
    activeFolder,
    search,
    searchResults,
    searchError,
    loadedBodiesById,
    isMessageSnoozed,
  ]);

  const rawActiveMessage = resolveMailActiveMessage(
    filtered,
    messages,
    selectedId,
    selectionContext,
    keptOpen,
  );
  const cachedActiveBody = rawActiveMessage ? loadedBodiesById[rawActiveMessage.id] : undefined;
  const activeMessage: MailMessageView | null = rawActiveMessage
    ? {
        ...rawActiveMessage,
        textBody: rawActiveMessage.textBody || cachedActiveBody?.textBody || "",
        htmlBody: rawActiveMessage.htmlBody ?? cachedActiveBody?.htmlBody,
        spamReasons: rawActiveMessage.spamReasons ?? cachedActiveBody?.spamReasons,
        listUnsubscribe: rawActiveMessage.listUnsubscribe ?? cachedActiveBody?.listUnsubscribe,
        rfcMessageId: rawActiveMessage.rfcMessageId ?? cachedActiveBody?.rfcMessageId,
        references: rawActiveMessage.references ?? cachedActiveBody?.references,
        attachments:
          rawActiveMessage.attachments.length > 0
            ? rawActiveMessage.attachments
            : (cachedActiveBody?.attachments ?? rawActiveMessage.attachments),
      }
    : null;

  // Remember the message shown while no search is active, so the transition
  // into a search can save exactly that copy (render-time ref write, no effect).
  // Null counts too: a deleted last message must not come back with a search.
  if (search.trim().length === 0) {
    preSearchMessageRef.current = rawActiveMessage;
  }

  // The moment a search starts (empty → non-empty), save the message that was
  // open: searching must not replace it. Further edits keep that snapshot;
  // the pre-search ref refreshes again once the search is cleared.
  const previousSearchRef = useRef(search);
  useEffect(() => {
    const previous = previousSearchRef.current;
    previousSearchRef.current = search;
    if (!keepsOpenSelectionWhenSearchStarts(previous, search)) return;
    const shown = preSearchMessageRef.current;
    if (!shown) return;
    const snapshot = snapshotForMessage(shown, contextForMessage(shown));
    // Never save a message that is not from the current page: a stale refresh
    // can still render the previous mailbox/folder, and saving its message
    // under the new context would resurrect it there.
    if (snapshot.context !== selectionContext) return;
    keptOpenRef.current = snapshot;
    setKeptOpen(snapshot);
    setSelectedId(shown.id);
  }, [search, selectionContext, contextForMessage]);

  // Track the folder/mailbox page the current state belongs to. Any switch
  // (MailView stays mounted) must drop the open selection and its kept copy
  // so a return to the old page cannot revive a stale reader. `selectedId`
  // resets to null — never to a message of the page being left.
  const previousContextRef = useRef(selectionContext);
  useEffect(() => {
    const previous = previousContextRef.current;
    if (previous === selectionContext) return;
    previousContextRef.current = selectionContext;
    keptOpenRef.current = null;
    setKeptOpen(null);
    setSelectedId(null);
  }, [selectionContext]);

  const activeDraft = useMemo(
    () => drafts.find((d) => d.id === selectedDraftId) ?? drafts[0] ?? null,
    [drafts, selectedDraftId],
  );

  // Lazy-load full message body once per message ID when workspace returned header-only summaries.
  useEffect(() => {
    if (!rawActiveMessage) return;
    const messageId = rawActiveMessage.id;
    const mailboxId = rawActiveMessage.mailboxId;
    const hasInlineBody = Boolean(rawActiveMessage.textBody || rawActiveMessage.htmlBody);
    if (hasInlineBody || loadedBodiesById[messageId] || fetchedBodyIdsRef.current.has(messageId)) {
      return;
    }

    fetchedBodyIdsRef.current.add(messageId);
    const controller = new AbortController();
    let cancelled = false;
    setLoadingBodyId(messageId);

    const applyFullMessage = (
      full: Partial<MailMessageView> & { bodyText?: string; bodyHtml?: string },
    ) => {
      const textBody = full.textBody ?? full.bodyText ?? "";
      const htmlBody = full.htmlBody ?? full.bodyHtml;
      setLoadedBodiesById((prev) => ({
        ...prev,
        [messageId]: {
          textBody,
          ...(htmlBody ? { htmlBody } : {}),
          ...(Array.isArray(full.attachments) ? { attachments: full.attachments } : {}),
          ...(Array.isArray(full.spamReasons) ? { spamReasons: full.spamReasons } : {}),
          ...(full.listUnsubscribe !== undefined ? { listUnsubscribe: full.listUnsubscribe } : {}),
          ...(full.rfcMessageId !== undefined ? { rfcMessageId: full.rfcMessageId } : {}),
          ...(Array.isArray(full.references) ? { references: full.references } : {}),
        },
      }));
    };

    void towerRpc.mail.messages
      .get({ id: messageId })
      .then((payload) => {
        if (cancelled) return;
        const full = payload.message as unknown as Partial<MailMessageView> & {
          bodyText?: string;
          bodyHtml?: string;
        };
        applyFullMessage(full);
      })
      .catch(async () => {
        if (cancelled) {
          fetchedBodyIdsRef.current.delete(messageId);
          return;
        }
        // Graceful fallback for delegated non-primary mailboxes
        if (!mailboxId) return;
        try {
          const qs = new URLSearchParams({ mailboxId }).toString();
          const res = await fetch(`/api/v1/mail/messages/${encodeURIComponent(messageId)}?${qs}`, {
            signal: controller.signal,
          });
          if (!res.ok || cancelled || controller.signal.aborted) return;
          const payload = (await res.json()) as {
            message?: Partial<MailMessageView> & { bodyText?: string; bodyHtml?: string };
          } & Partial<MailMessageView> & { bodyText?: string; bodyHtml?: string };
          applyFullMessage(payload.message ?? payload);
        } catch {
          if (cancelled || controller.signal.aborted) {
            fetchedBodyIdsRef.current.delete(messageId);
          }
        }
      })
      .finally(() => {
        if (!cancelled && !controller.signal.aborted) {
          setLoadingBodyId((current) => (current === messageId ? null : current));
        }
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [rawActiveMessage, loadedBodiesById]);

  // Fetch conversation thread messages when Conversation View is enabled
  useEffect(() => {
    if (!conversationMode || !activeMessage?.threadId || isDraftsView) {
      setThreadMessages(null);
      setThreadLoading(false);
      return;
    }

    const controller = new AbortController();
    setThreadLoading(true);
    const params = new URLSearchParams();
    if (activeMessage.mailboxId) params.set("mailboxId", activeMessage.mailboxId);
    const url = `/api/v1/mail/threads/${encodeURIComponent(activeMessage.threadId)}?${params.toString()}`;

    void fetch(url, { signal: controller.signal })
      .then(async (res) => {
        if (!res.ok || controller.signal.aborted) return;
        const data = (await res.json()) as { messages?: MailMessageView[] };
        if (Array.isArray(data.messages) && !controller.signal.aborted) {
          const sorted = [...data.messages].sort(
            (a, b) => Date.parse(a.receivedAt) - Date.parse(b.receivedAt),
          );
          setThreadMessages(sorted);
          const latest = sorted[sorted.length - 1];
          if (latest) {
            setExpandedThreadIds({ [latest.id]: true, [activeMessage.id]: true });
          }
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setThreadMessages(null);
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setThreadLoading(false);
        }
      });

    return () => controller.abort();
  }, [
    conversationMode,
    activeMessage?.id,
    activeMessage?.threadId,
    activeMessage?.mailboxId,
    isDraftsView,
  ]);

  // Fetch opted-in remote images via authenticated Tower SSRF-safe raster proxy and inline as validated raster data: URIs
  useEffect(() => {
    if (!activeMessage) return;
    if (!showRemoteImagesFor[activeMessage.id] || !activeMessage.htmlBody) return;
    const remoteUrls = extractRemoteImageUrls(activeMessage.htmlBody);
    if (remoteUrls.length === 0) return;

    const existingMap = proxiedDataUrisByMsg[activeMessage.id] ?? {};
    const pendingUrls = remoteUrls.filter(
      (u) => !existingMap[u] && !attemptedRemoteImagesRef.current.has(`${activeMessage.id}:${u}`),
    );
    if (pendingUrls.length === 0) return;

    for (const u of pendingUrls) {
      attemptedRemoteImagesRef.current.add(`${activeMessage.id}:${u}`);
    }

    const controller = new AbortController();
    void Promise.all(
      pendingUrls.map(async (rawUrl) => {
        try {
          const res = await fetch(buildRemoteImageProxyUrl(rawUrl), {
            signal: controller.signal,
          });
          if (!res.ok || controller.signal.aborted) return null;
          const contentType =
            res.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() ?? "";
          if (!SAFE_PREVIEW_IMAGE_MIMES.has(contentType)) return null;
          const rawBlob = await res.blob();
          const typedBlob = new Blob([rawBlob], { type: contentType });
          const dataUrl = await blobToDataUrl(typedBlob);
          if (!isSafeRasterDataUri(dataUrl)) return null;
          return [rawUrl, dataUrl] as const;
        } catch {
          return null;
        }
      }),
    ).then((entries) => {
      if (controller.signal.aborted) return;
      const resolved = entries.filter((e): e is readonly [string, string] => e !== null);
      if (resolved.length === 0) return;
      setProxiedDataUrisByMsg((prev) => ({
        ...prev,
        [activeMessage.id]: {
          ...(prev[activeMessage.id] ?? {}),
          ...Object.fromEntries(resolved),
        },
      }));
    });

    return () => controller.abort();
  }, [activeMessage, showRemoteImagesFor, proxiedDataUrisByMsg]);

  // Resolve cid:<contentId> inline images from authenticated attachment downloads into validated raster data: URIs
  useEffect(() => {
    const candidateMessages: MailMessageView[] = [];
    if (activeMessage) candidateMessages.push(activeMessage);
    if (conversationMode && threadMessages) {
      for (const tm of threadMessages) {
        if (!candidateMessages.some((m) => m.id === tm.id)) {
          candidateMessages.push(tm);
        }
      }
    }
    if (candidateMessages.length === 0) return;

    const workItems: Array<{
      msgId: string;
      mailboxId: string;
      cid: string;
      attachment: MailAttachmentItem;
    }> = [];

    for (const msg of candidateMessages) {
      if (!msg.htmlBody || msg.attachments.length === 0) continue;
      const cids = extractCidReferences(msg.htmlBody);
      if (cids.length === 0) continue;
      const existingCidMap = cidDataUrisByMsg[msg.id] ?? {};

      for (const cid of cids) {
        const attemptKey = `${msg.id}:${cid}`;
        if (existingCidMap[cid] || attemptedCidImagesRef.current.has(attemptKey)) continue;
        const matchedAtt = (msg.attachments as MailAttachmentItem[]).find((att) => {
          const attCid = normalizeContentId(att.contentId);
          return (
            (attCid && attCid === cid) ||
            att.id.toLowerCase() === cid ||
            att.filename.toLowerCase() === cid
          );
        });
        if (!matchedAtt) continue;
        const baseMime = matchedAtt.mimeType.split(";")[0]?.trim().toLowerCase() ?? "";
        if (baseMime && !SAFE_PREVIEW_IMAGE_MIMES.has(baseMime)) continue;
        attemptedCidImagesRef.current.add(attemptKey);
        workItems.push({
          msgId: msg.id,
          mailboxId: msg.mailboxId || resolvedMailboxId,
          cid,
          attachment: matchedAtt,
        });
      }
    }

    if (workItems.length === 0) return;

    const controller = new AbortController();
    void Promise.all(
      workItems.map(async (item) => {
        try {
          let res = await fetch(buildAttachmentUrl(item.attachment, item.mailboxId, false), {
            signal: controller.signal,
            credentials: "include",
          });
          if (!res.ok && !controller.signal.aborted) {
            res = await fetch(
              `/api/v1/mail/messages/${encodeURIComponent(item.msgId)}/attachments/${encodeURIComponent(item.attachment.id)}?inline=1`,
              { signal: controller.signal, credentials: "include" },
            );
          }
          if (!res.ok || controller.signal.aborted) return null;
          const contentType =
            res.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() ??
            item.attachment.mimeType.split(";")[0]?.trim().toLowerCase() ??
            "";
          if (!SAFE_PREVIEW_IMAGE_MIMES.has(contentType)) return null;
          const rawBlob = await res.blob();
          const typedBlob = new Blob([rawBlob], { type: contentType });
          const dataUrl = await blobToDataUrl(typedBlob);
          if (!isSafeRasterDataUri(dataUrl)) return null;
          return { msgId: item.msgId, cid: item.cid, dataUrl };
        } catch {
          return null;
        }
      }),
    ).then((results) => {
      if (controller.signal.aborted) return;
      const resolved = results.filter(
        (r): r is { msgId: string; cid: string; dataUrl: string } => r !== null,
      );
      if (resolved.length === 0) return;
      setCidDataUrisByMsg((prev) => {
        const next = { ...prev };
        for (const entry of resolved) {
          next[entry.msgId] = {
            ...(next[entry.msgId] ?? {}),
            [entry.cid]: entry.dataUrl,
          };
        }
        return next;
      });
    });

    return () => controller.abort();
  }, [activeMessage, conversationMode, threadMessages, cidDataUrisByMsg, resolvedMailboxId]);

  // Fetch interactive Calendar Invite / RSVP metadata for the active message
  useEffect(() => {
    setSenderPopoverMsgId(null);
    if (!activeMessage || isDraftsView) return;
    const messageId = activeMessage.id;
    if (fetchedRsvpIdsRef.current.has(messageId)) return;

    fetchedRsvpIdsRef.current.add(messageId);
    const controller = new AbortController();
    const looksLikeInvite = hasCalendarAttachment(activeMessage);
    if (looksLikeInvite) setRsvpLoadingMsgId(messageId);

    const params = new URLSearchParams();
    if (activeMessage.mailboxId) params.set("mailboxId", activeMessage.mailboxId);
    const qs = params.toString();

    void fetch(`/api/v1/mail/messages/${encodeURIComponent(messageId)}/rsvp${qs ? `?${qs}` : ""}`, {
      signal: controller.signal,
    })
      .then(async (res) => {
        if (controller.signal.aborted) return;
        if (!res.ok) {
          setRsvpByMessageId((prev) => ({ ...prev, [messageId]: null }));
          return;
        }
        const data = (await res.json()) as Partial<MailCalendarInvite>;
        if (data.uid && data.summary) {
          setRsvpByMessageId((prev) => ({
            ...prev,
            [messageId]: {
              uid: data.uid as string,
              summary: data.summary as string,
              description: data.description ?? "",
              startsAt: data.startsAt ?? "",
              endsAt: data.endsAt ?? "",
              organizer: data.organizer ?? null,
              location: data.location ?? "",
              method: data.method ?? "REQUEST",
              currentStatus: data.currentStatus ?? "pending",
            },
          }));
        } else {
          setRsvpByMessageId((prev) => ({ ...prev, [messageId]: null }));
        }
      })
      .catch(() => {
        if (controller.signal.aborted) {
          fetchedRsvpIdsRef.current.delete(messageId);
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setRsvpLoadingMsgId((curr) => (curr === messageId ? null : curr));
        }
      });

    return () => controller.abort();
  }, [activeMessage, isDraftsView]);

  const showLegalHoldAlert = useCallback(
    (detail?: string) => {
      const msg =
        detail && /legal hold/i.test(detail)
          ? detail
          : "Protected by an active Legal Hold — this message cannot be permanently deleted or purged.";
      setLegalHoldWarning(msg);
      onNotify?.(msg, "warning");
    },
    [onNotify],
  );

  // Move-like patches (archive / trash / spam / folder moves / snooze) must not
  // leave a stale kept-open copy behind: after the refresh the message is no
  // longer on the open folder page, so today's "next message" behaviour has
  // to take over.
  function invalidateKeptOpenSelection(ids: readonly string[]) {
    const dropped = new Set(ids);
    const current = keptOpenRef.current;
    if (current && dropped.has(current.message.id)) {
      keptOpenRef.current = null;
      setKeptOpen(null);
      setSelectedId(null);
    }
  }

  const updateMessageFlags = useCallback(
    async (id: string, patch: Record<string, unknown>) => {
      // Labels are not part of the typed oRPC messages.update contract
      if ("labels" in patch || !onRefreshMail) {
        await onUpdateMessage(id, patch);
        if (isMoveLikeMailPatch(patch)) invalidateKeptOpenSelection([id]);
        return;
      }

      const targetMsg = messages.find((m) => m.id === id);
      // Moving a trashed/archived/spam message into a custom folder requires resetting status="received"
      if (
        typeof patch.folderId === "string" &&
        patch.status === "received" &&
        targetMsg &&
        targetMsg.status !== "received"
      ) {
        await onUpdateMessage(id, patch);
        if (isMoveLikeMailPatch(patch)) invalidateKeptOpenSelection([id]);
        return;
      }

      const rpcInput: {
        id: string;
        read?: boolean;
        starred?: boolean;
        folderId?: string | null;
        snoozedUntil?: string | null;
      } = { id };
      let supportedByRpc = false;

      if (typeof patch.read === "boolean") {
        rpcInput.read = patch.read;
        supportedByRpc = true;
      }
      if (typeof patch.starred === "boolean") {
        rpcInput.starred = patch.starred;
        supportedByRpc = true;
      }
      if (patch.snoozedUntil === null || typeof patch.snoozedUntil === "string") {
        rpcInput.snoozedUntil = patch.snoozedUntil;
        supportedByRpc = true;
      }
      if (typeof patch.folderId === "string") {
        rpcInput.folderId = patch.folderId;
        supportedByRpc = true;
      } else if (patch.status === "archived") {
        rpcInput.folderId = "archive";
        supportedByRpc = true;
      } else if (patch.status === "trashed") {
        rpcInput.folderId = "trash";
        supportedByRpc = true;
      } else if (patch.status === "spam") {
        rpcInput.folderId = "spam";
        supportedByRpc = true;
      } else if (
        patch.status === "received" &&
        (patch.folderId === null || patch.folderId === undefined)
      ) {
        rpcInput.folderId = "inbox";
        supportedByRpc = true;
      }

      if (!supportedByRpc) {
        await onUpdateMessage(id, patch);
        if (isMoveLikeMailPatch(patch)) invalidateKeptOpenSelection([id]);
        return;
      }

      try {
        await towerRpc.mail.messages.update(rpcInput);
        await onRefreshMail();
        if (isMoveLikeMailPatch(patch)) invalidateKeptOpenSelection([id]);
      } catch (err) {
        const errMsg = getOrpcErrorMessage(err, "");
        if (/legal hold/i.test(errMsg)) {
          showLegalHoldAlert(errMsg);
          return;
        }
        // Graceful fallback for delegated non-primary mailboxes
        await onUpdateMessage(id, patch);
        if (isMoveLikeMailPatch(patch)) invalidateKeptOpenSelection([id]);
      }
    },
    [messages, onRefreshMail, onUpdateMessage, showLegalHoldAlert],
  );

  // Keyboard shortcuts: J / K (next/prev message), / (focus search), ? (shortcuts help modal)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setSenderPopoverMsgId(null);
        setLabelPopoverOpen(false);
        setMoreMenuOpen(false);
        return;
      }
      if (!keyboardShortcutsEnabled) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      const inEditable =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);
      if (inEditable) return;

      if (e.key === "/") {
        e.preventDefault();
        searchInputRef.current?.focus();
        return;
      }

      if (e.key === "?") {
        e.preventDefault();
        setShortcutsModalOpen((open) => !open);
        return;
      }

      if (e.key === "j" || e.key === "J") {
        if (isDraftsView) {
          if (drafts.length === 0) return;
          e.preventDefault();
          const idx = drafts.findIndex((d) => d.id === activeDraft?.id);
          const next = drafts[Math.min(drafts.length - 1, idx + 1)];
          if (next) setSelectedDraftId(next.id);
          return;
        }
        if (filtered.length === 0) return;
        e.preventDefault();
        const next = resolveMailShortcutTarget(filtered, activeMessage?.id, "next");
        if (next) {
          selectMessage(next);
          if (!next.read) void updateMessageFlags(next.id, { read: true });
        }
        return;
      }

      if (e.key === "k" || e.key === "K") {
        if (isDraftsView) {
          if (drafts.length === 0) return;
          e.preventDefault();
          const idx = drafts.findIndex((d) => d.id === activeDraft?.id);
          const prev = drafts[Math.max(0, idx - 1)];
          if (prev) setSelectedDraftId(prev.id);
          return;
        }
        if (filtered.length === 0) return;
        e.preventDefault();
        const prev = resolveMailShortcutTarget(filtered, activeMessage?.id, "prev");
        if (prev) {
          selectMessage(prev);
          if (!prev.read) void updateMessageFlags(prev.id, { read: true });
        }
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    filtered,
    activeMessage,
    drafts,
    activeDraft,
    isDraftsView,
    selectMessage,
    updateMessageFlags,
    keyboardShortcutsEnabled,
  ]);

  useEffect(() => {
    if (!moreMenuOpen && !labelPopoverOpen) return;
    const onPointerDown = (event: MouseEvent) => {
      if (moreMenuRef.current && !moreMenuRef.current.contains(event.target as Node)) {
        setMoreMenuOpen(false);
        setLabelPopoverOpen(false);
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    return () => document.removeEventListener("mousedown", onPointerDown);
  }, [moreMenuOpen, labelPopoverOpen]);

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
    action: Extract<
      BulkMailActionType,
      "read" | "unread" | "archive" | "spam" | "trash" | "inbox" | "folder" | "purge"
    >,
    targetFolderId?: string,
    overrideIds?: string[],
  ) {
    const targetIds = overrideIds && overrideIds.length > 0 ? [...overrideIds] : [...activeBulkIds];
    if (targetIds.length === 0 || bulkPending) return;
    if (action === "folder" && !targetFolderId) return;
    setBulkPending(true);

    const patchByAction: Record<string, Record<string, unknown> | null> = {
      read: { read: true },
      unread: { read: false },
      archive: { status: "archived" },
      spam: { status: "spam" },
      trash: { status: "trashed" },
      inbox: { status: "received", folderId: null },
      folder: targetFolderId ? { status: "received", folderId: targetFolderId } : null,
      purge: null,
    };

    const labelByAction: Record<string, string> = {
      read: "Marked read",
      unread: "Marked unread",
      archive: "Archived",
      spam: "Marked as spam",
      trash: "Moved to trash",
      inbox: "Moved to inbox",
      folder: "Moved to folder",
      purge: "Permanently purged",
    };

    const rpcBulkPayload = (() => {
      switch (action) {
        case "read":
          return { action: "mark_read" as const };
        case "unread":
          return { action: "mark_unread" as const };
        case "archive":
          return { action: "move" as const, folderId: "archive" };
        case "spam":
          return { action: "move" as const, folderId: "spam" };
        case "inbox":
          return { action: "move" as const, folderId: "inbox" };
        case "trash":
          return { action: "trash" as const };
        case "folder":
          return { action: "move" as const, folderId: targetFolderId ?? null };
        case "purge":
          return { action: "delete" as const };
      }
    })();

    try {
      let bulkSucceeded = false;
      let bulkFailedMessage: string | null = null;
      try {
        let totalProcessed = 0;
        let totalSkipped = 0;
        for (let offset = 0; offset < targetIds.length; offset += 100) {
          const chunk = targetIds.slice(offset, offset + 100);
          const result = await towerRpc.mail.messages.bulk({
            messageIds: chunk,
            ...rpcBulkPayload,
          });
          totalProcessed += result.processedIds.length;
          totalSkipped += result.skippedIds.length;
        }
        bulkSucceeded = totalProcessed > 0 || totalSkipped === 0;
      } catch (err) {
        const errMsg = getOrpcErrorMessage(err, "");
        if (/legal hold/i.test(errMsg)) {
          showLegalHoldAlert(errMsg);
          return;
        }
        bulkFailedMessage = errMsg || null;
        bulkSucceeded = false;
      }

      if (bulkSucceeded) {
        setLegalHoldWarning(null);
        if (action === "purge") invalidateKeptOpenSelection(targetIds);
        if (onRefreshMail) {
          await onRefreshMail();
        } else {
          const patch = patchByAction[action];
          const lastId = targetIds[targetIds.length - 1];
          if (patch && lastId) {
            await onUpdateMessage(lastId, patch);
          }
        }
        const movedPatch = patchByAction[action];
        if (movedPatch && isMoveLikeMailPatch(movedPatch)) {
          invalidateKeptOpenSelection(targetIds);
        }
      } else {
        const patch = patchByAction[action];
        if (patch) {
          for (const id of targetIds) {
            await onUpdateMessage(id, patch);
          }
          if (isMoveLikeMailPatch(patch)) invalidateKeptOpenSelection(targetIds);
        } else {
          const errMsg = bulkFailedMessage ?? "Could not permanently purge selected messages.";
          showBriefNotice(errMsg);
          onNotify?.(errMsg, "error");
          return;
        }
      }

      setSelectedBulkIds([]);
      setBulkFolderTarget("");
      const summary = `${labelByAction[action]} (${targetIds.length})`;
      showBriefNotice(summary);
      onNotify?.(summary, action === "purge" ? "warning" : "success");
    } finally {
      setBulkPending(false);
    }
  }

  async function handlePurgeMessage(msg: MailMessageView) {
    if (purgingSingleId === msg.id) return;
    setPurgingSingleId(msg.id);
    try {
      const params = new URLSearchParams();
      if (msg.mailboxId || resolvedMailboxId) {
        params.set("mailboxId", msg.mailboxId || resolvedMailboxId);
      }
      const res = await fetch(
        `/api/v1/mail/messages/${encodeURIComponent(msg.id)}?${params.toString()}`,
        { method: "DELETE" },
      );
      if (res.status === 422) {
        const errBody = (await res.json().catch(() => null)) as {
          error?: string;
          code?: string;
        } | null;
        if (!errBody?.code || errBody.code === "LEGAL_HOLD_ACTIVE") {
          showLegalHoldAlert(errBody?.error);
          return;
        }
      }
      if (res.ok) {
        setLegalHoldWarning(null);
        invalidateKeptOpenSelection([msg.id]);
        if (onRefreshMail) await onRefreshMail();
        showBriefNotice("Message permanently purged");
        onNotify?.("Message permanently purged", "warning");
      } else {
        const errBody = (await res.json().catch(() => null)) as { error?: string } | null;
        const errMsg = errBody?.error ?? "Could not permanently purge message.";
        showBriefNotice(errMsg);
        onNotify?.(errMsg, "error");
      }
    } catch {
      onNotify?.("Could not permanently purge message while offline.", "error");
    } finally {
      setPurgingSingleId((curr) => (curr === msg.id ? null : curr));
    }
  }

  async function handleCancelSendJob(jobId: string) {
    if (!jobId || cancellingJobId === jobId) return;
    setCancellingJobId(jobId);
    try {
      const res = await fetch(`/api/v1/mail/jobs/${encodeURIComponent(jobId)}/cancel`, {
        method: "POST",
        credentials: "include",
      });
      if (res.ok) {
        const data = (await res.json().catch(() => ({}))) as {
          ok?: boolean;
          draftId?: string;
        };
        onSendJobCancelled?.(jobId, data.draftId);
        const notice = "Send cancelled and restored to Drafts";
        showBriefNotice(notice);
        onNotify?.(notice, "success");
        if (onRefreshMail) {
          void onRefreshMail();
        }
        if (activeFolder === "drafts") {
          void fetchDrafts();
        }
      } else if (res.status === 409) {
        onSendJobCancelled?.(jobId);
        const err = (await res.json().catch(() => null)) as { error?: string } | null;
        const notice = err?.error ?? "Message has already been dispatched and cannot be cancelled.";
        showBriefNotice(notice);
        onNotify?.(notice, "warning");
      } else {
        const err = (await res.json().catch(() => null)) as { error?: string } | null;
        const notice = err?.error ?? "Could not cancel scheduled send.";
        showBriefNotice(notice);
        onNotify?.(notice, "error");
      }
    } catch {
      onNotify?.("Could not cancel scheduled send while offline.", "error");
    } finally {
      setCancellingJobId((curr) => (curr === jobId ? null : curr));
    }
  }

  async function handleRsvpSubmit(
    msg: MailMessageView,
    status: "accepted" | "tentative" | "declined",
  ) {
    if (rsvpSubmittingStatus) return;
    setRsvpSubmittingStatus(status);
    try {
      const params = new URLSearchParams();
      if (msg.mailboxId || resolvedMailboxId) {
        params.set("mailboxId", msg.mailboxId || resolvedMailboxId);
      }
      const res = await fetch(
        `/api/v1/mail/messages/${encodeURIComponent(msg.id)}/rsvp?${params.toString()}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status }),
        },
      );
      if (res.ok) {
        setRsvpByMessageId((prev) => {
          const existing = prev[msg.id];
          if (!existing) return prev;
          return { ...prev, [msg.id]: { ...existing, currentStatus: status } };
        });
        const label =
          status === "accepted" ? "Accepted" : status === "tentative" ? "Tentative" : "Declined";
        const notice = `RSVP sent: ${label}`;
        showBriefNotice(notice);
        onNotify?.(notice, "success");
      } else {
        const err = (await res.json().catch(() => null)) as { error?: string } | null;
        const notice = err?.error ?? "Could not send RSVP response.";
        showBriefNotice(notice);
        onNotify?.(notice, "error");
      }
    } catch {
      onNotify?.("Could not send RSVP response while offline.", "error");
    } finally {
      setRsvpSubmittingStatus(null);
    }
  }

  async function handleCopySenderAddress(email: string) {
    try {
      await navigator.clipboard.writeText(email);
      showBriefNotice(`Copied ${email}`);
      onNotify?.(`Copied ${email}`, "success");
    } catch {
      showBriefNotice(`Sender address: ${email}`);
    }
  }

  async function handleAddSenderToContacts(msg: MailMessageView) {
    if (addingSenderContact) return;
    setAddingSenderContact(true);
    try {
      let bookId: string | null = null;
      const booksData = await towerRpc.contacts.addressBooks.list();
      bookId = booksData.addressBooks[0]?.id ?? null;
      if (!bookId) {
        const created = await towerRpc.contacts.addressBooks.create({ name: "Personal" });
        const rawBook = created.addressBook as { id?: unknown } | undefined;
        bookId = typeof rawBook?.id === "string" ? rawBook.id : null;
      }
      if (!bookId) {
        onNotify?.("Could not locate an address book to save this contact.", "error");
        return;
      }

      await towerRpc.contacts.cards.create({
        bookId,
        fullName: msg.fromName?.trim() || msg.fromAddress,
        email: msg.fromAddress,
      });
      setAddedContactEmails((prev) => ({
        ...prev,
        [msg.fromAddress.toLowerCase()]: true,
      }));
      const notice = `Added ${msg.fromName || msg.fromAddress} to Contacts`;
      showBriefNotice(notice);
      onNotify?.(notice, "success");
    } catch (err) {
      onNotify?.(getOrpcErrorMessage(err, "Could not add sender to Contacts."), "error");
    } finally {
      setAddingSenderContact(false);
    }
  }

  async function handleSnoozeOneDay(msg: MailMessageView) {
    const snoozedUntil = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    setSnoozedUntilById((prev) => ({ ...prev, [msg.id]: snoozedUntil }));
    await updateMessageFlags(msg.id, { snoozedUntil });
    showBriefNotice(
      `Snoozed until ${new Date(snoozedUntil).toLocaleString([], {
        month: "short",
        day: "numeric",
        hour: "numeric",
        minute: "2-digit",
      })}`,
    );
  }

  async function handleBlockSender(msg: MailMessageView) {
    if (blockingSender) return;
    setBlockingSender(true);
    try {
      const res = await fetch("/api/v1/contacts/block", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mailboxId: msg.mailboxId || resolvedMailboxId,
          addressOrDomain: msg.fromAddress,
        }),
      });
      if (res.ok) {
        setBlockedSenders((prev) => ({ ...prev, [msg.fromAddress.toLowerCase()]: true }));
        const notice = `Blocked sender ${msg.fromAddress}`;
        showBriefNotice(notice);
        onNotify?.(notice, "warning");
      } else {
        const err = (await res.json().catch(() => null)) as { error?: string } | null;
        const notice = err?.error ?? `Could not block ${msg.fromAddress}.`;
        showBriefNotice(notice);
        onNotify?.(notice, "error");
      }
    } catch {
      const notice = `Could not block ${msg.fromAddress} while offline.`;
      showBriefNotice(notice);
      onNotify?.(notice, "error");
    } finally {
      setBlockingSender(false);
    }
  }

  async function handleToggleMessageLabel(msg: MailMessageView, labelName: string) {
    const trimmed = labelName.trim();
    if (!trimmed) return;
    const exists = msg.labels.some((l) => l.toLowerCase() === trimmed.toLowerCase());
    const nextLabels = exists
      ? msg.labels.filter((l) => l.toLowerCase() !== trimmed.toLowerCase())
      : [...msg.labels, trimmed];
    await onUpdateMessage(msg.id, { labels: nextLabels });
    showBriefNotice(exists ? `Removed label "${trimmed}"` : `Added label "${trimmed}"`);
  }

  async function handleDeleteDraft(draft: SavedDraftItem) {
    if (deletingDraftId === draft.id) return;
    setDeletingDraftId(draft.id);
    try {
      await towerRpc.mail.drafts.delete({ id: draft.id });
      setDrafts((prev) => prev.filter((d) => d.id !== draft.id));
      if (selectedDraftId === draft.id) {
        setSelectedDraftId(null);
      }
      showBriefNotice("Draft deleted");
      onNotify?.("Draft deleted", "success");
    } catch (err) {
      const errMsg = getOrpcErrorMessage(err, "");
      if (/legal hold/i.test(errMsg)) {
        showLegalHoldAlert(errMsg);
        return;
      }
      onNotify?.(errMsg || "Could not delete draft.", "error");
    } finally {
      setDeletingDraftId(null);
    }
  }

  function handleResumeDraft(draft: SavedDraftItem) {
    onOpenCompose({
      draftId: draft.id,
      draftVersion: draft.version ?? draft.revision ?? 1,
      fromAddress: draft.fromAddress,
      to: draft.to.join(", "),
      cc: draft.cc.join(", "),
      bcc: draft.bcc.join(", "),
      subject: draft.subject,
      text: draft.textBody ?? draft.text ?? "",
      html: draft.htmlBody ?? draft.html ?? undefined,
      inReplyTo: draft.inReplyTo ?? undefined,
      references: draft.references ?? [],
      attachmentIds: draft.attachmentIds ?? [],
      scheduledAt: draft.scheduledAt ?? undefined,
    });
  }

  function openReply(msg: MailMessageView, replyAll: boolean) {
    const quote = buildReplyQuote(msg);
    const refs = buildReplyReferences(msg);
    const subject = /^re:/i.test(msg.subject) ? msg.subject : `Re: ${msg.subject}`;
    if (replyAll) {
      const recips = uniqueReplyAllRecipients(msg);
      onOpenCompose({
        to: recips.to,
        cc: recips.cc,
        subject,
        text: quote.text,
        html: quote.html,
        ...refs,
      });
    } else {
      onOpenCompose({
        to: msg.fromAddress,
        subject,
        text: quote.text,
        html: quote.html,
        ...refs,
      });
    }
  }

  function openForward(msg: MailMessageView) {
    const quote = buildForwardQuote(msg);
    const subject = /^fwd:/i.test(msg.subject) ? msg.subject : `Fwd: ${msg.subject}`;
    onOpenCompose({
      subject,
      text: quote.text,
      html: quote.html,
    });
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
        const fallbackMsg = `Demo attachment "${att.filename}" is a preview placeholder and cannot be downloaded.`;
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

  function renderMessageBody(msg: MailMessageView) {
    const hasHtml = Boolean(msg.htmlBody && msg.htmlBody.trim().length > 0);
    const activeView = viewModeByMsg[msg.id] ?? (hasHtml ? "html" : "text");
    const allowRemote = Boolean(showRemoteImagesFor[msg.id]);
    const hasBlockedRemoteImages =
      msg.hasRemoteImages || extractRemoteImageUrls(msg.htmlBody).length > 0;
    const plainBody = msg.textBody || msg.snippet || "";
    const { mainText, quotedText } = splitPlainTextQuotes(plainBody);
    const showPlainQuote = Boolean(expandedPlainQuotes[msg.id]);

    return (
      <div className="space-y-3">
        {hasHtml && (
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex items-center gap-1 rounded-lg border border-border bg-muted/40 p-0.5">
              <button
                type="button"
                onClick={() => setViewModeByMsg((prev) => ({ ...prev, [msg.id]: "html" }))}
                className={cn(
                  "inline-flex min-h-8 cursor-pointer items-center gap-1 rounded-md px-2.5 text-xs font-medium transition-colors duration-150",
                  activeView === "html"
                    ? "bg-card text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                <FileCode2 className="size-3.5" aria-hidden="true" />
                <span>Rich HTML</span>
              </button>
              <button
                type="button"
                onClick={() => setViewModeByMsg((prev) => ({ ...prev, [msg.id]: "text" }))}
                className={cn(
                  "inline-flex min-h-8 cursor-pointer items-center gap-1 rounded-md px-2.5 text-xs font-medium transition-colors duration-150",
                  activeView === "text"
                    ? "bg-card text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                <FileText className="size-3.5" aria-hidden="true" />
                <span>Plain Text</span>
              </button>
            </div>
          </div>
        )}

        {hasBlockedRemoteImages &&
          (!allowRemote ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-state-info/30 bg-state-info-bg px-3.5 py-2.5 text-xs text-foreground">
              <span>External images are blocked to protect your privacy.</span>
              <Button
                variant="outline"
                size="sm"
                className="h-auto min-h-11 sm:min-h-9"
                onClick={() =>
                  setShowRemoteImagesFor((prev) => ({
                    ...prev,
                    [msg.id]: true,
                  }))
                }
              >
                Show images
              </Button>
            </div>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-state-success/30 bg-state-success-bg px-3.5 py-2 text-xs text-state-success">
              <span className="flex items-center gap-2">
                <CheckCircle2 className="size-3.5 shrink-0" aria-hidden="true" />
                <span>
                  External images are loaded privately through Tower without sharing your IP or
                  cookies.
                </span>
              </span>
              <Button
                variant="ghost"
                size="sm"
                className="h-auto min-h-11 sm:min-h-9"
                onClick={() =>
                  setShowRemoteImagesFor((prev) => ({
                    ...prev,
                    [msg.id]: false,
                  }))
                }
              >
                Hide images
              </Button>
            </div>
          ))}

        {loadingBodyId === msg.id && !msg.textBody && !msg.htmlBody ? (
          <div role="status" className="space-y-3 py-2">
            <span className="sr-only">Loading message body…</span>
            <div className="h-3.5 w-3/4 animate-pulse rounded bg-muted" />
            <div className="h-3.5 w-full animate-pulse rounded bg-muted" />
            <div className="h-3.5 w-11/12 animate-pulse rounded bg-muted" />
            <div className="h-3.5 w-2/3 animate-pulse rounded bg-muted" />
            <div className="space-y-3 pt-2">
              <div className="h-3.5 w-full animate-pulse rounded bg-muted/80" />
              <div className="h-3.5 w-5/6 animate-pulse rounded bg-muted/80" />
              <div className="h-3.5 w-1/2 animate-pulse rounded bg-muted/80" />
            </div>
          </div>
        ) : hasHtml && activeView === "html" && msg.htmlBody ? (
          <div className="relative overflow-hidden rounded-lg border border-border bg-card">
            <div className="sr-only">{plainBody}</div>
            <SandboxedEmailFrame
              title={`HTML email content: ${msg.subject}`}
              srcDoc={buildSandboxedEmailSrcDoc(msg.htmlBody, {
                dark: isDarkTheme,
                allowRemoteImages: allowRemote,
                dataUriByRemoteUrl: proxiedDataUrisByMsg[msg.id] ?? {},
                cidDataUriById: cidDataUrisByMsg[msg.id] ?? {},
              })}
              initialHeight={estimateIframeHeight(msg.htmlBody)}
            />
          </div>
        ) : (
          <div className="space-y-3">
            <div className="break-words whitespace-pre-wrap text-sm leading-relaxed text-foreground">
              {mainText}
            </div>
            {quotedText && (
              <div className="rounded-lg border border-border bg-muted/30">
                <button
                  type="button"
                  onClick={() =>
                    setExpandedPlainQuotes((prev) => ({ ...prev, [msg.id]: !showPlainQuote }))
                  }
                  className="flex min-h-10 w-full cursor-pointer items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-muted-foreground transition-colors duration-150 hover:text-foreground"
                >
                  {showPlainQuote ? (
                    <ChevronDown className="size-3.5" aria-hidden="true" />
                  ) : (
                    <ChevronRight className="size-3.5" aria-hidden="true" />
                  )}
                  <span>{showPlainQuote ? "Hide quoted text" : "Show quoted text"}</span>
                </button>
                {showPlainQuote && (
                  <div className="border-t border-border px-3 py-2.5 break-words whitespace-pre-wrap font-mono text-xs text-muted-foreground">
                    {quotedText}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    );
  }

  const allAvailableLabelNames = useMemo(() => {
    const names = new Set<string>();
    for (const lbl of mailboxLabels) names.add(lbl.name);
    for (const m of messages) {
      for (const lbl of m.labels) names.add(lbl);
    }
    return Array.from(names).sort((a, b) => a.localeCompare(b));
  }, [mailboxLabels, messages]);

  const activeUnsubscribeUrl = activeMessage
    ? extractUnsubscribeUrl(activeMessage.listUnsubscribe)
    : null;
  const activeSenderBlocked = activeMessage
    ? Boolean(blockedSenders[activeMessage.fromAddress.toLowerCase()])
    : false;
  const isCurrentTrash = isTrashFolder(activeFolder);
  const canPurgeCurrentFolder = isCurrentTrash || activeFolder === "spam";
  const activeMessagePendingJob = useMemo(() => {
    if (!activeMessage) return null;
    const fromQueue = pendingSendJobs.find((j) => j.messageId === activeMessage.id);
    if (fromQueue) return fromQueue;
    const msgWithJob = activeMessage as MailMessageWithJob;
    const jobId = msgWithJob.sendJobId ?? msgWithJob.jobId ?? null;
    if (jobId && (activeMessage.status === "queued" || Boolean(activeMessage.scheduledAt))) {
      return {
        jobId,
        messageId: activeMessage.id,
        subject: activeMessage.subject,
        to: activeMessage.to,
        scheduledAt: activeMessage.scheduledAt ?? null,
        status: activeMessage.scheduledAt ? ("scheduled" as const) : ("pending" as const),
      };
    }
    return null;
  }, [activeMessage, pendingSendJobs]);

  const activeMessageInvite = activeMessage ? (rsvpByMessageId[activeMessage.id] ?? null) : null;
  const isSearching = search.trim().length > 0;
  const canLoadMore = isSearching ? Boolean(searchNextCursor) : Boolean(hasMore && onLoadMore);
  const isCurrentlyLoadingMore = isSearching ? searchLoadingMore : loadingMore;
  const effectivePurgeIds = purgeTargetIds ?? activeBulkIds;
  const singlePurgeMessage =
    effectivePurgeIds.length === 1
      ? (messages.find((m) => m.id === effectivePurgeIds[0]) ??
        (activeMessage?.id === effectivePurgeIds[0] ? activeMessage : null))
      : null;

  function renderSenderTriggerAndPopover(msg: MailMessageView) {
    const popoverOpen = senderPopoverMsgId === msg.id;
    const isAdded = Boolean(addedContactEmails[msg.fromAddress.toLowerCase()]);
    return (
      <div className="relative inline-block max-w-full">
        <button
          type="button"
          aria-expanded={popoverOpen}
          aria-haspopup="dialog"
          onClick={() => setSenderPopoverMsgId((curr) => (curr === msg.id ? null : msg.id))}
          className="group -mx-1.5 inline-flex min-h-9 max-w-full cursor-pointer items-center gap-1 rounded-md px-1.5 py-0.5 text-start text-sm font-medium text-foreground transition-colors duration-150 hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
        >
          <span className="break-words">
            {msg.fromName}{" "}
            <span className="font-normal text-muted-foreground group-hover:text-foreground">
              &lt;{msg.fromAddress}&gt;
            </span>
          </span>
          <ChevronDown className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
        </button>

        {popoverOpen && (
          <div
            role="dialog"
            aria-label="Sender contact actions"
            className="absolute start-0 top-full z-30 mt-1.5 w-72 max-w-[calc(100vw-3rem)] rounded-xl border border-border bg-popover p-3 text-popover-foreground shadow-lg"
          >
            <div className="flex items-start justify-between gap-2 border-b border-border pb-2.5">
              <div className="min-w-0">
                <p className="truncate text-sm font-semibold text-foreground">
                  {msg.fromName || msg.fromAddress}
                </p>
                <p className="truncate font-mono text-xs text-muted-foreground">
                  {msg.fromAddress}
                </p>
              </div>
              <button
                type="button"
                aria-label="Close sender popover"
                title="Close sender popover"
                onClick={() => setSenderPopoverMsgId(null)}
                className="inline-flex size-7 shrink-0 cursor-pointer items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
              >
                <X className="size-3.5" aria-hidden="true" />
              </button>
            </div>
            <div className="mt-2 flex flex-col gap-1">
              <button
                type="button"
                onClick={() => {
                  void handleCopySenderAddress(msg.fromAddress);
                  setSenderPopoverMsgId(null);
                }}
                className="flex min-h-11 w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 text-start text-xs font-medium text-foreground transition-colors duration-150 hover:bg-accent"
              >
                <Copy className="size-3.5 text-muted-foreground" aria-hidden="true" />
                <span>Copy Address</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setSearch(`from:${msg.fromAddress}`);
                  setSenderPopoverMsgId(null);
                  setMobileShowReader(false);
                }}
                className="flex min-h-11 w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 text-start text-xs font-medium text-foreground transition-colors duration-150 hover:bg-accent"
              >
                <Search className="size-3.5 text-muted-foreground" aria-hidden="true" />
                <span>View All Mail from Sender</span>
              </button>
              <button
                type="button"
                disabled={addingSenderContact || isAdded}
                onClick={() => void handleAddSenderToContacts(msg)}
                className="flex min-h-11 w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 text-start text-xs font-medium text-foreground transition-colors duration-150 hover:bg-accent disabled:cursor-not-allowed disabled:opacity-60"
              >
                {isAdded ? (
                  <Check className="size-3.5 text-state-success" aria-hidden="true" />
                ) : (
                  <UserPlus className="size-3.5 text-muted-foreground" aria-hidden="true" />
                )}
                <span>
                  {addingSenderContact
                    ? "Adding to Contacts…"
                    : isAdded
                      ? "Added to Contacts"
                      : "Add to Contacts"}
                </span>
              </button>
            </div>
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="flex h-full min-h-0 min-w-0 flex-1 flex-col gap-3">
      {/* Top Folder Pill Bar */}
      <div className="flex min-w-0 flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex w-full min-w-0 flex-nowrap items-center gap-1 overflow-x-auto rounded-xl border border-border bg-muted/55 p-1 [scrollbar-width:none] sm:w-auto sm:flex-1 [&::-webkit-scrollbar]:hidden">
          {displayFolders.map((folder) => {
            const active =
              folder.id === activeFolder ||
              (isTrashFolder(folder.id) && isTrashFolder(activeFolder)) ||
              (isArchiveFolder(folder.id) && isArchiveFolder(activeFolder));
            const showTotalBadge =
              folder.unreadCount === 0 &&
              folder.totalCount > 0 &&
              (folder.id === "starred" ||
                folder.id === "snoozed" ||
                folder.id === "drafts" ||
                isTrashFolder(folder.id) ||
                folder.id === "spam");
            const folderHref = buildWorkspacePath({ section: "mail", mailFolder: folder.id });
            return (
              <a
                key={folder.id}
                href={folderHref}
                aria-current={active ? "page" : undefined}
                onClick={(e) => {
                  if (isModifiedLinkClick(e)) return;
                  e.preventDefault();
                  onSelectFolder(folder.id);
                  setSelectedBulkIds([]);
                  setMobileShowReader(false);
                  setSpamPanelOpen(false);
                  setLabelPopoverOpen(false);
                  setMoreMenuOpen(false);
                  setSenderPopoverMsgId(null);
                }}
                className={cn(
                  "inline-flex min-h-11 shrink-0 cursor-pointer items-center gap-1.5 rounded-lg px-3 text-xs font-medium no-underline transition-colors duration-150",
                  active
                    ? "bg-card text-primary shadow-2xs ring-1 ring-border dark:shadow-none"
                    : "text-muted-foreground hover:bg-background/60 hover:text-foreground",
                )}
              >
                {folder.id === "inbox" ? (
                  <Inbox className="size-3.5" aria-hidden="true" />
                ) : folder.id === "starred" ? (
                  <Star className="size-3.5" aria-hidden="true" />
                ) : folder.id === "snoozed" ? (
                  <Clock className="size-3.5" aria-hidden="true" />
                ) : folder.id === "sent" ? (
                  <Send className="size-3.5" aria-hidden="true" />
                ) : folder.id === "drafts" ? (
                  <PenSquare className="size-3.5" aria-hidden="true" />
                ) : isArchiveFolder(folder.id) ? (
                  <Archive className="size-3.5" aria-hidden="true" />
                ) : folder.id === "spam" ? (
                  <ShieldAlert className="size-3.5" aria-hidden="true" />
                ) : isTrashFolder(folder.id) ? (
                  <Trash2 className="size-3.5" aria-hidden="true" />
                ) : folder.kind === "custom" ? (
                  <Folder className="size-3.5" aria-hidden="true" />
                ) : (
                  <Mail className="size-3.5" aria-hidden="true" />
                )}
                <span>{folder.name}</span>
                {folder.unreadCount > 0 ? (
                  <span className="rounded-full bg-primary px-1.5 py-0.5 text-[10px] font-semibold tabular-nums text-primary-foreground">
                    {folder.unreadCount}
                  </span>
                ) : showTotalBadge ? (
                  <span className="rounded-full bg-muted px-1.5 py-0.5 text-[10px] font-semibold tabular-nums text-muted-foreground">
                    {folder.totalCount}
                  </span>
                ) : null}
              </a>
            );
          })}
        </div>
        <div className="flex shrink-0 items-center justify-between gap-1.5 sm:justify-end">
          <Button
            variant={conversationMode ? "secondary" : "outline"}
            size="touch"
            aria-pressed={conversationMode}
            title="Toggle conversation thread view"
            onClick={() => {
              const next = !conversationMode;
              setConversationMode(next);
              onToggleConversationView?.(next);
            }}
          >
            <MessagesSquare className="size-4" aria-hidden="true" />
            <span>Threads</span>
          </Button>
          <Button
            variant="ghost"
            size="icon-touch"
            className="hidden md:inline-flex"
            aria-label="Keyboard shortcuts"
            title="Keyboard shortcuts (?)"
            onClick={() => setShortcutsModalOpen(true)}
          >
            <Keyboard className="size-4" aria-hidden="true" />
          </Button>
          <Button variant="primary" size="touch" onClick={() => onOpenCompose()}>
            <PenSquare className="size-4" aria-hidden="true" />
            <span>Compose</span>
          </Button>
        </div>
      </div>

      {/* Legal Hold Active Warning Banner (HTTP 422) */}
      {legalHoldWarning && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-state-warning/40 bg-state-warning-bg px-3.5 py-2.5 text-xs font-medium text-foreground"
        >
          <span className="flex items-center gap-2">
            <AlertTriangle className="size-4 shrink-0 text-state-warning" aria-hidden="true" />
            <span>{legalHoldWarning}</span>
          </span>
          <button
            type="button"
            aria-label="Dismiss legal hold warning"
            title="Dismiss legal hold warning"
            onClick={() => setLegalHoldWarning(null)}
            className="inline-flex size-8 cursor-pointer items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
          >
            <X className="size-3.5" aria-hidden="true" />
          </button>
        </div>
      )}

      {/* Pending / Scheduled Send Jobs Undo Bar */}
      {pendingSendJobs.length > 0 && (
        <div className="space-y-1.5">
          {pendingSendJobs.map((job) => (
            <div
              key={job.jobId}
              role="status"
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-state-info/35 bg-state-info-bg px-3.5 py-2 text-xs text-foreground"
            >
              <span className="flex min-w-0 items-center gap-2">
                <Clock className="size-3.5 shrink-0 text-state-info" aria-hidden="true" />
                <span className="truncate">
                  {job.status === "scheduled" && job.scheduledAt ? (
                    <>
                      Scheduled <strong>{job.subject || "(No subject)"}</strong> for{" "}
                      {new Date(job.scheduledAt).toLocaleString()}
                    </>
                  ) : (
                    <>
                      Sending <strong>{job.subject || "(No subject)"}</strong> to{" "}
                      {job.to.join(", ") || "recipient"}…
                    </>
                  )}
                </span>
              </span>
              <Button
                variant="outline"
                size="sm"
                disabled={cancellingJobId === job.jobId}
                onClick={() => void handleCancelSendJob(job.jobId)}
              >
                <Undo2 className="size-3.5" aria-hidden="true" />
                <span>{cancellingJobId === job.jobId ? "Cancelling…" : "Cancel Send"}</span>
              </Button>
            </div>
          ))}
        </div>
      )}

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
            title="Dismiss notice"
            onClick={() => setStatusNotice(null)}
            className="inline-flex size-7 cursor-pointer items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
          >
            <X className="size-3.5" aria-hidden="true" />
          </button>
        </div>
      )}

      {/* Split-Pane Mail Surface */}
      <div className="grid min-h-0 flex-1 grid-cols-1 overflow-hidden rounded-xl border border-border bg-card lg:grid-cols-[minmax(300px,380px)_1fr]">
        {/* Message / Drafts List */}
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
                ref={searchInputRef}
                type="search"
                value={search}
                onFocus={() => setSearchFocused(true)}
                onBlur={() => window.setTimeout(() => setSearchFocused(false), 180)}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search mail…"
                aria-label="Search mail"
                className="min-h-11 w-full rounded-lg border border-border bg-muted/35 ps-9 pe-3 text-base text-foreground placeholder:text-muted-foreground transition-colors duration-150 focus:border-ring focus:bg-background focus:outline-none md:text-sm"
              />
            </label>

            {/* FTS5 Operator Hints */}
            {(searchFocused || search.trim().length > 0) && (
              <div className="flex flex-wrap items-center gap-1">
                {SEARCH_OPERATORS.map((op) => (
                  <button
                    key={op}
                    type="button"
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => {
                      const next = search.trim() ? `${search.trim()} ${op}` : op;
                      setSearch(next);
                      searchInputRef.current?.focus();
                    }}
                    className="cursor-pointer rounded border border-border bg-muted/50 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground transition-colors duration-150 hover:border-primary/40 hover:bg-accent hover:text-foreground"
                  >
                    {op}
                  </button>
                ))}
                {search.trim().length > 0 && (
                  <span className="ms-auto text-[11px] tabular-nums text-muted-foreground">
                    {searchLoading ? "Searching…" : `${filtered.length} hit(s)`}
                  </span>
                )}
              </div>
            )}

            {/* Select All Visible Row (hidden in Drafts view or when empty) */}
            {!isDraftsView && filtered.length > 0 && (
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label className="inline-flex min-h-11 min-w-11 cursor-pointer select-none items-center gap-2 rounded-lg px-2 text-xs font-medium text-muted-foreground hover:bg-muted/60 hover:text-foreground">
                  <input
                    type="checkbox"
                    checked={allVisibleSelected}
                    onChange={toggleSelectAllVisible}
                    aria-label="Select all visible messages"
                    className="size-4 cursor-pointer rounded border-input accent-primary"
                  />
                  <span className="tabular-nums">
                    {activeBulkIds.length > 0
                      ? `${activeBulkIds.length} of ${filtered.length} selected`
                      : `Select all visible (${filtered.length})`}
                  </span>
                </label>
                <div className="flex items-center gap-1.5">
                  {isCurrentTrash && (
                    <Button
                      variant="destructive"
                      size="sm"
                      className="h-auto min-h-11 sm:min-h-9"
                      disabled={bulkPending}
                      onClick={() => {
                        setPurgeActionKind("empty-trash");
                        setPurgeTargetIds(filtered.map((m) => m.id));
                        setPurgeConfirmOpen(true);
                      }}
                    >
                      <Trash2 className="size-3.5" aria-hidden="true" />
                      <span>Empty Trash</span>
                    </Button>
                  )}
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
              </div>
            )}

            {/* Complete Bulk Action Toolbar */}
            {!isDraftsView && activeBulkIds.length > 0 && (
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
                  onClick={() => void runBulkAction("unread")}
                >
                  <Mail className="size-3.5" aria-hidden="true" />
                  <span>Unread</span>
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
                  onClick={() => void runBulkAction("inbox")}
                >
                  <Inbox className="size-3.5" aria-hidden="true" />
                  <span>Inbox</span>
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
                {customFolders.length > 0 && (
                  <select
                    aria-label="Move selected to custom folder"
                    value={bulkFolderTarget}
                    disabled={bulkPending}
                    onChange={(e) => {
                      const nextFolder = e.target.value;
                      setBulkFolderTarget(nextFolder);
                      if (nextFolder) {
                        void runBulkAction("folder", nextFolder);
                      }
                    }}
                    className="min-h-8 rounded-md border border-input bg-background px-2 text-xs text-foreground"
                  >
                    <option value="">Move to folder…</option>
                    {customFolders.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.name}
                      </option>
                    ))}
                  </select>
                )}
                {canPurgeCurrentFolder && (
                  <Button
                    variant="destructive"
                    size="sm"
                    disabled={bulkPending}
                    onClick={() => {
                      setPurgeActionKind("bulk");
                      setPurgeTargetIds(null);
                      setPurgeConfirmOpen(true);
                    }}
                  >
                    <Trash2 className="size-3.5" aria-hidden="true" />
                    <span>Purge</span>
                  </Button>
                )}
              </div>
            )}
          </div>

          <div className="min-h-0 flex-1 divide-y divide-border overflow-y-auto">
            {isDraftsView ? (
              draftsLoading ? (
                <div role="status" className="divide-y divide-border">
                  <span className="sr-only">Loading saved drafts…</span>
                  {["draft-skel-1", "draft-skel-2", "draft-skel-3", "draft-skel-4"].map((key) => (
                    <div key={key} className="flex items-start justify-between gap-3 p-3">
                      <div className="min-w-0 flex-1 space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <div className="h-3.5 w-36 animate-pulse rounded bg-muted" />
                          <div className="h-3 w-12 animate-pulse rounded bg-muted" />
                        </div>
                        <div className="h-3.5 w-48 animate-pulse rounded bg-muted/80" />
                        <div className="h-3 w-full animate-pulse rounded bg-muted/60" />
                      </div>
                      <div className="flex shrink-0 flex-col gap-1.5">
                        <div className="h-8 w-16 animate-pulse rounded-md bg-muted" />
                        <div className="h-8 w-16 animate-pulse rounded-md bg-muted/70" />
                      </div>
                    </div>
                  ))}
                </div>
              ) : drafts.length === 0 ? (
                <div className="flex flex-col items-center justify-center gap-2 px-6 py-16 text-center">
                  <PenSquare className="size-8 text-muted-foreground" aria-hidden="true" />
                  <p className="text-sm font-medium text-foreground">No saved drafts</p>
                  <p className="text-xs text-muted-foreground">
                    Drafts autosave automatically while you compose.
                  </p>
                  <div className="mt-2">
                    <Button variant="outline" size="touch" onClick={() => onOpenCompose()}>
                      <PenSquare className="size-4" aria-hidden="true" />
                      <span>Compose</span>
                    </Button>
                  </div>
                </div>
              ) : (
                drafts.map((draft) => {
                  const isSelected = activeDraft?.id === draft.id;
                  const snippet = (draft.textBody ?? draft.text ?? "").slice(0, 120);
                  return (
                    <div
                      key={draft.id}
                      className={cn(
                        "flex w-full min-w-0 items-start gap-2 p-3 transition-colors duration-150",
                        isSelected ? "bg-accent/70" : "hover:bg-muted/60",
                      )}
                    >
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedDraftId(draft.id);
                          setMobileShowReader(true);
                        }}
                        className="min-w-0 flex-1 cursor-pointer text-start"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-sm font-semibold text-foreground">
                            {draft.to.length > 0 ? `To: ${draft.to.join(", ")}` : "(No recipients)"}
                          </span>
                          <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
                            {formatTime(draft.updatedAt)}
                          </span>
                        </div>
                        <p className="mt-0.5 truncate text-sm text-foreground/90">
                          {draft.subject || "(No subject)"}
                        </p>
                        <p className="mt-0.5 line-clamp-2 text-xs text-muted-foreground">
                          {snippet || "Empty draft"}
                        </p>
                        <div className="mt-2 flex flex-wrap items-center gap-1.5">
                          <Badge tone="neutral">Draft</Badge>
                          {(draft.attachmentIds?.length ?? 0) > 0 && (
                            <Badge tone="info" className="tabular-nums">
                              <Paperclip className="size-3" aria-hidden="true" />
                              {draft.attachmentIds?.length}
                            </Badge>
                          )}
                        </div>
                      </button>
                      <div className="flex shrink-0 flex-col gap-1">
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => handleResumeDraft(draft)}
                        >
                          Resume
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={deletingDraftId === draft.id}
                          onClick={() => setPendingDeleteDraft(draft)}
                        >
                          Delete
                        </Button>
                      </div>
                    </div>
                  );
                })
              )
            ) : filtered.length === 0 ? (
              <div className="flex flex-col items-center justify-center gap-2 px-6 py-16 text-center">
                {isSearching ? (
                  <>
                    <Search className="size-8 text-muted-foreground" aria-hidden="true" />
                    <p className="break-words text-sm font-medium text-foreground">
                      No messages match &quot;{search.trim()}&quot;
                    </p>
                    <p className="text-xs text-muted-foreground">
                      Check your spelling or try a different search term.
                    </p>
                    <div className="mt-2">
                      <Button variant="outline" size="touch" onClick={() => setSearch("")}>
                        <span>Clear search</span>
                      </Button>
                    </div>
                  </>
                ) : (
                  <>
                    <MailOpen className="size-8 text-muted-foreground" aria-hidden="true" />
                    <p className="text-sm font-medium text-foreground">No messages in this view</p>
                    <p className="text-xs text-muted-foreground">
                      Switch folders or compose a new message.
                    </p>
                    <div className="mt-2">
                      {activeFolder === "inbox" ||
                      activeFolder === "drafts" ||
                      activeFolder === "sent" ? (
                        <Button variant="outline" size="touch" onClick={() => onOpenCompose()}>
                          <PenSquare className="size-4" aria-hidden="true" />
                          <span>Compose</span>
                        </Button>
                      ) : (
                        <Button
                          variant="outline"
                          size="touch"
                          onClick={() => onSelectFolder("inbox")}
                        >
                          <Inbox className="size-4" aria-hidden="true" />
                          <span>Back to Inbox</span>
                        </Button>
                      )}
                    </div>
                  </>
                )}
              </div>
            ) : (
              filtered.map((msg) => {
                const isSelected = activeMessage?.id === msg.id;
                const isChecked = selectedBulkSet.has(msg.id);
                const snoozedUntil = snoozedUntilById[msg.id] ?? msg.snoozedUntil;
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
                    <label className="flex min-h-11 min-w-11 shrink-0 cursor-pointer items-center justify-center rounded-md hover:bg-muted">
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
                      title={msg.starred ? "Remove star" : "Star message"}
                      onClick={() => void updateMessageFlags(msg.id, { starred: !msg.starred })}
                      className="flex min-h-11 min-w-11 shrink-0 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground"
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
                      aria-label={`Open message: ${msg.subject}`}
                      onClick={() => {
                        selectMessage(msg);
                        setMobileShowReader(true);
                        setSpamPanelOpen(false);
                        setLabelPopoverOpen(false);
                        setMoreMenuOpen(false);
                        setSenderPopoverMsgId(null);
                        if (!msg.read) void updateMessageFlags(msg.id, { read: true });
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
                        <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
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

            {/* Cursor Pagination Load More Button */}
            {!isDraftsView && canLoadMore && (
              <div className="p-3">
                <Button
                  variant="outline"
                  size="touch"
                  disabled={isCurrentlyLoadingMore}
                  onClick={() => {
                    if (isSearching) {
                      void handleLoadMoreSearch();
                    } else {
                      void onLoadMore?.();
                    }
                  }}
                  className="w-full justify-center"
                >
                  {isCurrentlyLoadingMore ? (
                    <>
                      <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                      <span>Loading more…</span>
                    </>
                  ) : (
                    <span>Load More</span>
                  )}
                </Button>
              </div>
            )}
          </div>
        </section>

        {/* Message / Draft Reader */}
        <section
          aria-label="Message reader"
          className={cn(
            "relative flex min-h-0 min-w-0 flex-col bg-background/40",
            !mobileShowReader && "hidden lg:flex",
          )}
        >
          {isDraftsView ? (
            !activeDraft ? (
              <div className="flex flex-1 flex-col items-center justify-center p-8 text-center">
                <PenSquare className="size-10 text-muted-foreground" aria-hidden="true" />
                <p className="mt-3 text-sm font-medium text-foreground">
                  Select a draft to resume or compose a new message
                </p>
              </div>
            ) : (
              <div className="flex min-h-0 flex-1 flex-col">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
                  <div className="flex items-center gap-2">
                    <Button
                      variant="ghost"
                      size="icon-touch"
                      className="lg:hidden"
                      aria-label="Back to message list"
                      title="Back to message list"
                      onClick={() => setMobileShowReader(false)}
                    >
                      <ArrowLeft className="size-4" aria-hidden="true" />
                    </Button>
                    <Badge tone="info">Draft</Badge>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="primary"
                      size="touch"
                      onClick={() => handleResumeDraft(activeDraft)}
                    >
                      <PenSquare className="size-4" aria-hidden="true" />
                      <span>Resume Draft</span>
                    </Button>
                    <Button
                      variant="destructive"
                      size="touch"
                      disabled={deletingDraftId === activeDraft.id}
                      onClick={() => setPendingDeleteDraft(activeDraft)}
                    >
                      <Trash2 className="size-4" aria-hidden="true" />
                      <span>Delete Draft</span>
                    </Button>
                  </div>
                </div>
                <div className="min-h-0 flex-1 overflow-y-auto p-4 sm:p-5">
                  <h2 className="break-words text-lg font-semibold text-foreground">
                    {activeDraft.subject || "(No subject)"}
                  </h2>
                  <div className="mt-3 space-y-1 rounded-lg border border-border bg-card p-3 text-xs text-muted-foreground">
                    <p>To: {activeDraft.to.join(", ") || "(None)"}</p>
                    {activeDraft.cc.length > 0 && <p>Cc: {activeDraft.cc.join(", ")}</p>}
                    {activeDraft.bcc.length > 0 && <p>Bcc: {activeDraft.bcc.join(", ")}</p>}
                    <p>Last saved: {new Date(activeDraft.updatedAt).toLocaleString()}</p>
                  </div>
                  <div className="mt-4 break-words whitespace-pre-wrap text-sm leading-relaxed text-foreground">
                    {activeDraft.textBody ?? activeDraft.text ?? "(Empty draft)"}
                  </div>
                </div>
              </div>
            )
          ) : !activeMessage ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-1.5 p-8 text-center">
              <img
                src="/logos/mail.webp"
                alt=""
                width={48}
                height={48}
                className="size-12 object-contain opacity-90"
              />
              <p className="mt-2 text-sm font-medium text-foreground">Select a message to read</p>
              <p className="max-w-xs text-xs text-muted-foreground">
                Choose a conversation from the list, or press C to compose a new message.
              </p>
            </div>
          ) : (
            <>
              {/* Reader Action Toolbar */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Button
                    variant="ghost"
                    size="icon-touch"
                    className="lg:hidden"
                    aria-label="Back to message list"
                    title="Back to message list"
                    onClick={() => setMobileShowReader(false)}
                  >
                    <ArrowLeft className="size-4" aria-hidden="true" />
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-auto min-h-11 sm:min-h-9"
                    onClick={() => openReply(activeMessage, false)}
                  >
                    <Reply className="size-3.5" aria-hidden="true" />
                    <span>Reply</span>
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-auto min-h-11 sm:min-h-9"
                    onClick={() => openReply(activeMessage, true)}
                  >
                    <ReplyAll className="size-3.5" aria-hidden="true" />
                    <span>Reply All</span>
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-auto min-h-11 sm:min-h-9"
                    onClick={() => openForward(activeMessage)}
                  >
                    <Forward className="size-3.5" aria-hidden="true" />
                    <span>Forward</span>
                  </Button>

                  {isCurrentTrash ||
                  activeFolder === "spam" ||
                  isArchiveFolder(activeFolder) ||
                  activeMessage.status === "trashed" ||
                  activeMessage.status === "spam" ||
                  activeMessage.status === "archived" ? (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-auto min-h-11 sm:min-h-9"
                      onClick={() =>
                        void updateMessageFlags(activeMessage.id, {
                          status: "received",
                          folderId: null,
                        })
                      }
                    >
                      <Inbox className="size-3.5" aria-hidden="true" />
                      <span>Restore to Inbox</span>
                    </Button>
                  ) : (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-auto min-h-11 sm:min-h-9"
                      onClick={() =>
                        void updateMessageFlags(activeMessage.id, { status: "archived" })
                      }
                    >
                      <Archive className="size-3.5" aria-hidden="true" />
                      <span>Archive</span>
                    </Button>
                  )}

                  {!isCurrentTrash && activeMessage.status !== "trashed" && (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-auto min-h-11 sm:min-h-9"
                      onClick={() =>
                        void updateMessageFlags(activeMessage.id, { status: "trashed" })
                      }
                    >
                      <Trash2 className="size-3.5" aria-hidden="true" />
                      <span>Trash</span>
                    </Button>
                  )}

                  {(canPurgeCurrentFolder ||
                    activeMessage.status === "trashed" ||
                    activeMessage.status === "spam") && (
                    <Button
                      variant="destructive"
                      size="sm"
                      className="h-auto min-h-11 sm:min-h-9"
                      disabled={purgingSingleId === activeMessage.id}
                      onClick={() => {
                        setPurgeActionKind("single");
                        setPurgeTargetIds([activeMessage.id]);
                        setPurgeConfirmOpen(true);
                      }}
                    >
                      <Trash2 className="size-3.5" aria-hidden="true" />
                      <span>
                        {purgingSingleId === activeMessage.id ? "Purging…" : "Purge Permanently"}
                      </span>
                    </Button>
                  )}

                  {/* Layer 2 More Actions Popover + Labels Popover */}
                  <div ref={moreMenuRef} className="relative">
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-auto min-h-11 sm:min-h-9"
                      aria-label="More message actions"
                      title="More message actions"
                      aria-haspopup="menu"
                      aria-expanded={moreMenuOpen}
                      onClick={() => {
                        setMoreMenuOpen((v) => !v);
                        setLabelPopoverOpen(false);
                      }}
                    >
                      <MoreHorizontal className="size-4" aria-hidden="true" />
                      <span>More</span>
                    </Button>

                    {moreMenuOpen && (
                      <div
                        role="menu"
                        aria-label="More message actions"
                        className="absolute end-0 top-full z-30 mt-1 w-60 max-w-[calc(100vw-2rem)] rounded-xl border border-border bg-popover p-1.5 text-popover-foreground shadow-lg sm:start-0 sm:end-auto"
                      >
                        <button
                          type="button"
                          role="menuitem"
                          onClick={() => {
                            setMoreMenuOpen(false);
                            void updateMessageFlags(activeMessage.id, {
                              read: !activeMessage.read,
                            });
                          }}
                          className="flex min-h-11 w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 text-start text-xs font-medium text-foreground transition-colors duration-150 hover:bg-accent sm:min-h-9"
                        >
                          {activeMessage.read ? (
                            <Mail className="size-3.5 text-muted-foreground" aria-hidden="true" />
                          ) : (
                            <MailCheck
                              className="size-3.5 text-muted-foreground"
                              aria-hidden="true"
                            />
                          )}
                          <span>{activeMessage.read ? "Mark Unread" : "Mark Read"}</span>
                        </button>

                        <button
                          type="button"
                          role="menuitem"
                          onClick={() => {
                            setMoreMenuOpen(false);
                            void handleSnoozeOneDay(activeMessage);
                          }}
                          className="flex min-h-11 w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 text-start text-xs font-medium text-foreground transition-colors duration-150 hover:bg-accent sm:min-h-9"
                        >
                          <Clock className="size-3.5 text-muted-foreground" aria-hidden="true" />
                          <span>Snooze 1 day</span>
                        </button>

                        <button
                          type="button"
                          role="menuitem"
                          onClick={() => {
                            setMoreMenuOpen(false);
                            setLabelPopoverOpen(true);
                          }}
                          className="flex min-h-11 w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 text-start text-xs font-medium text-foreground transition-colors duration-150 hover:bg-accent sm:min-h-9"
                        >
                          <Tag className="size-3.5 text-muted-foreground" aria-hidden="true" />
                          <span>Labels</span>
                        </button>

                        <div className="px-2 py-1.5">
                          <div className="relative flex items-center">
                            <FolderInput
                              className="pointer-events-none absolute start-2.5 size-3.5 text-muted-foreground"
                              aria-hidden="true"
                            />
                            <select
                              aria-label="Move message to folder"
                              value=""
                              onChange={(e) => {
                                const target = e.target.value;
                                if (!target) return;
                                setMoreMenuOpen(false);
                                if (target === "__inbox") {
                                  void updateMessageFlags(activeMessage.id, {
                                    status: "received",
                                    folderId: null,
                                  });
                                } else if (target === "__archive") {
                                  void updateMessageFlags(activeMessage.id, {
                                    status: "archived",
                                  });
                                } else if (target === "__trash") {
                                  void updateMessageFlags(activeMessage.id, {
                                    status: "trashed",
                                  });
                                } else {
                                  void updateMessageFlags(activeMessage.id, {
                                    status: "received",
                                    folderId: target,
                                  });
                                }
                              }}
                              className="min-h-11 w-full cursor-pointer rounded-md border border-border bg-background ps-8 pe-2 text-base text-foreground transition-colors duration-150 hover:bg-muted sm:min-h-9 md:text-xs"
                            >
                              <option value="">Move to folder…</option>
                              <option value="__inbox">Inbox</option>
                              <option value="__archive">Archive</option>
                              <option value="__trash">Trash</option>
                              {customFolders.map((f) => (
                                <option key={f.id} value={f.id}>
                                  {f.name}
                                </option>
                              ))}
                            </select>
                          </div>
                        </div>

                        <hr className="my-1 border-border" />

                        <button
                          type="button"
                          role="menuitem"
                          onClick={() => {
                            setMoreMenuOpen(false);
                            void updateMessageFlags(activeMessage.id, {
                              status: activeMessage.status === "spam" ? "received" : "spam",
                            });
                          }}
                          className="flex min-h-11 w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 text-start text-xs font-medium text-foreground transition-colors duration-150 hover:bg-accent sm:min-h-9"
                        >
                          <ShieldAlert
                            className="size-3.5 text-muted-foreground"
                            aria-hidden="true"
                          />
                          <span>
                            {activeMessage.status === "spam" ? "Not Spam" : "Report Spam"}
                          </span>
                        </button>

                        <button
                          type="button"
                          role="menuitem"
                          onClick={() => {
                            setMoreMenuOpen(false);
                            void handleDownloadEml(activeMessage);
                          }}
                          className="flex min-h-11 w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 text-start text-xs font-medium text-foreground transition-colors duration-150 hover:bg-accent sm:min-h-9"
                        >
                          <Download className="size-3.5 text-muted-foreground" aria-hidden="true" />
                          <span>Download .eml</span>
                        </button>

                        {activeMessage.direction === "inbound" && (
                          <button
                            type="button"
                            role="menuitem"
                            disabled={blockingSender || activeSenderBlocked}
                            onClick={() => {
                              setMoreMenuOpen(false);
                              setPendingBlockSender(activeMessage);
                            }}
                            className="flex min-h-11 w-full cursor-pointer items-center gap-2 rounded-lg px-2.5 text-start text-xs font-medium text-destructive transition-colors duration-150 hover:bg-destructive/10 disabled:cursor-not-allowed disabled:opacity-50 sm:min-h-9"
                          >
                            <Ban className="size-3.5" aria-hidden="true" />
                            <span>{activeSenderBlocked ? "Sender Blocked" : "Block Sender"}</span>
                          </button>
                        )}
                      </div>
                    )}

                    {labelPopoverOpen && (
                      <div
                        role="dialog"
                        aria-label="Manage message labels"
                        className="absolute end-0 top-full z-30 mt-1 w-60 max-w-[calc(100vw-2rem)] rounded-xl border border-border bg-popover p-2.5 text-popover-foreground shadow-lg sm:start-0 sm:end-auto"
                      >
                        <div className="mb-2 flex items-center justify-between">
                          <span className="text-xs font-semibold">Apply Labels</span>
                          <button
                            type="button"
                            aria-label="Close labels popover"
                            title="Close labels popover"
                            onClick={() => setLabelPopoverOpen(false)}
                            className="inline-flex size-8 cursor-pointer items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
                          >
                            <X className="size-3.5" aria-hidden="true" />
                          </button>
                        </div>
                        <div className="max-h-40 space-y-1 overflow-y-auto">
                          {allAvailableLabelNames.length === 0 ? (
                            <p className="py-1 text-xs text-muted-foreground">No labels yet.</p>
                          ) : (
                            allAvailableLabelNames.map((labelName) => {
                              const applied = activeMessage.labels.some(
                                (l) => l.toLowerCase() === labelName.toLowerCase(),
                              );
                              return (
                                <button
                                  key={labelName}
                                  type="button"
                                  onClick={() =>
                                    void handleToggleMessageLabel(activeMessage, labelName)
                                  }
                                  className="flex min-h-11 w-full cursor-pointer items-center justify-between rounded-md px-2 text-xs text-foreground transition-colors duration-150 hover:bg-accent sm:min-h-9"
                                >
                                  <span className="truncate">{labelName}</span>
                                  {applied && (
                                    <Check
                                      className="size-3.5 shrink-0 text-primary"
                                      aria-hidden="true"
                                    />
                                  )}
                                </button>
                              );
                            })
                          )}
                        </div>
                        <form
                          onSubmit={(e) => {
                            e.preventDefault();
                            if (!newLabelInput.trim()) return;
                            void handleToggleMessageLabel(activeMessage, newLabelInput);
                            setNewLabelInput("");
                          }}
                          className="mt-2 flex items-center gap-1 border-t border-border pt-2"
                        >
                          <input
                            type="text"
                            value={newLabelInput}
                            onChange={(e) => setNewLabelInput(e.target.value)}
                            placeholder="Add label…"
                            aria-label="New label name"
                            className="min-h-11 min-w-0 flex-1 rounded-md border border-input bg-background px-2 text-base text-foreground sm:min-h-9 md:text-xs"
                          />
                          <button
                            type="submit"
                            aria-label="Add label"
                            title="Add label"
                            className="inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-md bg-primary text-primary-foreground sm:min-h-9 sm:min-w-9"
                          >
                            <Plus className="size-3.5" aria-hidden="true" />
                          </button>
                        </form>
                      </div>
                    )}
                  </div>
                </div>

                {/* Honest Clickable Security & Spam Pill */}
                {(() => {
                  const { spf, dkim, dmarc } = activeMessage.authSummary;
                  const hasAuthFail = spf === "fail" || dkim === "fail" || dmarc === "fail";
                  const isSenderVerified = dmarc === "pass" && spf !== "fail" && dkim !== "fail";
                  const showSpamSuffix =
                    activeMessage.spamScore > 0 || activeMessage.spamVerdict !== "inbox";
                  const pillLabel = hasAuthFail
                    ? "Auth warning"
                    : isSenderVerified
                      ? "Sender verified"
                      : "Unverified";
                  return (
                    <button
                      type="button"
                      aria-expanded={spamPanelOpen}
                      title="Inspect sender authentication and spam details"
                      onClick={() => setSpamPanelOpen((v) => !v)}
                      className={cn(
                        "inline-flex min-h-11 cursor-pointer items-center gap-1.5 rounded-full border px-3 text-xs font-medium tabular-nums transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring sm:min-h-9",
                        hasAuthFail
                          ? "border-state-warning/40 bg-state-warning-bg text-foreground hover:bg-state-warning-bg/80"
                          : isSenderVerified
                            ? "border-state-success/35 bg-state-success-bg text-state-success hover:opacity-90"
                            : "border-border bg-muted/50 text-muted-foreground hover:bg-muted hover:text-foreground",
                      )}
                    >
                      {isSenderVerified && !hasAuthFail ? (
                        <ShieldCheck className="size-3.5 shrink-0" aria-hidden="true" />
                      ) : (
                        <ShieldAlert
                          className={cn(
                            "size-3.5 shrink-0",
                            hasAuthFail ? "text-state-warning" : "text-muted-foreground",
                          )}
                          aria-hidden="true"
                        />
                      )}
                      <span>
                        {pillLabel}
                        {showSpamSuffix ? ` · Spam ${activeMessage.spamScore}` : ""}
                      </span>
                      {spamPanelOpen ? (
                        <ChevronDown className="size-3 shrink-0" aria-hidden="true" />
                      ) : (
                        <ChevronRight className="size-3 shrink-0" aria-hidden="true" />
                      )}
                    </button>
                  );
                })()}
              </div>

              <div data-mail-reader-scroll="" className="min-h-0 flex-1 overflow-y-auto p-4 sm:p-5">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <h2 className="min-w-0 flex-1 break-words text-lg font-semibold tracking-tight text-foreground">
                    {activeMessage.subject}
                  </h2>
                  <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                    {activeUnsubscribeUrl && (
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-auto min-h-11 sm:min-h-9"
                        onClick={() => setUnsubscribeModalUrl(activeUnsubscribeUrl)}
                      >
                        <ExternalLink className="size-3.5" aria-hidden="true" />
                        <span>Unsubscribe</span>
                      </Button>
                    )}
                    {activeMessage.direction === "inbound" && (
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-auto min-h-11 sm:min-h-9"
                        disabled={blockingSender || activeSenderBlocked}
                        onClick={() => setPendingBlockSender(activeMessage)}
                      >
                        <Ban className="size-3.5" aria-hidden="true" />
                        <span>{activeSenderBlocked ? "Sender Blocked" : "Block Sender"}</span>
                      </Button>
                    )}
                  </div>
                </div>

                {/* Expandable Spam Analysis Panel */}
                {spamPanelOpen && (
                  <section
                    aria-label="Spam analysis details"
                    className="mt-3 space-y-2 rounded-lg border border-border bg-muted/30 p-3.5 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold tabular-nums text-foreground">
                        Spam Analysis · Score {activeMessage.spamScore}/100 · Verdict:{" "}
                        <span className="uppercase">{activeMessage.spamVerdict}</span>
                      </span>
                      <div className="flex flex-wrap gap-1.5">
                        <Badge
                          tone={
                            activeMessage.authSummary.spf === "pass"
                              ? "success"
                              : activeMessage.authSummary.spf === "fail"
                                ? "warning"
                                : "neutral"
                          }
                        >
                          SPF: {activeMessage.authSummary.spf}
                        </Badge>
                        <Badge
                          tone={
                            activeMessage.authSummary.dkim === "pass"
                              ? "success"
                              : activeMessage.authSummary.dkim === "fail"
                                ? "warning"
                                : "neutral"
                          }
                        >
                          DKIM: {activeMessage.authSummary.dkim}
                        </Badge>
                        <Badge
                          tone={
                            activeMessage.authSummary.dmarc === "pass"
                              ? "success"
                              : activeMessage.authSummary.dmarc === "fail"
                                ? "warning"
                                : "neutral"
                          }
                        >
                          DMARC: {activeMessage.authSummary.dmarc}
                        </Badge>
                      </div>
                    </div>
                    {activeMessage.spamReasons && activeMessage.spamReasons.length > 0 ? (
                      <ul className="list-disc space-y-0.5 ps-5 text-muted-foreground">
                        {activeMessage.spamReasons.map((reason) => (
                          <li key={reason}>{reason}</li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-muted-foreground">
                        No itemized spam risk signals recorded for this message.
                      </p>
                    )}
                  </section>
                )}

                {/* Active Labels Row */}
                {activeMessage.labels.length > 0 && (
                  <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                    {activeMessage.labels.map((lbl) => (
                      <Badge key={lbl} tone="primary">
                        <span>{lbl}</span>
                        <button
                          type="button"
                          aria-label={`Remove label ${lbl}`}
                          title={`Remove label ${lbl}`}
                          onClick={() => void handleToggleMessageLabel(activeMessage, lbl)}
                          className="ms-1 cursor-pointer opacity-75 hover:opacity-100"
                        >
                          <X className="size-3" aria-hidden="true" />
                        </button>
                      </Badge>
                    ))}
                  </div>
                )}

                {(snoozedUntilById[activeMessage.id] || activeMessage.snoozedUntil) && (
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-state-info/30 bg-state-info-bg px-3.5 py-2 text-xs text-foreground">
                    <span className="flex items-center gap-1.5">
                      <Clock className="size-3.5 text-state-info" aria-hidden="true" />
                      <span>
                        Snoozed until{" "}
                        {new Date(
                          snoozedUntilById[activeMessage.id] ?? activeMessage.snoozedUntil ?? "",
                        ).toLocaleString()}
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
                        void updateMessageFlags(activeMessage.id, { snoozedUntil: null });
                      }}
                    >
                      Wake now
                    </Button>
                  </div>
                )}

                {/* Scheduled / Pending Send Cancel Bar inside Reader */}
                {activeMessagePendingJob && (
                  <div
                    role="status"
                    className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-state-warning/35 bg-state-warning-bg px-3.5 py-2.5 text-xs text-foreground"
                  >
                    <span className="flex items-center gap-2">
                      <Clock className="size-4 shrink-0 text-state-warning" aria-hidden="true" />
                      <span>
                        {activeMessagePendingJob.scheduledAt
                          ? `Scheduled to send on ${new Date(activeMessagePendingJob.scheduledAt).toLocaleString()}`
                          : "Queued for delivery — undo send available"}
                      </span>
                    </span>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={cancellingJobId === activeMessagePendingJob.jobId}
                      onClick={() => void handleCancelSendJob(activeMessagePendingJob.jobId)}
                    >
                      <Undo2 className="size-3.5" aria-hidden="true" />
                      <span>
                        {cancellingJobId === activeMessagePendingJob.jobId
                          ? "Cancelling…"
                          : "Cancel Send"}
                      </span>
                    </Button>
                  </div>
                )}

                {/* Interactive In-Mail Calendar Invite Preview & RSVP Card */}
                {rsvpLoadingMsgId === activeMessage.id && !activeMessageInvite ? (
                  <div className="mt-3 flex items-center gap-2 rounded-xl border border-border bg-card px-4 py-3 text-xs text-muted-foreground">
                    <Loader2 className="size-4 animate-spin text-primary" aria-hidden="true" />
                    <span>Loading calendar invitation details…</span>
                  </div>
                ) : activeMessageInvite ? (
                  <section
                    aria-label="Calendar invitation"
                    className="mt-3 rounded-xl border border-primary/25 bg-card p-4 shadow-xs"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="flex min-w-0 items-start gap-2.5">
                        <div className="mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg bg-accent text-primary">
                          <Calendar className="size-4" aria-hidden="true" />
                        </div>
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <h3 className="break-words text-sm font-semibold text-foreground">
                              {activeMessageInvite.summary}
                            </h3>
                            <Badge
                              tone={
                                activeMessageInvite.currentStatus === "accepted"
                                  ? "success"
                                  : activeMessageInvite.currentStatus === "declined"
                                    ? "destructive"
                                    : activeMessageInvite.currentStatus === "tentative"
                                      ? "warning"
                                      : "info"
                              }
                            >
                              {activeMessageInvite.currentStatus === "accepted"
                                ? "Accepted"
                                : activeMessageInvite.currentStatus === "tentative"
                                  ? "Tentative"
                                  : activeMessageInvite.currentStatus === "declined"
                                    ? "Declined"
                                    : "Pending RSVP"}
                            </Badge>
                          </div>
                          {activeMessageInvite.startsAt && (
                            <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
                              <Clock className="size-3.5 shrink-0" aria-hidden="true" />
                              <span>
                                {formatInviteRange(
                                  activeMessageInvite.startsAt,
                                  activeMessageInvite.endsAt,
                                )}
                              </span>
                            </p>
                          )}
                          {activeMessageInvite.location && (
                            <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
                              <MapPin className="size-3.5 shrink-0" aria-hidden="true" />
                              <span className="break-words">{activeMessageInvite.location}</span>
                            </p>
                          )}
                          {activeMessageInvite.organizer?.email && (
                            <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
                              <User className="size-3.5 shrink-0" aria-hidden="true" />
                              <span className="break-words">
                                Organizer:{" "}
                                {activeMessageInvite.organizer.name
                                  ? `${activeMessageInvite.organizer.name} <${activeMessageInvite.organizer.email}>`
                                  : activeMessageInvite.organizer.email}
                              </span>
                            </p>
                          )}
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Button
                          variant={
                            activeMessageInvite.currentStatus === "accepted" ? "primary" : "outline"
                          }
                          size="touch"
                          disabled={rsvpSubmittingStatus !== null}
                          onClick={() => void handleRsvpSubmit(activeMessage, "accepted")}
                        >
                          <Check className="size-3.5" aria-hidden="true" />
                          <span>{rsvpSubmittingStatus === "accepted" ? "Sending…" : "Accept"}</span>
                        </Button>
                        <Button
                          variant={
                            activeMessageInvite.currentStatus === "tentative"
                              ? "secondary"
                              : "outline"
                          }
                          size="touch"
                          disabled={rsvpSubmittingStatus !== null}
                          onClick={() => void handleRsvpSubmit(activeMessage, "tentative")}
                        >
                          <span>
                            {rsvpSubmittingStatus === "tentative" ? "Sending…" : "Tentative"}
                          </span>
                        </Button>
                        <Button
                          variant={
                            activeMessageInvite.currentStatus === "declined"
                              ? "destructive"
                              : "outline"
                          }
                          size="touch"
                          disabled={rsvpSubmittingStatus !== null}
                          onClick={() => void handleRsvpSubmit(activeMessage, "declined")}
                        >
                          <X className="size-3.5" aria-hidden="true" />
                          <span>
                            {rsvpSubmittingStatus === "declined" ? "Sending…" : "Decline"}
                          </span>
                        </Button>
                      </div>
                    </div>
                  </section>
                ) : null}

                {/* Conversation Thread View OR Single Message View */}
                {conversationMode && threadLoading ? (
                  <div className="mt-4 text-xs text-muted-foreground">
                    Loading conversation thread…
                  </div>
                ) : conversationMode && threadMessages && threadMessages.length > 0 ? (
                  <section className="mt-4 space-y-3" aria-label="Conversation thread">
                    <div className="flex items-center justify-between text-xs text-muted-foreground">
                      <span>
                        {threadMessages.length} message{threadMessages.length === 1 ? "" : "s"} in
                        conversation
                      </span>
                    </div>
                    {threadMessages.map((threadMsg, idx) => {
                      const isExpanded =
                        expandedThreadIds[threadMsg.id] ?? idx === threadMessages.length - 1;
                      return (
                        <article
                          key={threadMsg.id}
                          className="rounded-xl border border-border bg-card"
                        >
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedThreadIds((prev) => ({
                                ...prev,
                                [threadMsg.id]: !isExpanded,
                              }))
                            }
                            className="flex min-h-11 w-full cursor-pointer items-center justify-between gap-2 rounded-xl px-3.5 py-2.5 text-start transition-colors duration-150 hover:bg-muted/40"
                          >
                            <div className="min-w-0 flex-1">
                              <p className="truncate text-sm font-medium text-foreground">
                                {threadMsg.fromName}{" "}
                                <span className="font-normal text-muted-foreground">
                                  &lt;{threadMsg.fromAddress}&gt;
                                </span>
                              </p>
                              {!isExpanded && (
                                <p className="mt-0.5 truncate text-xs text-muted-foreground">
                                  {threadMsg.snippet}
                                </p>
                              )}
                            </div>
                            <div className="flex shrink-0 items-center gap-2 text-xs text-muted-foreground">
                              <span>{new Date(threadMsg.receivedAt).toLocaleString()}</span>
                              {isExpanded ? (
                                <ChevronDown className="size-4" aria-hidden="true" />
                              ) : (
                                <ChevronRight className="size-4" aria-hidden="true" />
                              )}
                            </div>
                          </button>

                          {isExpanded && (
                            <div className="space-y-3 border-t border-border px-4 py-3.5">
                              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                                <div className="min-w-0 space-y-0.5">
                                  <div>{renderSenderTriggerAndPopover(threadMsg)}</div>
                                  <p className="break-words">
                                    To: {threadMsg.to.join(", ")}
                                    {threadMsg.cc.length > 0
                                      ? ` · Cc: ${threadMsg.cc.join(", ")}`
                                      : ""}
                                  </p>
                                </div>
                                <div className="flex items-center gap-1">
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    onClick={() => openReply(threadMsg, false)}
                                  >
                                    <Reply className="size-3.5" aria-hidden="true" />
                                    <span>Reply</span>
                                  </Button>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    onClick={() => openForward(threadMsg)}
                                  >
                                    <Forward className="size-3.5" aria-hidden="true" />
                                    <span>Forward</span>
                                  </Button>
                                </div>
                              </div>
                              {renderMessageBody(threadMsg)}
                            </div>
                          )}
                        </article>
                      );
                    })}
                  </section>
                ) : (
                  <>
                    <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card p-3">
                      <div className="min-w-0">
                        {renderSenderTriggerAndPopover(activeMessage)}
                        <p className="break-words text-xs text-muted-foreground">
                          To: {activeMessage.to.join(", ")}
                          {activeMessage.cc.length > 0
                            ? ` · Cc: ${activeMessage.cc.join(", ")}`
                            : ""}
                        </p>
                      </div>
                      <span className="text-xs text-muted-foreground">
                        {new Date(activeMessage.receivedAt).toLocaleString()}
                      </span>
                    </div>

                    <div className="mt-4">{renderMessageBody(activeMessage)}</div>
                  </>
                )}

                {activeMessage.attachments.length > 0 && (
                  <div className="mt-6 border-t border-border pt-4">
                    <p className="mb-2 text-xs font-semibold uppercase tracking-wide tabular-nums text-muted-foreground">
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
                              <span className="shrink-0 tabular-nums text-muted-foreground">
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
                              title={`Download ${att.filename}`}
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

      {/* Attachment Preview Modal (Images, PDF, Plain Text) */}
      <Modal
        open={previewAttachment !== null}
        onClose={() => setPreviewAttachment(null)}
        title={previewAttachment?.attachment.filename ?? "Attachment Preview"}
        description={
          previewAttachment
            ? `From "${previewAttachment.messageSubject}" · Safe preview`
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
            {previewLoading ? (
              <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-border bg-background/70 px-6 py-8 text-center text-xs text-muted-foreground">
                Loading preview…
              </div>
            ) : previewBlobUrl ? (
              <div className="flex flex-col items-center justify-center rounded-xl border border-border bg-background/70 p-4">
                <img
                  src={previewBlobUrl}
                  alt={previewAttachment.attachment.filename}
                  className="max-h-72 max-w-full rounded-lg border border-border object-contain"
                />
              </div>
            ) : previewPdfUrl ? (
              <div className="overflow-hidden rounded-xl border border-border bg-background">
                <iframe
                  src={previewPdfUrl}
                  title={`PDF preview: ${previewAttachment.attachment.filename}`}
                  className="h-[440px] w-full border-0"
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
                <p className="mt-3 text-sm font-medium text-foreground">Preview unavailable</p>
                <p className="mt-1 max-w-sm text-xs text-muted-foreground">
                  Preview unavailable for this file type. Download the file to open it on your
                  device.
                </p>
              </div>
            )}

            <dl className="grid grid-cols-1 gap-2 rounded-lg border border-border bg-muted/30 p-3.5 text-xs sm:grid-cols-3">
              <div>
                <dt className="text-muted-foreground">Filename</dt>
                <dd className="mt-0.5 break-all font-medium text-foreground">
                  {previewAttachment.attachment.filename}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">File type</dt>
                <dd className="mt-0.5 font-mono font-medium text-foreground">
                  {previewAttachment.attachment.mimeType}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Size</dt>
                <dd className="mt-0.5 font-medium tabular-nums text-foreground">
                  {formatBytes(previewAttachment.attachment.sizeBytes)}
                </dd>
              </div>
            </dl>

            <div className="flex items-center gap-2 rounded-lg border border-state-info/30 bg-state-info-bg px-3 py-2 text-xs text-muted-foreground">
              <ShieldCheck className="size-4 shrink-0 text-state-info" aria-hidden="true" />
              <span>Files are checked before opening and never run scripts in your browser.</span>
            </div>
          </div>
        )}
      </Modal>

      {/* List-Unsubscribe Confirmation Modal */}
      <Modal
        open={unsubscribeModalUrl !== null}
        onClose={() => setUnsubscribeModalUrl(null)}
        title="Confirm Unsubscribe Link"
        description="Review the destination below before opening this link."
        footer={
          <>
            <Button
              variant="primary"
              size="touch"
              onClick={() => {
                if (unsubscribeModalUrl) {
                  window.open(unsubscribeModalUrl, "_blank", "noopener,noreferrer");
                }
                setUnsubscribeModalUrl(null);
              }}
            >
              <ExternalLink className="size-4" aria-hidden="true" />
              <span>
                {unsubscribeModalUrl?.toLowerCase().startsWith("mailto:")
                  ? "Open Mail Client"
                  : "Open in New Tab"}
              </span>
            </Button>
            <Button variant="outline" size="touch" onClick={() => setUnsubscribeModalUrl(null)}>
              Cancel
            </Button>
          </>
        }
      >
        <div className="space-y-3 text-xs">
          <p className="text-muted-foreground">
            The sender provided this link to unsubscribe from their mailing list. It opens in a new
            tab without sharing your activity.
          </p>
          <div className="break-all rounded-lg border border-border bg-muted/40 p-3 font-mono text-foreground">
            {unsubscribeModalUrl}
          </div>
        </div>
      </Modal>

      {/* Single / Bulk Purge & Empty Trash Confirmation Modal */}
      <Modal
        open={purgeConfirmOpen}
        onClose={() => {
          setPurgeConfirmOpen(false);
          setPurgeTargetIds(null);
        }}
        size="sm"
        title={
          effectivePurgeIds.length === 1 && purgeActionKind !== "empty-trash"
            ? "Permanently Purge Message?"
            : purgeActionKind === "empty-trash"
              ? "Empty Trash Permanently?"
              : "Permanently Purge Messages?"
        }
        description={
          effectivePurgeIds.length === 1
            ? "This action permanently deletes this message and cannot be undone."
            : "This action permanently deletes the selected messages and cannot be undone."
        }
        footer={
          <>
            <Button
              variant="destructive"
              size="touch"
              disabled={bulkPending || purgingSingleId !== null || effectivePurgeIds.length === 0}
              onClick={() => {
                const idsToPurge = effectivePurgeIds;
                const kind = purgeActionKind;
                const singleTarget = singlePurgeMessage;
                setPurgeConfirmOpen(false);
                setPurgeTargetIds(null);
                if (kind === "single" && singleTarget) {
                  void handlePurgeMessage(singleTarget);
                } else {
                  void runBulkAction("purge", undefined, idsToPurge);
                }
              }}
            >
              <Trash2 className="size-4" aria-hidden="true" />
              <span className="tabular-nums">
                {effectivePurgeIds.length === 1 && purgeActionKind !== "empty-trash"
                  ? "Purge Permanently"
                  : purgeActionKind === "empty-trash"
                    ? `Empty Trash (${effectivePurgeIds.length})`
                    : `Purge ${effectivePurgeIds.length} Message${effectivePurgeIds.length === 1 ? "" : "s"}`}
              </span>
            </Button>
            <Button
              variant="outline"
              size="touch"
              onClick={() => {
                setPurgeConfirmOpen(false);
                setPurgeTargetIds(null);
              }}
            >
              Cancel
            </Button>
          </>
        }
      >
        {effectivePurgeIds.length === 1 && singlePurgeMessage ? (
          <p className="text-sm text-muted-foreground">
            You are about to permanently remove{" "}
            <strong className="break-words text-foreground">
              &quot;{singlePurgeMessage.subject || "(No subject)"}&quot;
            </strong>{" "}
            from{" "}
            {activeFolder === "spam" || singlePurgeMessage.status === "spam" ? "Spam" : "Trash"}.
            Any message under active legal hold will be protected and return a legal hold warning.
          </p>
        ) : (
          <p className="text-sm text-muted-foreground">
            You are about to permanently remove{" "}
            <strong className="tabular-nums text-foreground">{effectivePurgeIds.length}</strong>{" "}
            message{effectivePurgeIds.length === 1 ? "" : "s"} from{" "}
            {activeFolder === "spam" ? "Spam" : "Trash"}. Any messages under active legal hold will
            be protected and return a legal hold warning.
          </p>
        )}
      </Modal>

      {/* Delete Draft Confirmation Modal */}
      <Modal
        open={pendingDeleteDraft !== null}
        onClose={() => setPendingDeleteDraft(null)}
        size="sm"
        title="Delete this draft?"
        description="This draft will be permanently removed and cannot be recovered."
        footer={
          <>
            <Button
              variant="destructive"
              size="touch"
              disabled={pendingDeleteDraft !== null && deletingDraftId === pendingDeleteDraft.id}
              onClick={() => {
                if (!pendingDeleteDraft) return;
                const target = pendingDeleteDraft;
                setPendingDeleteDraft(null);
                void handleDeleteDraft(target);
              }}
            >
              <Trash2 className="size-4" aria-hidden="true" />
              <span>Delete Draft</span>
            </Button>
            <Button variant="outline" size="touch" onClick={() => setPendingDeleteDraft(null)}>
              Cancel
            </Button>
          </>
        }
      >
        {pendingDeleteDraft && (
          <div className="space-y-2 text-sm text-muted-foreground">
            <p>
              Delete{" "}
              <strong className="break-words text-foreground">
                &quot;{pendingDeleteDraft.subject || "(No subject)"}&quot;
              </strong>
              {pendingDeleteDraft.to.length > 0 ? (
                <>
                  {" "}
                  addressed to{" "}
                  <strong className="break-all text-foreground">
                    {pendingDeleteDraft.to.join(", ")}
                  </strong>
                </>
              ) : (
                " (no recipients)"
              )}
              ?
            </p>
          </div>
        )}
      </Modal>

      {/* Block Sender Confirmation Modal */}
      <Modal
        open={pendingBlockSender !== null}
        onClose={() => setPendingBlockSender(null)}
        size="sm"
        title="Block Sender?"
        description="Future messages from this address will be blocked."
        footer={
          <>
            <Button
              variant="destructive"
              size="touch"
              disabled={blockingSender}
              onClick={() => {
                if (!pendingBlockSender) return;
                const target = pendingBlockSender;
                setPendingBlockSender(null);
                void handleBlockSender(target);
              }}
            >
              <Ban className="size-4" aria-hidden="true" />
              <span>Block Sender</span>
            </Button>
            <Button variant="outline" size="touch" onClick={() => setPendingBlockSender(null)}>
              Cancel
            </Button>
          </>
        }
      >
        {pendingBlockSender && (
          <p className="text-sm text-muted-foreground">
            Future mail from{" "}
            <strong className="break-all font-mono text-foreground">
              {pendingBlockSender.fromAddress}
            </strong>{" "}
            will be blocked. You can review or unblock senders anytime in{" "}
            <strong className="font-medium text-foreground">Contacts → Blocked Senders</strong>.
          </p>
        )}
      </Modal>

      {/* Keyboard Shortcuts Help Modal */}
      <Modal
        open={shortcutsModalOpen}
        onClose={() => setShortcutsModalOpen(false)}
        title="Mail Keyboard Shortcuts"
        description="Active whenever focus is outside text inputs and editors."
        footer={
          <Button variant="outline" size="touch" onClick={() => setShortcutsModalOpen(false)}>
            Close
          </Button>
        }
      >
        <dl className="divide-y divide-border text-sm">
          {[
            { key: "J", desc: "Select next message" },
            { key: "K", desc: "Select previous message" },
            { key: "/", desc: "Focus mail search" },
            { key: "C", desc: "Open new message composer" },
            { key: "⌘K / Ctrl+K", desc: "Open quick jump command palette" },
            { key: "?", desc: "Toggle this shortcuts guide" },
            { key: "Esc", desc: "Close open dialogs" },
          ].map((item) => (
            <div key={item.key} className="flex items-center justify-between py-2.5">
              <dt className="text-muted-foreground">{item.desc}</dt>
              <dd>
                <kbd className="rounded-md border border-border bg-muted px-2 py-0.5 font-mono text-xs font-semibold text-foreground">
                  {item.key}
                </kbd>
              </dd>
            </div>
          ))}
        </dl>
      </Modal>
    </div>
  );
}
