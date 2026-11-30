import {
  bulkMailActionSchema,
  createDomainSchema,
  createEmailTemplateSchema,
  createFolderSchema,
  createLabelSchema,
  isSafeHttpsUrl,
  MAIL_LIMITS,
  sendMailSchema,
  updateMailMessageSchema,
} from "@tower/contracts";
import {
  assertSafeHeaderValue,
  assertTransition,
  compileSafeRegex,
  composeMimeMessage,
  DLP_LIMITS,
  type DlpPolicy,
  type DlpRule,
  type DlpVerdict,
  OUTBOUND_MAIL_MACHINE,
  sanitizeEmailHtml,
  scanOutboundDlp,
  sha256Hex,
  UnsafeRegexError,
} from "@tower/core";
import {
  createId,
  type DlpPolicyRecord,
  EncryptedObjectIntegrityError,
  EncryptedObjectNotFoundError,
  type ExportableMailMessage,
  exportMessageAsEml,
  exportMessagesAsMboxrd,
  IdempotencyConflictError,
  MAIL_EXPORT_LIMITS,
  type MailboxRecord,
  MailExportLimitError,
  type MailMessageRecord,
  type MailMessageStatus,
  MboxImportLimitError,
  nowIso,
  parseMboxrd,
  type TowerEnvBindings,
} from "@tower/db";
import type { Hono } from "hono";
import { z } from "zod";
import {
  canViewPrivateBcc,
  hasScope,
  isAdminOrOwner,
  type MailSettingsPreferences,
  mapMailMessageToView,
  resolveAuthorizedMailbox,
  type TowerRepositories,
  type TowerRuntime,
  unauthorizedResponse,
} from "../context.ts";

const createRulePayloadSchema = z.object({
  mailboxId: z.string().min(1).max(64).optional(),
  name: z.string().trim().min(1).max(120),
  priority: z.number().int().min(0).max(1000).default(100),
  matchField: z.enum(["email", "sender", "recipient", "title", "content"]).default("sender"),
  matchOperator: z
    .enum(["contains", "exact", "starts_with", "ends_with", "*", "wildcard", "regex"])
    .default("contains"),
  matchValue: z.string().min(1).max(512),
  action: z.enum(["folder", "move_folder", "spam", "trash", "label", "archive"]).default("folder"),
  actionTarget: z.string().max(128).nullable().optional(),
});

const uploadAttachmentBodySchema = z.object({
  mailboxId: z.string().min(1).max(64).optional(),
  messageId: z.string().min(1).max(64).optional(),
  filename: z.string().trim().min(1).max(255),
  mimeType: z.string().trim().min(1).max(128).default("application/octet-stream"),
  contentBase64: z.string(),
});

const exportMboxBodySchema = z.object({
  mailboxId: z.string().min(1).max(64).optional(),
  messageIds: z.array(z.string().min(1).max(64)).optional(),
  folder: z.string().max(64).optional(),
  limit: z.number().int().min(1).max(10_000).optional(),
  redactBcc: z.boolean().optional(),
});

const importMboxJsonSchema = z.object({
  mailboxId: z.string().min(1).max(64).optional(),
  folderId: z.string().min(1).max(64).nullable().optional(),
  mbox: z.string(),
});

const updateMailSettingsBodySchema = z.object({
  mailboxId: z.string().min(1).max(64).optional(),
  signatureText: z.string().max(MAIL_LIMITS.maxSignatureLength).optional(),
  signatureHtml: z.string().max(MAIL_LIMITS.maxSignatureLength).optional(),
  signatureEnabled: z.boolean().optional(),
  oooEnabled: z.boolean().optional(),
  oooSubject: z.string().max(256).optional(),
  oooBody: z.string().max(MAIL_LIMITS.maxSignatureLength).optional(),
  oooStartDate: z.string().max(64).nullable().optional(),
  oooEndDate: z.string().max(64).nullable().optional(),
  blockRemoteImages: z.boolean().optional(),
  defaultDensity: z.enum(["compact", "comfortable", "spacious"]).optional(),
  conversationViewEnabled: z.boolean().optional(),
  keyboardShortcutsEnabled: z.boolean().optional(),
  spamFilterEnabled: z.boolean().optional(),
  autoMoveHighSpam: z.boolean().optional(),
});

const REMOTE_IMAGE_MAX_BYTES = 5 * 1024 * 1024;
const REMOTE_IMAGE_MAX_REDIRECTS = 3;
const REMOTE_IMAGE_TOTAL_TIMEOUT_MS = 5000;
const REMOTE_IMAGE_SANDBOX_CSP = "default-src 'none'; sandbox";

function sniffRasterImageMime(
  bytes: Uint8Array,
): "image/png" | "image/jpeg" | "image/gif" | "image/webp" | null {
  // PNG: 89 50 4E 47
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    return "image/png";
  }
  // JPEG: FF D8 FF
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "image/jpeg";
  }
  // GIF: 47 49 46 38 (GIF8)
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38
  ) {
    return "image/gif";
  }
  // WebP: 52 49 46 46 .... 57 45 42 50 (RIFF....WEBP)
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return "image/webp";
  }
  return null;
}

async function readBoundedResponseBytes(
  res: Response,
  maxBytes: number,
): Promise<Uint8Array<ArrayBuffer> | null> {
  const contentLengthHeader = res.headers.get("content-length");
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await res.body?.cancel().catch(() => {});
      return null;
    }
  }

  if (!res.body) {
    const buf = await res.arrayBuffer();
    if (buf.byteLength > maxBytes) return null;
    const copy = new Uint8Array(new ArrayBuffer(buf.byteLength));
    copy.set(new Uint8Array(buf));
    return copy;
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

const ACTIVE_ATTACHMENT_MIMES = new Set([
  "text/html",
  "image/svg+xml",
  "application/javascript",
  "text/javascript",
  "application/ecmascript",
  "text/xml",
  "application/xml",
  "application/xhtml+xml",
]);

const SAFE_INLINE_ATTACHMENT_MIMES = new Set([
  "application/pdf",
  "text/plain",
  "image/png",
  "image/jpeg",
  "image/jpg",
  "image/gif",
  "image/webp",
  "image/avif",
  "image/bmp",
]);

const ATTACHMENT_SANDBOX_CSP = "default-src 'none'; img-src 'self'; sandbox";

function sanitizeAttachmentFilename(filename: string): string {
  const cleaned = filename
    .replace(/[\r\n\0"\\]/g, "")
    .replace(/[/]/g, "_")
    .trim();
  return cleaned.length > 0 ? cleaned.slice(0, 200) : "attachment";
}

function decodeBase64Attachment(
  raw: string,
  maxBytes: number,
): { ok: true; bytes: Uint8Array<ArrayBuffer> } | { ok: false; code: "too_large" | "invalid" } {
  const cleaned = raw.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (cleaned.length === 0) {
    return { ok: true, bytes: new Uint8Array(new ArrayBuffer(0)) };
  }
  const maxEncodedChars = Math.ceil((maxBytes * 4) / 3) + 4;
  if (cleaned.length > maxEncodedChars) {
    return { ok: false, code: "too_large" };
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)) {
    return { ok: false, code: "invalid" };
  }
  const padNeeded = (4 - (cleaned.length % 4)) % 4;
  const padded = cleaned + "=".repeat(padNeeded);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    return { ok: false, code: "invalid" };
  }
  if (binary.length > maxBytes) {
    return { ok: false, code: "too_large" };
  }
  const buf = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return { ok: true, bytes };
}

function toExportableMailMessage(msg: MailMessageRecord): ExportableMailMessage {
  return {
    fromName: msg.fromName,
    fromAddress: msg.fromAddress,
    to: msg.to,
    cc: msg.cc,
    bcc: msg.bcc,
    replyTo: msg.replyTo,
    subject: msg.subject,
    rfcMessageId: msg.rfcMessageId,
    inReplyTo: msg.inReplyTo,
    references: msg.references,
    textBody: msg.textBody,
    htmlBody: msg.htmlBody,
    receivedAt: msg.receivedAt,
  };
}

function parseFromHeader(
  rawFrom: string | null,
  fallbackSender: string,
): { name: string; address: string } {
  const value = (rawFrom ?? "").trim();
  if (!value) {
    const addr = fallbackSender.trim() || "unknown@tower.local";
    return { name: addr.split("@")[0] ?? addr, address: addr };
  }
  const angleMatch = /^(.*)<([^<>]+)>/.exec(value);
  if (angleMatch) {
    const rawName = (angleMatch[1] ?? "")
      .trim()
      .replace(/^"(.*)"$/, "$1")
      .trim();
    const address = (angleMatch[2] ?? fallbackSender).trim();
    return {
      name: rawName || address.split("@")[0] || address,
      address,
    };
  }
  return {
    name: value.split("@")[0] ?? value,
    address: value,
  };
}

function adaptStoredDlpPolicies(records: DlpPolicyRecord[]): DlpPolicy[] {
  const adapted: DlpPolicy[] = [];
  for (const rec of records) {
    if (!rec.enabled) continue;
    const rules: DlpRule[] = [];
    for (let i = 0; i < rec.rules.length; i++) {
      const raw = rec.rules[i] as Record<string, unknown> | null;
      if (!raw || typeof raw !== "object") continue;
      const id = String(raw.id ?? `${rec.id}_r${i}`);
      const verdict = (raw.action ?? raw.verdict ?? rec.verdict) as DlpVerdict;
      const kind = String(raw.type ?? raw.matcher ?? "");

      if (kind === "credit_card" || kind === "luhn_credit_card") {
        rules.push({ id, type: "credit_card", action: verdict });
      } else if (kind === "iban") {
        rules.push({ id, type: "iban", action: verdict });
      } else if (kind === "literal" && typeof raw.pattern === "string") {
        rules.push({
          id,
          type: "literal",
          pattern: raw.pattern,
          caseSensitive: Boolean(raw.caseSensitive),
          action: verdict,
        });
      } else if (
        (kind === "regex" || kind === "bounded_regex") &&
        typeof raw.pattern === "string"
      ) {
        rules.push({ id, type: "regex", pattern: raw.pattern, action: verdict });
      } else if (kind === "recipient_domain") {
        const domains = Array.isArray(raw.domains)
          ? raw.domains.map(String)
          : typeof raw.pattern === "string"
            ? raw.pattern
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean)
            : [];
        if (domains.length > 0) {
          rules.push({ id, type: "recipient_domain", domains, action: verdict });
        }
      } else if (kind === "attachment_extension" || kind === "extension") {
        const extensions = Array.isArray(raw.extensions)
          ? raw.extensions.map(String)
          : typeof raw.pattern === "string"
            ? raw.pattern
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean)
            : [];
        if (extensions.length > 0) {
          rules.push({ id, type: "attachment_extension", extensions, action: verdict });
        }
      } else if (kind === "attachment_mime" || kind === "mime_type") {
        const mimeTypes = Array.isArray(raw.mimeTypes)
          ? raw.mimeTypes.map(String)
          : typeof raw.pattern === "string"
            ? raw.pattern
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean)
            : [];
        if (mimeTypes.length > 0) {
          rules.push({ id, type: "attachment_mime", mimeTypes, action: verdict });
        }
      } else if (kind === "opaque_attachment") {
        rules.push({ id, type: "opaque_attachment", action: verdict });
      }
    }
    if (rules.length > 0) {
      adapted.push({
        id: rec.id,
        name: rec.name,
        enabled: rec.enabled,
        rules,
      });
    }
  }
  return adapted;
}

interface OutboundMailQueueBinding {
  send(message: {
    type: "outbound_mail";
    jobId: string;
    messageId: string;
    mailboxId: string;
  }): Promise<void>;
}

function getOutboundMailQueue(env: TowerEnvBindings): OutboundMailQueueBinding | null {
  const candidate = (env as Record<string, unknown>).OUTBOUND_MAIL_QUEUE;
  if (
    candidate &&
    typeof candidate === "object" &&
    "send" in candidate &&
    typeof (candidate as { send?: unknown }).send === "function"
  ) {
    return candidate as OutboundMailQueueBinding;
  }
  return null;
}

async function resolveMailboxFromAddress(
  repos: TowerRepositories,
  mailbox: MailboxRecord,
  fallbackDisplayName: string,
): Promise<{ fromAddress: string; fromName: string }> {
  const domains = await repos.mail.listDomains();
  const domain = domains.find((d) => d.id === mailbox.domainId);
  return {
    fromAddress: `${mailbox.localPart}@${domain?.hostname ?? "tower.local"}`,
    fromName: mailbox.displayName || fallbackDisplayName,
  };
}

function parseAllowedImageOrigins(raw: unknown): Set<string> | null {
  if (typeof raw !== "string" || raw.trim().length === 0) return null;
  const origins = new Set<string>();
  for (const token of raw.split(",")) {
    const trimmed = token.trim();
    if (!trimmed) continue;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === "https:") {
        origins.add(parsed.origin.toLowerCase());
      }
    } catch {
      // Ignore malformed origin entry while keeping allowlist enforcement active
    }
  }
  return origins;
}

function isCloudflareWorkerSelfLoopHost(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/\.+$/, "");
  return (
    normalized === "workers.dev" ||
    normalized.endsWith(".workers.dev") ||
    normalized === "pages.dev" ||
    normalized.endsWith(".pages.dev")
  );
}

function validateRemoteImageTarget(
  targetUrlStr: string,
  requestHostname: string,
  allowedOrigins: Set<string> | null,
  isRedirect: boolean,
): { ok: true } | { ok: false; status: 400 | 403; code: string; error: string } {
  if (!targetUrlStr || !isSafeHttpsUrl(targetUrlStr)) {
    return {
      ok: false,
      status: 400,
      code: isRedirect ? "UNSAFE_REDIRECT_TARGET" : "UNSAFE_REMOTE_IMAGE_URL",
      error: isRedirect
        ? "Upstream redirect target blocked by SSRF policy"
        : "Remote image URL must be a publicly routable HTTPS URL without private/loopback targets or embedded credentials",
    };
  }

  let parsedTarget: URL;
  try {
    parsedTarget = new URL(targetUrlStr);
  } catch {
    return {
      ok: false,
      status: 400,
      code: isRedirect ? "UNSAFE_REDIRECT_TARGET" : "UNSAFE_REMOTE_IMAGE_URL",
      error: "Invalid remote image URL",
    };
  }

  const targetHost = parsedTarget.hostname.toLowerCase().replace(/\.+$/, "");
  const reqHost = requestHostname.toLowerCase().replace(/\.+$/, "");
  const targetOrigin = parsedTarget.origin.toLowerCase();

  // SEC-14: Block same-host / self-origin SSRF loops
  if (reqHost.length > 0 && targetHost === reqHost) {
    return {
      ok: false,
      status: 400,
      code: isRedirect ? "UNSAFE_REDIRECT_TARGET" : "UNSAFE_REMOTE_IMAGE_URL",
      error: "Remote image URL cannot target the Tower origin itself",
    };
  }

  // SEC-14: Block Cloudflare Workers/Pages self-loop hosts unless explicitly allowlisted
  if (isCloudflareWorkerSelfLoopHost(targetHost) && !allowedOrigins?.has(targetOrigin)) {
    return {
      ok: false,
      status: 400,
      code: isRedirect ? "UNSAFE_REDIRECT_TARGET" : "UNSAFE_REMOTE_IMAGE_URL",
      error:
        "Remote image URL cannot target *.workers.dev or *.pages.dev unless explicitly listed in TOWER_IMAGE_PROXY_ALLOWED_ORIGINS",
    };
  }

  if (allowedOrigins !== null && !allowedOrigins.has(targetOrigin)) {
    return {
      ok: false,
      status: 403,
      code: "REMOTE_IMAGE_ORIGIN_FORBIDDEN",
      error: isRedirect
        ? "Upstream redirect origin is not permitted by allowlist"
        : "Remote image origin is not permitted by TOWER_IMAGE_PROXY_ALLOWED_ORIGINS",
    };
  }

  return { ok: true };
}

export function registerMailRoutes(app: Hono, runtime: TowerRuntime): void {
  // GET /api/v1/mail/messages (real FTS5 + label:/from:/to:/subject:/is:/has:attachment + lazy ?includeBody=false)
  app.get("/api/v1/mail/messages", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ folders: [], messages: [], nextCursor: null });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const authMbx = await resolveAuthorizedMailbox(repos, actor, c.req.query("mailboxId"), "read");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    const folder = (c.req.query("folder") || "").trim();
    const query = (c.req.query("q") || "").trim();
    const limitParam = Number.parseInt(c.req.query("limit") || "50", 10);
    const limit = Number.isFinite(limitParam) ? Math.min(Math.max(limitParam, 1), 100) : 50;
    const cursor = c.req.query("cursor") || undefined;
    const includeBodyParam = c.req.query("includeBody");
    const includeBody = includeBodyParam !== "false" && includeBodyParam !== "0";

    const folders = await repos.mail.getFolderSummaries(mailbox.id);

    if (query.length > 0) {
      const results = await repos.mail.searchMessages(mailbox.id, query, { limit, includeBody });
      return c.json({
        mailboxId: mailbox.id,
        folders,
        messages: results.map(mapMailMessageToView),
        nextCursor: null,
      });
    }

    let status: MailMessageStatus | undefined;
    let folderId: string | undefined;
    let starredOnly = false;

    if (!folder || folder === "inbox") {
      status = "received";
    } else if (folder === "starred") {
      starredOnly = true;
    } else if (folder === "sent") {
      status = "sent";
    } else if (folder === "queued") {
      status = "queued";
    } else if (folder === "drafts") {
      status = "draft";
    } else if (folder === "archived") {
      status = "archived";
    } else if (folder === "spam") {
      status = "spam";
    } else if (folder === "trash" || folder === "trashed") {
      status = "trashed";
    } else if (folder !== "all") {
      folderId = folder;
    }

    const page = await repos.mail.listMessages({
      mailboxId: mailbox.id,
      status,
      folderId,
      starredOnly,
      limit,
      cursor,
      includeBody,
    });

    return c.json({
      mailboxId: mailbox.id,
      folders,
      messages: page.items.map(mapMailMessageToView),
      nextCursor: page.nextCursor,
    });
  });

  // GET /api/v1/mail/messages/:id (full message body lazy-load endpoint)
  app.get("/api/v1/mail/messages/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const authMbx = await resolveAuthorizedMailbox(repos, actor, c.req.query("mailboxId"), "read");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    const messageId = c.req.param("id");
    const msg = await repos.mail.getMessageById(mailbox.id, messageId);
    if (!msg) return c.json({ error: "Message not found" }, 404);

    return c.json({
      mailboxId: mailbox.id,
      message: mapMailMessageToView(msg),
    });
  });

  // POST /api/v1/mail/messages/send (RFC 5322 + fail-closed DLP + queued delivery + Idempotency-Key)
  app.post("/api/v1/mail/messages/send", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:send")) return c.json({ error: "Missing mail:send scope" }, 403);

    const idempotencyKey = c.req.header("Idempotency-Key");
    if (!idempotencyKey || idempotencyKey.trim().length < 6) {
      return c.json({ error: "Idempotency-Key header is required" }, 400);
    }

    const parsed = sendMailSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid mail payload", details: parsed.error.flatten() }, 400);
    }

    const authMbx = await resolveAuthorizedMailbox(repos, actor, parsed.data.mailboxId, "send");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;
    const { fromAddress, fromName } = await resolveMailboxFromAddress(
      repos,
      mailbox,
      actor.user.displayName,
    );

    // RFC 5322 header safety check
    try {
      assertSafeHeaderValue("Subject", parsed.data.subject);
      for (const addr of [...parsed.data.to, ...parsed.data.cc, ...parsed.data.bcc]) {
        assertSafeHeaderValue("To", addr);
      }
    } catch (err) {
      return c.json({ error: (err as Error).message }, 422);
    }

    // Filter suppressed recipients without leaking suppression reasons
    const allRecipients = [...parsed.data.to, ...parsed.data.cc, ...parsed.data.bcc];
    const allowedTo: string[] = [];
    const allowedCc: string[] = [];
    const allowedBcc: string[] = [];
    for (const r of parsed.data.to) {
      if (!(await repos.ops.isEmailSuppressed(r))) allowedTo.push(r);
    }
    for (const r of parsed.data.cc) {
      if (!(await repos.ops.isEmailSuppressed(r))) allowedCc.push(r);
    }
    for (const r of parsed.data.bcc) {
      if (!(await repos.ops.isEmailSuppressed(r))) allowedBcc.push(r);
    }
    if (allowedTo.length + allowedCc.length + allowedBcc.length === 0) {
      return c.json({ error: "No deliverable recipients" }, 422);
    }

    const trimmedIdempotencyKey = idempotencyKey.trim();
    const normalizedScheduledAt = parsed.data.scheduledAt
      ? new Date(parsed.data.scheduledAt).toISOString()
      : null;
    const sanitized = parsed.data.html ? sanitizeEmailHtml(parsed.data.html) : undefined;
    const payloadHash = await sha256Hex(
      JSON.stringify({
        mailboxId: mailbox.id,
        to: allowedTo,
        cc: allowedCc,
        bcc: allowedBcc,
        subject: parsed.data.subject,
        textBody: parsed.data.text,
        htmlBody: sanitized?.html ?? null,
        scheduledAt: normalizedScheduledAt,
      }),
    );

    // SEC-11: Check existing idempotency entry before DLP hold creation so retries deduplicate held reviews
    const existingIdem = await repos.db
      .prepare(
        `SELECT payload_hash, message_id, send_job_id, response_json
         FROM mail_idempotency_keys
         WHERE mailbox_id = ? AND idempotency_key = ? AND expires_at > ?`,
      )
      .bind(mailbox.id, trimmedIdempotencyKey, nowIso())
      .first<{
        payload_hash: string;
        message_id: string;
        send_job_id: string;
        response_json: string;
      }>();

    if (existingIdem) {
      if (existingIdem.payload_hash !== payloadHash) {
        return c.json({ error: "Idempotency-Key was already used with a different payload." }, 409);
      }
      let storedResponse: Record<string, unknown> = {};
      try {
        storedResponse = JSON.parse(existingIdem.response_json || "{}") as Record<string, unknown>;
      } catch {
        storedResponse = {};
      }
      if (storedResponse.status === "awaiting_dlp") {
        return c.json(
          {
            ...storedResponse,
            replayed: true,
            status: "awaiting_dlp",
            deliveryState: "pending_review",
            verdict: "require-approval",
            messageId: existingIdem.message_id,
            sendJobId: existingIdem.send_job_id,
            ...(typeof storedResponse.reviewId === "string"
              ? { reviewId: storedResponse.reviewId }
              : {}),
          },
          202,
        );
      }
    }

    // Outbound DLP scan (fail-closed on block, require-approval, or budget truncation)
    const storedPolicies = await repos.ops.listDlpPolicies();
    const storedPolicyIds = new Set(storedPolicies.map((p) => p.id));
    const dlpPolicies = adaptStoredDlpPolicies(storedPolicies);
    if (dlpPolicies.length > 0) {
      const envDlpMax = Number.parseInt(
        String((runtime.getEnv() as Record<string, unknown>).TOWER_DLP_MAX_SCAN_BYTES ?? ""),
        10,
      );
      const maxScanBytes =
        Number.isFinite(envDlpMax) && envDlpMax >= 64
          ? Math.min(envDlpMax, DLP_LIMITS.maxScanBytes)
          : DLP_LIMITS.maxScanBytes;
      const dlpResult = scanOutboundDlp(
        {
          subject: parsed.data.subject,
          text: parsed.data.text,
          html: parsed.data.html,
          recipients: allRecipients,
        },
        dlpPolicies,
        { maxScanBytes },
      );

      if (dlpResult.verdict === "block") {
        await runtime.appendAudit(
          repos,
          actor,
          "mail.send.dlp_blocked",
          `mailbox:${mailbox.id}`,
          "denied",
          {
            budgetTruncated: dlpResult.budgetTruncated,
            matches: dlpResult.matches.map((m) => ({
              policyId: m.policyId,
              ruleId: m.ruleId,
              sample: m.redactedSample,
            })),
          },
        );
        return c.json(
          {
            error: "Message blocked by outbound DLP policy",
            verdict: "block",
            budgetTruncated: dlpResult.budgetTruncated,
            matches: dlpResult.matches,
          },
          403,
        );
      }

      if (dlpResult.verdict === "require-approval" || dlpResult.budgetTruncated) {
        const nextMailState = assertTransition(OUTBOUND_MAIL_MACHINE, "draft", "DLP_HOLD");
        const contentHash = await sha256Hex(
          JSON.stringify({
            to: allowedTo,
            cc: allowedCc,
            bcc: allowedBcc,
            subject: parsed.data.subject,
            text: parsed.data.text,
          }),
        );

        const matchedRules =
          dlpResult.matches.length > 0
            ? dlpResult.matches.map((m) => `${m.policyName}:${m.ruleId}`)
            : ["budget_limit:scan_budget_exhausted"];

        // SEC-11: Only pass a real DB dlp_policies.id (never synthetic "system-dlp-budget" on budget truncation)
        const matchedPolicyId =
          dlpResult.matches.find((m) => storedPolicyIds.has(m.policyId))?.policyId ?? null;

        try {
          // SEC-11: Single atomic D1 batch writes message + FTS + send job + DLP review + idempotency key
          const held = await repos.mail.createHeldDlpSendAtomic({
            mailboxId: mailbox.id,
            idempotencyKey: trimmedIdempotencyKey,
            payloadHash,
            fromName,
            fromAddress,
            to: allowedTo,
            cc: allowedCc,
            bcc: allowedBcc,
            subject: parsed.data.subject,
            textBody: parsed.data.text,
            htmlBody: sanitized?.html ?? null,
            scheduledAt: normalizedScheduledAt,
            policyId: matchedPolicyId,
            submittedByUserId: actor.user.id,
            matchedRules,
            contentHash,
            buildResponseJson: ({ messageId, sendJobId, reviewId }) =>
              JSON.stringify({
                status: nextMailState,
                deliveryState: "pending_review" as const,
                verdict: "require-approval" as const,
                budgetTruncated: dlpResult.budgetTruncated,
                ...(dlpResult.reason ? { reason: dlpResult.reason } : {}),
                reviewId,
                sendJobId,
                messageId,
                matches: dlpResult.matches,
              }),
          });

          let storedResponse: Record<string, unknown> = {};
          if (held.responseJson) {
            try {
              storedResponse = JSON.parse(held.responseJson) as Record<string, unknown>;
            } catch {
              storedResponse = {};
            }
          }

          if (!held.replayed) {
            await runtime.appendAudit(
              repos,
              actor,
              "mail.send.dlp_review_queued",
              `dlp_review:${held.review?.id ?? held.sendJob.id}`,
              "ok",
              {
                sendJobId: held.sendJob.id,
                messageId: held.message.id,
                budgetTruncated: dlpResult.budgetTruncated,
                nextState: nextMailState,
              },
            );
          }

          return c.json(
            {
              ...storedResponse,
              replayed: held.replayed,
              status: nextMailState,
              deliveryState: "pending_review" as const,
              verdict: "require-approval" as const,
              budgetTruncated:
                typeof storedResponse.budgetTruncated === "boolean"
                  ? storedResponse.budgetTruncated
                  : dlpResult.budgetTruncated,
              ...(held.review?.id ? { reviewId: held.review.id } : {}),
              sendJobId: held.sendJob.id,
              messageId: held.message.id,
              ...(Array.isArray(storedResponse.matches)
                ? { matches: storedResponse.matches }
                : { matches: dlpResult.matches }),
            },
            202,
          );
        } catch (err) {
          if (err instanceof IdempotencyConflictError) {
            return c.json({ error: err.message }, 409);
          }
          throw err;
        }
      }
    }

    const nextMailState = assertTransition(OUTBOUND_MAIL_MACHINE, "draft", "SUBMIT");

    // Compose RFC 5322 MIME (verifies zero Bcc header leakage + RFC 2047 encoding)
    const composed = composeMimeMessage({
      from: { name: fromName, address: fromAddress },
      to: allowedTo,
      cc: allowedCc,
      bcc: allowedBcc,
      subject: parsed.data.subject,
      text: parsed.data.text,
      html: sanitized?.html,
    });

    try {
      // COST-04: Single atomic D1 batch writes message ('queued') + FTS + send job ('queued') + idempotency key
      const result = await repos.mail.createQueuedSendAtomic({
        mailboxId: mailbox.id,
        idempotencyKey: trimmedIdempotencyKey,
        payloadHash,
        rfcMessageId: composed.messageId,
        fromName,
        fromAddress,
        to: allowedTo,
        cc: allowedCc,
        bcc: allowedBcc,
        subject: parsed.data.subject,
        textBody: parsed.data.text,
        htmlBody: sanitized?.html ?? null,
        scheduledAt: normalizedScheduledAt,
      });

      let enqueued = false;
      let enqueuePendingRecovery = false;
      if (!result.replayed) {
        const outboundQueue = getOutboundMailQueue(runtime.getEnv());
        if (outboundQueue) {
          try {
            await outboundQueue.send({
              type: "outbound_mail",
              jobId: result.sendJob.id,
              messageId: result.message.id,
              mailboxId: mailbox.id,
            });
            enqueued = true;
          } catch {
            // COST-04: Keep `queued` rows intact in D1 so the Worker cron outbox sweep recovers delivery
            enqueuePendingRecovery = true;
          }
        }

        await runtime.appendAudit(repos, actor, "mail.send", `message:${result.message.id}`, "ok", {
          rfcMessageId: composed.messageId,
          recipientCount: composed.envelopeRecipients.length,
          deliveryState: nextMailState,
          enqueued,
          ...(enqueuePendingRecovery ? { enqueuePendingRecovery: true } : {}),
        });
      }

      return c.json(
        {
          replayed: result.replayed,
          queued: result.message.status === nextMailState,
          messageId: result.message.id,
          sendJobId: result.sendJob.id,
          status: result.message.status,
          deliveryState: result.message.status,
          scheduledAt: result.sendJob.scheduledAt,
          enqueued,
          ...(enqueuePendingRecovery ? { enqueuePendingRecovery: true } : {}),
          rfcMessageId: composed.messageId,
          message: mapMailMessageToView(result.message),
        },
        result.replayed ? 200 : 201,
      );
    } catch (err) {
      if (err instanceof IdempotencyConflictError) {
        return c.json({ error: err.message }, 409);
      }
      throw err;
    }
  });

  // PATCH /api/v1/mail/messages/:id
  app.patch("/api/v1/mail/messages/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const authMbx = await resolveAuthorizedMailbox(
      repos,
      actor,
      c.req.query("mailboxId"),
      "manage",
    );
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    const parsed = updateMailMessageSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid update payload", details: parsed.error.flatten() }, 400);
    }

    const messageId = c.req.param("id");
    let nextFolderId = parsed.data.folderId;
    if (
      parsed.data.status === "archived" ||
      parsed.data.status === "trashed" ||
      parsed.data.status === "spam"
    ) {
      nextFolderId = null;
    }

    const updated = await repos.mail.updateMessage(mailbox.id, messageId, {
      read: parsed.data.read,
      starred: parsed.data.starred,
      status: parsed.data.status,
      folderId: nextFolderId,
      snoozedUntil: parsed.data.snoozedUntil,
      labels: parsed.data.labels,
    });
    if (!updated) return c.json({ error: "Message not found" }, 404);

    await runtime.appendAudit(repos, actor, "mail.update", `message:${messageId}`);
    const folders = await repos.mail.getFolderSummaries(mailbox.id);
    return c.json({ message: mapMailMessageToView(updated), folders });
  });

  // POST /api/v1/mail/messages/bulk (hard cap 100 enforced by bulkMailActionSchema)
  app.post("/api/v1/mail/messages/bulk", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const parsed = bulkMailActionSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid bulk mail action", details: parsed.error.flatten() }, 400);
    }

    const authMbx = await resolveAuthorizedMailbox(repos, actor, parsed.data.mailboxId, "manage");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    const processedIds: string[] = [];
    const conflictedIds: string[] = [];
    const skippedIds: string[] = [];

    for (const msgId of parsed.data.messageIds) {
      const existing = await repos.mail.getMessageById(mailbox.id, msgId);
      if (!existing) {
        skippedIds.push(msgId);
        continue;
      }
      const expectedVer = parsed.data.expectedVersions?.[msgId];
      if (expectedVer !== undefined && existing.version !== expectedVer) {
        conflictedIds.push(msgId);
        continue;
      }

      const patch: Parameters<typeof repos.mail.updateMessage>[2] = {};
      switch (parsed.data.action) {
        case "archive":
          patch.status = "archived";
          patch.folderId = null;
          break;
        case "trash":
          patch.status = "trashed";
          patch.folderId = null;
          break;
        case "spam":
          patch.status = "spam";
          patch.folderId = null;
          break;
        case "read":
          patch.read = true;
          break;
        case "unread":
          patch.read = false;
          break;
        case "inbox":
          patch.status = "received";
          patch.folderId = null;
          break;
        case "folder":
          patch.folderId = parsed.data.targetFolderId ?? null;
          break;
        case "restore":
          patch.status = (existing.priorStatus as MailMessageStatus | null) ?? "received";
          break;
        case "purge":
          patch.status = "deleted";
          break;
      }

      const updated = await repos.mail.updateMessage(mailbox.id, msgId, patch);
      if (updated) processedIds.push(msgId);
      else skippedIds.push(msgId);
    }

    await runtime.appendAudit(repos, actor, "mail.bulk", `mailbox:${mailbox.id}`, "ok", {
      action: parsed.data.action,
      processedCount: processedIds.length,
    });
    const folders = await repos.mail.getFolderSummaries(mailbox.id);
    return c.json({ processedIds, conflictedIds, skippedIds, folders });
  });

  // ---- Folders ----
  app.get("/api/v1/mail/folders", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ folders: [] });
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);
    const authMbx = await resolveAuthorizedMailbox(repos, actor, c.req.query("mailboxId"), "read");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const folders = await repos.mail.listFolders(authMbx.mailbox.id);
    return c.json({ folders });
  });

  app.post("/api/v1/mail/folders", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const raw = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const authMbx = await resolveAuthorizedMailbox(
      repos,
      actor,
      typeof raw.mailboxId === "string" ? raw.mailboxId : null,
      "manage",
    );
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    const parsed = createFolderSchema.safeParse({ ...raw, mailboxId: authMbx.mailbox.id });
    if (!parsed.success) {
      return c.json({ error: "Invalid folder payload", details: parsed.error.flatten() }, 400);
    }

    const folder = await repos.mail.createFolder(parsed.data);
    await runtime.appendAudit(repos, actor, "mail.folders.create", `folder:${folder.id}`);
    return c.json({ folder }, 201);
  });

  app.delete("/api/v1/mail/folders/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const authMbx = await resolveAuthorizedMailbox(
      repos,
      actor,
      c.req.query("mailboxId"),
      "manage",
    );
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    const deleted = await repos.mail.deleteFolder(authMbx.mailbox.id, c.req.param("id"));
    if (!deleted) return c.json({ error: "Folder not found" }, 404);
    await runtime.appendAudit(repos, actor, "mail.folders.delete", `folder:${c.req.param("id")}`);
    return c.json({ ok: true });
  });

  // ---- Labels ----
  app.get("/api/v1/mail/labels", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ labels: [] });
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);
    const authMbx = await resolveAuthorizedMailbox(repos, actor, c.req.query("mailboxId"), "read");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const labels = await repos.mail.listLabels(authMbx.mailbox.id);
    return c.json({ labels });
  });

  app.post("/api/v1/mail/labels", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const raw = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const authMbx = await resolveAuthorizedMailbox(
      repos,
      actor,
      typeof raw.mailboxId === "string" ? raw.mailboxId : null,
      "manage",
    );
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    const parsed = createLabelSchema.safeParse({ ...raw, mailboxId: authMbx.mailbox.id });
    if (!parsed.success) {
      return c.json({ error: "Invalid label payload", details: parsed.error.flatten() }, 400);
    }

    const label = await repos.mail.createLabel(parsed.data);
    await runtime.appendAudit(repos, actor, "mail.labels.create", `label:${label.id}`);
    return c.json({ label }, 201);
  });

  app.delete("/api/v1/mail/labels/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const authMbx = await resolveAuthorizedMailbox(
      repos,
      actor,
      c.req.query("mailboxId"),
      "manage",
    );
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    const res = await repos.db
      .prepare("DELETE FROM mail_labels WHERE id = ? AND mailbox_id = ?")
      .bind(c.req.param("id"), authMbx.mailbox.id)
      .run();
    if ((res.meta.changes ?? 0) === 0) return c.json({ error: "Label not found" }, 404);
    await runtime.appendAudit(repos, actor, "mail.labels.delete", `label:${c.req.param("id")}`);
    return c.json({ ok: true });
  });

  // ---- Automation Rules (validating safe NFA regex via compileSafeRegex) ----
  app.get("/api/v1/mail/rules", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ rules: [] });
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);
    const authMbx = await resolveAuthorizedMailbox(repos, actor, c.req.query("mailboxId"), "read");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const rules = await repos.mail.listMailRules(authMbx.mailbox.id);
    return c.json({ rules });
  });

  app.post("/api/v1/mail/rules", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const parsed = createRulePayloadSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid rule payload", details: parsed.error.flatten() }, 400);
    }

    const authMbx = await resolveAuthorizedMailbox(repos, actor, parsed.data.mailboxId, "manage");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    if (parsed.data.matchOperator === "regex") {
      try {
        compileSafeRegex(parsed.data.matchValue);
      } catch (err) {
        const msg = err instanceof UnsafeRegexError ? err.message : "Unsafe regex pattern";
        return c.json({ error: msg }, 422);
      }
    }

    const normalizedOp = parsed.data.matchOperator === "wildcard" ? "*" : parsed.data.matchOperator;
    const normalizedAction = parsed.data.action === "move_folder" ? "folder" : parsed.data.action;

    const rule = await repos.mail.createMailRule({
      mailboxId: authMbx.mailbox.id,
      name: parsed.data.name,
      priority: parsed.data.priority,
      matchField: parsed.data.matchField,
      matchOperator: normalizedOp,
      matchValue: parsed.data.matchValue,
      action: normalizedAction,
      actionTarget: parsed.data.actionTarget ?? null,
    });
    await runtime.appendAudit(repos, actor, "mail.rules.create", `rule:${rule.id}`);
    return c.json({ rule }, 201);
  });

  app.delete("/api/v1/mail/rules/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const authMbx = await resolveAuthorizedMailbox(
      repos,
      actor,
      c.req.query("mailboxId"),
      "manage",
    );
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    const res = await repos.db
      .prepare("DELETE FROM mail_rules WHERE id = ? AND mailbox_id = ?")
      .bind(c.req.param("id"), authMbx.mailbox.id)
      .run();
    if ((res.meta.changes ?? 0) === 0) return c.json({ error: "Rule not found" }, 404);
    await runtime.appendAudit(repos, actor, "mail.rules.delete", `rule:${c.req.param("id")}`);
    return c.json({ ok: true });
  });

  // ---- Templates ----
  app.get("/api/v1/mail/templates", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ templates: [] });
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);
    const authMbx = await resolveAuthorizedMailbox(repos, actor, c.req.query("mailboxId"), "read");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const templates = await repos.mail.listTemplates(authMbx.mailbox.id);
    return c.json({ templates });
  });

  app.post("/api/v1/mail/templates", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const parsed = createEmailTemplateSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid template payload", details: parsed.error.flatten() }, 400);
    }
    const authMbx = await resolveAuthorizedMailbox(repos, actor, parsed.data.mailboxId, "manage");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    const template = await repos.mail.createTemplate({
      mailboxId: authMbx.mailbox.id,
      name: parsed.data.name,
      subject: parsed.data.subject,
      textBody: parsed.data.textBody,
      htmlBody: parsed.data.htmlBody ?? null,
    });
    await runtime.appendAudit(repos, actor, "mail.templates.create", `template:${template.id}`);
    return c.json({ template }, 201);
  });

  app.delete("/api/v1/mail/templates/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const authMbx = await resolveAuthorizedMailbox(
      repos,
      actor,
      c.req.query("mailboxId"),
      "manage",
    );
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    const deleted = await repos.mail.deleteTemplate(authMbx.mailbox.id, c.req.param("id"));
    if (!deleted) return c.json({ error: "Template not found" }, 404);
    await runtime.appendAudit(
      repos,
      actor,
      "mail.templates.delete",
      `template:${c.req.param("id")}`,
    );
    return c.json({ ok: true });
  });

  // ---- Domains ----
  app.get("/api/v1/mail/domains", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ domains: [] });
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    const domains = await repos.mail.listDomains();
    return c.json({ domains });
  });

  app.post("/api/v1/mail/domains", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const parsed = createDomainSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid domain payload", details: parsed.error.flatten() }, 400);
    }

    const existing = await repos.mail.getDomainByHostname(parsed.data.domain);
    if (existing) return c.json({ error: "Domain already exists" }, 409);

    const created = await repos.mail.createDomain({
      hostname: parsed.data.domain,
      status: "pending",
      inboundEnabled: parsed.data.inboundEnabled,
      outboundEnabled: parsed.data.outboundEnabled,
      defaultTransportId: parsed.data.defaultTransportId ?? null,
    });
    await runtime.appendAudit(repos, actor, "mail.domains.create", `domain:${created.hostname}`);
    return c.json({ domain: created }, 201);
  });

  app.delete("/api/v1/mail/domains/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const domainId = c.req.param("id");
    const mbxCount = await repos.db
      .prepare("SELECT COUNT(*) AS cnt FROM mailboxes WHERE domain_id = ?")
      .bind(domainId)
      .first<{ cnt: number }>();
    if ((mbxCount?.cnt ?? 0) > 0) {
      return c.json({ error: "Cannot delete domain while active mailboxes are attached" }, 409);
    }

    const res = await repos.db.prepare("DELETE FROM domains WHERE id = ?").bind(domainId).run();
    if ((res.meta.changes ?? 0) === 0) return c.json({ error: "Domain not found" }, 404);
    await runtime.appendAudit(repos, actor, "mail.domains.delete", `domain:${domainId}`);
    return c.json({ ok: true });
  });

  // ============================================================================
  // Wave 3/5: Encrypted R2 Attachments, RFC 5322 .eml Export & mboxrd Export/Import
  // ============================================================================

  // POST /api/v1/mail/attachments (10 MiB limit + pre-validated mailbox/messageId + AES-256-GCM in MAIL_BUCKET)
  app.post("/api/v1/mail/attachments", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const parsed = uploadAttachmentBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid attachment payload", details: parsed.error.flatten() }, 400);
    }

    const authMbx = await resolveAuthorizedMailbox(repos, actor, parsed.data.mailboxId, "manage");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    // Pre-validate target messageId belongs to the authorized mailbox BEFORE writing to R2
    let targetMessageId: string | null = null;
    if (parsed.data.messageId) {
      const msg = await repos.mail.getMessageById(mailbox.id, parsed.data.messageId);
      if (!msg) {
        return c.json({ error: "Message not found in authorized mailbox" }, 404);
      }
      targetMessageId = msg.id;
    }

    const decoded = decodeBase64Attachment(
      parsed.data.contentBase64,
      MAIL_LIMITS.maxAttachmentBytes,
    );
    if (!decoded.ok) {
      if (decoded.code === "too_large") {
        return c.json(
          { error: `Attachment exceeds ${MAIL_LIMITS.maxAttachmentBytes} byte (10 MiB) limit` },
          413,
        );
      }
      return c.json({ error: "Invalid base64 encoding in contentBase64" }, 400);
    }

    const safeFilename = sanitizeAttachmentFilename(parsed.data.filename);
    const normalizedMime =
      parsed.data.mimeType.split(";")[0]?.trim().toLowerCase() || "application/octet-stream";

    const dek = await runtime.getOrCreateMailboxDek(repos, mailbox.id);
    const stores = runtime.getObjectStores();
    const stored = await stores.mail.putEncryptedObject(
      mailbox.id,
      dek,
      "attachment",
      decoded.bytes,
      normalizedMime,
      {
        customMetadata: {
          filename: safeFilename,
          mailboxId: mailbox.id,
        },
      },
    );

    if (targetMessageId) {
      await repos.db
        .prepare(
          `INSERT INTO mail_attachments (
            id, message_id, filename, mime_type, size_bytes, is_inline, r2_key, sha256, created_at
          ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)`,
        )
        .bind(
          createId("att"),
          targetMessageId,
          safeFilename,
          normalizedMime,
          stored.plaintextBytes,
          stored.key,
          stored.sha256,
          nowIso(),
        )
        .run();
    }

    await runtime.appendAudit(
      repos,
      actor,
      "mail.attachments.upload",
      `attachment:${stored.key}`,
      "ok",
      {
        mailboxId: mailbox.id,
        filename: safeFilename,
        mimeType: normalizedMime,
        plaintextBytes: stored.plaintextBytes,
      },
    );

    return c.json(
      {
        key: stored.key,
        sha256: stored.sha256,
        plaintextBytes: stored.plaintextBytes,
        ciphertextBytes: stored.ciphertextBytes,
        mailboxId: mailbox.id,
        filename: safeFilename,
        mimeType: normalizedMime,
      },
      201,
    );
  });

  // GET /api/v1/mail/attachments/:key (single-GET decrypt + active MIME forced download + sandbox CSP)
  app.get("/api/v1/mail/attachments/:key{.+}", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    let objectKey = c.req.param("key");
    try {
      objectKey = decodeURIComponent(objectKey);
    } catch {
      return c.json({ error: "Invalid attachment key encoding" }, 400);
    }
    if (!objectKey || objectKey.includes("\0")) {
      return c.json({ error: "Invalid attachment key" }, 400);
    }

    const requestedMailboxId = c.req.query("mailboxId");
    // NEW-COST-08: Indexed lookup via idx_mail_attachments_r2_key instead of scanning mail_attachments
    const linkedAttachmentRecord = await repos.mail.getAttachmentByR2Key(objectKey);
    let linkedMailboxId: string | null = null;
    if (linkedAttachmentRecord) {
      const linkedMsg = await repos.db
        .prepare("SELECT mailbox_id FROM mail_messages WHERE id = ?")
        .bind(linkedAttachmentRecord.messageId)
        .first<{ mailbox_id: string }>();
      linkedMailboxId = linkedMsg?.mailbox_id ?? null;
    }

    if (
      linkedMailboxId &&
      requestedMailboxId &&
      requestedMailboxId !== "mb_primary" &&
      requestedMailboxId !== linkedMailboxId
    ) {
      return c.json({ error: "Attachment does not belong to requested mailbox" }, 403);
    }

    const authMbx = await resolveAuthorizedMailbox(
      repos,
      actor,
      linkedMailboxId ?? requestedMailboxId,
      "read",
    );
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    const dek = await runtime.getOrCreateMailboxDek(repos, mailbox.id);
    const stores = runtime.getObjectStores();

    try {
      // Single R2 GET with metadata (zero extra bucket.head() call)
      const decrypted = await stores.mail.getEncryptedObjectWithMetadata(
        mailbox.id,
        dek,
        "attachment",
        objectKey,
      );
      const safeFilename = sanitizeAttachmentFilename(
        decrypted.customMetadata.filename ?? linkedAttachmentRecord?.filename ?? "attachment",
      );
      const baseMime =
        decrypted.contentType.split(";")[0]?.trim().toLowerCase() || "application/octet-stream";
      const forceDownload =
        c.req.query("download") === "1" ||
        ACTIVE_ATTACHMENT_MIMES.has(baseMime) ||
        !SAFE_INLINE_ATTACHMENT_MIMES.has(baseMime);

      const disposition = forceDownload
        ? `attachment; filename="${safeFilename}"`
        : `inline; filename="${safeFilename}"`;

      const bodyBytes = new Uint8Array(new ArrayBuffer(decrypted.data.byteLength));
      bodyBytes.set(decrypted.data);

      return new Response(bodyBytes, {
        status: 200,
        headers: {
          "Content-Type": baseMime,
          "Content-Disposition": disposition,
          "Content-Security-Policy": ATTACHMENT_SANDBOX_CSP,
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "private, no-store",
          "X-Content-Sha256": decrypted.sha256,
        },
      });
    } catch (err) {
      if (err instanceof EncryptedObjectNotFoundError) {
        return c.json({ error: "Attachment not found" }, 404);
      }
      if (err instanceof EncryptedObjectIntegrityError) {
        return c.json({ error: "Attachment decryption or authorization failed" }, 403);
      }
      throw err;
    }
  });

  // GET /api/v1/mail/messages/:id/raw (RFC 5322 .eml with fail-closed Bcc redaction)
  app.get("/api/v1/mail/messages/:id/raw", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const authMbx = await resolveAuthorizedMailbox(repos, actor, c.req.query("mailboxId"), "read");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    const messageId = c.req.param("id");
    const msg = await repos.mail.getMessageById(mailbox.id, messageId);
    if (!msg) return c.json({ error: "Message not found" }, 404);

    const redactParam = c.req.query("redactBcc");
    const redactRequested = redactParam === "1" || redactParam === "true";
    const includePrivateBcc = await canViewPrivateBcc(repos, actor, mailbox.id, redactRequested);

    const exported = exportMessageAsEml(toExportableMailMessage(msg), { includePrivateBcc });
    const safeFileId = sanitizeAttachmentFilename(messageId);

    return c.body(exported.eml, 200, {
      "Content-Type": "message/rfc822; charset=utf-8",
      "Content-Disposition": `attachment; filename="${safeFileId}.eml"`,
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "private, no-store",
      "X-Tower-Bcc-Included": exported.bccIncluded ? "true" : "false",
    });
  });

  // POST /api/v1/mail/export (RFC-compliant mboxrd with 500-msg / 256 MiB caps)
  app.post("/api/v1/mail/export", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const rawBody = await c.req.json().catch(() => ({}));
    const parsed = exportMboxBodySchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json({ error: "Invalid export payload", details: parsed.error.flatten() }, 400);
    }

    const authMbx = await resolveAuthorizedMailbox(
      repos,
      actor,
      parsed.data.mailboxId ?? c.req.query("mailboxId"),
      "read",
    );
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    if (parsed.data.limit !== undefined && parsed.data.limit > MAIL_EXPORT_LIMITS.maxMessages) {
      return c.json(
        {
          error: `Export exceeds bounded message cap of ${MAIL_EXPORT_LIMITS.maxMessages} messages.`,
          code: "MAX_MESSAGES_EXCEEDED",
        },
        422,
      );
    }

    const redactQuery = c.req.query("redactBcc");
    const redactRequested =
      parsed.data.redactBcc === true || redactQuery === "1" || redactQuery === "true";
    const includePrivateBcc = await canViewPrivateBcc(repos, actor, mailbox.id, redactRequested);

    const messagesToExport: MailMessageRecord[] = [];
    if (parsed.data.messageIds && parsed.data.messageIds.length > 0) {
      if (parsed.data.messageIds.length > MAIL_EXPORT_LIMITS.maxMessages) {
        return c.json(
          {
            error: `Export exceeds bounded message cap of ${MAIL_EXPORT_LIMITS.maxMessages} messages (requested ${parsed.data.messageIds.length}).`,
            code: "MAX_MESSAGES_EXCEEDED",
          },
          422,
        );
      }
      for (const msgId of parsed.data.messageIds) {
        const msg = await repos.mail.getMessageById(mailbox.id, msgId);
        if (msg) messagesToExport.push(msg);
      }
    } else {
      const targetLimit = parsed.data.limit ?? MAIL_EXPORT_LIMITS.maxMessages;
      const folder = (parsed.data.folder ?? "").trim();
      let cursor: string | undefined;
      while (messagesToExport.length < targetLimit) {
        const pageSize = Math.min(100, targetLimit - messagesToExport.length);
        const status: MailMessageStatus | undefined =
          folder === "inbox"
            ? "received"
            : folder === "sent"
              ? "sent"
              : folder === "drafts"
                ? "draft"
                : folder === "archived"
                  ? "archived"
                  : folder === "spam"
                    ? "spam"
                    : folder === "trash" || folder === "trashed"
                      ? "trashed"
                      : undefined;
        const folderId =
          folder &&
          !["all", "inbox", "sent", "drafts", "archived", "spam", "trash", "trashed"].includes(
            folder,
          )
            ? folder
            : undefined;
        const page = await repos.mail.listMessages({
          mailboxId: mailbox.id,
          status,
          folderId,
          limit: pageSize,
          cursor,
        });
        messagesToExport.push(...page.items);
        if (!page.nextCursor || page.items.length === 0) break;
        cursor = page.nextCursor;
      }
    }

    try {
      const exported = exportMessagesAsMboxrd(messagesToExport.map(toExportableMailMessage), {
        includePrivateBcc,
      });

      await runtime.appendAudit(repos, actor, "mail.export", `mailbox:${mailbox.id}`, "ok", {
        messageCount: exported.messageCount,
        sizeBytes: exported.sizeBytes,
        bccIncluded: exported.bccIncluded,
      });

      return c.body(exported.mbox, 200, {
        "Content-Type": "application/mbox; charset=utf-8",
        "Content-Disposition": `attachment; filename="mailbox-${sanitizeAttachmentFilename(mailbox.id)}.mbox"`,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, no-store",
        "X-Tower-Message-Count": String(exported.messageCount),
        "X-Tower-Bcc-Included": exported.bccIncluded ? "true" : "false",
      });
    } catch (err) {
      if (err instanceof MailExportLimitError) {
        return c.json({ error: err.message, code: err.code }, 422);
      }
      throw err;
    }
  });

  // POST /api/v1/mail/import/mbox (mboxrd parser + receipt deduplication + quarantine)
  app.post("/api/v1/mail/import/mbox", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const contentType = (c.req.header("Content-Type") ?? "").toLowerCase();
    let requestedMailboxId = c.req.query("mailboxId") ?? undefined;
    let folderId: string | null = c.req.query("folderId") || null;
    let mboxText = "";

    if (contentType.includes("application/json")) {
      const parsedBody = importMboxJsonSchema.safeParse(await c.req.json().catch(() => null));
      if (!parsedBody.success) {
        return c.json(
          { error: "Invalid mbox import payload", details: parsedBody.error.flatten() },
          400,
        );
      }
      requestedMailboxId = parsedBody.data.mailboxId ?? requestedMailboxId;
      folderId = parsedBody.data.folderId ?? folderId;
      mboxText = parsedBody.data.mbox;
    } else {
      mboxText = await c.req.text();
    }

    const authMbx = await resolveAuthorizedMailbox(repos, actor, requestedMailboxId, "manage");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;
    const { fromAddress } = await resolveMailboxFromAddress(repos, mailbox, actor.user.displayName);

    let parsedMbox: Awaited<ReturnType<typeof parseMboxrd>>;
    try {
      parsedMbox = await parseMboxrd(mboxText);
    } catch (err) {
      if (err instanceof MboxImportLimitError) {
        return c.json({ error: err.message, code: err.code }, 413);
      }
      throw err;
    }

    const dek = await runtime.getOrCreateMailboxDek(repos, mailbox.id);
    const stores = runtime.getObjectStores();
    let imported = 0;
    let duplicates = 0;
    const importedMessageIds: string[] = [];

    for (const item of parsedMbox.messages) {
      if (item.isDuplicateInBatch) {
        duplicates += 1;
        continue;
      }

      const receiptKey = `mbox/${mailbox.id}/${item.sourceReceipt}`;
      const existing = await repos.db
        .prepare(
          `SELECT id FROM mail_messages
           WHERE mailbox_id = ? AND body_r2_key = ?
           LIMIT 1`,
        )
        .bind(mailbox.id, receiptKey)
        .first<{ id: string }>();

      if (existing) {
        duplicates += 1;
        continue;
      }

      const sender = parseFromHeader(item.from, item.envelopeSender);
      const parsedDate = item.date ? new Date(item.date) : null;
      const receivedAt =
        parsedDate && !Number.isNaN(parsedDate.getTime()) ? parsedDate.toISOString() : nowIso();

      await stores.mail.putEncryptedObject(
        mailbox.id,
        dek,
        "raw_mime",
        item.rawEml,
        "message/rfc822",
        { key: receiptKey },
      );

      const inserted = await repos.mail.insertMessage({
        mailboxId: mailbox.id,
        rfcMessageId: item.messageId ?? `<mbox-${item.sourceReceipt}@tower.import>`,
        inReplyTo: item.inReplyTo,
        references: item.references,
        direction: "inbound",
        status: "received",
        folderId,
        fromName: sender.name,
        fromAddress: sender.address,
        to: item.to.length > 0 ? item.to : [fromAddress],
        cc: item.cc,
        bcc: item.bcc,
        subject: item.subject ?? "(no subject)",
        textBody: item.body,
        read: true,
        receivedAt,
      });

      await repos.db
        .prepare("UPDATE mail_messages SET body_r2_key = ? WHERE id = ?")
        .bind(receiptKey, inserted.id)
        .run();

      imported += 1;
      importedMessageIds.push(inserted.id);
    }

    await runtime.appendAudit(repos, actor, "mail.import.mbox", `mailbox:${mailbox.id}`, "ok", {
      imported,
      duplicates,
      quarantinedErrors: parsedMbox.errors.length,
    });

    return c.json({
      imported,
      duplicates,
      quarantinedErrors: parsedMbox.errors,
      totalRecords: parsedMbox.totalRecords,
      importedMessageIds,
    });
  });

  // ============================================================================
  // Wave 4/5: SSRF-Safe Remote Image Proxy (with Egress Hardening) & Mailbox Settings Persistence
  // ============================================================================

  // GET /api/v1/mail/remote-image?url=... (SSRF-safe raster-only image proxy)
  app.get("/api/v1/mail/remote-image", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const envRecord = runtime.getEnv() as Record<string, unknown>;
    const allowedOrigins = parseAllowedImageOrigins(envRecord.TOWER_IMAGE_PROXY_ALLOWED_ORIGINS);
    let requestHostname = "";
    try {
      requestHostname = new URL(c.req.url).hostname;
    } catch {
      requestHostname = "";
    }

    const rawUrl = (c.req.query("url") ?? "").trim();
    const initialValidation = validateRemoteImageTarget(
      rawUrl,
      requestHostname,
      allowedOrigins,
      false,
    );
    if (!initialValidation.ok) {
      return c.json(
        {
          error: initialValidation.error,
          code: initialValidation.code,
        },
        initialValidation.status,
      );
    }

    const rawEgressProxy =
      typeof envRecord.TOWER_EGRESS_PROXY_URL === "string"
        ? envRecord.TOWER_EGRESS_PROXY_URL.trim()
        : "";
    let egressProxyBase: URL | null = null;
    if (rawEgressProxy.length > 0) {
      try {
        const parsedProxy = new URL(rawEgressProxy);
        if (parsedProxy.protocol !== "https:") {
          return c.json({ error: "Configured TOWER_EGRESS_PROXY_URL must use HTTPS" }, 502);
        }
        egressProxyBase = parsedProxy;
      } catch {
        return c.json({ error: "Configured TOWER_EGRESS_PROXY_URL is invalid" }, 502);
      }
    }

    const fetchImpl = runtime.getImageFetch();
    let currentUrl = rawUrl;
    let upstream: Response | null = null;

    // SEC-14: Single shared 5s deadline across all redirect hops and body read
    const controller = new AbortController();
    const deadlineTimer = setTimeout(() => {
      controller.abort(new DOMException("Remote image fetch timed out", "TimeoutError"));
    }, REMOTE_IMAGE_TOTAL_TIMEOUT_MS);

    try {
      for (let hop = 0; hop <= REMOTE_IMAGE_MAX_REDIRECTS; hop++) {
        if (controller.signal.aborted) {
          return c.json(
            { error: "Remote image fetch timed out", code: "REMOTE_IMAGE_TIMEOUT" },
            504,
          );
        }

        let fetchTarget = currentUrl;
        const reqHeaders: Record<string, string> = {
          Accept: "image/png,image/jpeg,image/gif,image/webp;q=0.9,*/*;q=0.1",
        };
        if (egressProxyBase) {
          const proxied = new URL(egressProxyBase.toString());
          proxied.searchParams.set("url", currentUrl);
          fetchTarget = proxied.toString();
          reqHeaders["X-Tower-Target-Url"] = currentUrl;
        }

        let res: Response;
        try {
          res = await fetchImpl(fetchTarget, {
            method: "GET",
            redirect: "manual",
            signal: controller.signal,
            headers: reqHeaders,
          });
        } catch {
          if (controller.signal.aborted) {
            return c.json(
              { error: "Remote image fetch timed out", code: "REMOTE_IMAGE_TIMEOUT" },
              504,
            );
          }
          return c.json({ error: "Failed to fetch remote image" }, 502);
        }

        if (res.status >= 300 && res.status < 400) {
          const location = res.headers.get("location");
          await res.body?.cancel().catch(() => {});
          if (!location) {
            return c.json({ error: "Upstream redirect missing Location header" }, 502);
          }
          let nextUrl: string;
          try {
            nextUrl = new URL(location, currentUrl).toString();
          } catch {
            return c.json({ error: "Invalid upstream redirect URL" }, 400);
          }
          const redirectValidation = validateRemoteImageTarget(
            nextUrl,
            requestHostname,
            allowedOrigins,
            true,
          );
          if (!redirectValidation.ok) {
            return c.json(
              {
                error: redirectValidation.error,
                code: redirectValidation.code,
              },
              redirectValidation.status,
            );
          }
          if (hop === REMOTE_IMAGE_MAX_REDIRECTS) {
            return c.json({ error: "Too many redirects fetching remote image" }, 502);
          }
          currentUrl = nextUrl;
          continue;
        }

        upstream = res;
        break;
      }

      if (!upstream?.ok) {
        await upstream?.body?.cancel().catch(() => {});
        return c.json({ error: "Upstream remote image request failed" }, 502);
      }

      let bytes: Uint8Array<ArrayBuffer> | null;
      try {
        bytes = await readBoundedResponseBytes(upstream, REMOTE_IMAGE_MAX_BYTES);
      } catch {
        if (controller.signal.aborted) {
          return c.json(
            { error: "Remote image fetch timed out", code: "REMOTE_IMAGE_TIMEOUT" },
            504,
          );
        }
        return c.json({ error: "Failed to read remote image response" }, 502);
      }

      if (!bytes) {
        return c.json(
          {
            error: `Remote image exceeds ${REMOTE_IMAGE_MAX_BYTES} byte (5 MiB) size cap`,
            code: "IMAGE_TOO_LARGE",
          },
          413,
        );
      }

      const sniffedMime = sniffRasterImageMime(bytes);
      if (!sniffedMime) {
        return c.json(
          {
            error:
              "Unsupported remote media type; only raster PNG, JPEG, GIF, and WebP images are allowed",
            code: "UNSUPPORTED_MEDIA_TYPE",
          },
          415,
        );
      }

      return new Response(bytes, {
        status: 200,
        headers: {
          "Content-Type": sniffedMime,
          "X-Content-Type-Options": "nosniff",
          "Content-Security-Policy": REMOTE_IMAGE_SANDBOX_CSP,
          "Cache-Control": "private, max-age=300",
        },
      });
    } finally {
      clearTimeout(deadlineTimer);
    }
  });

  // GET /api/v1/mail/settings
  app.get("/api/v1/mail/settings", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const authMbx = await resolveAuthorizedMailbox(repos, actor, c.req.query("mailboxId"), "read");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    const hasPrefsCol = await runtime.hasMailboxPreferencesColumn(repos.db);
    const row = hasPrefsCol
      ? await repos.db
          .prepare(
            `SELECT signature_text, signature_html, ooo_enabled, ooo_subject, ooo_body, mailbox_preferences_json
             FROM mailboxes WHERE id = ?`,
          )
          .bind(mailbox.id)
          .first<{
            signature_text: string;
            signature_html: string;
            ooo_enabled: number;
            ooo_subject: string;
            ooo_body: string;
            mailbox_preferences_json: string | null;
          }>()
      : await repos.db
          .prepare(
            `SELECT signature_text, signature_html, ooo_enabled, ooo_subject, ooo_body
             FROM mailboxes WHERE id = ?`,
          )
          .bind(mailbox.id)
          .first<{
            signature_text: string;
            signature_html: string;
            ooo_enabled: number;
            ooo_subject: string;
            ooo_body: string;
          }>();

    if (!row) return c.json({ error: "Mailbox not found" }, 404);

    let storedPrefs: MailSettingsPreferences = {};
    if (
      hasPrefsCol &&
      "mailbox_preferences_json" in row &&
      typeof row.mailbox_preferences_json === "string" &&
      row.mailbox_preferences_json.length > 0
    ) {
      try {
        storedPrefs = JSON.parse(row.mailbox_preferences_json) as MailSettingsPreferences;
      } catch {
        storedPrefs = {};
      }
    } else {
      storedPrefs = runtime.getMailboxPreferencesFallback().get(mailbox.id) ?? {};
    }

    return c.json({
      mailboxId: mailbox.id,
      settings: {
        signatureText: storedPrefs.signatureText ?? row.signature_text ?? "",
        signatureHtml: storedPrefs.signatureHtml ?? row.signature_html ?? "",
        signatureEnabled: storedPrefs.signatureEnabled ?? Boolean(row.signature_text),
        oooEnabled: storedPrefs.oooEnabled ?? Boolean(row.ooo_enabled),
        oooSubject: storedPrefs.oooSubject ?? row.ooo_subject ?? "",
        oooBody: storedPrefs.oooBody ?? row.ooo_body ?? "",
        oooStartDate: storedPrefs.oooStartDate ?? null,
        oooEndDate: storedPrefs.oooEndDate ?? null,
        blockRemoteImages: storedPrefs.blockRemoteImages ?? true,
        defaultDensity: storedPrefs.defaultDensity ?? "comfortable",
        conversationViewEnabled: storedPrefs.conversationViewEnabled ?? true,
        keyboardShortcutsEnabled: storedPrefs.keyboardShortcutsEnabled ?? true,
        spamFilterEnabled: storedPrefs.spamFilterEnabled ?? true,
        autoMoveHighSpam: storedPrefs.autoMoveHighSpam ?? true,
      },
    });
  });

  // PATCH /api/v1/mail/settings
  app.patch("/api/v1/mail/settings", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const parsed = updateMailSettingsBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid mail settings payload", details: parsed.error.flatten() },
        400,
      );
    }

    const authMbx = await resolveAuthorizedMailbox(
      repos,
      actor,
      parsed.data.mailboxId ?? c.req.query("mailboxId"),
      "manage",
    );
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    const hasPrefsCol = await runtime.hasMailboxPreferencesColumn(repos.db);
    const existingRow = hasPrefsCol
      ? await repos.db
          .prepare(
            `SELECT signature_text, signature_html, ooo_enabled, ooo_subject, ooo_body, mailbox_preferences_json
             FROM mailboxes WHERE id = ?`,
          )
          .bind(mailbox.id)
          .first<{
            signature_text: string;
            signature_html: string;
            ooo_enabled: number;
            ooo_subject: string;
            ooo_body: string;
            mailbox_preferences_json: string | null;
          }>()
      : await repos.db
          .prepare(
            `SELECT signature_text, signature_html, ooo_enabled, ooo_subject, ooo_body
             FROM mailboxes WHERE id = ?`,
          )
          .bind(mailbox.id)
          .first<{
            signature_text: string;
            signature_html: string;
            ooo_enabled: number;
            ooo_subject: string;
            ooo_body: string;
          }>();

    if (!existingRow) return c.json({ error: "Mailbox not found" }, 404);

    let prevPrefs: MailSettingsPreferences = {};
    if (
      hasPrefsCol &&
      "mailbox_preferences_json" in existingRow &&
      typeof existingRow.mailbox_preferences_json === "string" &&
      existingRow.mailbox_preferences_json.length > 0
    ) {
      try {
        prevPrefs = JSON.parse(existingRow.mailbox_preferences_json) as MailSettingsPreferences;
      } catch {
        prevPrefs = {};
      }
    } else {
      prevPrefs = runtime.getMailboxPreferencesFallback().get(mailbox.id) ?? {};
    }

    const nextSettings = {
      signatureText:
        parsed.data.signatureText ?? prevPrefs.signatureText ?? existingRow.signature_text ?? "",
      signatureHtml:
        parsed.data.signatureHtml ?? prevPrefs.signatureHtml ?? existingRow.signature_html ?? "",
      signatureEnabled:
        parsed.data.signatureEnabled ??
        prevPrefs.signatureEnabled ??
        Boolean(existingRow.signature_text),
      oooEnabled:
        parsed.data.oooEnabled ?? prevPrefs.oooEnabled ?? Boolean(existingRow.ooo_enabled),
      oooSubject: parsed.data.oooSubject ?? prevPrefs.oooSubject ?? existingRow.ooo_subject ?? "",
      oooBody: parsed.data.oooBody ?? prevPrefs.oooBody ?? existingRow.ooo_body ?? "",
      oooStartDate:
        parsed.data.oooStartDate !== undefined
          ? parsed.data.oooStartDate
          : (prevPrefs.oooStartDate ?? null),
      oooEndDate:
        parsed.data.oooEndDate !== undefined
          ? parsed.data.oooEndDate
          : (prevPrefs.oooEndDate ?? null),
      blockRemoteImages: parsed.data.blockRemoteImages ?? prevPrefs.blockRemoteImages ?? true,
      defaultDensity: parsed.data.defaultDensity ?? prevPrefs.defaultDensity ?? "comfortable",
      conversationViewEnabled:
        parsed.data.conversationViewEnabled ?? prevPrefs.conversationViewEnabled ?? true,
      keyboardShortcutsEnabled:
        parsed.data.keyboardShortcutsEnabled ?? prevPrefs.keyboardShortcutsEnabled ?? true,
      spamFilterEnabled: parsed.data.spamFilterEnabled ?? prevPrefs.spamFilterEnabled ?? true,
      autoMoveHighSpam: parsed.data.autoMoveHighSpam ?? prevPrefs.autoMoveHighSpam ?? true,
    };

    const now = nowIso();
    if (hasPrefsCol) {
      await repos.db
        .prepare(
          `UPDATE mailboxes
           SET signature_text = ?,
               signature_html = ?,
               ooo_enabled = ?,
               ooo_subject = ?,
               ooo_body = ?,
               mailbox_preferences_json = ?,
               updated_at = ?
           WHERE id = ?`,
        )
        .bind(
          nextSettings.signatureText,
          nextSettings.signatureHtml,
          nextSettings.oooEnabled ? 1 : 0,
          nextSettings.oooSubject,
          nextSettings.oooBody,
          JSON.stringify(nextSettings),
          now,
          mailbox.id,
        )
        .run();
    } else {
      await repos.db
        .prepare(
          `UPDATE mailboxes
           SET signature_text = ?,
               signature_html = ?,
               ooo_enabled = ?,
               ooo_subject = ?,
               ooo_body = ?,
               updated_at = ?
           WHERE id = ?`,
        )
        .bind(
          nextSettings.signatureText,
          nextSettings.signatureHtml,
          nextSettings.oooEnabled ? 1 : 0,
          nextSettings.oooSubject,
          nextSettings.oooBody,
          now,
          mailbox.id,
        )
        .run();
      runtime.getMailboxPreferencesFallback().set(mailbox.id, nextSettings);
    }

    await runtime.appendAudit(repos, actor, "mail.settings.update", `mailbox:${mailbox.id}`);

    return c.json({
      mailboxId: mailbox.id,
      settings: nextSettings,
    });
  });
}
