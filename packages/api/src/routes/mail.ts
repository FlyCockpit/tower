import {
  blockSenderSchema,
  bulkMailActionSchema,
  createAddressBookSchema,
  createDistributionListSchema,
  createDomainRuleSchema,
  createDomainSchema,
  createEmailTemplateSchema,
  createFolderSchema,
  createLabelSchema,
  createMailboxAliasSchema,
  createMailboxForwardingSchema,
  createMailboxSchema,
  type DomainDnsStatusView,
  grantMailboxDelegationSchema,
  isSafeHttpsUrl,
  MAIL_LIMITS,
  type MailMessageView,
  mailboxDelegationPermissionSchema,
  mailRsvpSchema,
  saveDraftSchema,
  sendMailSchema,
  toggleDomainSchema,
  updateAddressBookSchema,
  updateDistributionListSchema,
  updateDomainRuleSchema,
  updateEmailTemplateSchema,
  updateMailboxRuleSchema,
  updateMailMessageSchema,
  upsertPersonalContactSchema,
  upsertVCardSchema,
  verifyMailboxForwardingSchema,
} from "@tower/contracts";
import {
  assertSafeHeaderValue,
  assertTransition,
  buildVcard,
  compileSafeRegex,
  composeMimeMessage,
  computeAddressHmac,
  createItipReply,
  DLP_LIMITS,
  type DlpAttachmentInput,
  type DlpPolicy,
  type DlpRule,
  type DlpVerdict,
  type IcalEvent,
  type IcalPartStat,
  mergeVcardFields,
  OUTBOUND_MAIL_MACHINE,
  openAesGcmText,
  parseIcalendar,
  parseMimeMessage,
  parseVcard,
  provisionCloudflareDomainDns,
  type SealedEnvelope,
  sanitizeEmailHtml,
  scanOutboundDlp,
  sealAesGcm,
  sha256Hex,
  tokenizeForBayes,
  UnsafeRegexError,
  verifyDomainDns,
} from "@tower/core";
import {
  type AddressBookRecord,
  AttachmentBindingError,
  ContactCardEtagConflictError,
  type ContactCardRecord,
  createId,
  type DistributionListRecord,
  type DlpPolicyRecord,
  DraftLimitExceededError,
  type DraftRecord,
  DraftRevisionConflictError,
  EncryptedObjectIntegrityError,
  EncryptedObjectNotFoundError,
  type ExportableMailMessage,
  exportMessageAsEml,
  exportMessagesAsMboxrd,
  generateStorageDek,
  IdempotencyConflictError,
  isBodyOffloadR2Key,
  LegalHoldActiveError,
  MAIL_EXPORT_LIMITS,
  type MailAttachmentRecord,
  type MailboxRecord,
  MailExportLimitError,
  type MailMessageRecord,
  type MailMessageStatus,
  MboxImportLimitError,
  normalizeCollisionKey,
  nowIso,
  parseMboxrd,
  SendRateLimitExceededError,
  type TowerEnvBindings,
  type UploadedAttachmentRecord,
} from "@tower/db";
import type { Hono } from "hono";
import { z } from "zod";
import {
  type ActorContext,
  canAccessMailbox,
  canViewPrivateBcc,
  generateOpaqueToken,
  hasScope,
  isAdminOrOwner,
  type MailSettingsPreferences,
  mapMailMessageToView,
  readRequestTextWithLimit,
  resolveAuthorizedMailbox,
  type TowerRepositories,
  type TowerRuntime,
  unauthorizedResponse,
} from "../context.ts";
import {
  BodyStorageUnavailableError,
  checkOutboundSenderDomainAllowed,
  cleanupPurgedR2Keys,
  cleanupUnreferencedBodyKey,
  hydrateDraftBodyFromR2,
  hydrateMessageBodyFromR2,
  offloadBodyToR2IfNeeded,
} from "./mail-body-storage.ts";

const VALID_MAIL_STATUSES = new Set<string>([
  "received",
  "archived",
  "sent",
  "draft",
  "queued",
  "awaiting_dlp",
  "failed",
  "unknown",
  "blocked",
  "spam",
  "trashed",
]);

const VCF_IMPORT_MAX_BYTES = 2 * 1024 * 1024;

function isUniqueConstraintError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /UNIQUE constraint failed|SQLITE_CONSTRAINT_UNIQUE|SQLITE_CONSTRAINT_PRIMARYKEY/i.test(
    msg,
  );
}

function isMailAdmin(actor: ActorContext): boolean {
  return isAdminOrOwner(actor) || actor.user.role === "mail_admin";
}

function sendRateLimitRetryAfter(window: "minute" | "hour" | "day"): string {
  return window === "minute" ? "60" : window === "hour" ? "3600" : "86400";
}

function formatMailMessageView(
  msg: MailMessageRecord,
  attachments?: MailAttachmentRecord[],
): MailMessageView {
  const base = mapMailMessageToView(msg);
  return {
    ...base,
    spamReasons: msg.spamReasons,
    listUnsubscribe: msg.listUnsubscribe,
    snoozedUntil: msg.snoozedUntil,
    scheduledAt: msg.scheduledAt,
    imapUid: msg.imapUid,
    rfcMessageId: msg.rfcMessageId,
    inReplyTo: msg.inReplyTo,
    references: msg.references,
    attachments: attachments
      ? attachments.map((att) => ({
          id: att.id,
          filename: att.filename,
          mimeType: att.mimeType,
          sizeBytes: att.sizeBytes,
          r2Key: att.r2Key,
          contentId: att.contentId,
          isInline: att.isInline,
        }))
      : base.attachments,
  };
}

function formatDraftResponse(draft: DraftRecord) {
  return {
    ...draft,
    text: draft.textBody,
    ...(draft.htmlBody ? { html: draft.htmlBody } : {}),
  };
}

async function applySpamFeedbackTransition(
  repos: TowerRepositories,
  mailboxId: string,
  existing: MailMessageRecord,
  nextStatus: MailMessageStatus | undefined,
): Promise<void> {
  if (!nextStatus || nextStatus === existing.status) return;
  const movingToSpam = existing.status !== "spam" && nextStatus === "spam";
  const movingFromSpam =
    existing.status === "spam" &&
    nextStatus !== "spam" &&
    nextStatus !== "deleted" &&
    nextStatus !== "trashed";
  if (!movingToSpam && !movingFromSpam) return;

  const senderEmail = existing.fromAddress.trim().toLowerCase();
  const atIdx = senderEmail.indexOf("@");
  const senderDomain = atIdx > 0 ? senderEmail.slice(atIdx + 1) : undefined;
  const tokens = tokenizeForBayes(existing.subject, existing.textBody, senderDomain);

  if (movingToSpam) {
    await repos.mail.trainMessageBayesWithTracking(mailboxId, existing.id, tokens, "spam");
    if (senderEmail) {
      await repos.mail.updateSenderReputation(
        mailboxId,
        "sender",
        await sha256Hex(senderEmail),
        true,
      );
    }
    if (senderDomain) {
      await repos.mail.updateSenderReputation(
        mailboxId,
        "domain",
        await sha256Hex(senderDomain),
        true,
      );
    }
  } else if (movingFromSpam) {
    await repos.mail.trainMessageBayesWithTracking(mailboxId, existing.id, tokens, "ham");
    if (senderEmail) {
      await repos.mail.updateSenderReputation(
        mailboxId,
        "sender",
        await sha256Hex(senderEmail),
        false,
      );
    }
    if (senderDomain) {
      await repos.mail.updateSenderReputation(
        mailboxId,
        "domain",
        await sha256Hex(senderDomain),
        false,
      );
    }
  }
}

interface WebhookQueueBinding {
  send(message: {
    type: "outbound_webhook";
    url: string;
    event: string;
    deliveryId: string;
    payload: Record<string, unknown>;
    secret: string;
  }): Promise<void>;
}

function getWebhookQueue(env: TowerEnvBindings): WebhookQueueBinding | null {
  const candidate = (env as Record<string, unknown>).WEBHOOK_QUEUE;
  if (
    candidate &&
    typeof candidate === "object" &&
    "send" in candidate &&
    typeof (candidate as { send?: unknown }).send === "function"
  ) {
    return candidate as WebhookQueueBinding;
  }
  return null;
}

async function enqueueOutboundMailWebhooks(
  repos: TowerRepositories,
  runtime: TowerRuntime,
  mailboxId: string,
  payloadBase: Record<string, unknown>,
  bodyData: { textBody: string; htmlBody: string | null },
): Promise<void> {
  const subs = await repos.ops.listEnabledWebhooksForEvent("message.outbound", mailboxId);
  if (subs.length === 0) return;

  const webhookQueue = getWebhookQueue(runtime.getEnv());
  const encKey = webhookQueue ? await runtime.getEncryptionKey().catch(() => null) : null;

  for (const sub of subs) {
    const payload: Record<string, unknown> = {
      ...payloadBase,
      ...(sub.includeBody ? { textBody: bodyData.textBody, htmlBody: bodyData.htmlBody } : {}),
    };
    const delivery = await repos.ops.createWebhookDelivery({
      subscriptionId: sub.id,
      eventType: "message.outbound",
      payloadJson: JSON.stringify(payload),
      status: "pending",
    });

    if (!webhookQueue || !encKey) continue;
    try {
      const secretRow = await repos.db
        .prepare("SELECT secret_envelope_json FROM webhook_subscriptions WHERE id = ?")
        .bind(sub.id)
        .first<{ secret_envelope_json: string }>();
      if (!secretRow?.secret_envelope_json) continue;
      let secret = secretRow.secret_envelope_json;
      try {
        const envelope = JSON.parse(secretRow.secret_envelope_json) as SealedEnvelope;
        if (
          envelope?.v === 1 &&
          typeof envelope.ct === "string" &&
          typeof envelope.iv === "string"
        ) {
          secret = await openAesGcmText(encKey, envelope, `webhook:${sub.ownerUserId}`);
        }
      } catch {
        // Leave fallback secret if not sealed with standard AAD
      }
      await webhookQueue.send({
        type: "outbound_webhook",
        url: sub.url,
        event: "message.outbound",
        deliveryId: delivery.id,
        payload,
        secret,
      });
    } catch {
      // Best-effort webhook enqueue; delivery row stays recorded in D1
    }
  }
}

async function authorizeAddressBookAccess(
  repos: TowerRepositories,
  actor: ActorContext,
  bookId: string,
  mode: "read" | "write",
): Promise<
  { ok: true; book: AddressBookRecord } | { ok: false; status: 403 | 404; error: string }
> {
  const book = await repos.cal.getAddressBookById(bookId);
  if (!book) {
    return { ok: false, status: 404, error: "Address book not found" };
  }

  if (actor.collectionGrants !== null) {
    const grant =
      actor.collectionGrants[`addressbook:${book.id}`] ?? actor.collectionGrants[book.id];
    const allowedByCollection =
      mode === "read" ? grant === "read" || grant === "write" : grant === "write";
    if (!allowedByCollection) {
      return { ok: false, status: 403, error: "Credential not authorized for this address book" };
    }
  }

  if (book.ownerUserId === actor.user.id) {
    return { ok: true, book };
  }

  const grantRow = await repos.db
    .prepare(
      `SELECT permission FROM address_book_grants
       WHERE address_book_id = ?
         AND (
           (grantee_type = 'user' AND grantee_id = ?)
           OR (
             grantee_type = 'group'
             AND grantee_id IN (SELECT group_id FROM scim_group_members WHERE user_id = ?)
           )
         )
       ORDER BY CASE permission WHEN 'write' THEN 1 ELSE 2 END ASC
       LIMIT 1`,
    )
    .bind(book.id, actor.user.id, actor.user.id)
    .first<{ permission: string }>();

  if (grantRow) {
    if (mode === "read" && (grantRow.permission === "read" || grantRow.permission === "write")) {
      return { ok: true, book };
    }
    if (mode === "write" && grantRow.permission === "write") {
      return { ok: true, book };
    }
  }

  return { ok: false, status: 403, error: "Address book access denied" };
}

function splitVcardBlocks(vcfText: string): string[] {
  const blocks: string[] = [];
  const regex = /BEGIN:VCARD[\s\S]*?END:VCARD/gi;
  let match = regex.exec(vcfText);
  while (match !== null) {
    blocks.push(match[0]);
    match = regex.exec(vcfText);
  }
  return blocks;
}

const patchDraftBodySchema = z.object({
  mailboxId: z.string().min(1).max(64).optional(),
  expectedRevision: z.number().int().min(0).optional(),
  fromAddress: z.string().email().max(254).optional(),
  to: z.array(z.string().email()).max(MAIL_LIMITS.maxRecipients).optional(),
  cc: z.array(z.string().email()).max(MAIL_LIMITS.maxRecipients).optional(),
  bcc: z.array(z.string().email()).max(MAIL_LIMITS.maxRecipients).optional(),
  subject: z.string().max(MAIL_LIMITS.maxSubjectLength).optional(),
  text: z.string().max(MAIL_LIMITS.maxBodyLength).optional(),
  textBody: z.string().max(MAIL_LIMITS.maxBodyLength).optional(),
  html: z.string().max(MAIL_LIMITS.maxBodyLength).nullable().optional(),
  htmlBody: z.string().max(MAIL_LIMITS.maxBodyLength).nullable().optional(),
  inReplyTo: z.string().max(512).nullable().optional(),
  references: z.array(z.string().max(512)).max(MAIL_LIMITS.maxReferencesChain).optional(),
  attachmentIds: z.array(z.string().min(1).max(64)).max(MAIL_LIMITS.maxAttachments).optional(),
  scheduledAt: z.string().datetime({ offset: true }).nullable().optional(),
  locked: z.boolean().optional(),
});

const patchMailboxBodySchema = z.object({
  displayName: z.string().trim().min(1).max(120).optional(),
  disabled: z.boolean().optional(),
  mirrorAllDomains: z.boolean().optional(),
  mirrorAllActiveDomains: z.boolean().optional(),
  storageQuotaBytes: z
    .number()
    .int()
    .min(MAIL_LIMITS.minQuotaBytes)
    .max(MAIL_LIMITS.maxQuotaBytes)
    .optional(),
  quotaBytes: z
    .number()
    .int()
    .min(MAIL_LIMITS.minQuotaBytes)
    .max(MAIL_LIMITS.maxQuotaBytes)
    .optional(),
  kind: z.enum(["personal", "shared"]).optional(),
});

const patchDomainBodySchema = toggleDomainSchema.extend({
  status: z.enum(["pending", "active", "disabled"]).optional(),
  dkimSelector: z.string().trim().min(1).max(64).optional(),
});

const distributionListMemberInputSchema = z.object({
  memberType: z
    .enum(["email", "mailbox", "list", "distribution_list", "external"])
    .default("email"),
  memberValue: z.string().trim().min(1).max(254),
  canSend: z.boolean().default(true),
});

const patchContactCardBodySchema = z.object({
  etag: z.string().min(1).max(128).optional(),
  fullName: z.string().trim().min(1).max(160).optional(),
  email: z.string().email().max(254).optional(),
  emails: z.array(z.string().email().max(254)).max(20).optional(),
  phone: z.string().trim().max(40).optional(),
  phones: z.array(z.string().trim().min(1).max(40)).max(20).optional(),
  organization: z.string().max(160).optional(),
  title: z.string().max(160).optional(),
  note: z.string().max(2000).optional(),
  rawVCard: z.string().max(256_000).optional(),
});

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
  draftId: z.string().min(1).max(64).optional(),
  contentId: z.string().max(255).nullable().optional(),
  isInline: z.boolean().optional(),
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
  // Truncate by code point: UTF-16 .slice() can split a surrogate pair and
  // leave a lone high surrogate, which later makes encodeURIComponent throw.
  const truncated = Array.from(cleaned).slice(0, 200).join("");
  return truncated.length > 0 ? truncated : "attachment";
}

function buildContentDisposition(
  dispositionType: "attachment" | "inline",
  filename: string,
): string {
  const safe = sanitizeAttachmentFilename(filename);
  const isAscii = /^[\x20-\x7E]*$/.test(safe);
  if (isAscii) return dispositionType + '; filename="' + safe + '"';
  const fallback = Array.from(safe, (ch) => {
    const code = ch.codePointAt(0) ?? 0;
    return code >= 0x20 && code <= 0x7e && ch !== '"' ? ch : "_";
  }).join("");
  const asciiName = fallback.length > 0 ? fallback : "attachment";
  const encoded = encodeURIComponent(safe).replace(
    /['()*]/g,
    (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0"),
  );
  return dispositionType + '; filename="' + asciiName + "\"; filename*=UTF-8''" + encoded;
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

function toExportableMailMessage(
  msg: MailMessageRecord,
  rawEml?: string | Uint8Array | null,
): ExportableMailMessage {
  return {
    ...(rawEml !== undefined && rawEml !== null ? { rawEml } : {}),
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

async function loadRawMimeForMessage(
  runtime: TowerRuntime,
  repos: TowerRepositories,
  mailboxId: string,
  msg: MailMessageRecord,
): Promise<Uint8Array | null> {
  if (!msg.bodyR2Key || isBodyOffloadR2Key(msg.bodyR2Key)) return null;
  try {
    const dek = await runtime.getOrCreateMailboxDek(repos, mailboxId);
    const stores = runtime.getObjectStores();
    const decrypted = await stores.mail.getEncryptedObject(
      mailboxId,
      dek,
      "raw_mime",
      msg.bodyR2Key,
    );
    return decrypted.bytes;
  } catch (err) {
    if (
      err instanceof EncryptedObjectNotFoundError ||
      err instanceof EncryptedObjectIntegrityError
    ) {
      return null;
    }
    return null;
  }
}

function isTextExtractableMime(mimeType: string): boolean {
  const base = (mimeType.split(";")[0] ?? "").trim().toLowerCase();
  return (
    base.startsWith("text/") ||
    base === "application/json" ||
    base === "text/csv" ||
    base === "application/xml" ||
    base === "application/xhtml+xml"
  );
}

const MAILBOX_AVATAR_MAX_BYTES = 512 * 1024;
const MAILBOX_AVATAR_JSON_MAX_BYTES = 768 * 1024;
const MAILBOX_AVATAR_BASE64_MAX_CHARS = 720 * 1024;
const ALLOWED_AVATAR_MIMES = new Set(["image/png", "image/jpeg", "image/webp"]);
const SIMPLE_EMAIL_RE = /^[^\s@<>",;:()[\]\\]+@[^\s@<>",;:()[\]\\]+\.[^\s@<>",;:()[\]\\]+$/;

function extractNormalizedEmail(raw: string): string {
  const angleMatch = /<([^<>]+)>/.exec(raw);
  return (angleMatch?.[1] ?? raw).trim().toLowerCase();
}

function isValidSimpleEmail(email: string): boolean {
  const trimmed = email.trim();
  if (trimmed.length === 0 || trimmed.length > 254) return false;
  if (/[\r\n\0]/.test(trimmed)) return false;
  return SIMPLE_EMAIL_RE.test(trimmed);
}

async function readRequestBytesWithLimit(
  req: Request,
  maxBytes: number,
): Promise<
  { ok: true; bytes: Uint8Array<ArrayBuffer> } | { ok: false; status: 413; error: string }
> {
  const contentLengthHeader = req.headers.get("content-length");
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return {
        ok: false,
        status: 413,
        error: `Request body exceeds ${maxBytes} byte cap`,
      };
    }
  }

  if (!req.body) {
    return { ok: true, bytes: new Uint8Array(new ArrayBuffer(0)) };
  }

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        return {
          ok: false,
          status: 413,
          error: `Request body exceeds ${maxBytes} byte cap`,
        };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(new ArrayBuffer(totalBytes));
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: combined };
}

async function checkAddressAvailableAndNotErased(
  repos: TowerRepositories,
  runtime: TowerRuntime,
  localPart: string,
  domainHostname: string,
): Promise<{ ok: true } | { ok: false; status: 409; code: string; error: string }> {
  const normalizedLocal = localPart.trim().toLowerCase();
  const normalizedHost = domainHostname.trim().toLowerCase();
  const fullAddress = `${normalizedLocal}@${normalizedHost}`;
  const encKey = await runtime.getEncryptionKey();
  const addressHmac = await computeAddressHmac(fullAddress, encKey);

  if (await repos.ops.isAddressErasedReserved(addressHmac)) {
    return {
      ok: false,
      status: 409,
      code: "ADDRESS_ERASED_RESERVED",
      error: `Address "${fullAddress}" is reserved due to a prior GDPR erasure request`,
    };
  }

  const collisionKey = normalizeCollisionKey(normalizedLocal, normalizedHost);
  const collision = await repos.mail.hasAddressCollision(collisionKey);
  if (collision.conflict) {
    return {
      ok: false,
      status: 409,
      code: "ADDRESS_CONFLICT",
      error: `Address "${fullAddress}" already exists in ${collision.table}`,
    };
  }

  return { ok: true };
}

function formatContactCardResponse(card: ContactCardRecord) {
  let emails: string[] = card.email ? [card.email] : [];
  let phones: string[] = card.phone ? [card.phone] : [];
  let title = "";
  let organization = card.organization ?? "";
  let note = "";

  if (card.rawVcard) {
    try {
      const parsed = parseVcard(card.rawVcard);
      if (parsed.emails.length > 0) {
        emails = parsed.emails.map((e) => e.value).filter(Boolean);
      }
      if (parsed.tels.length > 0) {
        phones = parsed.tels.map((t) => t.value).filter(Boolean);
      }
      if (parsed.title !== undefined) title = parsed.title;
      if (parsed.org !== undefined && parsed.org.length > 0) organization = parsed.org;
      if (parsed.note !== undefined) note = parsed.note;
    } catch {
      // Fallback to flat DB columns if rawVcard is malformed
    }
  }

  return {
    ...card,
    email: emails[0] ?? card.email,
    phone: phones[0] ?? card.phone,
    emails,
    phones,
    title,
    organization,
    ...(note ? { note } : {}),
  };
}

function mapIcalPartStatToStatus(
  partstat?: IcalPartStat,
): "accepted" | "tentative" | "declined" | "pending" {
  if (partstat === "ACCEPTED") return "accepted";
  if (partstat === "TENTATIVE") return "tentative";
  if (partstat === "DECLINED") return "declined";
  return "pending";
}

function mapRsvpStatusToPartStat(
  status: "accepted" | "tentative" | "declined",
): Exclude<IcalPartStat, "NEEDS-ACTION"> {
  if (status === "accepted") return "ACCEPTED";
  if (status === "tentative") return "TENTATIVE";
  return "DECLINED";
}

async function extractCalendarInviteFromMessage(
  repos: TowerRepositories,
  runtime: TowerRuntime,
  mailboxId: string,
  msg: MailMessageRecord,
): Promise<{ event: IcalEvent; method: string | null; rawIcs: string } | null> {
  const decoder = new TextDecoder("utf-8", { fatal: false });
  const tryParseIcs = (
    icsText: string,
  ): { event: IcalEvent; method: string | null; rawIcs: string } | null => {
    const match = /BEGIN:VCALENDAR[\s\S]*?END:VCALENDAR/i.exec(icsText);
    if (!match) return null;
    try {
      const parsed = parseIcalendar(match[0]);
      const firstEvent = parsed.events[0];
      if (!firstEvent) return null;
      return { event: firstEvent, method: parsed.method, rawIcs: match[0] };
    } catch {
      return null;
    }
  };

  // 1. Check persisted attachments (text/calendar or .ics)
  const attachments = await repos.mail.listMessageAttachments(msg.id);
  const calAtt = attachments.find(
    (att) =>
      att.mimeType.toLowerCase().startsWith("text/calendar") ||
      att.filename.toLowerCase().endsWith(".ics"),
  );
  if (calAtt) {
    try {
      const dek = await runtime.getOrCreateMailboxDek(repos, mailboxId);
      const stores = runtime.getObjectStores();
      const decrypted = await stores.mail.getEncryptedObject(
        mailboxId,
        dek,
        "attachment",
        calAtt.r2Key,
      );
      const parsed = tryParseIcs(decoder.decode(decrypted.bytes));
      if (parsed) return parsed;
    } catch {
      // Continue to raw MIME / body fallback
    }
  }

  // 2. Check stored raw MIME in R2
  const rawMimeBytes = await loadRawMimeForMessage(runtime, repos, mailboxId, msg);
  if (rawMimeBytes) {
    try {
      const parsedMime = parseMimeMessage(rawMimeBytes);
      for (const att of parsedMime.attachments) {
        if (
          att.contentType.toLowerCase().startsWith("text/calendar") ||
          att.filename.toLowerCase().endsWith(".ics")
        ) {
          const parsed = tryParseIcs(decoder.decode(att.content));
          if (parsed) return parsed;
        }
      }
      const fromText = tryParseIcs(parsedMime.text);
      if (fromText) return fromText;
    } catch {
      // Fallback to raw scan
    }
    const rawScan = tryParseIcs(decoder.decode(rawMimeBytes));
    if (rawScan) return rawScan;
  }

  // 3. Check inline textBody
  if (msg.textBody) {
    const fromBody = tryParseIcs(msg.textBody);
    if (fromBody) return fromBody;
  }

  return null;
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

function adaptStoredDlpPolicies(
  records: DlpPolicyRecord[],
  scopeContext?: { mailboxId: string; domainId: string; userId: string },
): DlpPolicy[] {
  const adapted: DlpPolicy[] = [];
  for (const rec of records) {
    if (!rec.enabled) continue;
    if (scopeContext) {
      const scopeType = String(rec.scopeType ?? "org")
        .trim()
        .toLowerCase();
      const scopeId = String(rec.scopeId ?? "").trim();
      if (scopeType === "global" || scopeType === "org" || scopeId === "") {
        // Applies organization-wide
      } else if (scopeType === "domain") {
        if (scopeId !== scopeContext.domainId) continue;
      } else if (scopeType === "mailbox") {
        if (scopeId !== scopeContext.mailboxId) continue;
      } else if (scopeType === "user") {
        if (scopeId !== scopeContext.userId) continue;
      } else {
        continue;
      }
    }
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
  send(
    message:
      | {
          type: "outbound_mail";
          jobId: string;
          messageId: string;
          mailboxId: string;
        }
      | {
          type: "email_otp";
          challengeId?: string;
          userId?: string;
          to: string;
          subject: string;
          textBody: string;
          purpose?: string;
          expiresAt?: string;
        },
  ): Promise<void>;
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
    const folderIdParam = (c.req.query("folderId") || "").trim();
    const statusParam = (c.req.query("status") || "").trim();
    const unreadOnlyParam = c.req.query("unreadOnly");
    const unreadOnly = unreadOnlyParam === "true" || unreadOnlyParam === "1";
    const query = (c.req.query("q") || "").trim();
    const limitParam = Number.parseInt(c.req.query("limit") || "50", 10);
    const limit = Number.isFinite(limitParam) ? Math.min(Math.max(limitParam, 1), 100) : 50;
    const cursor = c.req.query("cursor") || undefined;
    const includeBodyParam = c.req.query("includeBody");
    const includeBody = includeBodyParam !== "false" && includeBodyParam !== "0";

    const folders = await repos.mail.getFolderSummaries(mailbox.id);

    let status: MailMessageStatus | undefined;
    let statuses: MailMessageStatus[] | undefined;
    let folderId: string | null | undefined;
    let starredOnly = false;
    let snoozedOnly = false;
    let excludeSnoozed = false;
    let excludeTrashed = false;

    if (statusParam && VALID_MAIL_STATUSES.has(statusParam)) {
      status = statusParam as MailMessageStatus;
    }
    if (folderIdParam) {
      folderId = folderIdParam;
    }

    if (folder) {
      if (folder === "inbox") {
        status ??= "received";
        if (folderId === undefined) folderId = null;
        excludeSnoozed = true;
      } else if (folder === "starred") {
        starredOnly = true;
        excludeTrashed = true;
      } else if (folder === "snoozed") {
        snoozedOnly = true;
        excludeTrashed = true;
      } else if (folder === "sent") {
        if (!status) {
          statuses = ["sent", "queued"];
        }
      } else if (folder === "queued") {
        status ??= "queued";
      } else if (folder === "drafts") {
        status ??= "draft";
      } else if (folder === "archive" || folder === "archived") {
        status ??= "archived";
      } else if (folder === "spam") {
        status ??= "spam";
      } else if (folder === "trash" || folder === "trashed") {
        status ??= "trashed";
      } else if (folder !== "all") {
        folderId ??= folder;
      }
    }

    if (query.length > 0) {
      if (
        !status &&
        !statuses &&
        folderId === undefined &&
        !unreadOnly &&
        !starredOnly &&
        !snoozedOnly &&
        !cursor
      ) {
        const results = await repos.mail.searchMessages(mailbox.id, query, { limit, includeBody });
        return c.json({
          mailboxId: mailbox.id,
          folders,
          messages: results.map((m) => formatMailMessageView(m)),
          nextCursor: null,
        });
      }
      const page = await repos.mail.listMessages({
        mailboxId: mailbox.id,
        q: query,
        status,
        statuses,
        folderId,
        unreadOnly,
        starredOnly,
        snoozedOnly,
        excludeSnoozed,
        excludeTrashed,
        limit,
        cursor,
        includeBody,
      });
      return c.json({
        mailboxId: mailbox.id,
        folders,
        messages: page.items.map((m) => formatMailMessageView(m)),
        nextCursor: page.nextCursor,
      });
    }

    if (
      !folder &&
      !status &&
      !statuses &&
      folderId === undefined &&
      !unreadOnly &&
      !starredOnly &&
      !snoozedOnly
    ) {
      status = "received";
      folderId = null;
      excludeSnoozed = true;
    }

    const page = await repos.mail.listMessages({
      mailboxId: mailbox.id,
      status,
      statuses,
      folderId,
      unreadOnly,
      starredOnly,
      snoozedOnly,
      excludeSnoozed,
      excludeTrashed,
      limit,
      cursor,
      includeBody,
    });

    return c.json({
      mailboxId: mailbox.id,
      folders,
      messages: page.items.map((m) => formatMailMessageView(m)),
      nextCursor: page.nextCursor,
    });
  });

  // GET /api/v1/mail/threads/:threadId (all messages in a thread for authorized mailbox)
  app.get("/api/v1/mail/threads/:threadId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const authMbx = await resolveAuthorizedMailbox(repos, actor, c.req.query("mailboxId"), "read");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    const threadId = c.req.param("threadId");
    const messages = await repos.mail.listThreadMessages(mailbox.id, threadId);
    try {
      const views = await Promise.all(
        messages.map(async (msg) => {
          const [hydratedMsg, attachments] = await Promise.all([
            hydrateMessageBodyFromR2(runtime, repos, mailbox.id, msg),
            repos.mail.listMessageAttachments(msg.id),
          ]);
          return formatMailMessageView(hydratedMsg, attachments);
        }),
      );

      return c.json({
        mailboxId: mailbox.id,
        threadId,
        messages: views,
      });
    } catch (err) {
      if (err instanceof BodyStorageUnavailableError) {
        return c.json({ error: err.message, code: err.code }, err.status);
      }
      throw err;
    }
  });

  // GET /api/v1/mail/messages/:id (full message body lazy-load endpoint with attachments)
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

    try {
      const [hydratedMsg, attachments] = await Promise.all([
        hydrateMessageBodyFromR2(runtime, repos, mailbox.id, msg),
        repos.mail.listMessageAttachments(msg.id),
      ]);

      return c.json({
        mailboxId: mailbox.id,
        message: formatMailMessageView(hydratedMsg, attachments),
      });
    } catch (err) {
      if (err instanceof BodyStorageUnavailableError) {
        return c.json({ error: err.message, code: err.code }, err.status);
      }
      throw err;
    }
  });

  // POST /api/v1/mail/messages/send (RFC 5322 + send-as + attachments + quota/rate limits + fail-closed DLP + WORM + queued delivery + Idempotency-Key)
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

    const defaultFrom = await resolveMailboxFromAddress(repos, mailbox, actor.user.displayName);
    let fromAddress = defaultFrom.fromAddress;
    const fromName = defaultFrom.fromName;

    // Validate custom fromAddress against mailbox send-as allowlist (fail closed 403)
    if (parsed.data.fromAddress) {
      const requestedFrom = parsed.data.fromAddress.trim().toLowerCase();
      const allowedSendAs = await repos.mail.listSendAsAddresses(mailbox.id);
      if (!allowedSendAs.includes(requestedFrom)) {
        return c.json(
          {
            error: `Sender address "${requestedFrom}" is not authorized for this mailbox`,
            code: "SEND_AS_FORBIDDEN",
          },
          403,
        );
      }
      fromAddress = requestedFrom;
    }

    // Enforce outbound domain controls on the effective sender domain (covers both primary and send-as).
    const senderDomainCheck = await checkOutboundSenderDomainAllowed(repos, fromAddress);
    if (!senderDomainCheck.allowed) {
      return c.json(
        {
          error: "Outbound sending is disabled for this sender domain",
          code: "DOMAIN_OUTBOUND_DISABLED",
        },
        403,
      );
    }

    // RFC 5322 header safety check
    try {
      assertSafeHeaderValue("Subject", parsed.data.subject);
      assertSafeHeaderValue("From", fromAddress);
      if (parsed.data.inReplyTo) {
        assertSafeHeaderValue("In-Reply-To", parsed.data.inReplyTo);
      }
      for (const ref of parsed.data.references) {
        assertSafeHeaderValue("References", ref);
      }
      for (const addr of [...parsed.data.to, ...parsed.data.cc, ...parsed.data.bcc]) {
        assertSafeHeaderValue("To", addr);
      }
    } catch (err) {
      return c.json({ error: (err as Error).message }, 422);
    }

    // Validate staged attachmentIds all belong to this mailbox
    const uniqueAttachmentIds = Array.from(new Set(parsed.data.attachmentIds));
    let stagedAttachments: UploadedAttachmentRecord[] = [];
    if (uniqueAttachmentIds.length > 0) {
      stagedAttachments = await repos.mail.listUploadedAttachmentsByIds(
        mailbox.id,
        uniqueAttachmentIds,
      );
      if (stagedAttachments.length !== uniqueAttachmentIds.length) {
        const foundIds = new Set(stagedAttachments.map((a) => a.id));
        for (const missingId of uniqueAttachmentIds) {
          if (foundIds.has(missingId)) continue;
          const foreign = await repos.mail.getUploadedAttachment(missingId);
          if (foreign && foreign.mailboxId !== mailbox.id) {
            return c.json(
              {
                error: "Attachment does not belong to this mailbox",
                code: "ATTACHMENT_FORBIDDEN",
              },
              403,
            );
          }
        }
        return c.json(
          {
            error: "One or more staged attachments were not found",
            code: "ATTACHMENT_NOT_FOUND",
          },
          404,
        );
      }
    }

    // Expand local distribution lists (cycle-safe) and filter suppressed recipients
    let distributionListTruncated = false;
    let distributionListTotal = 0;
    const expandRecipientList = async (list: string[]): Promise<string[]> => {
      const expanded: string[] = [];
      const seen = new Set<string>();
      for (const rawAddr of list) {
        const lower = rawAddr.trim().toLowerCase();
        const atIdx = lower.indexOf("@");
        if (atIdx > 0) {
          const collisionKey = normalizeCollisionKey(lower.slice(0, atIdx), lower.slice(atIdx + 1));
          const dlRow = await repos.db
            .prepare("SELECT id FROM distribution_lists WHERE collision_key = ? AND disabled = 0")
            .bind(collisionKey)
            .first<{ id: string }>();
          if (dlRow) {
            const dlExpanded = await repos.mail.expandDistributionList(collisionKey, {
              senderEmail: fromAddress,
              isOrgSender: true,
            });
            if (dlExpanded.truncated) distributionListTruncated = true;
            if (dlExpanded.totalRecipientCount > distributionListTotal) {
              distributionListTotal = dlExpanded.totalRecipientCount;
            }
            for (const memberEmail of dlExpanded.emails) {
              const memberLower = memberEmail.trim().toLowerCase();
              if (!seen.has(memberLower)) {
                seen.add(memberLower);
                expanded.push(memberLower);
              }
            }
            continue;
          }
        }
        if (!seen.has(lower)) {
          seen.add(lower);
          expanded.push(rawAddr);
        }
      }
      return expanded;
    };

    const expandedTo = await expandRecipientList(parsed.data.to);
    const expandedCc = await expandRecipientList(parsed.data.cc);
    const expandedBcc = await expandRecipientList(parsed.data.bcc);

    const combinedRecipientCount = expandedTo.length + expandedCc.length + expandedBcc.length;
    const cappedRecipientCount = distributionListTruncated
      ? Math.max(combinedRecipientCount, distributionListTotal)
      : combinedRecipientCount;
    if (distributionListTruncated || cappedRecipientCount > MAIL_LIMITS.maxRecipients) {
      return c.json(
        {
          error: `Combined recipients exceed the ${MAIL_LIMITS.maxRecipients} recipient limit`,
          code: "BAD_REQUEST",
          recipientCount: cappedRecipientCount,
          maxRecipients: MAIL_LIMITS.maxRecipients,
        },
        400,
      );
    }

    const allRecipients = [...expandedTo, ...expandedCc, ...expandedBcc];
    const allowedTo: string[] = [];
    const allowedCc: string[] = [];
    const allowedBcc: string[] = [];
    for (const r of expandedTo) {
      if (!(await repos.ops.isEmailSuppressed(r))) allowedTo.push(r);
    }
    for (const r of expandedCc) {
      if (!(await repos.ops.isEmailSuppressed(r))) allowedCc.push(r);
    }
    for (const r of expandedBcc) {
      if (!(await repos.ops.isEmailSuppressed(r))) allowedBcc.push(r);
    }
    const deliverableCount = allowedTo.length + allowedCc.length + allowedBcc.length;
    if (deliverableCount === 0) {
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
        ...(parsed.data.fromAddress ? { fromAddress } : {}),
        to: allowedTo,
        cc: allowedCc,
        bcc: allowedBcc,
        subject: parsed.data.subject,
        textBody: parsed.data.text,
        htmlBody: sanitized?.html ?? null,
        ...(parsed.data.inReplyTo ? { inReplyTo: parsed.data.inReplyTo } : {}),
        ...(parsed.data.references.length > 0 ? { references: parsed.data.references } : {}),
        ...(uniqueAttachmentIds.length > 0 ? { attachmentIds: uniqueAttachmentIds } : {}),
        scheduledAt: normalizedScheduledAt,
      }),
    );

    // SEC-11: Check existing idempotency entry before DLP hold / rate limit / WORM so retries deduplicate cleanly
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
      if (uniqueAttachmentIds.length > 0) {
        const replayBound = await repos.mail.listMessageAttachments(existingIdem.message_id);
        const replayJob = await repos.db
          .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
          .bind(existingIdem.send_job_id)
          .first();
        const replayMsg = await repos.db
          .prepare("SELECT status FROM mail_messages WHERE id = ?")
          .bind(existingIdem.message_id)
          .first();
        const replayFailed =
          (replayMsg && replayMsg.status === "failed") ||
          (replayJob && replayJob.status === "failed") ||
          replayBound.length !== uniqueAttachmentIds.length;
        if (replayFailed) {
          const replayError = new AttachmentBindingError(
            uniqueAttachmentIds.length,
            replayBound.length,
          );
          return c.json(
            {
              error: replayError.message,
              code: replayError.code,
              requestedCount: replayError.requestedCount,
              boundCount: replayError.boundCount,
            },
            replayError.status,
          );
        }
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

    // Mailbox storage quota check (only for new non-replayed sends)
    if (
      !existingIdem &&
      mailbox.storageQuotaBytes > 0 &&
      mailbox.storageUsedBytes >= mailbox.storageQuotaBytes
    ) {
      return c.json(
        {
          error: "Mailbox storage quota exceeded",
          code: "STORAGE_QUOTA_EXCEEDED",
          storageUsedBytes: mailbox.storageUsedBytes,
          storageQuotaBytes: mailbox.storageQuotaBytes,
        },
        507,
      );
    }

    // Org sending rate limits are now reserved atomically inside createQueuedSendAtomic
    // (see the non-DLP queued-send call below); no read-compare pre-check here.
    const workspaceSettings = await repos.ops.getWorkspaceSettings();

    // Resolve threadId from inReplyTo / references if replying to an existing thread in this mailbox
    let resolvedThreadId: string | undefined;
    const threadLookupIds = [
      ...(parsed.data.inReplyTo ? [parsed.data.inReplyTo] : []),
      ...parsed.data.references,
    ];
    if (threadLookupIds.length > 0) {
      const stubs = await repos.mail.findThreadStubsByRfcMessageIds(mailbox.id, threadLookupIds);
      if (stubs.length > 0) {
        resolvedThreadId = stubs[0]?.threadId;
      }
    }

    // Live agent external-mail approval policy check
    let agentExternalApprovalHold = false;
    let holdAgentId: string | null = null;
    if (actor.kind === "agent" || actor.agentId) {
      const liveAgent = actor.agentId ? await repos.chat.getAgentById(actor.agentId) : null;
      if (!liveAgent || liveAgent.paused) {
        return c.json(
          { error: "Agent identity is paused or unavailable", code: "AGENT_PAUSED" },
          403,
        );
      }
      if (liveAgent.requireApprovalExternalMail) {
        const allDomains = await repos.mail.listDomains();
        const activeInternalDomains = new Set(
          allDomains
            .filter((d) => d.status === "active")
            .map((d) => d.hostname.trim().toLowerCase()),
        );
        const hasExternalRecipient = [...allowedTo, ...allowedCc, ...allowedBcc].some((addr) => {
          const normalized = addr.trim().toLowerCase();
          const atIdx = normalized.lastIndexOf("@");
          if (atIdx <= 0) return true;
          return !activeInternalDomains.has(normalized.slice(atIdx + 1));
        });
        if (hasExternalRecipient) {
          agentExternalApprovalHold = true;
          holdAgentId = liveAgent.id;
        }
      }
    }

    // Outbound DLP scan (fail-closed on block, require-approval, or budget truncation)
    const storedPolicies = await repos.ops.listDlpPolicies();
    const storedPolicyIds = new Set(storedPolicies.map((p) => p.id));
    const dlpPolicies = adaptStoredDlpPolicies(storedPolicies, {
      mailboxId: mailbox.id,
      domainId: mailbox.domainId,
      userId: actor.user.id,
    });
    let dlpResult: ReturnType<typeof scanOutboundDlp> | null = null;
    if (dlpPolicies.length > 0) {
      const envDlpMax = Number.parseInt(
        String((runtime.getEnv() as Record<string, unknown>).TOWER_DLP_MAX_SCAN_BYTES ?? ""),
        10,
      );
      const maxScanBytes =
        Number.isFinite(envDlpMax) && envDlpMax >= 64
          ? Math.min(envDlpMax, DLP_LIMITS.maxScanBytes)
          : DLP_LIMITS.maxScanBytes;

      // Load text-extractable staged attachments from R2 for DLP scanning
      const dlpAttachments: DlpAttachmentInput[] = [];
      let attachmentDek: string | null = null;
      const stores = runtime.getObjectStores();
      const utf8Decoder = new TextDecoder("utf-8", { fatal: false });
      for (const att of stagedAttachments) {
        let textContent: string | undefined;
        if (isTextExtractableMime(att.mimeType) && att.r2Key) {
          try {
            if (!attachmentDek) {
              attachmentDek = await runtime.getOrCreateMailboxDek(repos, mailbox.id);
            }
            const decrypted = await stores.mail.getEncryptedObject(
              mailbox.id,
              attachmentDek,
              "attachment",
              att.r2Key,
            );
            const rawBytes = decrypted.bytes;
            const bounded =
              rawBytes.byteLength > maxScanBytes ? rawBytes.subarray(0, maxScanBytes) : rawBytes;
            textContent = utf8Decoder.decode(bounded);
          } catch {
            // Leave textContent undefined if object cannot be loaded
          }
        }
        dlpAttachments.push({
          filename: att.filename,
          mimeType: att.mimeType,
          sizeBytes: att.sizeBytes,
          ...(textContent !== undefined ? { textContent } : {}),
        });
      }

      dlpResult = scanOutboundDlp(
        {
          subject: parsed.data.subject,
          text: parsed.data.text,
          html: parsed.data.html,
          recipients: allRecipients,
          attachments: dlpAttachments,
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
    }

    const dlpRequiresApproval =
      dlpResult !== null && (dlpResult.verdict === "require-approval" || dlpResult.budgetTruncated);
    if (dlpRequiresApproval || agentExternalApprovalHold) {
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

      const matchedRules: string[] = [];
      if (dlpResult && dlpResult.matches.length > 0) {
        matchedRules.push(...dlpResult.matches.map((m) => `${m.policyName}:${m.ruleId}`));
      } else if (dlpResult?.budgetTruncated) {
        matchedRules.push("budget_limit:scan_budget_exhausted");
      }
      if (agentExternalApprovalHold) {
        matchedRules.push("agent_external_mail_approval_required");
      }

      // SEC-11: Only pass a real DB dlp_policies.id (never synthetic "system-dlp-budget" on budget truncation)
      const matchedPolicyId =
        dlpResult?.matches.find((m) => storedPolicyIds.has(m.policyId))?.policyId ?? null;
      const holdReason = agentExternalApprovalHold
        ? "agent_external_mail_approval_required"
        : dlpResult?.reason;
      const redactedEvidencePayload: Record<string, unknown> = {
        ...(holdReason ? { reason: holdReason } : {}),
        ...(agentExternalApprovalHold ? { agentId: holdAgentId } : {}),
        ...(dlpResult?.budgetTruncated ? { budgetTruncated: true } : {}),
        matches: (dlpResult?.matches ?? []).map((m) => ({
          policyId: m.policyId,
          policyName: m.policyName,
          ruleId: m.ruleId,
          ruleType: m.ruleType,
          action: m.action,
          location: m.location,
          redactedSample: m.redactedSample,
        })),
      };
      const redactedEvidenceJson = JSON.stringify(redactedEvidencePayload);

      const preHeldMessageId = createId("msg");
      let heldBodyR2Key: string | null = null;
      let heldBodyUploaded = false;
      try {
        const offload = await offloadBodyToR2IfNeeded(
          runtime,
          repos,
          mailbox.id,
          preHeldMessageId,
          parsed.data.text,
          sanitized?.html ?? null,
        );
        heldBodyR2Key = offload.bodyR2Key;
        heldBodyUploaded = offload.uploaded;
      } catch (err) {
        if (err instanceof BodyStorageUnavailableError) {
          return c.json({ error: err.message, code: err.code }, err.status);
        }
        throw err;
      }

      let held: Awaited<ReturnType<typeof repos.mail.createHeldDlpSendAtomic>>;
      try {
        // SEC-11: Single atomic D1 batch writes message + FTS + send job + DLP review + attachments + idempotency key
        held = await repos.mail.createHeldDlpSendAtomic({
          messageId: preHeldMessageId,
          mailboxId: mailbox.id,
          threadId: resolvedThreadId,
          inReplyTo: parsed.data.inReplyTo ?? null,
          references: parsed.data.references,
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
          bodyR2Key: heldBodyR2Key,
          attachmentIds: uniqueAttachmentIds,
          scheduledAt: normalizedScheduledAt,
          policyId: matchedPolicyId,
          submittedByUserId: actor.user.id,
          matchedRules,
          redactedEvidenceJson,
          contentHash,
          sendRateLimit: {
            userId: actor.user.id,
            perMinute: workspaceSettings.sendingLimitPerMinute,
            perHour: workspaceSettings.sendingLimitPerHour,
            perDay: workspaceSettings.sendingLimitPerDay,
          },
          buildResponseJson: ({ messageId, sendJobId, reviewId }) =>
            JSON.stringify({
              status: nextMailState,
              deliveryState: "pending_review" as const,
              verdict: "require-approval" as const,
              budgetTruncated: dlpResult?.budgetTruncated ?? false,
              ...(holdReason ? { reason: holdReason } : {}),
              reviewId,
              sendJobId,
              messageId,
              matches: dlpResult?.matches ?? [],
            }),
        });
      } catch (err) {
        if (heldBodyUploaded && heldBodyR2Key) {
          await cleanupUnreferencedBodyKey(runtime, repos, heldBodyR2Key, "dlp_send_rollback");
        }
        if (err instanceof SendRateLimitExceededError) {
          return c.json({ error: err.message, code: "RATE_LIMIT_EXCEEDED" }, 429, {
            "Retry-After": sendRateLimitRetryAfter(err.exceededWindow),
          });
        }
        if (err instanceof IdempotencyConflictError) {
          return c.json({ error: err.message }, 409);
        }
        if (err instanceof AttachmentBindingError) {
          return c.json(
            {
              error: err.message,
              code: err.code,
              requestedCount: err.requestedCount,
              boundCount: err.boundCount,
            },
            err.status,
          );
        }
        throw err;
      }

      if (
        held.replayed &&
        heldBodyUploaded &&
        heldBodyR2Key &&
        held.message.id !== preHeldMessageId
      ) {
        await cleanupUnreferencedBodyKey(runtime, repos, heldBodyR2Key, "dlp_send_replay_unused");
      }

      let storedResponse: Record<string, unknown> = {};
      if (held.responseJson) {
        try {
          storedResponse = JSON.parse(held.responseJson) as Record<string, unknown>;
        } catch {
          storedResponse = {};
        }
      }

      if (held.replayed && uniqueAttachmentIds.length > 0) {
        const boundOnReplay = await repos.mail.listMessageAttachments(held.message.id);
        const bindingFailedOnReplay =
          held.message.status === "failed" ||
          held.sendJob.status === "failed" ||
          boundOnReplay.length !== uniqueAttachmentIds.length;
        if (bindingFailedOnReplay) {
          const replayError = new AttachmentBindingError(
            uniqueAttachmentIds.length,
            boundOnReplay.length,
          );
          return c.json(
            {
              error: replayError.message,
              code: replayError.code,
              requestedCount: replayError.requestedCount,
              boundCount: replayError.boundCount,
            },
            replayError.status,
          );
        }
      }
      if (!held.replayed) {
        if (parsed.data.draftId) {
          try {
            await repos.mail.deleteDraft(mailbox.id, parsed.data.draftId);
          } catch (draftErr) {
            if (!(draftErr instanceof LegalHoldActiveError)) throw draftErr;
          }
        }
        await repos.mail.bumpJmapState(mailbox.id, "email");
        await runtime.appendAudit(
          repos,
          actor,
          "mail.send.dlp_review_queued",
          `dlp_review:${held.review?.id ?? held.sendJob.id}`,
          "ok",
          {
            sendJobId: held.sendJob.id,
            messageId: held.message.id,
            budgetTruncated: dlpResult?.budgetTruncated ?? false,
            ...(holdReason ? { reason: holdReason } : {}),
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
              : (dlpResult?.budgetTruncated ?? false),
          ...(holdReason ? { reason: holdReason } : {}),
          ...(held.review?.id ? { reviewId: held.review.id } : {}),
          sendJobId: held.sendJob.id,
          messageId: held.message.id,
          ...(Array.isArray(storedResponse.matches)
            ? { matches: storedResponse.matches }
            : { matches: dlpResult?.matches ?? [] }),
        },
        202,
      );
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
      ...(parsed.data.inReplyTo ? { inReplyTo: parsed.data.inReplyTo } : {}),
      ...(parsed.data.references.length > 0 ? { references: parsed.data.references } : {}),
    });

    const preMessageId = createId("msg");

    // Outbound WORM compliance journaling is performed once in the worker delivery finalization step
    // (after attachments are bound and the final MIME is composed) to prevent duplicate entries.
    let queuedBodyR2Key: string | null = null;
    let queuedBodyUploaded = false;
    try {
      const offload = await offloadBodyToR2IfNeeded(
        runtime,
        repos,
        mailbox.id,
        preMessageId,
        parsed.data.text,
        sanitized?.html ?? null,
      );
      queuedBodyR2Key = offload.bodyR2Key;
      queuedBodyUploaded = offload.uploaded;
    } catch (err) {
      if (err instanceof BodyStorageUnavailableError) {
        return c.json({ error: err.message, code: err.code }, err.status);
      }
      throw err;
    }

    let result: Awaited<ReturnType<typeof repos.mail.createQueuedSendAtomic>>;
    try {
      // COST-04: Single atomic D1 batch writes message ('queued') + FTS + send job ('queued') + attachments + idempotency key
      result = await repos.mail.createQueuedSendAtomic({
        messageId: preMessageId,
        mailboxId: mailbox.id,
        threadId: resolvedThreadId,
        idempotencyKey: trimmedIdempotencyKey,
        payloadHash,
        rfcMessageId: composed.messageId,
        inReplyTo: parsed.data.inReplyTo ?? null,
        references: parsed.data.references,
        fromName,
        fromAddress,
        to: allowedTo,
        cc: allowedCc,
        bcc: allowedBcc,
        subject: parsed.data.subject,
        textBody: parsed.data.text,
        htmlBody: sanitized?.html ?? null,
        bodyR2Key: queuedBodyR2Key,
        attachmentIds: uniqueAttachmentIds,
        scheduledAt: normalizedScheduledAt,
        sendRateLimit: {
          userId: actor.user.id,
          perMinute: workspaceSettings.sendingLimitPerMinute,
          perHour: workspaceSettings.sendingLimitPerHour,
          perDay: workspaceSettings.sendingLimitPerDay,
        },
      });
    } catch (err) {
      if (queuedBodyUploaded && queuedBodyR2Key) {
        await cleanupUnreferencedBodyKey(runtime, repos, queuedBodyR2Key, "send_rollback");
      }
      if (err instanceof SendRateLimitExceededError) {
        return c.json({ error: err.message, code: "RATE_LIMIT_EXCEEDED" }, 429, {
          "Retry-After": sendRateLimitRetryAfter(err.exceededWindow),
        });
      }
      if (err instanceof IdempotencyConflictError) {
        return c.json({ error: err.message }, 409);
      }
      if (err instanceof AttachmentBindingError) {
        return c.json(
          {
            error: err.message,
            code: err.code,
            requestedCount: err.requestedCount,
            boundCount: err.boundCount,
          },
          err.status,
        );
      }
      throw err;
    }

    // D1 has committed. Clean up the newly uploaded R2 key ONLY when an existing idempotent row won.
    // Never delete a committed message's R2 body if post-commit work (draft delete/queue/webhook/audit) throws.
    if (
      result.replayed &&
      queuedBodyUploaded &&
      queuedBodyR2Key &&
      result.message.id !== preMessageId
    ) {
      await cleanupUnreferencedBodyKey(runtime, repos, queuedBodyR2Key, "send_replay_unused");
    }

    let boundAttachments: MailAttachmentRecord[] = result.boundAttachments ?? [];
    let enqueued = false;
    let enqueuePendingRecovery = false;
    if (!result.replayed) {
      if (parsed.data.draftId) {
        try {
          await repos.mail.deleteDraft(mailbox.id, parsed.data.draftId);
        } catch (draftErr) {
          if (!(draftErr instanceof LegalHoldActiveError)) throw draftErr;
        }
      }
      await repos.mail.bumpJmapState(mailbox.id, "email");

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

      await enqueueOutboundMailWebhooks(
        repos,
        runtime,
        mailbox.id,
        {
          event: "message.outbound",
          timestamp: nowIso(),
          mailboxId: mailbox.id,
          messageId: result.message.id,
          sendJobId: result.sendJob.id,
          fromAddress,
          to: allowedTo,
          cc: allowedCc,
          subject: parsed.data.subject,
          rfcMessageId: composed.messageId,
          scheduledAt: result.sendJob.scheduledAt,
        },
        { textBody: parsed.data.text, htmlBody: sanitized?.html ?? null },
      );

      await runtime.appendAudit(repos, actor, "mail.send", `message:${result.message.id}`, "ok", {
        rfcMessageId: composed.messageId,
        recipientCount: composed.envelopeRecipients.length,
        deliveryState: nextMailState,
        enqueued,
        ...(enqueuePendingRecovery ? { enqueuePendingRecovery: true } : {}),
      });
    } else if (uniqueAttachmentIds.length > 0) {
      boundAttachments = await repos.mail.listMessageAttachments(result.message.id);
      const bindingFailed =
        result.message.status === "failed" ||
        result.sendJob.status === "failed" ||
        boundAttachments.length !== uniqueAttachmentIds.length;
      if (bindingFailed) {
        const replayError = new AttachmentBindingError(
          uniqueAttachmentIds.length,
          boundAttachments.length,
        );
        return c.json(
          {
            error: replayError.message,
            code: replayError.code,
            requestedCount: replayError.requestedCount,
            boundCount: replayError.boundCount,
          },
          replayError.status,
        );
      }
    }

    let hydratedMessage: MailMessageRecord;
    try {
      hydratedMessage =
        result.message.bodyR2Key && !result.replayed
          ? { ...result.message, textBody: parsed.data.text, htmlBody: sanitized?.html ?? null }
          : await hydrateMessageBodyFromR2(runtime, repos, mailbox.id, result.message);
    } catch (err) {
      if (err instanceof BodyStorageUnavailableError) {
        return c.json({ error: err.message, code: err.code }, err.status);
      }
      throw err;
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
        message: formatMailMessageView(hydratedMessage, boundAttachments),
      },
      result.replayed ? 200 : 201,
    );
  });

  // POST /api/v1/mail/jobs/:id/cancel (cancel a queued scheduled send)
  app.post("/api/v1/mail/jobs/:id/cancel", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write") && !hasScope(actor, "mail:send")) {
      return c.json({ error: "Missing mail:write or mail:send scope" }, 403);
    }

    const jobId = c.req.param("id");
    const jobRow = await repos.db
      .prepare("SELECT id, mailbox_id, message_id, status FROM mail_send_jobs WHERE id = ?")
      .bind(jobId)
      .first<{ id: string; mailbox_id: string; message_id: string | null; status: string }>();
    if (!jobRow) return c.json({ error: "Send job not found" }, 404);

    const authMbx = await resolveAuthorizedMailbox(repos, actor, jobRow.mailbox_id, "send");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    if (jobRow.status !== "queued") {
      return c.json(
        {
          error: `Send job cannot be cancelled in status "${jobRow.status}"`,
          code: "SEND_JOB_NOT_CANCELLABLE",
          status: jobRow.status,
        },
        409,
      );
    }

    const cancelledMsg = jobRow.message_id
      ? await repos.mail.getMessageById(mailbox.id, jobRow.message_id)
      : null;

    const now = nowIso();
    const statements: D1PreparedStatement[] = [
      repos.db
        .prepare(
          `UPDATE mail_send_jobs
           SET status = 'cancelled', last_error = 'Cancelled by user', updated_at = ?
           WHERE id = ? AND status = 'queued'`,
        )
        .bind(now, jobId),
    ];
    if (jobRow.message_id) {
      statements.push(
        repos.db
          .prepare(
            `UPDATE mail_messages
             SET status = 'cancelled', draft = 0, scheduled_at = NULL, updated_at = ?, version = version + 1
             WHERE id = ? AND mailbox_id = ?`,
          )
          .bind(now, jobRow.message_id, mailbox.id),
      );
    }
    const batchResults = await repos.db.batch(statements);
    if ((batchResults[0]?.meta.changes ?? 0) === 0) {
      return c.json(
        {
          error: "Send job is no longer queued and could not be cancelled",
          code: "SEND_JOB_NOT_CANCELLABLE",
        },
        409,
      );
    }

    // Restore cancelled send into mail_drafts so the user never loses their composed message
    let restoredDraft: DraftRecord | null = null;
    if (cancelledMsg) {
      const boundAtts = await repos.mail.listMessageAttachments(cancelledMsg.id);
      const restoreDraftId = createId("drf");
      let restoreBodyR2Key: string | null = null;
      let restoreDraftCommitted = false;
      try {
        const hydratedCancelled = await hydrateMessageBodyFromR2(
          runtime,
          repos,
          mailbox.id,
          cancelledMsg,
        );
        const offload = await offloadBodyToR2IfNeeded(
          runtime,
          repos,
          mailbox.id,
          restoreDraftId,
          hydratedCancelled.textBody,
          hydratedCancelled.htmlBody,
          { immutableVersion: true },
        );
        restoreBodyR2Key = offload.bodyR2Key;
        restoredDraft = await repos.mail.upsertDraft({
          id: restoreDraftId,
          mailboxId: mailbox.id,
          ownerUserId: actor.user.id,
          fromAddress: hydratedCancelled.fromAddress,
          to: hydratedCancelled.to,
          cc: hydratedCancelled.cc,
          bcc: hydratedCancelled.bcc,
          subject: hydratedCancelled.subject,
          textBody: hydratedCancelled.textBody,
          htmlBody: hydratedCancelled.htmlBody,
          bodyR2Key: restoreBodyR2Key,
          inReplyTo: hydratedCancelled.inReplyTo,
          references: hydratedCancelled.references,
          attachmentIds: boundAtts.map((a) => a.id),
          scheduledAt: null,
        });
        restoreDraftCommitted = true;
        if (restoredDraft && restoreBodyR2Key) {
          restoredDraft = {
            ...restoredDraft,
            textBody: hydratedCancelled.textBody,
            htmlBody: hydratedCancelled.htmlBody,
          };
        }
      } catch (restoreErr) {
        if (!restoreDraftCommitted && restoreBodyR2Key) {
          await cleanupUnreferencedBodyKey(
            runtime,
            repos,
            restoreBodyR2Key,
            "cancel_draft_restore_rollback",
          );
        }
        // Draft cap reached or body storage unavailable: the send is already cancelled;
        // never mask that success with a 500. The cancelled message snapshot stays in mail_messages.
        if (
          !(restoreErr instanceof DraftLimitExceededError) &&
          !(restoreErr instanceof BodyStorageUnavailableError)
        ) {
          throw restoreErr;
        }
      }
    }

    await repos.mail.bumpJmapState(mailbox.id, "email");
    await runtime.appendAudit(repos, actor, "mail.send.cancel", `send_job:${jobId}`, "ok", {
      mailboxId: mailbox.id,
      messageId: jobRow.message_id,
      ...(restoredDraft ? { draftId: restoredDraft.id } : {}),
    });

    return c.json({
      ok: true,
      jobId,
      messageId: jobRow.message_id,
      ...(restoredDraft
        ? { draftId: restoredDraft.id, draft: formatDraftResponse(restoredDraft) }
        : {}),
      status: "cancelled",
      messageStatus: "draft",
    });
  });

  // DELETE /api/v1/mail/messages/:id (legal-hold fenced permanent deletion)
  app.delete("/api/v1/mail/messages/:id", async (c) => {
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

    const messageId = c.req.param("id");
    try {
      const purgeRes = await repos.mail.purgeMessageAtomic(mailbox.id, messageId, "user_delete");
      if (!purgeRes.deleted) return c.json({ error: "Message not found" }, 404);
      const purgeKeys = [
        ...(purgeRes.bodyR2Key ? [purgeRes.bodyR2Key] : []),
        ...purgeRes.attachmentR2Keys,
      ];
      if (purgeKeys.length > 0) {
        await cleanupPurgedR2Keys(runtime, repos, purgeKeys);
      }
    } catch (err) {
      if (err instanceof LegalHoldActiveError) {
        return c.json({ error: err.message, code: err.code, holdIds: err.holdIds }, err.status);
      }
      throw err;
    }

    await repos.mail.bumpJmapState(mailbox.id, "email");
    await runtime.appendAudit(repos, actor, "mail.delete", `message:${messageId}`);
    return c.json({ ok: true, deleted: true, messageId });
  });

  // GET /api/v1/mail/messages/:id/rsvp (extracts iCalendar invite summary from message)
  app.get("/api/v1/mail/messages/:id/rsvp", async (c) => {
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

    const invite = await extractCalendarInviteFromMessage(repos, runtime, mailbox.id, msg);
    if (!invite) {
      return c.json(
        { error: "No calendar invitation found in message", code: "NO_CALENDAR_INVITE" },
        404,
      );
    }

    const { fromAddress } = await resolveMailboxFromAddress(repos, mailbox, actor.user.displayName);
    const selfEmail = fromAddress.trim().toLowerCase();
    const userEmail = actor.user.email.trim().toLowerCase();

    let currentStatus: "accepted" | "tentative" | "declined" | "pending" = "pending";
    const matchingAttendee = invite.event.attendees?.find((a) => {
      const lower = a.email.trim().toLowerCase();
      return lower === selfEmail || lower === userEmail;
    });
    if (matchingAttendee?.partstat) {
      currentStatus = mapIcalPartStatToStatus(matchingAttendee.partstat);
    }

    const userCalendars = await repos.cal.listCalendars(actor.user.id);
    for (const cal of userCalendars) {
      const existingEvent = await repos.cal.getEventByUid(cal.id, invite.event.uid);
      if (existingEvent) {
        const calAtt = existingEvent.attendees.find((a) => {
          const lower = a.email.trim().toLowerCase();
          return lower === selfEmail || lower === userEmail;
        });
        if (calAtt) {
          currentStatus = calAtt.status;
          break;
        }
      }
    }

    return c.json({
      uid: invite.event.uid,
      summary: invite.event.summary,
      description: invite.event.description ?? "",
      startsAt: invite.event.dtstart,
      endsAt: invite.event.dtend,
      organizer: invite.event.organizer ?? null,
      location: invite.event.location ?? "",
      method: invite.method ?? "REQUEST",
      currentStatus,
    });
  });

  // POST /api/v1/mail/messages/:id/rsvp (sends iMIP METHOD:REPLY through full outbound controls and upserts primary calendar event)
  app.post("/api/v1/mail/messages/:id/rsvp", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:send")) {
      return c.json({ error: "Missing mail:send scope" }, 403);
    }

    const authMbx = await resolveAuthorizedMailbox(repos, actor, c.req.query("mailboxId"), "send");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    const outboundDomain = await repos.mail.getDomainById(mailbox.domainId);
    if (!outboundDomain || outboundDomain.status !== "active" || !outboundDomain.outboundEnabled) {
      return c.json(
        {
          error: "Outbound sending is disabled for this mailbox domain",
          code: "DOMAIN_OUTBOUND_DISABLED",
        },
        403,
      );
    }

    const parsed = mailRsvpSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid RSVP payload", details: parsed.error.flatten() }, 400);
    }

    const messageId = c.req.param("id");
    const msg = await repos.mail.getMessageById(mailbox.id, messageId);
    if (!msg) return c.json({ error: "Message not found" }, 404);

    const invite = await extractCalendarInviteFromMessage(repos, runtime, mailbox.id, msg);
    if (!invite) {
      return c.json(
        { error: "No calendar invitation found in message", code: "NO_CALENDAR_INVITE" },
        404,
      );
    }

    // Only iTIP METHOD:REQUEST invites can be replied to (reject CANCEL / PUBLISH / REPLY / missing)
    const inviteMethod = (invite.method ?? "").trim().toUpperCase();
    if (inviteMethod !== "REQUEST") {
      return c.json(
        {
          error: `Calendar message with METHOD:${inviteMethod || "NONE"} cannot be RSVP'd; only METHOD:REQUEST is accepted`,
          code: "INVALID_INVITE_METHOD",
        },
        422,
      );
    }

    // Require an explicit valid organizer email address on the invite (never arbitrary header injection or fallback)
    const organizerEmail = invite.event.organizer?.email?.trim().toLowerCase() ?? "";
    if (!isValidSimpleEmail(organizerEmail)) {
      return c.json(
        {
          error: "Calendar invitation is missing a valid organizer email address",
          code: "INVALID_INVITE_ORGANIZER",
        },
        422,
      );
    }

    const { fromAddress, fromName } = await resolveMailboxFromAddress(
      repos,
      mailbox,
      actor.user.displayName,
    );
    const rsvpSenderDomainCheck = await checkOutboundSenderDomainAllowed(repos, fromAddress);
    if (!rsvpSenderDomainCheck.allowed) {
      return c.json(
        {
          error: "Outbound sending is disabled for this sender domain",
          code: "DOMAIN_OUTBOUND_DISABLED",
        },
        403,
      );
    }

    // Verify this mailbox (or one of its send-as aliases) is an invited attendee or message recipient
    const mailboxAddresses = new Set(
      (await repos.mail.listSendAsAddresses(mailbox.id)).map((a) => a.trim().toLowerCase()),
    );
    mailboxAddresses.add(fromAddress.trim().toLowerCase());

    const isInvitedAttendee = (invite.event.attendees ?? []).some((att) =>
      mailboxAddresses.has(extractNormalizedEmail(att.email)),
    );
    const isMessageRecipient = [...msg.to, ...msg.cc].some((rcpt) =>
      mailboxAddresses.has(extractNormalizedEmail(rcpt)),
    );
    if (!isInvitedAttendee && !isMessageRecipient) {
      return c.json(
        {
          error: "Mailbox is not an invited attendee or recipient of this calendar invitation",
          code: "RSVP_NOT_INVITED",
        },
        403,
      );
    }

    const partstat = mapRsvpStatusToPartStat(parsed.data.status);
    const replyIcs = createItipReply(invite.event, fromAddress, partstat, fromName);
    const safeSummary = (invite.event.summary || msg.subject || "Calendar Event")
      .replace(/[\r\n]+/g, " ")
      .trim();
    const replySubject = `${parsed.data.status[0]?.toUpperCase()}${parsed.data.status.slice(1)}: ${safeSummary}`;
    const replyText = [
      `${fromName} (${fromAddress}) has ${parsed.data.status} the invitation "${safeSummary}".`,
      ...(parsed.data.comment ? ["", `Comment: ${parsed.data.comment}`] : []),
      "",
      replyIcs,
    ].join("\n");

    // RFC 5322 header safety check
    try {
      assertSafeHeaderValue("From", fromAddress);
      assertSafeHeaderValue("To", organizerEmail);
      assertSafeHeaderValue("Subject", replySubject);
      if (msg.rfcMessageId) {
        assertSafeHeaderValue("In-Reply-To", msg.rfcMessageId);
      }
    } catch (err) {
      return c.json({ error: (err as Error).message, code: "INVALID_HEADER" }, 422);
    }

    // Deterministic idempotency key per (mailboxId, messageId, status) to prevent unthrottled relay abuse
    const idempotencyKey = `rsvp:${mailbox.id}:${messageId}:${parsed.data.status}`;
    const payloadHash = await sha256Hex(
      JSON.stringify({
        mailboxId: mailbox.id,
        messageId,
        status: parsed.data.status,
        organizerEmail,
        comment: parsed.data.comment ?? "",
      }),
    );

    const existingIdem = await repos.db
      .prepare(
        `SELECT payload_hash, message_id, send_job_id, response_json
         FROM mail_idempotency_keys
         WHERE mailbox_id = ? AND idempotency_key = ? AND expires_at > ?`,
      )
      .bind(mailbox.id, idempotencyKey, nowIso())
      .first<{
        payload_hash: string;
        message_id: string;
        send_job_id: string;
        response_json: string;
      }>();

    const resolveRsvpReplayCalendarEventId = async (
      storedResponse: Record<string, unknown>,
    ): Promise<string | null> => {
      if (
        typeof storedResponse.calendarEventId === "string" &&
        storedResponse.calendarEventId.length > 0
      ) {
        return storedResponse.calendarEventId;
      }
      if (parsed.data.status !== "accepted" && parsed.data.status !== "tentative") {
        return null;
      }
      const userCalendars = await repos.cal.listCalendars(actor.user.id);
      const primaryCal = userCalendars[0];
      if (!primaryCal) return null;
      const existingEvent = await repos.cal.getEventByUid(primaryCal.id, invite.event.uid);
      return existingEvent?.id ?? null;
    };

    if (existingIdem) {
      if (existingIdem.payload_hash !== payloadHash) {
        return c.json(
          {
            error:
              "RSVP for this message and status was already submitted with a different payload.",
            code: "RSVP_IDEMPOTENCY_CONFLICT",
          },
          409,
        );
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
            ok: true,
            replayed: true,
            status: "awaiting_dlp",
            rsvpStatus: parsed.data.status,
            deliveryState: "pending_review",
            verdict: "require-approval",
            uid: invite.event.uid,
            replyMessageId: existingIdem.message_id,
            sendJobId: existingIdem.send_job_id,
          },
          202,
        );
      }
      const replayCalendarEventId = await resolveRsvpReplayCalendarEventId(storedResponse);
      return c.json({
        ...storedResponse,
        ok: true,
        replayed: true,
        uid: invite.event.uid,
        status: parsed.data.status,
        replyIcs,
        calendarEventId: replayCalendarEventId,
        replyMessageId: existingIdem.message_id,
        sendJobId: existingIdem.send_job_id,
      });
    }

    // Outbound suppression check
    if (await repos.ops.isEmailSuppressed(organizerEmail)) {
      return c.json(
        {
          error: "Organizer recipient is suppressed and cannot receive RSVP mail",
          code: "RECIPIENT_SUPPRESSED",
        },
        422,
      );
    }

    // Mailbox storage quota check
    if (mailbox.storageQuotaBytes > 0 && mailbox.storageUsedBytes >= mailbox.storageQuotaBytes) {
      return c.json(
        {
          error: "Mailbox storage quota exceeded",
          code: "STORAGE_QUOTA_EXCEEDED",
          storageUsedBytes: mailbox.storageUsedBytes,
          storageQuotaBytes: mailbox.storageQuotaBytes,
        },
        507,
      );
    }

    // Org sending rate limits are reserved atomically inside createQueuedSendAtomic
    // below (this RSVP reply now charges 1 against the limits, as specified).
    const workspaceSettings = await repos.ops.getWorkspaceSettings();

    // Live agent external-mail approval policy check
    let agentExternalApprovalHold = false;
    let holdAgentId: string | null = null;
    if (actor.kind === "agent" || actor.agentId) {
      const liveAgent = actor.agentId ? await repos.chat.getAgentById(actor.agentId) : null;
      if (!liveAgent || liveAgent.paused) {
        return c.json(
          { error: "Agent identity is paused or unavailable", code: "AGENT_PAUSED" },
          403,
        );
      }
      if (liveAgent.requireApprovalExternalMail) {
        const allDomains = await repos.mail.listDomains();
        const activeInternalDomains = new Set(
          allDomains
            .filter((d) => d.status === "active")
            .map((d) => d.hostname.trim().toLowerCase()),
        );
        const atIdx = organizerEmail.lastIndexOf("@");
        const isExternal =
          atIdx <= 0 || !activeInternalDomains.has(organizerEmail.slice(atIdx + 1));
        if (isExternal) {
          agentExternalApprovalHold = true;
          holdAgentId = liveAgent.id;
        }
      }
    }

    // Outbound DLP scan (fail-closed on block, require-approval, or budget truncation)
    const storedPolicies = await repos.ops.listDlpPolicies();
    const storedPolicyIds = new Set(storedPolicies.map((p) => p.id));
    const dlpPolicies = adaptStoredDlpPolicies(storedPolicies, {
      mailboxId: mailbox.id,
      domainId: mailbox.domainId,
      userId: actor.user.id,
    });
    let dlpResult: ReturnType<typeof scanOutboundDlp> | null = null;
    if (dlpPolicies.length > 0) {
      const envDlpMax = Number.parseInt(
        String((runtime.getEnv() as Record<string, unknown>).TOWER_DLP_MAX_SCAN_BYTES ?? ""),
        10,
      );
      const maxScanBytes =
        Number.isFinite(envDlpMax) && envDlpMax >= 64
          ? Math.min(envDlpMax, DLP_LIMITS.maxScanBytes)
          : DLP_LIMITS.maxScanBytes;

      dlpResult = scanOutboundDlp(
        {
          subject: replySubject,
          text: replyText,
          recipients: [organizerEmail],
          attachments: [],
        },
        dlpPolicies,
        { maxScanBytes },
      );

      if (dlpResult.verdict === "block") {
        await runtime.appendAudit(
          repos,
          actor,
          "mail.rsvp.dlp_blocked",
          `message:${messageId}`,
          "denied",
          {
            uid: invite.event.uid,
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
            error: "RSVP reply blocked by outbound DLP policy",
            verdict: "block",
            budgetTruncated: dlpResult.budgetTruncated,
            matches: dlpResult.matches,
          },
          403,
        );
      }
    }

    const dlpRequiresApproval =
      dlpResult !== null && (dlpResult.verdict === "require-approval" || dlpResult.budgetTruncated);
    if (dlpRequiresApproval || agentExternalApprovalHold) {
      const nextMailState = assertTransition(OUTBOUND_MAIL_MACHINE, "draft", "DLP_HOLD");
      const contentHash = await sha256Hex(
        JSON.stringify({
          to: [organizerEmail],
          subject: replySubject,
          text: replyText,
        }),
      );
      const matchedRules: string[] = [];
      if (dlpResult && dlpResult.matches.length > 0) {
        matchedRules.push(...dlpResult.matches.map((m) => `${m.policyName}:${m.ruleId}`));
      } else if (dlpResult?.budgetTruncated) {
        matchedRules.push("budget_limit:scan_budget_exhausted");
      }
      if (agentExternalApprovalHold) {
        matchedRules.push("agent_external_mail_approval_required");
      }

      const matchedPolicyId =
        dlpResult?.matches.find((m) => storedPolicyIds.has(m.policyId))?.policyId ?? null;
      const holdReason = agentExternalApprovalHold
        ? "agent_external_mail_approval_required"
        : dlpResult?.reason;
      const redactedEvidenceJson = JSON.stringify({
        ...(holdReason ? { reason: holdReason } : {}),
        ...(agentExternalApprovalHold ? { agentId: holdAgentId } : {}),
        ...(dlpResult?.budgetTruncated ? { budgetTruncated: true } : {}),
        matches: (dlpResult?.matches ?? []).map((m) => ({
          policyId: m.policyId,
          policyName: m.policyName,
          ruleId: m.ruleId,
          ruleType: m.ruleType,
          action: m.action,
          location: m.location,
          redactedSample: m.redactedSample,
        })),
      });

      try {
        const held = await repos.mail.createHeldDlpSendAtomic({
          mailboxId: mailbox.id,
          threadId: msg.threadId,
          inReplyTo: msg.rfcMessageId,
          references: msg.rfcMessageId ? [msg.rfcMessageId] : [],
          idempotencyKey,
          payloadHash,
          fromName,
          fromAddress,
          to: [organizerEmail],
          cc: [],
          bcc: [],
          subject: replySubject,
          textBody: replyText,
          htmlBody: null,
          scheduledAt: null,
          policyId: matchedPolicyId,
          submittedByUserId: actor.user.id,
          matchedRules,
          redactedEvidenceJson,
          contentHash,
          sendRateLimit: {
            userId: actor.user.id,
            perMinute: workspaceSettings.sendingLimitPerMinute,
            perHour: workspaceSettings.sendingLimitPerHour,
            perDay: workspaceSettings.sendingLimitPerDay,
          },
          buildResponseJson: ({ messageId: heldMsgId, sendJobId: heldJobId, reviewId }) =>
            JSON.stringify({
              status: nextMailState,
              rsvpStatus: parsed.data.status,
              deliveryState: "pending_review" as const,
              verdict: "require-approval" as const,
              budgetTruncated: dlpResult?.budgetTruncated ?? false,
              ...(holdReason ? { reason: holdReason } : {}),
              reviewId,
              sendJobId: heldJobId,
              replyMessageId: heldMsgId,
              uid: invite.event.uid,
              matches: dlpResult?.matches ?? [],
            }),
        });

        if (!held.replayed) {
          await repos.mail.bumpJmapState(mailbox.id, "email");
          await runtime.appendAudit(
            repos,
            actor,
            "mail.rsvp.dlp_review_queued",
            `dlp_review:${held.review?.id ?? held.sendJob.id}`,
            "ok",
            {
              uid: invite.event.uid,
              sendJobId: held.sendJob.id,
              messageId: held.message.id,
              ...(holdReason ? { reason: holdReason } : {}),
            },
          );
        }

        return c.json(
          {
            ok: true,
            replayed: held.replayed,
            status: nextMailState,
            rsvpStatus: parsed.data.status,
            deliveryState: "pending_review" as const,
            verdict: "require-approval" as const,
            budgetTruncated: dlpResult?.budgetTruncated ?? false,
            ...(holdReason ? { reason: holdReason } : {}),
            ...(held.review?.id ? { reviewId: held.review.id } : {}),
            uid: invite.event.uid,
            replyMessageId: held.message.id,
            sendJobId: held.sendJob.id,
            matches: dlpResult?.matches ?? [],
          },
          202,
        );
      } catch (err) {
        if (err instanceof SendRateLimitExceededError) {
          return c.json({ error: err.message, code: "RATE_LIMIT_EXCEEDED" }, 429, {
            "Retry-After": sendRateLimitRetryAfter(err.exceededWindow),
          });
        }
        if (err instanceof IdempotencyConflictError) {
          return c.json({ error: err.message, code: "RSVP_IDEMPOTENCY_CONFLICT" }, 409);
        }
        throw err;
      }
    }

    const composedReply = composeMimeMessage({
      from: { name: fromName, address: fromAddress },
      to: [organizerEmail],
      subject: replySubject,
      text: replyText,
      ...(msg.rfcMessageId ? { inReplyTo: msg.rfcMessageId } : {}),
    });

    const preReplyMessageId = createId("msg");
    const preSendJobId = createId("job");
    let queuedReply: Awaited<ReturnType<typeof repos.mail.createQueuedSendAtomic>>;
    try {
      queuedReply = await repos.mail.createQueuedSendAtomic({
        messageId: preReplyMessageId,
        sendJobId: preSendJobId,
        mailboxId: mailbox.id,
        threadId: msg.threadId,
        idempotencyKey,
        payloadHash,
        rfcMessageId: composedReply.messageId,
        inReplyTo: msg.rfcMessageId,
        fromName,
        fromAddress,
        to: [organizerEmail],
        subject: replySubject,
        textBody: replyText,
        responseJson: JSON.stringify({
          ok: true,
          uid: invite.event.uid,
          status: parsed.data.status,
          calendarEventId: null,
          replyMessageId: preReplyMessageId,
          sendJobId: preSendJobId,
        }),
        sendRateLimit: {
          userId: actor.user.id,
          perMinute: workspaceSettings.sendingLimitPerMinute,
          perHour: workspaceSettings.sendingLimitPerHour,
          perDay: workspaceSettings.sendingLimitPerDay,
        },
      });
    } catch (err) {
      if (err instanceof SendRateLimitExceededError) {
        return c.json({ error: err.message, code: "RATE_LIMIT_EXCEEDED" }, 429, {
          "Retry-After": sendRateLimitRetryAfter(err.exceededWindow),
        });
      }
      if (err instanceof IdempotencyConflictError) {
        return c.json({ error: err.message, code: "RSVP_IDEMPOTENCY_CONFLICT" }, 409);
      }
      throw err;
    }

    const replyMessageId = queuedReply.message.id;
    const sendJobId = queuedReply.sendJob.id;
    let calendarEventId: string | null = null;

    if (queuedReply.replayed) {
      let storedResponse: Record<string, unknown> = {};
      if (queuedReply.responseJson) {
        try {
          storedResponse = JSON.parse(queuedReply.responseJson) as Record<string, unknown>;
        } catch {
          storedResponse = {};
        }
      }
      calendarEventId = await resolveRsvpReplayCalendarEventId(storedResponse);
    } else {
      if (parsed.data.status === "accepted" || parsed.data.status === "tentative") {
        let userCalendars = await repos.cal.listCalendars(actor.user.id);
        if (userCalendars.length === 0) {
          const createdCal = await repos.cal.createCalendar({
            mailboxId: mailbox.id,
            ownerUserId: actor.user.id,
            name: "Primary",
          });
          userCalendars = [createdCal];
        }
        const primaryCal = userCalendars[0];
        if (primaryCal) {
          const existingEvent = await repos.cal.getEventByUid(primaryCal.id, invite.event.uid);
          const selfLower = fromAddress.trim().toLowerCase();
          const attendees = (invite.event.attendees ?? []).map((a) => ({
            email: a.email.trim().toLowerCase(),
            status:
              a.email.trim().toLowerCase() === selfLower
                ? parsed.data.status
                : mapIcalPartStatToStatus(a.partstat),
          }));
          if (!attendees.some((a) => a.email === selfLower)) {
            attendees.push({ email: selfLower, status: parsed.data.status });
          }

          if (existingEvent) {
            const updatedEvt = await repos.cal.updateEvent(existingEvent.id, {
              title: invite.event.summary || existingEvent.title,
              startsAt: invite.event.dtstart,
              endsAt: invite.event.dtend,
              location: invite.event.location ?? existingEvent.location,
              description: invite.event.description ?? existingEvent.description,
              attendees,
            });
            calendarEventId = updatedEvt.ok ? updatedEvt.event.id : existingEvent.id;
          } else {
            const createdEvt = await repos.cal.createEvent({
              calendarId: primaryCal.id,
              ownerUserId: actor.user.id,
              uid: invite.event.uid,
              title: invite.event.summary || msg.subject || "Calendar Event",
              startsAt: invite.event.dtstart,
              endsAt: invite.event.dtend,
              allDay: Boolean(invite.event.allDay),
              timezone: invite.event.tzid ?? "UTC",
              location: invite.event.location ?? "",
              description: invite.event.description ?? "",
              attendees,
            });
            calendarEventId = createdEvt.id;
          }
        }
      }

      if (idempotencyKey && calendarEventId) {
        await repos.db
          .prepare(
            `UPDATE mail_idempotency_keys
             SET response_json = ?
             WHERE mailbox_id = ? AND idempotency_key = ?`,
          )
          .bind(
            JSON.stringify({
              ok: true,
              uid: invite.event.uid,
              status: parsed.data.status,
              calendarEventId,
              replyMessageId,
              sendJobId,
            }),
            mailbox.id,
            idempotencyKey,
          )
          .run()
          .catch(() => {});
      }

      const outboundQueue = getOutboundMailQueue(runtime.getEnv());
      if (outboundQueue) {
        await outboundQueue
          .send({
            type: "outbound_mail",
            jobId: queuedReply.sendJob.id,
            messageId: queuedReply.message.id,
            mailboxId: mailbox.id,
          })
          .catch(() => {});
      }
      await repos.mail.bumpJmapState(mailbox.id, "email");
      await runtime.appendAudit(repos, actor, "mail.messages.rsvp", `message:${messageId}`, "ok", {
        uid: invite.event.uid,
        status: parsed.data.status,
        calendarEventId,
        replyMessageId,
      });
    }

    return c.json({
      ok: true,
      replayed: queuedReply.replayed,
      uid: invite.event.uid,
      status: parsed.data.status,
      replyIcs,
      calendarEventId,
      replyMessageId,
      sendJobId,
    });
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
    const existing = await repos.mail.getMessageById(mailbox.id, messageId);
    if (!existing) return c.json({ error: "Message not found" }, 404);

    if (parsed.data.folderId) {
      const ownedFolders = await repos.mail.listFolders(mailbox.id);
      if (!ownedFolders.some((f) => f.id === parsed.data.folderId)) {
        return c.json({ error: "Folder not found", code: "FOLDER_NOT_FOUND" }, 404);
      }
    }

    let nextFolderId = parsed.data.folderId;
    if (
      parsed.data.status === "archived" ||
      parsed.data.status === "trashed" ||
      parsed.data.status === "spam"
    ) {
      nextFolderId = null;
    }

    let updated: MailMessageRecord | null;
    try {
      updated = await repos.mail.updateMessage(mailbox.id, messageId, {
        read: parsed.data.read,
        starred: parsed.data.starred,
        status: parsed.data.status,
        folderId: nextFolderId,
        snoozedUntil: parsed.data.snoozedUntil,
        labels: parsed.data.labels,
      });
    } catch (err) {
      if (err instanceof LegalHoldActiveError) {
        return c.json({ error: err.message, code: err.code, holdIds: err.holdIds }, err.status);
      }
      throw err;
    }
    if (!updated) return c.json({ error: "Message not found" }, 404);

    await applySpamFeedbackTransition(repos, mailbox.id, existing, parsed.data.status);
    await repos.mail.bumpJmapState(mailbox.id, "email");

    await runtime.appendAudit(repos, actor, "mail.update", `message:${messageId}`);
    const folders = await repos.mail.getFolderSummaries(mailbox.id);
    const attachments = await repos.mail.listMessageAttachments(updated.id);
    return c.json({ message: formatMailMessageView(updated, attachments), folders });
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

    if (parsed.data.action === "purge") {
      try {
        await repos.mail.assertMessagesNotOnLegalHold(mailbox.id, parsed.data.messageIds);
      } catch (err) {
        if (err instanceof LegalHoldActiveError) {
          return c.json({ error: err.message, code: err.code, holdIds: err.holdIds }, err.status);
        }
        throw err;
      }
    }

    if (parsed.data.action === "folder" && parsed.data.targetFolderId) {
      const ownedFolders = await repos.mail.listFolders(mailbox.id);
      if (!ownedFolders.some((f) => f.id === parsed.data.targetFolderId)) {
        return c.json({ error: "Folder not found", code: "FOLDER_NOT_FOUND" }, 404);
      }
    }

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

      let updated: MailMessageRecord | null = null;
      let purged = false;
      try {
        if (parsed.data.action === "purge") {
          const purgeRes = await repos.mail.purgeMessageAtomic(
            mailbox.id,
            msgId,
            "user_bulk_purge",
          );
          if (purgeRes.deleted) {
            purged = true;
            const purgeKeys = [
              ...(purgeRes.bodyR2Key ? [purgeRes.bodyR2Key] : []),
              ...purgeRes.attachmentR2Keys,
            ];
            if (purgeKeys.length > 0) {
              await cleanupPurgedR2Keys(runtime, repos, purgeKeys);
            }
          }
        } else {
          updated = await repos.mail.updateMessage(mailbox.id, msgId, patch);
        }
      } catch (err) {
        if (err instanceof LegalHoldActiveError) {
          return c.json({ error: err.message, code: err.code, holdIds: err.holdIds }, err.status);
        }
        throw err;
      }
      if (updated || purged) {
        processedIds.push(msgId);
        await applySpamFeedbackTransition(repos, mailbox.id, existing, patch.status);
      } else {
        skippedIds.push(msgId);
      }
    }

    if (processedIds.length > 0) {
      await repos.mail.bumpJmapState(mailbox.id, "email");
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
    await repos.mail.bumpJmapState(authMbx.mailbox.id, "mailbox");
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
    await repos.mail.bumpJmapState(authMbx.mailbox.id, "mailbox");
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

  app.patch("/api/v1/mail/rules/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") {
      return c.json({ error: "Invalid rule update payload" }, 400);
    }

    // Support structured `conditions` / `actions` fields as well as flat fields
    const conditionsObj =
      raw.conditions && typeof raw.conditions === "object" && !Array.isArray(raw.conditions)
        ? (raw.conditions as Record<string, unknown>)
        : Array.isArray(raw.conditions) &&
            raw.conditions[0] &&
            typeof raw.conditions[0] === "object"
          ? (raw.conditions[0] as Record<string, unknown>)
          : null;
    const actionsObj =
      raw.actions && typeof raw.actions === "object" && !Array.isArray(raw.actions)
        ? (raw.actions as Record<string, unknown>)
        : Array.isArray(raw.actions) && raw.actions[0] && typeof raw.actions[0] === "object"
          ? (raw.actions[0] as Record<string, unknown>)
          : null;

    const normalizedRaw = {
      ...raw,
      ...(raw.matchField === undefined &&
      raw.field === undefined &&
      conditionsObj?.field !== undefined
        ? { field: conditionsObj.field }
        : {}),
      ...(raw.matchOperator === undefined &&
      raw.operator === undefined &&
      conditionsObj?.operator !== undefined
        ? { operator: conditionsObj.operator }
        : {}),
      ...(raw.matchValue === undefined &&
      raw.pattern === undefined &&
      (conditionsObj?.pattern !== undefined || conditionsObj?.value !== undefined)
        ? { pattern: conditionsObj.pattern ?? conditionsObj.value }
        : {}),
      ...(raw.action === undefined && actionsObj?.action !== undefined
        ? { action: actionsObj.action }
        : raw.action === undefined && actionsObj?.type !== undefined
          ? { action: actionsObj.type }
          : {}),
      ...(raw.actionTarget === undefined &&
      raw.targetFolderId === undefined &&
      (actionsObj?.targetFolderId !== undefined ||
        actionsObj?.actionTarget !== undefined ||
        actionsObj?.target !== undefined)
        ? {
            actionTarget: actionsObj.actionTarget ?? actionsObj.targetFolderId ?? actionsObj.target,
          }
        : {}),
    };

    const parsed = updateMailboxRuleSchema.safeParse(normalizedRaw);
    if (!parsed.success) {
      return c.json({ error: "Invalid rule update payload", details: parsed.error.flatten() }, 400);
    }

    const ruleId = c.req.param("id");
    let targetMailboxId = parsed.data.mailboxId ?? c.req.query("mailboxId") ?? null;
    if (!targetMailboxId) {
      const lookup = await repos.db
        .prepare("SELECT mailbox_id FROM mail_rules WHERE id = ?")
        .bind(ruleId)
        .first<{ mailbox_id: string }>();
      if (!lookup) return c.json({ error: "Rule not found" }, 404);
      targetMailboxId = lookup.mailbox_id;
    }

    const authMbx = await resolveAuthorizedMailbox(repos, actor, targetMailboxId, "manage");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    const existing = await repos.mail.getMailRuleById(authMbx.mailbox.id, ruleId);
    if (!existing) return c.json({ error: "Rule not found" }, 404);

    const nextOpRaw = parsed.data.matchOperator ?? parsed.data.operator;
    const nextOp = nextOpRaw === "wildcard" ? "*" : (nextOpRaw ?? existing.matchOperator);
    const nextPattern = parsed.data.matchValue ?? parsed.data.pattern ?? existing.matchValue;

    if (nextOp === "regex") {
      try {
        compileSafeRegex(nextPattern);
      } catch (err) {
        const msg = err instanceof UnsafeRegexError ? err.message : "Unsafe regex pattern";
        return c.json({ error: msg }, 422);
      }
    }

    const rawAction = parsed.data.action;
    const normalizedAction = rawAction === "move_folder" ? "folder" : rawAction;
    const nextActionTarget =
      parsed.data.actionTarget !== undefined
        ? parsed.data.actionTarget
        : parsed.data.targetFolderId;

    const updated = await repos.mail.updateMailRule(authMbx.mailbox.id, ruleId, {
      name: parsed.data.name,
      priority: parsed.data.priority,
      matchField: parsed.data.matchField ?? parsed.data.field,
      matchOperator: nextOpRaw !== undefined ? nextOp : undefined,
      matchValue: parsed.data.matchValue ?? parsed.data.pattern,
      action: normalizedAction,
      actionTarget: nextActionTarget,
      enabled: parsed.data.enabled,
    });
    if (!updated) return c.json({ error: "Rule not found" }, 404);

    await runtime.appendAudit(repos, actor, "mail.rules.update", `rule:${ruleId}`);
    return c.json({ rule: updated });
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

  app.patch("/api/v1/mail/templates/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") {
      return c.json({ error: "Invalid template update payload" }, 400);
    }

    const normalizedRaw = {
      ...raw,
      ...(raw.textBody === undefined && typeof raw.bodyText === "string"
        ? { textBody: raw.bodyText }
        : {}),
      ...(raw.htmlBody === undefined && (typeof raw.bodyHtml === "string" || raw.bodyHtml === null)
        ? { htmlBody: raw.bodyHtml }
        : {}),
    };

    const parsed = updateEmailTemplateSchema
      .extend({ htmlBody: z.string().max(MAIL_LIMITS.maxBodyLength).nullable().optional() })
      .safeParse(normalizedRaw);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid template update payload", details: parsed.error.flatten() },
        400,
      );
    }

    const templateId = c.req.param("id");
    let targetMailboxId =
      (typeof raw.mailboxId === "string" ? raw.mailboxId : null) ??
      c.req.query("mailboxId") ??
      null;
    if (!targetMailboxId) {
      const lookup = await repos.db
        .prepare("SELECT mailbox_id FROM mail_templates WHERE id = ?")
        .bind(templateId)
        .first<{ mailbox_id: string }>();
      if (!lookup) return c.json({ error: "Template not found" }, 404);
      targetMailboxId = lookup.mailbox_id;
    }

    const authMbx = await resolveAuthorizedMailbox(repos, actor, targetMailboxId, "manage");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    const updated = await repos.mail.updateTemplate(authMbx.mailbox.id, templateId, {
      name: parsed.data.name,
      subject: parsed.data.subject,
      textBody: parsed.data.textBody,
      htmlBody: parsed.data.htmlBody,
    });
    if (!updated) return c.json({ error: "Template not found" }, 404);

    await runtime.appendAudit(repos, actor, "mail.templates.update", `template:${templateId}`);
    return c.json({ template: updated });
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

  app.patch("/api/v1/mail/domains/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isMailAdmin(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const parsed = patchDomainBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid domain update payload", details: parsed.error.flatten() },
        400,
      );
    }

    const domainId = c.req.param("id");
    const updated = await repos.mail.updateDomain(domainId, {
      status: parsed.data.status,
      inboundEnabled: parsed.data.inboundEnabled,
      outboundEnabled: parsed.data.outboundEnabled,
      defaultTransportId: parsed.data.defaultTransportId,
      dkimSelector: parsed.data.dkimSelector,
    });
    if (!updated) return c.json({ error: "Domain not found" }, 404);

    await runtime.appendAudit(
      repos,
      actor,
      "mail.domains.update",
      `domain:${updated.hostname}`,
      "ok",
      {
        status: updated.status,
        inboundEnabled: updated.inboundEnabled,
        outboundEnabled: updated.outboundEnabled,
      },
    );
    return c.json({ domain: updated });
  });

  app.post("/api/v1/mail/domains/:id/verify-dns", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isMailAdmin(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const domainId = c.req.param("id");
    const domain = await repos.mail.getDomainById(domainId);
    if (!domain) return c.json({ error: "Domain not found" }, 404);

    const dnsResult = await verifyDomainDns(domain.hostname, {
      domainId: domain.id,
      dkimSelector: domain.dkimSelector,
    });

    const coreVerified =
      dnsResult.mx === "verified" && dnsResult.spf === "verified" && dnsResult.dmarc === "verified";
    const nextStatus = coreVerified ? "active" : domain.status;
    const nextInbound = coreVerified ? true : domain.inboundEnabled;
    const nextOutbound =
      dnsResult.spf === "verified" &&
      dnsResult.dkim === "verified" &&
      dnsResult.dmarc === "verified"
        ? true
        : domain.outboundEnabled;

    const finalView: DomainDnsStatusView = {
      ...dnsResult,
      domainId: domain.id,
      status: nextStatus,
      inboundEnabled: nextInbound,
      outboundEnabled: nextOutbound,
    };

    const updated = await repos.mail.updateDomain(domain.id, {
      status: nextStatus,
      inboundEnabled: nextInbound,
      outboundEnabled: nextOutbound,
      dnsAuditJson: JSON.stringify(finalView),
    });

    await runtime.appendAudit(
      repos,
      actor,
      "mail.domains.verify_dns",
      `domain:${domain.hostname}`,
      "ok",
      {
        status: nextStatus,
        mx: finalView.mx,
        spf: finalView.spf,
        dkim: finalView.dkim,
        dmarc: finalView.dmarc,
      },
    );

    return c.json({
      ...finalView,
      dns: finalView,
      domainRecord: updated,
    });
  });

  app.post("/api/v1/mail/domains/:id/provision-dns", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);
    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isMailAdmin(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const domainId = c.req.param("id");
    const domain = await repos.mail.getDomainById(domainId);
    if (!domain) return c.json({ error: "Domain not found" }, 404);

    const raw = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const envRec = runtime.getEnv() as Record<string, unknown>;
    const cfApiToken =
      (typeof raw.cfApiToken === "string" && raw.cfApiToken.trim()) ||
      (typeof raw.apiToken === "string" && raw.apiToken.trim()) ||
      (typeof envRec.CF_API_TOKEN === "string" && envRec.CF_API_TOKEN.trim()) ||
      "";
    if (!cfApiToken) {
      return c.json(
        { error: "Cloudflare API token (cfApiToken or CF_API_TOKEN) is required" },
        400,
      );
    }

    const cfAccountId =
      (typeof raw.cfAccountId === "string" && raw.cfAccountId.trim()) ||
      (typeof raw.accountId === "string" && raw.accountId.trim()) ||
      (typeof envRec.CF_ACCOUNT_ID === "string" && envRec.CF_ACCOUNT_ID.trim()) ||
      "";
    const zoneId =
      typeof raw.zoneId === "string" && raw.zoneId.trim().length > 0
        ? raw.zoneId.trim()
        : undefined;
    const dkimSelector =
      typeof raw.dkimSelector === "string" && raw.dkimSelector.trim().length > 0
        ? raw.dkimSelector.trim()
        : domain.dkimSelector;
    const dkimPublicKey =
      typeof raw.dkimPublicKey === "string" && raw.dkimPublicKey.trim().length > 0
        ? raw.dkimPublicKey.trim()
        : undefined;
    const acknowledgeConflict = raw.acknowledgeConflict === true;
    const conflictHash =
      typeof raw.conflictHash === "string" && raw.conflictHash.trim().length > 0
        ? raw.conflictHash.trim()
        : typeof raw.acknowledgedConflictHash === "string" &&
            raw.acknowledgedConflictHash.trim().length > 0
          ? raw.acknowledgedConflictHash.trim()
          : undefined;
    const enableInboundRouting = raw.enableInboundRouting === true;
    const catchAllWorkerName =
      typeof raw.catchAllWorkerName === "string"
        ? raw.catchAllWorkerName.trim() || undefined
        : enableInboundRouting
          ? "flycockpit-tower"
          : undefined;

    // Persist pre-mutation snapshot BEFORE any Cloudflare DNS write happens.
    let preMutationSnapshotId: string | null = null;
    const result = await provisionCloudflareDomainDns({
      domain: domain.hostname,
      apiToken: cfApiToken,
      accountId: cfAccountId,
      zoneId,
      dkimSelector,
      dkimPublicKey,
      acknowledgeConflict,
      conflictHash,
      enableInboundRouting,
      catchAllWorkerName,
      onBeforeMutate: async (snap) => {
        const created = await repos.mail.createCloudflareDnsSnapshot({
          domainId: domain.id,
          zoneId: snap.zoneId,
          priorRecords: snap.priorRecords,
          conflictAcknowledged: acknowledgeConflict,
          status: "pending",
          lastError: null,
        });
        preMutationSnapshotId = created.id;
      },
    });

    // Only report records actually created/updated via the Cloudflare DNS API (never fabricated).
    const records = [...result.createdRecords];

    const finalLastError = result.errors.length > 0 ? result.errors.join("; ") : null;
    const snapshot = preMutationSnapshotId
      ? ((await repos.mail.updateCloudflareDnsSnapshot(preMutationSnapshotId, {
          zoneId: result.zoneId ?? zoneId ?? "",
          status: result.status,
          lastError: finalLastError,
        })) ??
        (await repos.mail.createCloudflareDnsSnapshot({
          domainId: domain.id,
          zoneId: result.zoneId ?? zoneId ?? "",
          priorRecords: result.priorRecords,
          conflictAcknowledged: acknowledgeConflict,
          status: result.status,
          lastError: finalLastError,
        })))
      : await repos.mail.createCloudflareDnsSnapshot({
          domainId: domain.id,
          zoneId: result.zoneId ?? zoneId ?? "",
          priorRecords: result.priorRecords,
          conflictAcknowledged: acknowledgeConflict,
          status: result.status,
          lastError: finalLastError,
        });

    await runtime.appendAudit(
      repos,
      actor,
      "mail.domains.provision_dns",
      `domain:${domain.hostname}`,
      result.status === "conflict" ? "denied" : "ok",
      {
        snapshotId: snapshot.id,
        status: result.status,
        zoneId: result.zoneId,
        createdCount: records.length,
        conflictCount: result.conflicts.length,
      },
    );

    return c.json(
      {
        status: result.status,
        zoneId: result.zoneId,
        records,
        priorRecords: result.priorRecords,
        conflicts: result.conflicts,
        ...(result.conflictHash ? { conflictHash: result.conflictHash } : {}),
        ...(typeof result.catchAllWorkerConfigured === "boolean"
          ? { catchAllWorkerConfigured: result.catchAllWorkerConfigured }
          : {}),
        errors: result.errors,
        snapshotId: snapshot.id,
        ...(result.message ? { message: result.message } : {}),
      },
      result.status === "conflict" ? 409 : 200,
    );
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
      .prepare("SELECT COUNT(*) AS cnt FROM mailboxes WHERE domain_id = ? AND deleted_at IS NULL")
      .bind(domainId)
      .first<{ cnt: number }>();
    if ((mbxCount?.cnt ?? 0) > 0) {
      return c.json(
        {
          error: "Cannot delete domain while active mailboxes are attached",
          code: "DOMAIN_IN_USE",
        },
        409,
      );
    }

    const retainedMbxCount = await repos.db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM mailboxes WHERE domain_id = ? AND deleted_at IS NOT NULL",
      )
      .bind(domainId)
      .first<{ cnt: number }>();
    if ((retainedMbxCount?.cnt ?? 0) > 0) {
      return c.json(
        {
          error: "Cannot delete domain while soft-deleted retained mailboxes reference it",
          code: "DOMAIN_HAS_RETAINED_MAILBOXES",
          retainedMailboxCount: retainedMbxCount?.cnt ?? 0,
        },
        409,
      );
    }

    const aliasCount = await repos.db
      .prepare("SELECT COUNT(*) AS cnt FROM mailbox_aliases WHERE domain_id = ?")
      .bind(domainId)
      .first<{ cnt: number }>();
    if ((aliasCount?.cnt ?? 0) > 0) {
      return c.json(
        {
          error: "Cannot delete domain while mailbox aliases reference it",
          code: "DOMAIN_IN_USE",
        },
        409,
      );
    }

    const dlCount = await repos.db
      .prepare("SELECT COUNT(*) AS cnt FROM distribution_lists WHERE domain_id = ?")
      .bind(domainId)
      .first<{ cnt: number }>();
    if ((dlCount?.cnt ?? 0) > 0) {
      return c.json(
        {
          error: "Cannot delete domain while distribution lists reference it",
          code: "DOMAIN_IN_USE",
        },
        409,
      );
    }

    const domainHold = await repos.db
      .prepare(
        `SELECT id FROM legal_holds
         WHERE status = 'active'
           AND (
             (scope_type = 'domain' AND (scope_id = ? OR ',' || replace(scope_id, ' ', '') || ',' LIKE '%,' || ? || ',%'))
             OR (scope_type = 'mailbox' AND scope_id IN (SELECT id FROM mailboxes WHERE domain_id = ?))
           )
         LIMIT 1`,
      )
      .bind(domainId, domainId, domainId)
      .first<{ id: string }>();
    if (domainHold) {
      return c.json(
        {
          error: "Cannot delete domain while an active legal hold references it",
          code: "LEGAL_HOLD_ACTIVE",
          holdId: domainHold.id,
        },
        409,
      );
    }

    const res = await repos.db.prepare("DELETE FROM domains WHERE id = ?").bind(domainId).run();
    if ((res.meta.changes ?? 0) === 0) return c.json({ error: "Domain not found" }, 404);
    await runtime.appendAudit(repos, actor, "mail.domains.delete", `domain:${domainId}`);
    return c.json({ ok: true });
  });

  // ============================================================================
  // Wave 3/5: Encrypted R2 Attachments, RFC 5322 .eml Export & mboxrd Export/Import
  // ============================================================================

  // POST /api/v1/mail/attachments (10 MiB limit + pre-validated mailbox/messageId/draftId + AES-256-GCM in MAIL_BUCKET + staged mail_uploaded_attachments row)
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

    let targetDraftId: string | null = null;
    if (parsed.data.draftId) {
      const draft = await repos.mail.getDraft(mailbox.id, parsed.data.draftId);
      if (!draft) {
        return c.json({ error: "Draft not found in authorized mailbox" }, 404);
      }
      targetDraftId = draft.id;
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

    // Enforce mailbox storage quota atomically BEFORE writing to R2
    const byteLength = decoded.bytes.byteLength;
    let quotaReserved = false;
    if (mailbox.storageQuotaBytes > 0) {
      if (mailbox.storageUsedBytes + byteLength > mailbox.storageQuotaBytes) {
        return c.json(
          {
            error: "Mailbox storage quota exceeded",
            code: "STORAGE_QUOTA_EXCEEDED",
            storageUsedBytes: mailbox.storageUsedBytes,
            storageQuotaBytes: mailbox.storageQuotaBytes,
          },
          507,
        );
      }
      const reserve = await repos.db
        .prepare(
          `UPDATE mailboxes
           SET storage_used_bytes = storage_used_bytes + ?, updated_at = ?
           WHERE id = ? AND storage_used_bytes + ? <= storage_quota_bytes`,
        )
        .bind(byteLength, nowIso(), mailbox.id, byteLength)
        .run();
      if ((reserve.meta.changes ?? 0) === 0) {
        return c.json(
          {
            error: "Mailbox storage quota exceeded",
            code: "STORAGE_QUOTA_EXCEEDED",
            storageUsedBytes: mailbox.storageUsedBytes,
            storageQuotaBytes: mailbox.storageQuotaBytes,
          },
          507,
        );
      }
      quotaReserved = true;
    }

    const dek = await runtime.getOrCreateMailboxDek(repos, mailbox.id);
    const stores = runtime.getObjectStores();
    let stored: Awaited<ReturnType<typeof stores.mail.putEncryptedObject>>;
    try {
      stored = await stores.mail.putEncryptedObject(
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
    } catch (err) {
      if (quotaReserved) {
        await repos.db
          .prepare(
            "UPDATE mailboxes SET storage_used_bytes = MAX(0, storage_used_bytes - ?), updated_at = ? WHERE id = ?",
          )
          .bind(byteLength, nowIso(), mailbox.id)
          .run()
          .catch(() => {});
      }
      throw err;
    }

    const staged = await repos.mail.insertUploadedAttachment({
      mailboxId: mailbox.id,
      uploadedByUserId: actor.user.id,
      draftId: targetDraftId,
      messageId: targetMessageId,
      filename: safeFilename,
      mimeType: normalizedMime,
      sizeBytes: stored.plaintextBytes,
      contentId: parsed.data.contentId ?? null,
      isInline: parsed.data.isInline ?? false,
      r2Key: stored.key,
      sha256: stored.sha256,
    });

    if (targetMessageId) {
      await repos.db
        .prepare(
          `INSERT INTO mail_attachments (
            id, message_id, filename, mime_type, size_bytes, content_id, is_inline, r2_key, sha256, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          createId("att"),
          targetMessageId,
          safeFilename,
          normalizedMime,
          stored.plaintextBytes,
          parsed.data.contentId ?? null,
          parsed.data.isInline ? 1 : 0,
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
        attachmentId: staged.id,
        mailboxId: mailbox.id,
        filename: safeFilename,
        mimeType: normalizedMime,
        plaintextBytes: stored.plaintextBytes,
      },
    );

    return c.json(
      {
        id: staged.id,
        key: stored.key,
        r2Key: stored.key,
        sha256: stored.sha256,
        sizeBytes: stored.plaintextBytes,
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

      const disposition = buildContentDisposition(
        forceDownload ? "attachment" : "inline",
        safeFilename,
      );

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

    const rawMimeBytes = await loadRawMimeForMessage(runtime, repos, mailbox.id, msg);
    let exportSource: MailMessageRecord = msg;
    if (rawMimeBytes === null && msg.bodyR2Key) {
      try {
        exportSource = await hydrateMessageBodyFromR2(runtime, repos, mailbox.id, msg);
      } catch (err) {
        if (err instanceof BodyStorageUnavailableError) {
          return c.json({ error: err.message, code: err.code }, err.status);
        }
        throw err;
      }
    }
    const exported = exportMessageAsEml(toExportableMailMessage(exportSource, rawMimeBytes), {
      includePrivateBcc,
    });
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

    const envExportMax = Number.parseInt(
      String((runtime.getEnv() as Record<string, unknown>).TOWER_MAIL_EXPORT_MAX_BYTES ?? ""),
      10,
    );
    const maxExportBytes =
      Number.isFinite(envExportMax) && envExportMax >= 128
        ? Math.min(envExportMax, MAIL_EXPORT_LIMITS.maxTotalBytes)
        : MAIL_EXPORT_LIMITS.maxTotalBytes;

    try {
      const exportables: ExportableMailMessage[] = [];
      let accumulatedBytes = 0;
      const encoder = new TextEncoder();

      // Iterate sequentially and enforce the byte budget BEFORE fetching further R2 bodies.
      for (const msg of messagesToExport) {
        const estimatedBytes = Math.max(0, msg.sizeBytes || 0);
        if (accumulatedBytes + estimatedBytes > maxExportBytes) {
          return c.json(
            {
              error: `Export exceeds maximum byte budget of ${maxExportBytes} bytes`,
              code: "MAX_BYTES_EXCEEDED",
            },
            413,
          );
        }

        const rawMimeBytes = await loadRawMimeForMessage(runtime, repos, mailbox.id, msg);
        const exportMsg =
          rawMimeBytes === null && msg.bodyR2Key
            ? await hydrateMessageBodyFromR2(runtime, repos, mailbox.id, msg)
            : msg;
        const msgBytes =
          rawMimeBytes !== null
            ? rawMimeBytes.byteLength
            : Math.max(
                estimatedBytes,
                encoder.encode(
                  `${exportMsg.subject}\n${exportMsg.textBody}\n${exportMsg.htmlBody ?? ""}`,
                ).byteLength,
              );
        accumulatedBytes += msgBytes;
        if (accumulatedBytes > maxExportBytes) {
          return c.json(
            {
              error: `Export exceeds maximum byte budget of ${maxExportBytes} bytes`,
              code: "MAX_BYTES_EXCEEDED",
            },
            413,
          );
        }

        exportables.push(toExportableMailMessage(exportMsg, rawMimeBytes));
      }

      const exported = exportMessagesAsMboxrd(exportables, {
        includePrivateBcc,
        maxTotalBytes: maxExportBytes,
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
      if (err instanceof BodyStorageUnavailableError) {
        return c.json({ error: err.message, code: err.code }, err.status);
      }
      if (err instanceof MailExportLimitError) {
        return c.json(
          { error: err.message, code: err.code },
          err.code === "MAX_BYTES_EXCEEDED" ? 413 : 422,
        );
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
    let totalImportedBytes = 0;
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

      const fallbackSender = parseFromHeader(item.from, item.envelopeSender);
      let parsedMime: ReturnType<typeof parseMimeMessage> | null = null;
      try {
        parsedMime = parseMimeMessage(item.rawEml);
      } catch {
        parsedMime = null;
      }

      const sender = parsedMime?.from
        ? {
            name:
              parsedMime.from.name ||
              parsedMime.from.address.split("@")[0] ||
              parsedMime.from.address,
            address: parsedMime.from.address,
          }
        : fallbackSender;
      const parsedDate =
        (parsedMime?.date ?? item.date) ? new Date(parsedMime?.date ?? item.date ?? "") : null;
      const receivedAt =
        parsedDate && !Number.isNaN(parsedDate.getTime()) ? parsedDate.toISOString() : nowIso();
      const sanitizedHtml = parsedMime?.html ? sanitizeEmailHtml(parsedMime.html) : null;
      const toList =
        parsedMime && parsedMime.to.length > 0
          ? parsedMime.to.map((a) => a.address)
          : item.to.length > 0
            ? item.to
            : [fromAddress];
      const ccList =
        parsedMime && parsedMime.cc.length > 0 ? parsedMime.cc.map((a) => a.address) : item.cc;
      const bccList =
        parsedMime && parsedMime.bcc.length > 0 ? parsedMime.bcc.map((a) => a.address) : item.bcc;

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
        rfcMessageId:
          parsedMime?.messageId ?? item.messageId ?? `<mbox-${item.sourceReceipt}@tower.import>`,
        inReplyTo: parsedMime?.inReplyTo ?? item.inReplyTo,
        references:
          parsedMime && parsedMime.references.length > 0 ? parsedMime.references : item.references,
        direction: "inbound",
        status: "received",
        folderId,
        fromName: sender.name,
        fromAddress: sender.address,
        to: toList,
        cc: ccList,
        bcc: bccList,
        subject: parsedMime?.subject || item.subject || "(no subject)",
        textBody: parsedMime?.text || item.body,
        htmlBody: sanitizedHtml?.html ?? null,
        hasRemoteImages: sanitizedHtml?.hasRemoteImages ?? false,
        listUnsubscribe: parsedMime?.listUnsubscribe?.[0] ?? null,
        bodyR2Key: receiptKey,
        read: true,
        receivedAt,
      });

      if (parsedMime && parsedMime.attachments.length > 0) {
        for (const att of parsedMime.attachments) {
          const safeName = sanitizeAttachmentFilename(att.filename || "attachment");
          const storedAtt = await stores.mail.putEncryptedObject(
            mailbox.id,
            dek,
            "attachment",
            att.content,
            att.contentType || "application/octet-stream",
            {
              customMetadata: {
                filename: safeName,
                mailboxId: mailbox.id,
              },
            },
          );
          await repos.mail.insertInboundAttachment({
            messageId: inserted.id,
            filename: safeName,
            mimeType: att.contentType || "application/octet-stream",
            sizeBytes: att.sizeBytes,
            contentId: att.contentId,
            isInline: att.disposition === "inline",
            r2Key: storedAtt.key,
            sha256: storedAtt.sha256,
          });
          totalImportedBytes += att.sizeBytes;
        }
      }

      imported += 1;
      importedMessageIds.push(inserted.id);
    }

    if (totalImportedBytes > 0) {
      await repos.db
        .prepare(
          "UPDATE mailboxes SET storage_used_bytes = storage_used_bytes + ?, updated_at = ? WHERE id = ?",
        )
        .bind(totalImportedBytes, nowIso(), mailbox.id)
        .run();
    }

    if (imported > 0) {
      await repos.mail.bumpJmapState(mailbox.id, "email");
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

  // ============================================================================
  // Drafts CRUD (optimistic revision concurrency via DraftRevisionConflictError)
  // ============================================================================

  app.get("/api/v1/mail/drafts", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ drafts: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const authMbx = await resolveAuthorizedMailbox(repos, actor, c.req.query("mailboxId"), "read");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    const rawLimit = Number.parseInt(c.req.query("limit") ?? "", 10);
    const drafts = await repos.mail.listDrafts(
      authMbx.mailbox.id,
      Number.isFinite(rawLimit) && rawLimit > 0 ? rawLimit : 500,
    );
    try {
      const hydratedDrafts = await Promise.all(
        drafts.map((d) => hydrateDraftBodyFromR2(runtime, repos, authMbx.mailbox.id, d)),
      );
      return c.json({
        mailboxId: authMbx.mailbox.id,
        drafts: hydratedDrafts.map(formatDraftResponse),
      });
    } catch (err) {
      if (err instanceof BodyStorageUnavailableError) {
        return c.json({ error: err.message, code: err.code }, err.status);
      }
      throw err;
    }
  });

  app.post("/api/v1/mail/drafts", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") {
      return c.json({ error: "Invalid draft payload" }, 400);
    }

    const requestedMailboxId = typeof raw.mailboxId === "string" ? raw.mailboxId : null;
    const authMbx = await resolveAuthorizedMailbox(repos, actor, requestedMailboxId, "manage");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    const normalizedRaw = {
      ...raw,
      mailboxId: mailbox.id,
      expectedRevision: raw.expectedRevision !== undefined ? raw.expectedRevision : 0,
      ...(raw.text === undefined && typeof raw.textBody === "string" ? { text: raw.textBody } : {}),
      ...(raw.html === undefined && typeof raw.htmlBody === "string" ? { html: raw.htmlBody } : {}),
    };

    const parsed = saveDraftSchema.safeParse(normalizedRaw);
    if (!parsed.success) {
      return c.json({ error: "Invalid draft payload", details: parsed.error.flatten() }, 400);
    }

    const defaultFrom = await resolveMailboxFromAddress(repos, mailbox, actor.user.displayName);
    let fromAddress = defaultFrom.fromAddress;
    if (typeof raw.fromAddress === "string" && raw.fromAddress.trim().length > 0) {
      const candidateFrom = raw.fromAddress.trim().toLowerCase();
      const allowedSendAs = await repos.mail.listSendAsAddresses(mailbox.id);
      if (!allowedSendAs.includes(candidateFrom)) {
        return c.json(
          {
            error: `Sender address "${candidateFrom}" is not authorized for this mailbox`,
            code: "SEND_AS_FORBIDDEN",
          },
          403,
        );
      }
      fromAddress = candidateFrom;
    }

    const scheduledAt =
      typeof raw.scheduledAt === "string"
        ? raw.scheduledAt
        : raw.scheduledAt === null
          ? null
          : undefined;

    const targetDraftId = parsed.data.draftId ?? createId("drf");
    let draftBodyR2Key: string | null = null;
    let draftBodyUploaded = false;
    try {
      const offload = await offloadBodyToR2IfNeeded(
        runtime,
        repos,
        mailbox.id,
        targetDraftId,
        parsed.data.text,
        parsed.data.html ?? null,
        { immutableVersion: true },
      );
      draftBodyR2Key = offload.bodyR2Key;
      draftBodyUploaded = offload.uploaded;
    } catch (err) {
      if (err instanceof BodyStorageUnavailableError) {
        return c.json({ error: err.message, code: err.code }, err.status);
      }
      throw err;
    }

    const previousDraft = parsed.data.draftId
      ? await repos.mail.getDraft(mailbox.id, parsed.data.draftId)
      : null;

    let saved: DraftRecord;
    try {
      saved = await repos.mail.upsertDraft({
        draftId: targetDraftId,
        mailboxId: mailbox.id,
        ownerUserId: actor.user.id,
        fromAddress,
        to: parsed.data.to,
        cc: parsed.data.cc,
        bcc: parsed.data.bcc,
        subject: parsed.data.subject,
        textBody: parsed.data.text,
        htmlBody: parsed.data.html ?? null,
        bodyR2Key: draftBodyR2Key,
        inReplyTo: parsed.data.inReplyTo ?? null,
        references: parsed.data.references,
        attachmentIds: parsed.data.attachmentIds,
        scheduledAt,
        expectedRevision: parsed.data.expectedRevision,
      });
    } catch (err) {
      if (draftBodyUploaded && draftBodyR2Key) {
        await cleanupUnreferencedBodyKey(runtime, repos, draftBodyR2Key, "draft_save_rollback");
      }
      if (err instanceof DraftRevisionConflictError) {
        return c.json(
          {
            error: err.message,
            code: "DRAFT_REVISION_CONFLICT",
            currentRevision: err.currentRevision,
            expectedRevision: err.expectedRevision,
          },
          409,
        );
      }
      if (err instanceof DraftLimitExceededError) {
        return c.json({ error: err.message, code: err.code, limit: err.limit }, err.status);
      }
      throw err;
    }

    if (previousDraft?.bodyR2Key && previousDraft.bodyR2Key !== draftBodyR2Key) {
      await cleanupPurgedR2Keys(runtime, repos, [previousDraft.bodyR2Key]);
    }

    const hydratedSaved = draftBodyR2Key
      ? { ...saved, textBody: parsed.data.text, htmlBody: parsed.data.html ?? null }
      : saved;

    await runtime.appendAudit(repos, actor, "mail.drafts.save", `draft:${saved.id}`);
    return c.json(
      { draft: formatDraftResponse(hydratedSaved) },
      saved.version === 1 && !parsed.data.draftId ? 201 : 200,
    );
  });

  app.get("/api/v1/mail/drafts/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const draftId = c.req.param("id");
    let targetMailboxId = c.req.query("mailboxId") || null;
    if (!targetMailboxId) {
      const lookup = await repos.db
        .prepare("SELECT mailbox_id FROM mail_drafts WHERE id = ?")
        .bind(draftId)
        .first<{ mailbox_id: string }>();
      if (!lookup) return c.json({ error: "Draft not found" }, 404);
      targetMailboxId = lookup.mailbox_id;
    }

    const authMbx = await resolveAuthorizedMailbox(repos, actor, targetMailboxId, "read");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    const draft = await repos.mail.getDraft(authMbx.mailbox.id, draftId);
    if (!draft) return c.json({ error: "Draft not found" }, 404);

    try {
      const hydratedDraft = await hydrateDraftBodyFromR2(runtime, repos, authMbx.mailbox.id, draft);
      return c.json({ draft: formatDraftResponse(hydratedDraft) });
    } catch (err) {
      if (err instanceof BodyStorageUnavailableError) {
        return c.json({ error: err.message, code: err.code }, err.status);
      }
      throw err;
    }
  });

  app.patch("/api/v1/mail/drafts/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const parsed = patchDraftBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid draft update", details: parsed.error.flatten() }, 400);
    }

    const draftId = c.req.param("id");
    let targetMailboxId = parsed.data.mailboxId ?? c.req.query("mailboxId") ?? null;
    if (!targetMailboxId) {
      const lookup = await repos.db
        .prepare("SELECT mailbox_id FROM mail_drafts WHERE id = ?")
        .bind(draftId)
        .first<{ mailbox_id: string }>();
      if (!lookup) return c.json({ error: "Draft not found" }, 404);
      targetMailboxId = lookup.mailbox_id;
    }

    const authMbx = await resolveAuthorizedMailbox(repos, actor, targetMailboxId, "manage");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    const existing = await repos.mail.getDraft(mailbox.id, draftId);
    if (!existing) return c.json({ error: "Draft not found" }, 404);

    if (parsed.data.fromAddress) {
      const candidateFrom = parsed.data.fromAddress.trim().toLowerCase();
      const allowedSendAs = await repos.mail.listSendAsAddresses(mailbox.id);
      if (!allowedSendAs.includes(candidateFrom)) {
        return c.json(
          {
            error: `Sender address "${candidateFrom}" is not authorized for this mailbox`,
            code: "SEND_AS_FORBIDDEN",
          },
          403,
        );
      }
    }

    const bodyModified =
      parsed.data.text !== undefined ||
      parsed.data.textBody !== undefined ||
      parsed.data.html !== undefined ||
      parsed.data.htmlBody !== undefined;

    let hydratedExisting = existing;
    if (bodyModified && existing.bodyR2Key) {
      try {
        hydratedExisting = await hydrateDraftBodyFromR2(runtime, repos, mailbox.id, existing);
      } catch (err) {
        if (err instanceof BodyStorageUnavailableError) {
          return c.json({ error: err.message, code: err.code }, err.status);
        }
        throw err;
      }
    }
    const nextTextBody = parsed.data.text ?? parsed.data.textBody ?? hydratedExisting.textBody;
    const nextHtmlBody =
      parsed.data.html !== undefined
        ? parsed.data.html
        : parsed.data.htmlBody !== undefined
          ? parsed.data.htmlBody
          : hydratedExisting.htmlBody;

    let nextDraftBodyR2Key: string | null = null;
    let nextDraftBodyUploaded = false;
    if (bodyModified) {
      try {
        const offload = await offloadBodyToR2IfNeeded(
          runtime,
          repos,
          mailbox.id,
          draftId,
          nextTextBody,
          nextHtmlBody,
          { immutableVersion: true },
        );
        nextDraftBodyR2Key = offload.bodyR2Key;
        nextDraftBodyUploaded = offload.uploaded;
      } catch (err) {
        if (err instanceof BodyStorageUnavailableError) {
          return c.json({ error: err.message, code: err.code }, err.status);
        }
        throw err;
      }
    }

    let updated: DraftRecord;
    try {
      updated = await repos.mail.upsertDraft({
        id: draftId,
        mailboxId: mailbox.id,
        ownerUserId: actor.user.id,
        fromAddress: parsed.data.fromAddress?.trim().toLowerCase(),
        to: parsed.data.to,
        cc: parsed.data.cc,
        bcc: parsed.data.bcc,
        subject: parsed.data.subject,
        ...(bodyModified
          ? {
              textBody: nextTextBody,
              htmlBody: nextHtmlBody,
              bodyR2Key: nextDraftBodyR2Key,
            }
          : {}),
        inReplyTo: parsed.data.inReplyTo,
        references: parsed.data.references,
        attachmentIds: parsed.data.attachmentIds,
        scheduledAt: parsed.data.scheduledAt,
        expectedRevision: parsed.data.expectedRevision,
        locked: parsed.data.locked,
      });
    } catch (err) {
      if (nextDraftBodyUploaded && nextDraftBodyR2Key) {
        await cleanupUnreferencedBodyKey(
          runtime,
          repos,
          nextDraftBodyR2Key,
          "draft_patch_rollback",
        );
      }
      if (err instanceof DraftRevisionConflictError) {
        return c.json(
          {
            error: err.message,
            code: "DRAFT_REVISION_CONFLICT",
            currentRevision: err.currentRevision,
            expectedRevision: err.expectedRevision,
          },
          409,
        );
      }
      if (err instanceof DraftLimitExceededError) {
        return c.json({ error: err.message, code: err.code, limit: err.limit }, err.status);
      }
      throw err;
    }

    if (bodyModified && existing.bodyR2Key && existing.bodyR2Key !== nextDraftBodyR2Key) {
      await cleanupPurgedR2Keys(runtime, repos, [existing.bodyR2Key]);
    }

    let hydratedUpdated: DraftRecord;
    if (!bodyModified) {
      try {
        hydratedUpdated = await hydrateDraftBodyFromR2(runtime, repos, mailbox.id, updated);
      } catch (err) {
        if (err instanceof BodyStorageUnavailableError) {
          return c.json({ error: err.message, code: err.code }, err.status);
        }
        throw err;
      }
    } else {
      hydratedUpdated = nextDraftBodyR2Key
        ? { ...updated, textBody: nextTextBody, htmlBody: nextHtmlBody }
        : updated;
    }

    await runtime.appendAudit(repos, actor, "mail.drafts.update", `draft:${draftId}`);
    return c.json({ draft: formatDraftResponse(hydratedUpdated) });
  });

  app.delete("/api/v1/mail/drafts/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const draftId = c.req.param("id");
    let targetMailboxId = c.req.query("mailboxId") || null;
    if (!targetMailboxId) {
      const lookup = await repos.db
        .prepare("SELECT mailbox_id FROM mail_drafts WHERE id = ?")
        .bind(draftId)
        .first<{ mailbox_id: string }>();
      if (!lookup) return c.json({ error: "Draft not found" }, 404);
      targetMailboxId = lookup.mailbox_id;
    }

    const authMbx = await resolveAuthorizedMailbox(repos, actor, targetMailboxId, "manage");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    let deleted: boolean;
    try {
      deleted = await repos.mail.deleteDraft(authMbx.mailbox.id, draftId);
    } catch (err) {
      if (err instanceof LegalHoldActiveError) {
        return c.json({ error: err.message, code: err.code, holdIds: err.holdIds }, err.status);
      }
      throw err;
    }
    if (!deleted) return c.json({ error: "Draft not found" }, 404);

    await runtime.appendAudit(repos, actor, "mail.drafts.delete", `draft:${draftId}`);
    return c.json({ ok: true });
  });

  // ============================================================================
  // Mailboxes, Send-As, Aliases & Delegations CRUD
  // ============================================================================

  const formatMailboxResponse = async (
    repos: TowerRepositories,
    mbx: MailboxRecord,
    domainMap: Map<string, string>,
  ) => {
    const hostname = domainMap.get(mbx.domainId) ?? "tower.local";
    const sendAsAddresses = await repos.mail.listSendAsAddresses(mbx.id);
    return {
      id: mbx.id,
      ownerUserId: mbx.ownerUserId,
      domainId: mbx.domainId,
      localPart: mbx.localPart,
      primaryAddress: `${mbx.localPart}@${hostname}`.toLowerCase(),
      displayName: mbx.displayName,
      kind: mbx.kind,
      mirrorAllDomains: mbx.mirrorAllDomains,
      mirrorAllActiveDomains: mbx.mirrorAllDomains,
      disabled: mbx.disabled,
      storageUsedBytes: mbx.storageUsedBytes,
      storageQuotaBytes: mbx.storageQuotaBytes,
      usedBytes: mbx.storageUsedBytes,
      quotaBytes: mbx.storageQuotaBytes,
      sendAsAddresses,
      createdAt: mbx.createdAt,
      updatedAt: mbx.updatedAt,
    };
  };

  app.get("/api/v1/mail/mailboxes", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ mailboxes: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const rawMailboxes =
      isMailAdmin(actor) && actor.mailboxAllowlist === null
        ? await repos.mail.listAllMailboxes()
        : (await repos.mail.listReadableMailboxesForUser(actor.user.id)).filter((m) =>
            canAccessMailbox(actor, m.id),
          );

    const domains = await repos.mail.listDomains();
    const domainMap = new Map(domains.map((d) => [d.id, d.hostname]));
    const mailboxes = await Promise.all(
      rawMailboxes.map((m) => formatMailboxResponse(repos, m, domainMap)),
    );

    return c.json({ mailboxes });
  });

  app.post("/api/v1/mail/mailboxes", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isMailAdmin(actor)) {
      return c.json({ error: "Admin role required to create mailboxes" }, 403);
    }

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") {
      return c.json({ error: "Invalid mailbox payload" }, 400);
    }

    const normalizedRaw = {
      ...raw,
      ...(raw.mirrorAllActiveDomains === undefined && typeof raw.mirrorAllDomains === "boolean"
        ? { mirrorAllActiveDomains: raw.mirrorAllDomains }
        : {}),
      ...(raw.quotaBytes === undefined && raw.storageQuotaBytes !== undefined
        ? { quotaBytes: raw.storageQuotaBytes }
        : {}),
    };

    const parsed = createMailboxSchema.safeParse(normalizedRaw);
    if (!parsed.success) {
      return c.json({ error: "Invalid mailbox payload", details: parsed.error.flatten() }, 400);
    }

    const domain = await repos.mail.getDomainById(parsed.data.domainId);
    if (!domain) return c.json({ error: "Domain not found" }, 404);

    const addressCheck = await checkAddressAvailableAndNotErased(
      repos,
      runtime,
      parsed.data.localPart,
      domain.hostname,
    );
    if (!addressCheck.ok) {
      return c.json({ error: addressCheck.error, code: addressCheck.code }, addressCheck.status);
    }

    const ownerUserId = parsed.data.ownerUserId ?? actor.user.id;
    const ownerUser = await repos.auth.getUserById(ownerUserId);
    if (!ownerUser) return c.json({ error: "Owner user not found" }, 404);

    const settings = await repos.ops.getWorkspaceSettings();
    const mailboxId = createId("mbx");
    const encKey = await runtime.getEncryptionKey();
    const rawDek = generateStorageDek();
    const sealedDek = await sealAesGcm(encKey, "kek_v1", rawDek, `mailbox_dek:${mailboxId}`);

    try {
      const created = await repos.mail.createMailbox({
        id: mailboxId,
        ownerUserId,
        domainId: domain.id,
        domainHostname: domain.hostname,
        localPart: parsed.data.localPart,
        displayName: parsed.data.displayName,
        kind: parsed.data.kind,
        mirrorAllDomains: parsed.data.mirrorAllActiveDomains,
        wrappedDekJson: JSON.stringify(sealedDek),
        storageQuotaBytes: parsed.data.quotaBytes ?? settings.defaultStorageQuotaBytes,
      });

      if (parsed.data.mirrorAllActiveDomains) {
        const allDomains = await repos.mail.listDomains();
        for (const otherDom of allDomains) {
          if (otherDom.id === domain.id || otherDom.status !== "active") continue;
          const mirrorCheck = await checkAddressAvailableAndNotErased(
            repos,
            runtime,
            parsed.data.localPart,
            otherDom.hostname,
          );
          if (!mirrorCheck.ok) continue;
          await repos.mail
            .createMailboxAlias({
              mailboxId: created.id,
              domainId: otherDom.id,
              domainHostname: otherDom.hostname,
              localPart: parsed.data.localPart,
              isMirror: true,
            })
            .catch(() => {});
        }
      }

      const domainMap = new Map([[domain.id, domain.hostname]]);
      const formatted = await formatMailboxResponse(repos, created, domainMap);
      await runtime.appendAudit(
        repos,
        actor,
        "mail.mailboxes.create",
        `mailbox:${created.id}`,
        "ok",
        {
          primaryAddress: formatted.primaryAddress,
        },
      );
      return c.json({ mailbox: formatted }, 201);
    } catch (err) {
      if (isUniqueConstraintError(err)) {
        return c.json(
          { error: "Mailbox address already exists on this domain", code: "ADDRESS_CONFLICT" },
          409,
        );
      }
      throw err;
    }
  });

  app.patch("/api/v1/mail/mailboxes/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isMailAdmin(actor)) {
      return c.json({ error: "Admin role required to update mailboxes" }, 403);
    }

    const parsed = patchMailboxBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid mailbox update", details: parsed.error.flatten() }, 400);
    }

    const mailboxId = c.req.param("id");
    const updated = await repos.mail.updateMailbox(mailboxId, {
      displayName: parsed.data.displayName,
      disabled: parsed.data.disabled,
      mirrorAllDomains: parsed.data.mirrorAllDomains ?? parsed.data.mirrorAllActiveDomains,
      storageQuotaBytes: parsed.data.storageQuotaBytes ?? parsed.data.quotaBytes,
      kind: parsed.data.kind,
    });
    if (!updated) return c.json({ error: "Mailbox not found" }, 404);

    const domains = await repos.mail.listDomains();
    const domainMap = new Map(domains.map((d) => [d.id, d.hostname]));
    const formatted = await formatMailboxResponse(repos, updated, domainMap);

    await runtime.appendAudit(repos, actor, "mail.mailboxes.update", `mailbox:${updated.id}`);
    return c.json({ mailbox: formatted });
  });

  // DELETE /api/v1/mail/mailboxes/:id (soft-delete with 30-day retention, primary mailbox & legal-hold guards)
  app.delete("/api/v1/mail/mailboxes/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const mailboxId = c.req.param("id");
    const mbx = await repos.mail.getMailboxById(mailboxId);
    if (!mbx) return c.json({ error: "Mailbox not found" }, 404);

    if (!isMailAdmin(actor) && mbx.ownerUserId !== actor.user.id) {
      return c.json(
        { error: "Only the mailbox owner or a mail admin can delete this mailbox" },
        403,
      );
    }

    // Guard against deleting the owner's primary mailbox
    const ownerUser = await repos.auth.getUserById(mbx.ownerUserId);
    const domain = await repos.mail.getDomainById(mbx.domainId);
    const mbxAddress = domain ? `${mbx.localPart}@${domain.hostname}`.toLowerCase() : "";
    const oldestPersonal = await repos.db
      .prepare(
        `SELECT id FROM mailboxes
         WHERE owner_user_id = ? AND kind = 'personal' AND deleted_at IS NULL
         ORDER BY created_at ASC, rowid ASC
         LIMIT 1`,
      )
      .bind(mbx.ownerUserId)
      .first<{ id: string }>();

    const isPrimary =
      (mbx.kind === "personal" && oldestPersonal?.id === mbx.id) ||
      (ownerUser !== null &&
        mbxAddress.length > 0 &&
        ownerUser.email.trim().toLowerCase() === mbxAddress);
    if (isPrimary) {
      return c.json(
        {
          error: "Cannot delete a user's primary mailbox",
          code: "CANNOT_DELETE_PRIMARY_MAILBOX",
        },
        409,
      );
    }

    // Guard against active legal holds (entire mailbox including message-level holds, query holds & eDiscovery snapshots)
    try {
      await repos.mail.assertMessagesNotOnLegalHold(mbx.id, [], { checkEntireMailbox: true });
    } catch (err) {
      if (err instanceof LegalHoldActiveError) {
        return c.json({ error: err.message, code: err.code, holdIds: err.holdIds }, err.status);
      }
      throw err;
    }

    const softDeleted = await repos.mail.softDeleteMailbox(mbx.id);
    if (!softDeleted) return c.json({ error: "Mailbox not found" }, 404);

    await runtime.appendAudit(repos, actor, "mail.mailboxes.delete", `mailbox:${mbx.id}`, "ok", {
      deletedAt: softDeleted.deletedAt,
      retentionDays: 30,
    });

    return c.json({
      ok: true,
      mailboxId: mbx.id,
      deletedAt: softDeleted.deletedAt,
      retentionDays: 30,
    });
  });

  // POST /api/v1/mail/mailboxes/:id/avatar (PNG/JPEG/WebP up to 512 KiB with pre-decode cap & magic-byte validation)
  app.post("/api/v1/mail/mailboxes/:id/avatar", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const mailboxId = c.req.param("id");
    const mbx = await repos.mail.getMailboxById(mailboxId);
    if (!mbx) return c.json({ error: "Mailbox not found" }, 404);
    if (!isMailAdmin(actor)) {
      const authMbx = await resolveAuthorizedMailbox(repos, actor, mailboxId, "manage");
      if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    }

    const contentType = (c.req.header("Content-Type") ?? "").toLowerCase();
    let imageBytes: Uint8Array<ArrayBuffer>;

    if (contentType.includes("application/json")) {
      const bodyRead = await readRequestTextWithLimit(c.req.raw, MAILBOX_AVATAR_JSON_MAX_BYTES);
      if (!bodyRead.ok) {
        return c.json({ error: bodyRead.error, code: "PAYLOAD_TOO_LARGE" }, 413);
      }
      let raw: Record<string, unknown> | null = null;
      try {
        const parsedJson = JSON.parse(bodyRead.text) as unknown;
        raw =
          parsedJson && typeof parsedJson === "object" && !Array.isArray(parsedJson)
            ? (parsedJson as Record<string, unknown>)
            : null;
      } catch {
        raw = null;
      }
      const rawB64 =
        typeof raw?.contentBase64 === "string"
          ? raw.contentBase64
          : typeof raw?.dataBase64 === "string"
            ? raw.dataBase64
            : typeof raw?.imageBase64 === "string"
              ? raw.imageBase64
              : typeof raw?.dataUrl === "string"
                ? raw.dataUrl.replace(/^data:[^;]+;base64,/i, "")
                : "";
      if (!rawB64) {
        return c.json({ error: "Missing base64 avatar payload" }, 400);
      }
      if (rawB64.length > MAILBOX_AVATAR_BASE64_MAX_CHARS) {
        return c.json(
          {
            error: `Avatar exceeds ${MAILBOX_AVATAR_MAX_BYTES} byte (512 KiB) limit`,
            code: "PAYLOAD_TOO_LARGE",
          },
          413,
        );
      }
      const decoded = decodeBase64Attachment(rawB64, MAILBOX_AVATAR_MAX_BYTES);
      if (!decoded.ok) {
        return c.json(
          {
            error:
              decoded.code === "too_large"
                ? `Avatar exceeds ${MAILBOX_AVATAR_MAX_BYTES} byte (512 KiB) limit`
                : "Invalid base64 avatar payload",
          },
          decoded.code === "too_large" ? 413 : 400,
        );
      }
      imageBytes = decoded.bytes;
    } else {
      const rawRead = await readRequestBytesWithLimit(c.req.raw, MAILBOX_AVATAR_MAX_BYTES);
      if (!rawRead.ok) {
        return c.json(
          {
            error: `Avatar exceeds ${MAILBOX_AVATAR_MAX_BYTES} byte (512 KiB) limit`,
            code: "PAYLOAD_TOO_LARGE",
          },
          413,
        );
      }
      if (rawRead.bytes.byteLength === 0) {
        return c.json({ error: "Empty avatar payload" }, 400);
      }
      imageBytes = rawRead.bytes;
    }

    const sniffedMime = sniffRasterImageMime(imageBytes);
    if (!sniffedMime || !ALLOWED_AVATAR_MIMES.has(sniffedMime)) {
      return c.json(
        {
          error: "Unsupported avatar format; only PNG, JPEG, and WebP images are allowed",
          code: "UNSUPPORTED_MEDIA_TYPE",
        },
        415,
      );
    }

    const previousAvatarKey = mbx.avatarR2Key;
    const dek = await runtime.getOrCreateMailboxDek(repos, mbx.id);
    const stores = runtime.getObjectStores();
    const avatarKey = `avatars/${mbx.id}/${createId("avt")}`;
    await stores.mail.putEncryptedObject(mbx.id, dek, "attachment", imageBytes, sniffedMime, {
      key: avatarKey,
      customMetadata: {
        kind: "mailbox_avatar",
        mailboxId: mbx.id,
      },
    });

    await repos.mail.updateMailbox(mbx.id, { avatarR2Key: avatarKey });

    // Enqueue replaced avatar blob into durable R2 cleanup outbox so orphaned blobs don't accumulate.
    if (previousAvatarKey && previousAvatarKey !== avatarKey) {
      await repos.db
        .prepare(
          `INSERT OR IGNORE INTO r2_cleanup_outbox (id, bucket, r2_key, reason, created_at)
           VALUES (?, 'mail', ?, 'avatar_replaced', ?)`,
        )
        .bind(createId("r2c"), previousAvatarKey, nowIso())
        .run();
    }
    await runtime.appendAudit(
      repos,
      actor,
      "mail.mailboxes.avatar.update",
      `mailbox:${mbx.id}`,
      "ok",
      {
        mimeType: sniffedMime,
        sizeBytes: imageBytes.byteLength,
      },
    );

    return c.json({
      ok: true,
      mailboxId: mbx.id,
      avatarKey,
      mimeType: sniffedMime,
      sizeBytes: imageBytes.byteLength,
      avatarUrl: `/api/v1/mail/mailboxes/${mbx.id}/avatar`,
    });
  });

  // GET /api/v1/mail/mailboxes/:id/avatar
  app.get("/api/v1/mail/mailboxes/:id/avatar", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const mailboxId = c.req.param("id");
    const mbx = await repos.mail.getMailboxById(mailboxId);
    if (!mbx) return c.json({ error: "Mailbox not found" }, 404);
    if (!isMailAdmin(actor)) {
      const authMbx = await resolveAuthorizedMailbox(repos, actor, mailboxId, "read");
      if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    }

    if (!mbx.avatarR2Key) {
      return c.json({ error: "Mailbox avatar not found" }, 404);
    }

    const dek = await runtime.getOrCreateMailboxDek(repos, mbx.id);
    const stores = runtime.getObjectStores();
    try {
      const decrypted = await stores.mail.getEncryptedObjectWithMetadata(
        mbx.id,
        dek,
        "attachment",
        mbx.avatarR2Key,
      );
      const bodyBytes = new Uint8Array(new ArrayBuffer(decrypted.data.byteLength));
      bodyBytes.set(decrypted.data);
      return new Response(bodyBytes, {
        status: 200,
        headers: {
          "Content-Type": decrypted.contentType || "image/png",
          "Cache-Control": "private, max-age=300",
          "X-Content-Type-Options": "nosniff",
        },
      });
    } catch (err) {
      if (err instanceof EncryptedObjectNotFoundError) {
        return c.json({ error: "Mailbox avatar not found" }, 404);
      }
      throw err;
    }
  });

  // ---- Verified User Mailbox Forwarding ----

  app.get("/api/v1/mail/mailboxes/:id/forwarding", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const mailboxId = c.req.param("id");
    const authMbx = await resolveAuthorizedMailbox(repos, actor, mailboxId, "read");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    const forwarding = await repos.mail.getMailboxForwarding(authMbx.mailbox.id);
    return c.json({
      mailboxId: authMbx.mailbox.id,
      forwarding,
      forwardings: forwarding ? [forwarding] : [],
    });
  });

  app.post("/api/v1/mail/mailboxes/:id/forwarding", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const mailboxId = c.req.param("id");
    const authMbx = await resolveAuthorizedMailbox(repos, actor, mailboxId, "manage");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    const mailbox = authMbx.mailbox;

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") {
      return c.json({ error: "Invalid forwarding payload" }, 400);
    }

    const parsed = createMailboxForwardingSchema.safeParse({
      forwardToEmail: raw.forwardToEmail ?? raw.forwardTo ?? raw.email,
      keepCopy: raw.keepCopy ?? true,
    });
    if (!parsed.success) {
      return c.json({ error: "Invalid forwarding payload", details: parsed.error.flatten() }, 400);
    }

    const verificationToken = generateOpaqueToken("fwd", 24);
    const verificationTokenHash = await sha256Hex(verificationToken);
    const expiresAt = new Date(Date.now() + 24 * 3_600_000).toISOString();

    const forwarding = await repos.mail.upsertMailboxForwarding({
      mailboxId: mailbox.id,
      forwardToEmail: parsed.data.forwardToEmail,
      keepCopy: parsed.data.keepCopy,
      verificationTokenHash,
      expiresAt,
    });

    // Enqueue a real verification email to the forwarding destination without exposing the token
    // in the sender's mailbox or in non-demo HTTP responses.
    const env = runtime.getEnv();
    const outboundQueue = getOutboundMailQueue(env);
    let verificationDispatched = false;
    if (outboundQueue) {
      const { fromAddress } = await resolveMailboxFromAddress(
        repos,
        mailbox,
        actor.user.displayName,
      );
      const appName =
        (typeof (env as Record<string, unknown>).TOWER_APP_NAME === "string" &&
          String((env as Record<string, unknown>).TOWER_APP_NAME).trim()) ||
        "Cockpit Tower";
      await outboundQueue.send({
        type: "email_otp",
        challengeId: `fwd:${forwarding.id}:${verificationTokenHash.slice(0, 12)}`,
        userId: actor.user.id,
        to: forwarding.forwardToEmail,
        subject: `Verify ${appName} mail forwarding for ${fromAddress}`,
        textBody: `A request was made to forward mail from ${fromAddress} to ${forwarding.forwardToEmail}. Confirm ownership by submitting verification token: ${verificationToken}\n\nThis token expires at ${expiresAt}.`,
        purpose: "forwarding_verify",
        expiresAt,
      });
      verificationDispatched = true;
    }

    await runtime.appendAudit(
      repos,
      actor,
      "mail.forwarding.create",
      `mailbox:${mailbox.id}`,
      "ok",
      {
        forwardingId: forwarding.id,
        forwardToEmail: forwarding.forwardToEmail,
        keepCopy: forwarding.keepCopy,
        verificationDispatched,
      },
    );

    // Mirror auth.ts strict demo-only guard: never echo raw verification tokens outside explicit local demo mode.
    const exposeDevToken = runtime.isDemoAllowed();
    return c.json(
      {
        forwarding,
        verificationRequired: true,
        verificationDispatched,
        expiresAt,
        ...(exposeDevToken ? { verificationToken } : {}),
      },
      201,
    );
  });

  app.post("/api/v1/mail/forwarding/verify", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const parsed = verifyMailboxForwardingSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid forwarding verification payload", details: parsed.error.flatten() },
        400,
      );
    }

    const tokenHash = await sha256Hex(parsed.data.token);
    const verified = await repos.mail.verifyMailboxForwarding(tokenHash);
    if (!verified) {
      return c.json(
        {
          error: "Invalid or expired forwarding verification token",
          code: "INVALID_VERIFICATION_TOKEN",
        },
        400,
      );
    }

    return c.json({
      ok: true,
      verified: true,
      enabled: true,
      forwarding: verified,
    });
  });

  app.delete("/api/v1/mail/mailboxes/:id/forwarding/:forwardingId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const mailboxId = c.req.param("id");
    const forwardingId = c.req.param("forwardingId");
    const authMbx = await resolveAuthorizedMailbox(repos, actor, mailboxId, "manage");
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    const deleted = await repos.mail.deleteMailboxForwarding(authMbx.mailbox.id, forwardingId);
    if (!deleted) return c.json({ error: "Forwarding rule not found" }, 404);

    await runtime.appendAudit(
      repos,
      actor,
      "mail.forwarding.delete",
      `forwarding:${forwardingId}`,
      "ok",
      { mailboxId: authMbx.mailbox.id },
    );

    return c.json({ ok: true });
  });

  app.get("/api/v1/mail/mailboxes/:id/send-as", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read") && !hasScope(actor, "mail:send")) {
      return c.json({ error: "Missing mail:read or mail:send scope" }, 403);
    }

    const mailboxId = c.req.param("id");
    let authMbx = await resolveAuthorizedMailbox(repos, actor, mailboxId, "read");
    if (!authMbx.mailbox && authMbx.status === 403) {
      authMbx = await resolveAuthorizedMailbox(repos, actor, mailboxId, "send");
    }
    if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);

    const addresses = await repos.mail.listSendAsAddresses(authMbx.mailbox.id);
    return c.json({
      mailboxId: authMbx.mailbox.id,
      addresses,
      sendAsAddresses: addresses,
    });
  });

  app.get("/api/v1/mail/mailboxes/:id/aliases", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const mailboxId = c.req.param("id");
    const mbx = await repos.mail.getMailboxById(mailboxId);
    if (!mbx) return c.json({ error: "Mailbox not found" }, 404);
    if (!isMailAdmin(actor)) {
      const authMbx = await resolveAuthorizedMailbox(repos, actor, mailboxId, "read");
      if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    }

    const aliases = await repos.mail.listMailboxAliases(mailboxId);
    const domains = await repos.mail.listDomains();
    const domainMap = new Map(domains.map((d) => [d.id, d.hostname]));

    return c.json({
      mailboxId,
      aliases: aliases.map((a) => ({
        ...a,
        address: `${a.localPart}@${domainMap.get(a.domainId) ?? "tower.local"}`.toLowerCase(),
        mirrored: a.isMirror,
      })),
    });
  });

  app.post("/api/v1/mail/mailboxes/:id/aliases", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const mailboxId = c.req.param("id");
    const mbx = await repos.mail.getMailboxById(mailboxId);
    if (!mbx) return c.json({ error: "Mailbox not found" }, 404);
    if (!isMailAdmin(actor)) {
      const authMbx = await resolveAuthorizedMailbox(repos, actor, mailboxId, "manage");
      if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    }

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    const parsed = createMailboxAliasSchema.safeParse({
      ...(raw ?? {}),
      mailboxId,
    });
    if (!parsed.success) {
      return c.json({ error: "Invalid alias payload", details: parsed.error.flatten() }, 400);
    }

    const domain = await repos.mail.getDomainById(parsed.data.domainId);
    if (!domain) return c.json({ error: "Domain not found" }, 404);

    const addressCheck = await checkAddressAvailableAndNotErased(
      repos,
      runtime,
      parsed.data.localPart,
      domain.hostname,
    );
    if (!addressCheck.ok) {
      return c.json({ error: addressCheck.error, code: addressCheck.code }, addressCheck.status);
    }

    try {
      const alias = await repos.mail.createMailboxAlias({
        mailboxId,
        domainId: domain.id,
        domainHostname: domain.hostname,
        localPart: parsed.data.localPart,
      });
      const address = `${alias.localPart}@${domain.hostname}`.toLowerCase();
      await runtime.appendAudit(repos, actor, "mail.aliases.create", `alias:${alias.id}`, "ok", {
        mailboxId,
        address,
      });
      return c.json(
        {
          alias: {
            ...alias,
            address,
            mirrored: alias.isMirror,
          },
        },
        201,
      );
    } catch (err) {
      if (isUniqueConstraintError(err)) {
        return c.json({ error: "Alias address already exists", code: "ADDRESS_CONFLICT" }, 409);
      }
      throw err;
    }
  });

  app.delete("/api/v1/mail/mailboxes/:id/aliases/:aliasId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const mailboxId = c.req.param("id");
    const aliasId = c.req.param("aliasId");
    const mbx = await repos.mail.getMailboxById(mailboxId);
    if (!mbx) return c.json({ error: "Mailbox not found" }, 404);
    if (!isMailAdmin(actor)) {
      const authMbx = await resolveAuthorizedMailbox(repos, actor, mailboxId, "manage");
      if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    }

    const deleted = await repos.mail.deleteMailboxAlias(mailboxId, aliasId);
    if (!deleted) return c.json({ error: "Alias not found" }, 404);

    await runtime.appendAudit(repos, actor, "mail.aliases.delete", `alias:${aliasId}`, "ok", {
      mailboxId,
    });
    return c.json({ ok: true });
  });

  app.get("/api/v1/mail/mailboxes/:id/grants", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const mailboxId = c.req.param("id");
    const mbx = await repos.mail.getMailboxById(mailboxId);
    if (!mbx) return c.json({ error: "Mailbox not found" }, 404);
    if (!isMailAdmin(actor)) {
      const authMbx = await resolveAuthorizedMailbox(repos, actor, mailboxId, "manage");
      if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
    }

    const grants = await repos.mail.listMailboxGrants(mailboxId);
    return c.json({ mailboxId, grants });
  });

  app.post("/api/v1/mail/mailboxes/:id/grants", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const mailboxId = c.req.param("id");
    const mbx = await repos.mail.getMailboxById(mailboxId);
    if (!mbx) return c.json({ error: "Mailbox not found" }, 404);
    // Delegation ceiling: only mailbox owner or mail_admin/super_admin may create or modify grants
    if (!isMailAdmin(actor) && mbx.ownerUserId !== actor.user.id) {
      return c.json(
        {
          error: "Only the mailbox owner or a mail admin can create or modify mailbox delegations",
          code: "DELEGATION_CEILING_EXCEEDED",
        },
        403,
      );
    }

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") {
      return c.json({ error: "Invalid grant payload" }, 400);
    }

    let granteeType: "user" | "group" | "agent" = "user";
    let granteeId = "";
    let permissions: string[] = [];

    if (typeof raw.permission === "string" && raw.permissions === undefined) {
      const singleSchema = z.object({
        granteeType: z.enum(["user", "group", "agent"]).default("user"),
        granteeId: z.string().min(1).max(64),
        permission: mailboxDelegationPermissionSchema,
      });
      const parsedSingle = singleSchema.safeParse(raw);
      if (!parsedSingle.success) {
        return c.json(
          { error: "Invalid mailbox grant payload", details: parsedSingle.error.flatten() },
          400,
        );
      }
      granteeType = parsedSingle.data.granteeType;
      granteeId = parsedSingle.data.granteeId;
      permissions = [parsedSingle.data.permission];
    } else {
      const parsedMulti = grantMailboxDelegationSchema.safeParse({
        ...raw,
        mailboxId,
      });
      if (!parsedMulti.success) {
        return c.json(
          { error: "Invalid mailbox grant payload", details: parsedMulti.error.flatten() },
          400,
        );
      }
      granteeType = parsedMulti.data.granteeType;
      granteeId = parsedMulti.data.granteeId;
      permissions = Array.from(new Set(parsedMulti.data.permissions));
    }

    const created = [];
    for (const permission of permissions) {
      const grant = await repos.mail.grantMailboxDelegation({
        mailboxId,
        granteeType,
        granteeId,
        permission,
        grantedByUserId: actor.user.id,
      });
      created.push(grant);
    }

    await runtime.appendAudit(repos, actor, "mail.grants.create", `mailbox:${mailboxId}`, "ok", {
      granteeType,
      granteeId,
      permissions,
    });

    return c.json(
      {
        grant: created[0],
        grants: created,
      },
      201,
    );
  });

  app.delete("/api/v1/mail/mailboxes/:id/grants/:grantId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:write")) return c.json({ error: "Missing mail:write scope" }, 403);

    const mailboxId = c.req.param("id");
    const grantId = c.req.param("grantId");
    const mbx = await repos.mail.getMailboxById(mailboxId);
    if (!mbx) return c.json({ error: "Mailbox not found" }, 404);
    if (!isMailAdmin(actor) && mbx.ownerUserId !== actor.user.id) {
      return c.json(
        {
          error: "Only the mailbox owner or a mail admin can revoke mailbox delegations",
          code: "DELEGATION_CEILING_EXCEEDED",
        },
        403,
      );
    }

    const revoked = await repos.mail.revokeMailboxDelegation(mailboxId, grantId);
    if (!revoked) return c.json({ error: "Grant not found" }, 404);

    await runtime.appendAudit(repos, actor, "mail.grants.revoke", `grant:${grantId}`, "ok", {
      mailboxId,
    });
    return c.json({ ok: true });
  });

  // ============================================================================
  // Domain Rules & Distribution Lists CRUD
  // ============================================================================

  app.get("/api/v1/mail/domain-rules", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ rules: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isMailAdmin(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const domainId = c.req.query("domainId") || undefined;
    const rules = await repos.mail.listDomainRules(domainId);
    return c.json({ rules });
  });

  app.post("/api/v1/mail/domain-rules", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isMailAdmin(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") {
      return c.json({ error: "Invalid domain rule payload" }, 400);
    }

    const rawOp = raw.operator ?? raw.matchOperator;
    const normalizedOp = rawOp === "*" ? "wildcard" : rawOp;
    const normalizedInput = {
      domainId: raw.domainId,
      name: typeof raw.name === "string" ? raw.name : "Domain Rule",
      field: raw.field ?? raw.matchField ?? "recipient",
      operator: normalizedOp ?? "exact",
      pattern: raw.pattern ?? raw.matchValue,
      action: raw.action,
      rejectReason: raw.rejectReason ?? undefined,
      forwardTo:
        raw.forwardTo ??
        (raw.action === "forward" && typeof raw.actionTarget === "string"
          ? raw.actionTarget
          : undefined),
      keepCopy: raw.keepCopy ?? false,
      targetMailboxId:
        raw.targetMailboxId ??
        (raw.action === "store" && typeof raw.actionTarget === "string"
          ? raw.actionTarget
          : undefined),
      priority: raw.priority ?? 100,
      enabled: raw.enabled ?? true,
    };

    const parsed = createDomainRuleSchema.safeParse(normalizedInput);
    if (!parsed.success) {
      return c.json({ error: "Invalid domain rule payload", details: parsed.error.flatten() }, 400);
    }

    const domain = await repos.mail.getDomainById(parsed.data.domainId);
    if (!domain) return c.json({ error: "Domain not found" }, 404);

    if (parsed.data.operator === "regex") {
      try {
        compileSafeRegex(parsed.data.pattern);
      } catch (err) {
        const msg = err instanceof UnsafeRegexError ? err.message : "Unsafe regex pattern";
        return c.json({ error: msg }, 422);
      }
    }

    const dbOperator = parsed.data.operator === "wildcard" ? "*" : parsed.data.operator;
    const actionTarget =
      parsed.data.action === "forward"
        ? (parsed.data.forwardTo ?? null)
        : parsed.data.action === "store"
          ? (parsed.data.targetMailboxId ?? null)
          : null;

    const rule = await repos.mail.createDomainRule({
      domainId: domain.id,
      priority: parsed.data.priority,
      matchField: parsed.data.field,
      matchOperator: dbOperator,
      matchValue: parsed.data.pattern,
      action: parsed.data.action,
      actionTarget,
      keepCopy: parsed.data.keepCopy,
      rejectReason: parsed.data.rejectReason ?? null,
      enabled: parsed.data.enabled,
    });

    await runtime.appendAudit(repos, actor, "mail.domain_rules.create", `domain_rule:${rule.id}`);
    return c.json({ rule }, 201);
  });

  app.patch("/api/v1/mail/domain-rules/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isMailAdmin(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const ruleId = c.req.param("id");
    const existing = await repos.mail.getDomainRuleById(ruleId);
    if (!existing) return c.json({ error: "Domain rule not found" }, 404);

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") {
      return c.json({ error: "Invalid domain rule update payload" }, 400);
    }

    const parsed = updateDomainRuleSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid domain rule update payload", details: parsed.error.flatten() },
        400,
      );
    }

    const nextOpRaw = parsed.data.matchOperator ?? parsed.data.operator;
    const nextOp = nextOpRaw === "wildcard" ? "*" : (nextOpRaw ?? existing.matchOperator);
    const nextPattern = parsed.data.matchValue ?? parsed.data.pattern ?? existing.matchValue;

    if (nextOp === "regex") {
      try {
        compileSafeRegex(nextPattern);
      } catch (err) {
        const msg = err instanceof UnsafeRegexError ? err.message : "Unsafe regex pattern";
        return c.json({ error: msg }, 422);
      }
    }

    const nextAction = parsed.data.action ?? existing.action;
    let nextActionTarget: string | null | undefined = parsed.data.actionTarget;
    if (nextActionTarget === undefined) {
      if (parsed.data.forwardTo !== undefined) {
        nextActionTarget = parsed.data.forwardTo;
      } else if (parsed.data.targetMailboxId !== undefined) {
        nextActionTarget = parsed.data.targetMailboxId;
      } else if (nextAction === "reject" && parsed.data.action === "reject") {
        nextActionTarget = null;
      }
    }

    const updated = await repos.mail.updateDomainRule(ruleId, {
      priority: parsed.data.priority,
      matchField: parsed.data.matchField ?? parsed.data.field,
      matchOperator: nextOpRaw !== undefined ? nextOp : undefined,
      matchValue: parsed.data.matchValue ?? parsed.data.pattern,
      action: parsed.data.action,
      actionTarget: nextActionTarget,
      keepCopy: parsed.data.keepCopy,
      rejectReason: parsed.data.rejectReason,
      enabled: parsed.data.enabled,
    });
    if (!updated) return c.json({ error: "Domain rule not found" }, 404);

    await runtime.appendAudit(repos, actor, "mail.domain_rules.update", `domain_rule:${ruleId}`);
    return c.json({ rule: updated });
  });

  app.delete("/api/v1/mail/domain-rules/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isMailAdmin(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const ruleId = c.req.param("id");
    const deleted = await repos.mail.deleteDomainRule(ruleId);
    if (!deleted) return c.json({ error: "Domain rule not found" }, 404);

    await runtime.appendAudit(repos, actor, "mail.domain_rules.delete", `domain_rule:${ruleId}`);
    return c.json({ ok: true });
  });

  const formatDistributionList = (
    list: DistributionListRecord,
    domainMap: Map<string, string>,
  ) => ({
    ...list,
    address: `${list.localPart}@${domainMap.get(list.domainId) ?? "tower.local"}`.toLowerCase(),
    memberCount: list.members.length,
  });

  app.get("/api/v1/mail/distribution-lists", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ distributionLists: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "mail:read")) return c.json({ error: "Missing mail:read scope" }, 403);

    const domainId = c.req.query("domainId") || undefined;
    const allLists = await repos.mail.listDistributionLists(domainId);
    const userEmail = actor.user.email.trim().toLowerCase();
    const visibleLists = isMailAdmin(actor)
      ? allLists
      : allLists.filter(
          (l) =>
            l.visibility === "organization" ||
            l.ownerUserId === actor.user.id ||
            (l.visibility === "members" &&
              l.members.some((m) => m.memberValue.trim().toLowerCase() === userEmail)),
        );

    const domains = await repos.mail.listDomains();
    const domainMap = new Map(domains.map((d) => [d.id, d.hostname]));

    return c.json({
      distributionLists: visibleLists.map((l) => formatDistributionList(l, domainMap)),
    });
  });

  app.post("/api/v1/mail/distribution-lists", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isMailAdmin(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") {
      return c.json({ error: "Invalid distribution list payload" }, 400);
    }

    const parsed = createDistributionListSchema.safeParse(raw);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid distribution list payload", details: parsed.error.flatten() },
        400,
      );
    }

    let explicitMembers: Array<{
      memberType: string;
      memberValue: string;
      canSend: boolean;
    }> | null = null;
    if (Array.isArray(raw.members)) {
      const parsedMembers = z
        .array(distributionListMemberInputSchema)
        .max(MAIL_LIMITS.maxDistributionListMembers)
        .safeParse(raw.members);
      if (!parsedMembers.success) {
        return c.json(
          { error: "Invalid distribution list members", details: parsedMembers.error.flatten() },
          400,
        );
      }
      explicitMembers = parsedMembers.data;
    }

    const domain = await repos.mail.getDomainById(parsed.data.domainId);
    if (!domain) return c.json({ error: "Domain not found" }, 404);

    const addressCheck = await checkAddressAvailableAndNotErased(
      repos,
      runtime,
      parsed.data.localPart,
      domain.hostname,
    );
    if (!addressCheck.ok) {
      return c.json({ error: addressCheck.error, code: addressCheck.code }, addressCheck.status);
    }

    const allowedSendersSet = new Set(
      parsed.data.allowedSenders.map((e) => e.trim().toLowerCase()),
    );
    const members =
      explicitMembers ??
      parsed.data.memberAddresses.map((addr) => {
        const lower = addr.trim().toLowerCase();
        return {
          memberType: "email",
          memberValue: lower,
          canSend: allowedSendersSet.size === 0 || allowedSendersSet.has(lower),
        };
      });

    try {
      const created = await repos.mail.createDistributionList({
        domainId: domain.id,
        domainHostname: domain.hostname,
        localPart: parsed.data.localPart,
        displayName: parsed.data.displayName,
        ownerUserId: actor.user.id,
        visibility: parsed.data.visibility,
        sendPolicy: parsed.data.sendPolicy,
        members,
      });

      const domainMap = new Map([[domain.id, domain.hostname]]);
      const formatted = formatDistributionList(created, domainMap);
      await runtime.appendAudit(
        repos,
        actor,
        "mail.distribution_lists.create",
        `distribution_list:${created.id}`,
      );
      return c.json({ distributionList: formatted }, 201);
    } catch (err) {
      if (isUniqueConstraintError(err)) {
        return c.json({ error: "Distribution list address already exists" }, 409);
      }
      throw err;
    }
  });

  app.patch("/api/v1/mail/distribution-lists/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isMailAdmin(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") {
      return c.json({ error: "Invalid distribution list update" }, 400);
    }

    const parsed = updateDistributionListSchema
      .extend({ disabled: z.boolean().optional() })
      .safeParse(raw);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid distribution list update", details: parsed.error.flatten() },
        400,
      );
    }

    let membersPatch:
      | Array<{ memberType: string; memberValue: string; canSend?: boolean }>
      | undefined;
    if (Array.isArray(raw.members)) {
      const parsedMembers = z
        .array(distributionListMemberInputSchema)
        .max(MAIL_LIMITS.maxDistributionListMembers)
        .safeParse(raw.members);
      if (!parsedMembers.success) {
        return c.json(
          { error: "Invalid distribution list members", details: parsedMembers.error.flatten() },
          400,
        );
      }
      membersPatch = parsedMembers.data;
    } else if (parsed.data.memberAddresses !== undefined) {
      const allowedSendersSet = new Set(
        (parsed.data.allowedSenders ?? []).map((e) => e.trim().toLowerCase()),
      );
      membersPatch = parsed.data.memberAddresses.map((addr) => {
        const lower = addr.trim().toLowerCase();
        return {
          memberType: "email",
          memberValue: lower,
          canSend: allowedSendersSet.size === 0 || allowedSendersSet.has(lower),
        };
      });
    }

    const listId = c.req.param("id");
    const updated = await repos.mail.updateDistributionList(listId, {
      displayName: parsed.data.displayName,
      visibility: parsed.data.visibility,
      sendPolicy: parsed.data.sendPolicy,
      disabled: parsed.data.disabled,
      members: membersPatch,
    });
    if (!updated) return c.json({ error: "Distribution list not found" }, 404);

    const domains = await repos.mail.listDomains();
    const domainMap = new Map(domains.map((d) => [d.id, d.hostname]));
    await runtime.appendAudit(
      repos,
      actor,
      "mail.distribution_lists.update",
      `distribution_list:${listId}`,
    );
    return c.json({ distributionList: formatDistributionList(updated, domainMap) });
  });

  app.delete("/api/v1/mail/distribution-lists/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isMailAdmin(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const listId = c.req.param("id");
    const deleted = await repos.mail.deleteDistributionList(listId);
    if (!deleted) return c.json({ error: "Distribution list not found" }, 404);

    await runtime.appendAudit(
      repos,
      actor,
      "mail.distribution_lists.delete",
      `distribution_list:${listId}`,
    );
    return c.json({ ok: true });
  });

  // ============================================================================
  // Contacts, Sender Blocklist & CardDAV Address Books REST API
  // ============================================================================

  app.get("/api/v1/contacts/personal", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ contacts: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:read")) {
      return c.json({ error: "Missing contacts:read scope" }, 403);
    }

    const q = c.req.query("q") || undefined;
    const contacts = await repos.mail.listPersonalContacts(actor.user.id, q);
    return c.json({ contacts });
  });

  app.post("/api/v1/contacts/personal", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:write")) {
      return c.json({ error: "Missing contacts:write scope" }, 403);
    }

    const parsed = upsertPersonalContactSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid contact payload", details: parsed.error.flatten() }, 400);
    }

    const contact = await repos.mail.upsertPersonalContact(actor.user.id, {
      email: parsed.data.email,
      displayName: parsed.data.displayName,
      notes: parsed.data.notes ?? "",
      source: "manual",
    });

    await runtime.appendAudit(repos, actor, "contacts.personal.upsert", `contact:${contact.id}`);
    return c.json({ contact }, 201);
  });

  app.delete("/api/v1/contacts/personal/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:write")) {
      return c.json({ error: "Missing contacts:write scope" }, 403);
    }

    const contactId = c.req.param("id");
    const deleted = await repos.mail.deletePersonalContact(actor.user.id, contactId);
    if (!deleted) return c.json({ error: "Contact not found" }, 404);

    await runtime.appendAudit(repos, actor, "contacts.personal.delete", `contact:${contactId}`);
    return c.json({ ok: true });
  });

  app.post("/api/v1/contacts/block", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:write")) {
      return c.json({ error: "Missing contacts:write scope" }, 403);
    }

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    const normalizedRaw =
      raw && typeof raw === "object"
        ? {
            ...raw,
            addressOrDomain: raw.addressOrDomain ?? raw.email,
          }
        : null;

    const parsed = blockSenderSchema.safeParse(normalizedRaw);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid block sender payload", details: parsed.error.flatten() },
        400,
      );
    }

    const contact = await repos.mail.setSenderBlocked(
      actor.user.id,
      parsed.data.addressOrDomain,
      true,
    );

    await runtime.appendAudit(
      repos,
      actor,
      "contacts.block",
      `sender:${parsed.data.addressOrDomain.toLowerCase()}`,
    );
    return c.json({
      contact,
      blocked: true,
      addressOrDomain: parsed.data.addressOrDomain.toLowerCase(),
    });
  });

  app.delete("/api/v1/contacts/block/:email", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:write")) {
      return c.json({ error: "Missing contacts:write scope" }, 403);
    }

    let emailParam = c.req.param("email");
    try {
      emailParam = decodeURIComponent(emailParam);
    } catch {
      return c.json({ error: "Invalid email parameter encoding" }, 400);
    }
    const normalized = emailParam.trim().toLowerCase();
    if (!normalized) return c.json({ error: "Email or domain is required" }, 400);

    const contact = await repos.mail.setSenderBlocked(actor.user.id, normalized, false);
    await runtime.appendAudit(repos, actor, "contacts.unblock", `sender:${normalized}`);
    return c.json({ ok: true, blocked: false, email: normalized, contact });
  });

  app.get("/api/v1/contacts/books", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ books: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:read")) {
      return c.json({ error: "Missing contacts:read scope" }, 403);
    }

    const allBooks = await repos.cal.listAddressBooksForUser(actor.user.id);
    const books =
      actor.collectionGrants === null
        ? allBooks
        : allBooks.filter((b) => {
            const grant =
              actor.collectionGrants?.[`addressbook:${b.id}`] ?? actor.collectionGrants?.[b.id];
            return grant === "read" || grant === "write";
          });

    return c.json({ books });
  });

  app.post("/api/v1/contacts/books", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:write")) {
      return c.json({ error: "Missing contacts:write scope" }, 403);
    }

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") {
      return c.json({ error: "Invalid address book payload" }, 400);
    }

    let mailboxId: string | null = typeof raw.mailboxId === "string" ? raw.mailboxId : null;
    if (mailboxId) {
      const authMbx = await resolveAuthorizedMailbox(repos, actor, mailboxId, "read");
      if (!authMbx.mailbox) return c.json({ error: authMbx.error }, authMbx.status);
      mailboxId = authMbx.mailbox.id;
    } else {
      const defaultMbx = await resolveAuthorizedMailbox(repos, actor, null, "read");
      if (defaultMbx.mailbox) {
        mailboxId = defaultMbx.mailbox.id;
      }
    }

    const parsed = createAddressBookSchema.safeParse({
      ...raw,
      mailboxId: mailboxId ?? "mbx_default",
    });
    if (!parsed.success) {
      return c.json(
        { error: "Invalid address book payload", details: parsed.error.flatten() },
        400,
      );
    }

    const book = await repos.cal.createAddressBook({
      mailboxId,
      ownerUserId: actor.user.id,
      name: parsed.data.name,
      description: parsed.data.description,
    });

    await runtime.appendAudit(repos, actor, "contacts.books.create", `address_book:${book.id}`);
    return c.json({ book }, 201);
  });

  app.patch("/api/v1/contacts/books/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:write")) {
      return c.json({ error: "Missing contacts:write scope" }, 403);
    }

    const authz = await authorizeAddressBookAccess(repos, actor, c.req.param("id"), "write");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const parsed = updateAddressBookSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid address book update", details: parsed.error.flatten() }, 400);
    }

    const updated = await repos.cal.updateAddressBook(authz.book.id, parsed.data);
    if (!updated) return c.json({ error: "Address book not found" }, 404);

    await runtime.appendAudit(repos, actor, "contacts.books.update", `address_book:${updated.id}`);
    return c.json({ book: updated });
  });

  app.delete("/api/v1/contacts/books/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:write")) {
      return c.json({ error: "Missing contacts:write scope" }, 403);
    }

    const bookId = c.req.param("id");
    const book = await repos.cal.getAddressBookById(bookId);
    if (!book) return c.json({ error: "Address book not found" }, 404);
    if (book.ownerUserId !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json({ error: "Only the address book owner or admin can delete it" }, 403);
    }

    const deleted = await repos.cal.deleteAddressBook(bookId);
    if (!deleted) return c.json({ error: "Address book not found" }, 404);

    await runtime.appendAudit(repos, actor, "contacts.books.delete", `address_book:${bookId}`);
    return c.json({ ok: true });
  });

  // ---- Address Book Sharing Grants & Revision Pruning ----

  app.get("/api/v1/contacts/books/:id/grants", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:read")) {
      return c.json({ error: "Missing contacts:read scope" }, 403);
    }

    const bookId = c.req.param("id");
    const book = await repos.cal.getAddressBookById(bookId);
    if (!book) return c.json({ error: "Address book not found" }, 404);
    if (book.ownerUserId !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json({ error: "Only the address book owner or admin can view grants" }, 403);
    }

    const grants = await repos.mail.listAddressBookGrants(book.id);
    return c.json({ addressBookId: book.id, grants });
  });

  app.post("/api/v1/contacts/books/:id/grants", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:write")) {
      return c.json({ error: "Missing contacts:write scope" }, 403);
    }

    const bookId = c.req.param("id");
    const book = await repos.cal.getAddressBookById(bookId);
    if (!book) return c.json({ error: "Address book not found" }, 404);
    if (book.ownerUserId !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json({ error: "Only the address book owner or admin can manage grants" }, 403);
    }

    const grantSchema = z.object({
      granteeType: z.enum(["user", "group"]).default("user"),
      granteeId: z.string().min(1).max(64),
      permission: z.enum(["read", "write"]).default("read"),
    });
    const parsed = grantSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid address book grant payload", details: parsed.error.flatten() },
        400,
      );
    }

    const grant = await repos.mail.upsertAddressBookGrant({
      addressBookId: book.id,
      granteeType: parsed.data.granteeType,
      granteeId: parsed.data.granteeId,
      permission: parsed.data.permission,
      grantedByUserId: actor.user.id,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "contacts.books.grants.upsert",
      `address_book:${book.id}`,
      "ok",
      {
        grantId: grant.id,
        granteeType: grant.granteeType,
        granteeId: grant.granteeId,
        permission: grant.permission,
      },
    );
    return c.json({ grant }, 201);
  });

  app.delete("/api/v1/contacts/books/:id/grants/:grantId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:write")) {
      return c.json({ error: "Missing contacts:write scope" }, 403);
    }

    const bookId = c.req.param("id");
    const grantId = c.req.param("grantId");
    const book = await repos.cal.getAddressBookById(bookId);
    if (!book) return c.json({ error: "Address book not found" }, 404);
    if (book.ownerUserId !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json({ error: "Only the address book owner or admin can revoke grants" }, 403);
    }

    const deleted = await repos.mail.deleteAddressBookGrant(book.id, grantId);
    if (!deleted) return c.json({ error: "Address book grant not found" }, 404);

    await runtime.appendAudit(
      repos,
      actor,
      "contacts.books.grants.delete",
      `address_book_grant:${grantId}`,
      "ok",
      { addressBookId: book.id },
    );
    return c.json({ ok: true });
  });

  app.post("/api/v1/contacts/books/:id/prune-revisions", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:write")) {
      return c.json({ error: "Missing contacts:write scope" }, 403);
    }

    const authz = await authorizeAddressBookAccess(repos, actor, c.req.param("id"), "write");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const rawBody = await c.req.json().catch(() => ({}));
    const pruneSchema = z.object({
      olderThanDays: z.number().min(0).max(3650).default(30),
    });
    const parsed = pruneSchema.safeParse(rawBody ?? {});
    if (!parsed.success) {
      return c.json(
        { error: "Invalid prune-revisions payload", details: parsed.error.flatten() },
        400,
      );
    }

    const prunedCount = await repos.mail.pruneContactCardRevisions(
      authz.book.id,
      parsed.data.olderThanDays,
    );
    await runtime.appendAudit(
      repos,
      actor,
      "contacts.books.prune_revisions",
      `address_book:${authz.book.id}`,
      "ok",
      { olderThanDays: parsed.data.olderThanDays, prunedCount },
    );
    return c.json({
      ok: true,
      addressBookId: authz.book.id,
      olderThanDays: parsed.data.olderThanDays,
      prunedCount,
    });
  });

  app.get("/api/v1/contacts/books/:id/cards", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:read")) {
      return c.json({ error: "Missing contacts:read scope" }, 403);
    }

    const authz = await authorizeAddressBookAccess(repos, actor, c.req.param("id"), "read");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const q = c.req.query("q") || undefined;
    const cards = await repos.cal.listContactCards(authz.book.id, q);
    return c.json({
      addressBookId: authz.book.id,
      cards: cards.map(formatContactCardResponse),
    });
  });

  app.post("/api/v1/contacts/books/:id/cards", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:write")) {
      return c.json({ error: "Missing contacts:write scope" }, 403);
    }

    const authz = await authorizeAddressBookAccess(repos, actor, c.req.param("id"), "write");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") {
      return c.json({ error: "Invalid contact card payload" }, 400);
    }

    const normalizedRaw = {
      ...raw,
      addressBookId: authz.book.id,
      ...(raw.emails === undefined && typeof raw.email === "string" && raw.email.trim().length > 0
        ? { emails: [raw.email.trim()] }
        : {}),
      ...(raw.phones === undefined && typeof raw.phone === "string" && raw.phone.trim().length > 0
        ? { phones: [raw.phone.trim()] }
        : {}),
    };

    const parsed = upsertVCardSchema.safeParse(normalizedRaw);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid contact card payload", details: parsed.error.flatten() },
        400,
      );
    }

    const uid = parsed.data.uid ?? `${createId("crd")}@tower.local`;
    const rawVcard =
      parsed.data.rawVCard ??
      buildVcard({
        version: "4.0",
        uid,
        fn: parsed.data.fullName,
        emails: parsed.data.emails.map((value) => ({ value, types: ["internet"] })),
        tels: parsed.data.phones.map((value) => ({ value, types: ["voice"] })),
        ...(parsed.data.organization ? { org: parsed.data.organization } : {}),
        ...(parsed.data.title ? { title: parsed.data.title } : {}),
        extraProperties: [],
      });

    const card = await repos.cal.upsertContactCard({
      addressBookId: authz.book.id,
      uid,
      fullName: parsed.data.fullName,
      email: parsed.data.emails[0] ?? "",
      phone: parsed.data.phones[0] ?? "",
      organization: parsed.data.organization ?? "",
      rawVcard,
    });

    await repos.mail.recordContactCardRevision({
      cardId: card.id,
      addressBookId: authz.book.id,
      uid: card.uid,
      rawVcard: card.rawVcard,
    });

    await runtime.appendAudit(repos, actor, "contacts.cards.upsert", `contact_card:${card.id}`);
    return c.json({ card: formatContactCardResponse(card) }, 201);
  });

  app.patch("/api/v1/contacts/books/:id/cards/:cardId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:write")) {
      return c.json({ error: "Missing contacts:write scope" }, 403);
    }

    const authz = await authorizeAddressBookAccess(repos, actor, c.req.param("id"), "write");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const cardIdOrUid = c.req.param("cardId");
    const existingRow = await repos.db
      .prepare(
        "SELECT id, uid, full_name, email, phone, organization, raw_vcard, etag FROM contact_cards WHERE address_book_id = ? AND (id = ? OR uid = ?)",
      )
      .bind(authz.book.id, cardIdOrUid, cardIdOrUid)
      .first<{
        id: string;
        uid: string;
        full_name: string;
        email: string;
        phone: string;
        organization: string;
        raw_vcard: string;
        etag: string;
      }>();
    if (!existingRow) return c.json({ error: "Contact card not found" }, 404);

    const parsed = patchContactCardBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid contact card update", details: parsed.error.flatten() }, 400);
    }

    if (parsed.data.etag && parsed.data.etag !== existingRow.etag) {
      return c.json(
        {
          error: "Contact card ETag mismatch",
          code: "ETAG_MISMATCH",
          currentEtag: existingRow.etag,
        },
        412,
      );
    }

    const emailsPatch =
      parsed.data.emails !== undefined
        ? parsed.data.emails
        : parsed.data.email !== undefined
          ? parsed.data.email
            ? [parsed.data.email]
            : []
          : undefined;
    const phonesPatch =
      parsed.data.phones !== undefined
        ? parsed.data.phones
        : parsed.data.phone !== undefined
          ? parsed.data.phone
            ? [parsed.data.phone]
            : []
          : undefined;

    let rawVcard: string;
    if (parsed.data.rawVCard !== undefined) {
      rawVcard = parsed.data.rawVCard;
    } else if (existingRow.raw_vcard?.includes("BEGIN:VCARD")) {
      rawVcard = mergeVcardFields(existingRow.raw_vcard, {
        ...(parsed.data.fullName !== undefined ? { fullName: parsed.data.fullName } : {}),
        ...(emailsPatch !== undefined ? { emails: emailsPatch } : {}),
        ...(phonesPatch !== undefined ? { phones: phonesPatch } : {}),
        ...(parsed.data.organization !== undefined
          ? { organization: parsed.data.organization }
          : {}),
        ...(parsed.data.title !== undefined ? { title: parsed.data.title } : {}),
        ...(parsed.data.note !== undefined ? { note: parsed.data.note } : {}),
      });
    } else {
      rawVcard = buildVcard({
        version: "4.0",
        uid: existingRow.uid,
        fn: parsed.data.fullName ?? existingRow.full_name,
        emails: (emailsPatch ?? (existingRow.email ? [existingRow.email] : [])).map((value) => ({
          value,
          types: ["internet"],
        })),
        tels: (phonesPatch ?? (existingRow.phone ? [existingRow.phone] : [])).map((value) => ({
          value,
          types: ["voice"],
        })),
        ...((parsed.data.organization ?? existingRow.organization)
          ? { org: parsed.data.organization ?? existingRow.organization }
          : {}),
        ...(parsed.data.title ? { title: parsed.data.title } : {}),
        ...(parsed.data.note ? { note: parsed.data.note } : {}),
        extraProperties: [],
      });
    }

    let parsedMerged: ReturnType<typeof parseVcard> | null = null;
    try {
      parsedMerged = parseVcard(rawVcard);
    } catch {
      parsedMerged = null;
    }

    const nextFullName = parsed.data.fullName ?? parsedMerged?.fn ?? existingRow.full_name;
    const nextPrimaryEmail =
      parsedMerged?.emails[0]?.value ?? emailsPatch?.[0] ?? existingRow.email;
    const nextPrimaryPhone = parsedMerged?.tels[0]?.value ?? phonesPatch?.[0] ?? existingRow.phone;
    const nextOrganization =
      parsed.data.organization ?? parsedMerged?.org ?? existingRow.organization;

    let card: Awaited<ReturnType<typeof repos.cal.upsertContactCard>>;
    try {
      card = await repos.cal.upsertContactCard({
        id: existingRow.id,
        addressBookId: authz.book.id,
        uid: existingRow.uid,
        fullName: nextFullName,
        email: nextPrimaryEmail,
        phone: nextPrimaryPhone,
        organization: nextOrganization,
        rawVcard,
        ...(parsed.data.etag ? { expectedEtag: parsed.data.etag } : {}),
      });
    } catch (err) {
      if (err instanceof ContactCardEtagConflictError) {
        return c.json(
          {
            error: "Contact card ETag mismatch",
            code: "ETAG_MISMATCH",
            ...(err.currentEtag ? { currentEtag: err.currentEtag } : {}),
          },
          412,
        );
      }
      throw err;
    }

    await repos.mail.recordContactCardRevision({
      cardId: card.id,
      addressBookId: authz.book.id,
      uid: card.uid,
      rawVcard: card.rawVcard,
    });

    await runtime.appendAudit(repos, actor, "contacts.cards.update", `contact_card:${card.id}`);
    return c.json({ card: formatContactCardResponse(card) });
  });

  app.delete("/api/v1/contacts/books/:id/cards/:cardId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:write")) {
      return c.json({ error: "Missing contacts:write scope" }, 403);
    }

    const authz = await authorizeAddressBookAccess(repos, actor, c.req.param("id"), "write");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const cardId = c.req.param("cardId");
    const existingRow = await repos.db
      .prepare(
        "SELECT id, uid, raw_vcard FROM contact_cards WHERE address_book_id = ? AND (id = ? OR uid = ?)",
      )
      .bind(authz.book.id, cardId, cardId)
      .first<{ id: string; uid: string; raw_vcard: string }>();

    const deleted = await repos.cal.deleteContactCard(authz.book.id, cardId);
    if (!deleted) return c.json({ error: "Contact card not found" }, 404);

    if (existingRow) {
      await repos.mail.recordContactCardRevision({
        cardId: existingRow.id,
        addressBookId: authz.book.id,
        uid: existingRow.uid,
        rawVcard: existingRow.raw_vcard,
      });
    }

    await runtime.appendAudit(repos, actor, "contacts.cards.delete", `contact_card:${cardId}`);
    return c.json({ ok: true });
  });

  app.post("/api/v1/contacts/books/:id/import-vcf", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "contacts:write")) {
      return c.json({ error: "Missing contacts:write scope" }, 403);
    }

    const authz = await authorizeAddressBookAccess(repos, actor, c.req.param("id"), "write");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const bodyRead = await readRequestTextWithLimit(c.req.raw, VCF_IMPORT_MAX_BYTES);
    if (!bodyRead.ok) {
      return c.json({ error: bodyRead.error }, bodyRead.status);
    }

    let vcfText = bodyRead.text;
    const contentType = (c.req.header("Content-Type") ?? "").toLowerCase();
    if (contentType.includes("application/json")) {
      try {
        const parsedJson = JSON.parse(bodyRead.text) as Record<string, unknown> | null;
        if (parsedJson && typeof parsedJson === "object") {
          const candidate = parsedJson.vcf ?? parsedJson.content ?? parsedJson.rawVCard;
          if (typeof candidate !== "string") {
            return c.json({ error: "JSON body must contain a string 'vcf' field" }, 400);
          }
          vcfText = candidate;
        } else {
          return c.json({ error: "Invalid JSON VCF import payload" }, 400);
        }
      } catch {
        return c.json({ error: "Invalid JSON VCF import payload" }, 400);
      }
    }

    const blocks = splitVcardBlocks(vcfText);
    if (blocks.length === 0) {
      return c.json({ imported: 0, skipped: 0, errors: ["No VCARD blocks found in payload"] });
    }

    let imported = 0;
    let skipped = 0;
    const errors: string[] = [];

    for (let i = 0; i < blocks.length; i++) {
      const block = blocks[i];
      if (!block) continue;
      try {
        const parsedCard = parseVcard(block);
        const primaryEmail = parsedCard.emails[0]?.value?.trim() ?? "";
        const fullName = parsedCard.fn.trim() || primaryEmail;
        if (!fullName) {
          skipped += 1;
          errors.push(`Card #${i + 1}: missing FN and EMAIL`);
          continue;
        }
        const uid = parsedCard.uid?.trim() || `${createId("crd")}@tower.local`;
        const normalizedVcard = buildVcard({
          ...parsedCard,
          uid,
          fn: fullName,
        });
        const importedCard = await repos.cal.upsertContactCard({
          addressBookId: authz.book.id,
          uid,
          fullName,
          email: primaryEmail,
          phone: parsedCard.tels[0]?.value?.trim() ?? "",
          organization: parsedCard.org?.trim() ?? "",
          rawVcard: normalizedVcard,
        });
        await repos.mail.recordContactCardRevision({
          cardId: importedCard.id,
          addressBookId: authz.book.id,
          uid: importedCard.uid,
          rawVcard: importedCard.rawVcard,
        });
        imported += 1;
      } catch (err) {
        skipped += 1;
        errors.push(`Card #${i + 1}: ${(err as Error).message}`);
      }
    }

    await runtime.appendAudit(
      repos,
      actor,
      "contacts.cards.import_vcf",
      `address_book:${authz.book.id}`,
      "ok",
      { imported, skipped, errorCount: errors.length },
    );

    return c.json({ imported, skipped, errors });
  });
}
