import { MAIL_LIMITS, type MailFolderSummary } from "@tower/contracts";
import {
  createId,
  fromBool,
  normalizeCollisionKey,
  nowIso,
  parseJson,
  sha256Hex,
  toBool,
} from "../utils.ts";
import type { DlpReviewRecord } from "./idp-ops-repo.ts";
import {
  assertSendRateWithinLimits,
  buildConditionalSendRateInsertStatement,
  buildSendRateCountStatements,
  isSendRateLimitConstraintError,
  normalizeSendRateParams,
  parseSendRateCountRows,
  querySendRateCounts,
  resolveExceededSendRateWindow,
  type SendRateCounts,
  SendRateLimitExceededError,
  type SendRateLimits,
  type SendRateWindow,
} from "./send-rate-limit.ts";

export {
  type SendRateCounts,
  SendRateLimitExceededError,
  type SendRateLimits,
  type SendRateWindow,
};

export class IdempotencyConflictError extends Error {
  constructor(message = "Idempotency key was already used with a different payload.") {
    super(message);
    this.name = "IdempotencyConflictError";
  }
}

export class DraftRevisionConflictError extends Error {
  readonly currentRevision: number;
  readonly expectedRevision: number;

  constructor(currentRevision: number, expectedRevision: number) {
    super(
      `Draft revision conflict: expected revision ${expectedRevision}, current revision is ${currentRevision}.`,
    );
    this.name = "DraftRevisionConflictError";
    this.currentRevision = currentRevision;
    this.expectedRevision = expectedRevision;
  }
}

export class AttachmentBindingError extends Error {
  readonly status = 422 as const;
  readonly code = "ATTACHMENT_BINDING_FAILED" as const;
  readonly requestedCount: number;
  readonly boundCount: number;

  constructor(requestedCount: number, boundCount: number, message?: string) {
    super(
      message ??
        `Attachment binding failed: requested ${requestedCount} attachment(s), bound ${boundCount}.`,
    );
    this.name = "AttachmentBindingError";
    this.requestedCount = requestedCount;
    this.boundCount = boundCount;
  }
}

export class DraftLimitExceededError extends Error {
  readonly status = 507 as const;
  readonly code = "DRAFT_LIMIT_EXCEEDED" as const;
  readonly mailboxId: string;
  readonly limit: number;

  constructor(mailboxId: string, limit: number, message?: string) {
    super(message ?? `Draft limit exceeded: mailbox ${mailboxId} already holds ${limit} drafts.`);
    this.name = "DraftLimitExceededError";
    this.mailboxId = mailboxId;
    this.limit = limit;
  }
}

const MAX_DRAFTS_PER_MAILBOX = 500;
const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: false });

export function utf8ByteLength(value: string): number {
  return utf8Encoder.encode(value).byteLength;
}

export function truncateUtf8(value: string, maxBytes: number): string {
  if (!Number.isFinite(maxBytes) || maxBytes <= 0) return "";
  const limit = Math.floor(maxBytes);
  const bytes = utf8Encoder.encode(value);
  if (bytes.byteLength <= limit) return value;
  let end = limit;
  // Walk back past any UTF-8 continuation bytes (10xxxxxx) so we never split a code point.
  if (end < bytes.byteLength && ((bytes[end] ?? 0) & 0xc0) === 0x80) {
    while (end > 0 && ((bytes[end] ?? 0) & 0xc0) === 0x80) {
      end -= 1;
    }
  }
  return utf8Decoder.decode(bytes.subarray(0, end));
}

export function exceedsInlineBodyLimit(
  textBody: string,
  htmlBody?: string | null,
  maxBytes: number = MAIL_LIMITS.maxInlineBodyBytes,
): boolean {
  if (utf8ByteLength(textBody) > maxBytes) return true;
  if (htmlBody !== undefined && htmlBody !== null && utf8ByteLength(htmlBody) > maxBytes) {
    return true;
  }
  return false;
}

function isAttachmentBindingConstraintError(err: unknown): boolean {
  const message = err instanceof Error ? err.message : String(err);
  return /NOT NULL constraint failed:\s*mail_attachments\.message_id/i.test(message);
}

export class LegalHoldActiveError extends Error {
  readonly status = 422 as const;
  readonly code = "LEGAL_HOLD_ACTIVE" as const;
  readonly mailboxId: string;
  readonly holdIds: string[];

  constructor(mailboxId: string, holdIds: string[], message?: string) {
    super(
      message ??
        `Deletion blocked: active legal hold (${holdIds.join(", ")}) applies to mailbox ${mailboxId}.`,
    );
    this.name = "LegalHoldActiveError";
    this.mailboxId = mailboxId;
    this.holdIds = holdIds;
  }
}

/**
 * Atomic SQL predicate fencing `mail_messages` destructive updates/deletes against active
 * legal holds (`global`, `org`, `mailbox`, `user`, `domain`, `message`, `query`) and
 * active eDiscovery snapshots.
 */
const SQL_MAIL_MESSAGE_NOT_ON_LEGAL_HOLD = `
  NOT EXISTS (
    SELECT 1 FROM legal_holds lh
    WHERE lh.status = 'active'
      AND (
        lower(trim(lh.scope_type)) IN ('global', 'org')
        OR (
          lower(trim(lh.scope_type)) = 'mailbox'
          AND (
            trim(lh.scope_id) = mail_messages.mailbox_id
            OR ',' || replace(lh.scope_id, ' ', '') || ',' LIKE '%,' || mail_messages.mailbox_id || ',%'
          )
        )
        OR (
          lower(trim(lh.scope_type)) = 'user'
          AND EXISTS (
            SELECT 1 FROM mailboxes mbx
            WHERE mbx.id = mail_messages.mailbox_id
              AND (
                trim(lh.scope_id) = mbx.owner_user_id
                OR ',' || replace(lh.scope_id, ' ', '') || ',' LIKE '%,' || mbx.owner_user_id || ',%'
              )
          )
        )
        OR (
          lower(trim(lh.scope_type)) = 'domain'
          AND EXISTS (
            SELECT 1 FROM mailboxes mbx
            WHERE mbx.id = mail_messages.mailbox_id
              AND (
                trim(lh.scope_id) = mbx.domain_id
                OR ',' || replace(lh.scope_id, ' ', '') || ',' LIKE '%,' || mbx.domain_id || ',%'
              )
          )
        )
        OR (
          lower(trim(lh.scope_type)) = 'message'
          AND (
            trim(lh.scope_id) = mail_messages.id
            OR ',' || replace(lh.scope_id, ' ', '') || ',' LIKE '%,' || mail_messages.id || ',%'
          )
        )
        OR (
          lower(trim(lh.scope_type)) = 'query'
          AND (
            trim(lh.scope_id) = ''
            OR trim(lh.scope_id) = mail_messages.mailbox_id
            OR ',' || replace(lh.scope_id, ' ', '') || ',' LIKE '%,' || mail_messages.mailbox_id || ',%'
          )
          AND (
            lh.query_text IS NULL
            OR trim(lh.query_text) = ''
            OR instr(
              lower(
                COALESCE(mail_messages.subject, '') || char(10) ||
                COALESCE(mail_messages.text_body, '') || char(10) ||
                COALESCE(mail_messages.from_address, '') || char(10) ||
                COALESCE(mail_messages.to_json, '')
              ),
              lower(trim(lh.query_text))
            ) > 0
          )
        )
      )
  )
  AND NOT EXISTS (
    SELECT 1 FROM ediscovery_snapshots es
    INNER JOIN legal_holds lh2 ON lh2.id = es.legal_hold_id
    WHERE lh2.status = 'active'
      AND instr(es.message_ids_json, '"' || mail_messages.id || '"') > 0
  )
`;

/**
 * Atomic SQL predicate fencing `mail_drafts` deletes against active legal holds
 * (`global`, `org`, `mailbox`, `user`, `domain`, `query`).
 */
const SQL_MAIL_DRAFT_NOT_ON_LEGAL_HOLD = `
  NOT EXISTS (
    SELECT 1 FROM legal_holds lh
    WHERE lh.status = 'active'
      AND (
        lower(trim(lh.scope_type)) IN ('global', 'org')
        OR (
          lower(trim(lh.scope_type)) = 'mailbox'
          AND (
            trim(lh.scope_id) = mail_drafts.mailbox_id
            OR ',' || replace(lh.scope_id, ' ', '') || ',' LIKE '%,' || mail_drafts.mailbox_id || ',%'
          )
        )
        OR (
          lower(trim(lh.scope_type)) = 'user'
          AND EXISTS (
            SELECT 1 FROM mailboxes mbx
            WHERE mbx.id = mail_drafts.mailbox_id
              AND (
                trim(lh.scope_id) = mbx.owner_user_id
                OR ',' || replace(lh.scope_id, ' ', '') || ',' LIKE '%,' || mbx.owner_user_id || ',%'
              )
          )
        )
        OR (
          lower(trim(lh.scope_type)) = 'domain'
          AND EXISTS (
            SELECT 1 FROM mailboxes mbx
            WHERE mbx.id = mail_drafts.mailbox_id
              AND (
                trim(lh.scope_id) = mbx.domain_id
                OR ',' || replace(lh.scope_id, ' ', '') || ',' LIKE '%,' || mbx.domain_id || ',%'
              )
          )
        )
        OR (
          lower(trim(lh.scope_type)) = 'query'
          AND (
            trim(lh.scope_id) = ''
            OR trim(lh.scope_id) = mail_drafts.mailbox_id
            OR ',' || replace(lh.scope_id, ' ', '') || ',' LIKE '%,' || mail_drafts.mailbox_id || ',%'
          )
          AND (
            lh.query_text IS NULL
            OR trim(lh.query_text) = ''
            OR instr(
              lower(
                COALESCE(mail_drafts.subject, '') || char(10) ||
                COALESCE(mail_drafts.text_body, '') || char(10) ||
                COALESCE(mail_drafts.from_address, '') || char(10) ||
                COALESCE(mail_drafts.to_json, '')
              ),
              lower(trim(lh.query_text))
            ) > 0
          )
        )
      )
  )
`;

export interface DomainRecord {
  id: string;
  hostname: string;
  status: "pending" | "active" | "disabled" | "deleting";
  inboundEnabled: boolean;
  outboundEnabled: boolean;
  defaultTransportId: string | null;
  defaultQuotaBytes: number;
  poolQuotaBytes: number | null;
  dkimSelector: string;
  dnsAuditJson: string;
  createdAt: string;
  updatedAt: string;
}

export interface MailboxRecord {
  id: string;
  ownerUserId: string;
  domainId: string;
  localPart: string;
  collisionKey: string;
  displayName: string;
  avatarR2Key: string | null;
  kind: "personal" | "shared";
  mirrorAllDomains: boolean;
  wrappedDekJson: string;
  signatureHtml: string;
  signatureText: string;
  oooEnabled: boolean;
  oooSubject: string;
  oooBody: string;
  mailboxPreferencesJson: string;
  disabled: boolean;
  deletedAt: string | null;
  storageQuotaBytes: number;
  storageUsedBytes: number;
  createdAt: string;
  updatedAt: string;
}

export interface MailboxUidCounterRecord {
  mailboxId: string;
  uidValidity: number;
  nextUid: number;
  updatedAt: string;
}

export interface MailboxForwardingRecord {
  id: string;
  mailboxId: string;
  forwardToEmail: string;
  keepCopy: boolean;
  verified: boolean;
  expiresAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface CloudflareDnsSnapshotRecord {
  id: string;
  domainId: string;
  zoneId: string;
  priorRecords: unknown[];
  conflictAcknowledged: boolean;
  status: string;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ContactCardRevisionRecord {
  id: string;
  cardId: string;
  addressBookId: string;
  uid: string;
  rawVcard: string;
  sizeBytes: number;
  createdAt: string;
}

export interface AddressBookGrantRecord {
  id: string;
  addressBookId: string;
  granteeType: "user" | "group";
  granteeId: string;
  permission: "read" | "write";
  grantedByUserId: string;
  createdAt: string;
}

export interface MailboxAliasRecord {
  id: string;
  mailboxId: string;
  domainId: string;
  localPart: string;
  collisionKey: string;
  isMirror: boolean;
  createdAt: string;
}

export interface MailboxDelegationRecord {
  id: string;
  mailboxId: string;
  granteeType: "user" | "group" | "agent" | string;
  granteeId: string;
  permission: string;
  grantedByUserId: string;
  createdAt: string;
}

export interface MailFolderRecord {
  id: string;
  mailboxId: string;
  name: string;
  color: string;
  sortOrder: number;
  version: number;
  createdAt: string;
}

export interface MailLabelRecord {
  id: string;
  mailboxId: string;
  name: string;
  color: string;
  createdAt: string;
}

export type MailMessageStatus =
  | "received"
  | "archived"
  | "sent"
  | "draft"
  | "queued"
  | "awaiting_dlp"
  | "failed"
  | "unknown"
  | "blocked"
  | "spam"
  | "trashed"
  | "deleted";

export interface MailThreadStub {
  id: string;
  threadId: string;
  rfcMessageId: string;
  bodyR2Key: string | null;
}

export interface MailMessageRecord {
  id: string;
  mailboxId: string;
  threadId: string;
  rfcMessageId: string | null;
  inReplyTo: string | null;
  references: string[];
  direction: "inbound" | "outbound";
  status: MailMessageStatus;
  priorStatus: string | null;
  folderId: string | null;
  fromName: string;
  fromAddress: string;
  to: string[];
  cc: string[];
  bcc: string[];
  replyTo: string | null;
  subject: string;
  snippet: string;
  textBody: string;
  htmlBody: string | null;
  hasRemoteImages: boolean;
  bodyR2Key: string | null;
  sizeBytes: number;
  read: boolean;
  starred: boolean;
  draft: boolean;
  answered: boolean;
  forwarded: boolean;
  labels: string[];
  spamScore: number;
  spamVerdict: "inbox" | "suspicious" | "spam";
  spamReasons: string[];
  listUnsubscribe: string | null;
  authSummary: {
    spf: "pass" | "fail" | "none";
    dkim: "pass" | "fail" | "none";
    dmarc: "pass" | "fail" | "none";
  };
  snoozedUntil: string | null;
  scheduledAt: string | null;
  imapUid: number | null;
  bayesTrainedClass: "spam" | "ham" | null;
  receivedAt: string;
  updatedAt: string;
  version: number;
}

export interface MailSendJobRecord {
  id: string;
  mailboxId: string;
  messageId: string | null;
  idempotencyKey: string | null;
  status:
    | "queued"
    | "submitting"
    | "sent"
    | "failed"
    | "unknown"
    | "cancelled"
    | "awaiting_dlp"
    | "retry_scheduled";
  transportId: string | null;
  scheduledAt: string | null;
  attempts: number;
  maxAttempts: number;
  nextAttemptAt: string | null;
  lastError: string | null;
  providerMessageId: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface CreateQueuedSendAtomicInput {
  messageId?: string;
  sendJobId?: string;
  threadId?: string;
  rfcMessageId?: string | null;
  inReplyTo?: string | null;
  references?: string[];
  mailboxId: string;
  idempotencyKey?: string | null;
  payloadHash?: string | null;
  responseJson?: string | null;
  idempotencyExpiresAt?: string | null;
  fromName: string;
  fromAddress: string;
  to: string[];
  cc?: string[];
  bcc?: string[];
  replyTo?: string | null;
  subject: string;
  snippet?: string;
  textBody: string;
  htmlBody?: string | null;
  bodyR2Key?: string | null;
  attachmentIds?: string[];
  hasRemoteImages?: boolean;
  scheduledAt?: string | null;
  transportId?: string | null;
  maxAttempts?: number;
  now?: string;
  sendRateLimit?: {
    userId: string;
    perMinute: number;
    perHour: number;
    perDay: number;
  };
}

export interface CreateQueuedSendAtomicResult {
  message: MailMessageRecord;
  sendJob: MailSendJobRecord;
  boundAttachments?: MailAttachmentRecord[];
  replayed: boolean;
  responseJson: string | null;
}

export interface CreateHeldDlpSendAtomicInput {
  messageId?: string;
  sendJobId?: string;
  reviewId?: string;
  threadId?: string;
  rfcMessageId?: string | null;
  inReplyTo?: string | null;
  references?: string[];
  mailboxId: string;
  idempotencyKey?: string | null;
  payloadHash?: string | null;
  responseJson?: string | null;
  buildResponseJson?: (ids: { messageId: string; sendJobId: string; reviewId: string }) => string;
  idempotencyExpiresAt?: string | null;
  fromName: string;
  fromAddress: string;
  to: string[];
  cc?: string[];
  bcc?: string[];
  replyTo?: string | null;
  subject: string;
  snippet?: string;
  textBody: string;
  htmlBody?: string | null;
  bodyR2Key?: string | null;
  attachmentIds?: string[];
  hasRemoteImages?: boolean;
  scheduledAt?: string | null;
  transportId?: string | null;
  policyId?: string | null;
  submittedByUserId: string;
  matchedRules: string[];
  redactedEvidenceJson?: string;
  contentHash: string;
  now?: string;
  sendRateLimit?: {
    userId: string;
    perMinute: number;
    perHour: number;
    perDay: number;
  };
}

export interface CreateHeldDlpSendAtomicResult {
  message: MailMessageRecord;
  sendJob: MailSendJobRecord;
  review: DlpReviewRecord | null;
  boundAttachments?: MailAttachmentRecord[];
  replayed: boolean;
  responseJson: string | null;
}

export interface UpdateOutboundOutcomeAtomicInput {
  jobId: string;
  messageId: string;
  jobStatus: string;
  messageStatus: string;
  providerMessageId?: string | null;
  lastError?: string | null;
  nextAttemptAt?: string | null;
  sentAt?: string | null;
  updatedAt?: string;
}

export interface MailRuleRecord {
  id: string;
  mailboxId: string;
  name: string;
  priority: number;
  matchField: "email" | "sender" | "recipient" | "title" | "content";
  matchOperator: "contains" | "exact" | "starts_with" | "ends_with" | "*" | "regex";
  matchValue: string;
  action: "folder" | "spam" | "trash" | "label" | "archive";
  actionTarget: string | null;
  enabled: boolean;
  hitCount: number;
  lastMatchedAt: string | null;
  createdAt: string;
}

export interface MailTemplateRecord {
  id: string;
  mailboxId: string;
  name: string;
  subject: string;
  textBody: string;
  htmlBody: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface MailAttachmentRecord {
  id: string;
  messageId: string;
  filename: string;
  mimeType: string;
  sizeBytes: number;
  contentId: string | null;
  isInline: boolean;
  r2Key: string;
  sha256: string;
  createdAt: string;
}

export interface PersonalContactRecord {
  id: string;
  ownerUserId: string;
  email: string;
  displayName: string;
  source: "manual" | "collected";
  blocked: boolean;
  avatarUrl: string | null;
  notes: string;
  lastContactedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface DraftRecord {
  id: string;
  mailboxId: string;
  ownerUserId: string;
  fromAddress: string;
  to: string[];
  cc: string[];
  bcc: string[];
  subject: string;
  textBody: string;
  htmlBody: string | null;
  bodyR2Key: string | null;
  inReplyTo: string | null;
  references: string[];
  attachmentIds: string[];
  scheduledAt: string | null;
  version: number;
  revision: number;
  locked: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface UploadedAttachmentRecord {
  id: string;
  mailboxId: string;
  uploadedByUserId: string;
  draftId: string | null;
  messageId: string | null;
  filename: string;
  mimeType: string;
  sizeBytes: number;
  contentId: string | null;
  isInline: boolean;
  r2Key: string;
  sha256: string;
  createdAt: string;
}

export interface DomainRuleRecord {
  id: string;
  domainId: string;
  priority: number;
  matchField: string;
  matchOperator: string;
  matchValue: string;
  action: string;
  actionTarget: string | null;
  keepCopy: boolean;
  rejectReason: string | null;
  enabled: boolean;
  hitCount: number;
  lastMatchedAt: string | null;
  createdAt: string;
}

export interface DistributionListMemberRecord {
  listId: string;
  memberType: string;
  memberValue: string;
  canSend: boolean;
  addedAt: string;
}

export interface DistributionListRecord {
  id: string;
  domainId: string;
  localPart: string;
  collisionKey: string;
  displayName: string;
  ownerUserId: string;
  visibility: string;
  sendPolicy: string;
  disabled: boolean;
  members: DistributionListMemberRecord[];
  createdAt: string;
  updatedAt: string;
}

export interface DistributionListExpansionResult {
  emails: string[];
  mailboxIds: string[];
  /** True when the true expanded recipient total exceeded the per-expansion cap. */
  truncated: boolean;
  /** True expanded unique-recipient total (MailboxIds + email candidates). */
  totalRecipientCount: number;
}

export interface MailboxBayesModel {
  tokens: Record<string, { spam: number; ham: number }>;
}

export interface SenderReputationResult {
  hamCount: number;
  spamCount: number;
  scoreAdjustment: number;
}

export interface ReserveSendRateAtomicInput {
  userId: string;
  mailboxId: string;
  recipientCount: number;
  perMinute: number;
  perHour: number;
  perDay: number;
  now?: string;
}

export type ReserveSendRateAtomicResult =
  | { reserved: true; eventId: string; counts: SendRateCounts }
  | {
      reserved: false;
      eventId: null;
      counts: SendRateCounts;
      exceededWindow: SendRateWindow;
    };

export interface JmapStateRecord {
  mailboxId: string;
  emailState: number;
  mailboxState: number;
  updatedAt: string;
}

export interface FtsRebuildJobRecord {
  id: string;
  targetSlot: "a" | "b";
  status: "running" | "completed" | "failed";
  processedCount: number;
  totalCount: number;
  lastError: string | null;
  startedByUserId: string;
  createdAt: string;
  completedAt: string | null;
}

export interface FtsStatusRecord {
  activeSlot: "a" | "b";
  rebuildingSlot: "a" | "b" | null;
  lastRebuiltAt: string | null;
  updatedAt: string;
  indexedCount: number;
  recentJobs: FtsRebuildJobRecord[];
}

interface RawDomainRow {
  id: string;
  hostname: string;
  status: DomainRecord["status"];
  inbound_enabled: number;
  outbound_enabled: number;
  default_transport_id: string | null;
  default_quota_bytes: number;
  pool_quota_bytes: number | null;
  dkim_selector: string;
  dns_audit_json?: string;
  created_at: string;
  updated_at: string;
}

interface RawMailboxRow {
  id: string;
  owner_user_id: string;
  domain_id: string;
  local_part: string;
  collision_key: string;
  display_name: string;
  avatar_r2_key?: string | null;
  kind: MailboxRecord["kind"];
  mirror_all_domains: number;
  wrapped_dek_json: string;
  signature_html?: string;
  signature_text?: string;
  ooo_enabled?: number;
  ooo_subject?: string;
  ooo_body?: string;
  mailbox_preferences_json?: string;
  disabled: number;
  deleted_at?: string | null;
  storage_quota_bytes: number;
  storage_used_bytes: number;
  created_at: string;
  updated_at: string;
}

interface RawAliasRow {
  id: string;
  mailbox_id: string;
  domain_id: string;
  local_part: string;
  collision_key: string;
  is_mirror: number;
  created_at: string;
}

interface RawMailboxGrantRow {
  id: string;
  mailbox_id: string;
  grantee_type: string;
  grantee_id: string;
  permission: string;
  granted_by_user_id: string;
  created_at: string;
}

interface RawFolderRow {
  id: string;
  mailbox_id: string;
  name: string;
  color: string;
  sort_order: number;
  version: number;
  created_at: string;
}

interface RawLabelRow {
  id: string;
  mailbox_id: string;
  name: string;
  color: string;
  created_at: string;
}

interface RawMessageRow {
  id: string;
  mailbox_id: string;
  thread_id: string;
  rfc_message_id: string | null;
  in_reply_to: string | null;
  references_json: string;
  direction: "inbound" | "outbound";
  status: MailMessageStatus;
  prior_status: string | null;
  folder_id: string | null;
  from_name: string;
  from_address: string;
  to_json: string;
  cc_json: string;
  bcc_json: string;
  reply_to: string | null;
  subject: string;
  snippet: string;
  text_body?: string;
  html_body?: string | null;
  has_remote_images: number;
  body_r2_key: string | null;
  size_bytes: number;
  read: number;
  starred: number;
  draft: number;
  answered: number;
  forwarded: number;
  spam_score: number;
  spam_verdict: "inbox" | "suspicious" | "spam";
  spam_reasons_json?: string;
  list_unsubscribe?: string | null;
  auth_spf: "pass" | "fail" | "none";
  auth_dkim: "pass" | "fail" | "none";
  auth_dmarc: "pass" | "fail" | "none";
  snoozed_until: string | null;
  scheduled_at: string | null;
  imap_uid?: number | null;
  bayes_trained_class?: string | null;
  received_at: string;
  updated_at: string;
  version: number;
}

interface RawSendJobRow {
  id: string;
  mailbox_id: string;
  message_id: string | null;
  idempotency_key: string | null;
  status: MailSendJobRecord["status"];
  transport_id: string | null;
  scheduled_at: string | null;
  attempts: number;
  max_attempts: number;
  next_attempt_at: string | null;
  last_error: string | null;
  provider_message_id: string | null;
  created_at: string;
  updated_at: string;
}

interface RawRuleRow {
  id: string;
  mailbox_id: string;
  name: string;
  priority: number;
  match_field: MailRuleRecord["matchField"];
  match_operator: MailRuleRecord["matchOperator"];
  match_value: string;
  action: MailRuleRecord["action"];
  action_target: string | null;
  enabled: number;
  hit_count: number;
  last_matched_at: string | null;
  created_at: string;
}

interface RawTemplateRow {
  id: string;
  mailbox_id: string;
  name: string;
  subject: string;
  text_body: string;
  html_body: string | null;
  created_at: string;
  updated_at: string;
}

interface RawAttachmentRow {
  id: string;
  message_id: string;
  filename: string;
  mime_type: string;
  size_bytes: number;
  content_id: string | null;
  is_inline: number;
  r2_key: string;
  sha256: string;
  created_at: string;
}

interface RawContactRow {
  id: string;
  owner_user_id: string;
  email: string;
  display_name: string;
  source: "manual" | "collected";
  blocked: number;
  avatar_url: string | null;
  notes: string;
  last_contacted_at: string | null;
  created_at: string;
  updated_at: string;
}

interface RawDraftRow {
  id: string;
  mailbox_id: string;
  owner_user_id: string;
  from_address: string;
  to_json: string;
  cc_json: string;
  bcc_json: string;
  subject: string;
  text_body: string;
  html_body: string | null;
  body_r2_key?: string | null;
  in_reply_to: string | null;
  references_json: string;
  attachment_ids_json: string;
  scheduled_at: string | null;
  version: number;
  locked: number;
  created_at: string;
  updated_at: string;
}

interface RawUploadedAttachmentRow {
  id: string;
  mailbox_id: string;
  uploaded_by_user_id: string;
  draft_id: string | null;
  message_id: string | null;
  filename: string;
  mime_type: string;
  size_bytes: number;
  content_id: string | null;
  is_inline: number;
  r2_key: string;
  sha256: string;
  created_at: string;
}

interface RawDomainRuleRow {
  id: string;
  domain_id: string;
  priority: number;
  match_field: string;
  match_operator: string;
  match_value: string;
  action: string;
  action_target: string | null;
  keep_copy: number;
  reject_reason: string | null;
  enabled: number;
  hit_count: number;
  last_matched_at: string | null;
  created_at: string;
}

interface RawDistributionListRow {
  id: string;
  domain_id: string;
  local_part: string;
  collision_key: string;
  display_name: string;
  owner_user_id: string;
  visibility: string;
  send_policy: string;
  disabled: number;
  created_at: string;
  updated_at: string;
}

interface RawDistributionListMemberRow {
  list_id: string;
  member_type: string;
  member_value: string;
  can_send: number;
  added_at: string;
}

interface RawJmapStateRow {
  mailbox_id: string;
  email_state: number;
  mailbox_state: number;
  updated_at: string;
}

interface RawFtsRebuildJobRow {
  id: string;
  target_slot: "a" | "b";
  status: "running" | "completed" | "failed";
  processed_count: number;
  total_count: number;
  last_error: string | null;
  started_by_user_id: string;
  created_at: string;
  completed_at: string | null;
}

function mapDomain(row: RawDomainRow): DomainRecord {
  return {
    id: row.id,
    hostname: row.hostname,
    status: row.status,
    inboundEnabled: toBool(row.inbound_enabled),
    outboundEnabled: toBool(row.outbound_enabled),
    defaultTransportId: row.default_transport_id,
    defaultQuotaBytes: row.default_quota_bytes,
    poolQuotaBytes: row.pool_quota_bytes,
    dkimSelector: row.dkim_selector,
    dnsAuditJson: row.dns_audit_json ?? "{}",
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapMailbox(row: RawMailboxRow): MailboxRecord {
  return {
    id: row.id,
    ownerUserId: row.owner_user_id,
    domainId: row.domain_id,
    localPart: row.local_part,
    collisionKey: row.collision_key,
    displayName: row.display_name,
    avatarR2Key: row.avatar_r2_key ?? null,
    kind: row.kind,
    mirrorAllDomains: toBool(row.mirror_all_domains),
    wrappedDekJson: row.wrapped_dek_json,
    signatureHtml: row.signature_html ?? "",
    signatureText: row.signature_text ?? "",
    oooEnabled: toBool(row.ooo_enabled ?? 0),
    oooSubject: row.ooo_subject ?? "",
    oooBody: row.ooo_body ?? "",
    mailboxPreferencesJson: row.mailbox_preferences_json ?? "{}",
    disabled: toBool(row.disabled),
    deletedAt: row.deleted_at ?? null,
    storageQuotaBytes: row.storage_quota_bytes,
    storageUsedBytes: row.storage_used_bytes,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapAlias(row: RawAliasRow): MailboxAliasRecord {
  return {
    id: row.id,
    mailboxId: row.mailbox_id,
    domainId: row.domain_id,
    localPart: row.local_part,
    collisionKey: row.collision_key,
    isMirror: toBool(row.is_mirror),
    createdAt: row.created_at,
  };
}

function mapMailboxGrant(row: RawMailboxGrantRow): MailboxDelegationRecord {
  return {
    id: row.id,
    mailboxId: row.mailbox_id,
    granteeType: row.grantee_type,
    granteeId: row.grantee_id,
    permission: row.permission,
    grantedByUserId: row.granted_by_user_id,
    createdAt: row.created_at,
  };
}

function mapDraft(row: RawDraftRow): DraftRecord {
  return {
    id: row.id,
    mailboxId: row.mailbox_id,
    ownerUserId: row.owner_user_id,
    fromAddress: row.from_address,
    to: parseJson<string[]>(row.to_json, []),
    cc: parseJson<string[]>(row.cc_json, []),
    bcc: parseJson<string[]>(row.bcc_json, []),
    subject: row.subject,
    textBody: row.text_body,
    htmlBody: row.html_body,
    bodyR2Key: row.body_r2_key ?? null,
    inReplyTo: row.in_reply_to,
    references: parseJson<string[]>(row.references_json, []),
    attachmentIds: parseJson<string[]>(row.attachment_ids_json, []),
    scheduledAt: row.scheduled_at,
    version: row.version,
    revision: row.version,
    locked: toBool(row.locked),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapUploadedAttachment(row: RawUploadedAttachmentRow): UploadedAttachmentRecord {
  return {
    id: row.id,
    mailboxId: row.mailbox_id,
    uploadedByUserId: row.uploaded_by_user_id,
    draftId: row.draft_id,
    messageId: row.message_id,
    filename: row.filename,
    mimeType: row.mime_type,
    sizeBytes: row.size_bytes,
    contentId: row.content_id,
    isInline: toBool(row.is_inline),
    r2Key: row.r2_key,
    sha256: row.sha256,
    createdAt: row.created_at,
  };
}

function mapDomainRule(row: RawDomainRuleRow): DomainRuleRecord {
  return {
    id: row.id,
    domainId: row.domain_id,
    priority: row.priority,
    matchField: row.match_field,
    matchOperator: row.match_operator,
    matchValue: row.match_value,
    action: row.action,
    actionTarget: row.action_target,
    keepCopy: toBool(row.keep_copy),
    rejectReason: row.reject_reason,
    enabled: toBool(row.enabled),
    hitCount: row.hit_count,
    lastMatchedAt: row.last_matched_at,
    createdAt: row.created_at,
  };
}

function mapDistributionListMember(
  row: RawDistributionListMemberRow,
): DistributionListMemberRecord {
  return {
    listId: row.list_id,
    memberType: row.member_type,
    memberValue: row.member_value,
    canSend: toBool(row.can_send),
    addedAt: row.added_at,
  };
}

function mapDistributionList(
  row: RawDistributionListRow,
  members: DistributionListMemberRecord[] = [],
): DistributionListRecord {
  return {
    id: row.id,
    domainId: row.domain_id,
    localPart: row.local_part,
    collisionKey: row.collision_key,
    displayName: row.display_name,
    ownerUserId: row.owner_user_id,
    visibility: row.visibility,
    sendPolicy: row.send_policy,
    disabled: toBool(row.disabled),
    members,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapJmapState(row: RawJmapStateRow): JmapStateRecord {
  return {
    mailboxId: row.mailbox_id,
    emailState: row.email_state,
    mailboxState: row.mailbox_state,
    updatedAt: row.updated_at,
  };
}

function mapFtsRebuildJob(row: RawFtsRebuildJobRow): FtsRebuildJobRecord {
  return {
    id: row.id,
    targetSlot: row.target_slot,
    status: row.status,
    processedCount: row.processed_count,
    totalCount: row.total_count,
    lastError: row.last_error,
    startedByUserId: row.started_by_user_id,
    createdAt: row.created_at,
    completedAt: row.completed_at,
  };
}

const MESSAGE_METADATA_COLUMNS = [
  "m.id",
  "m.mailbox_id",
  "m.thread_id",
  "m.rfc_message_id",
  "m.in_reply_to",
  "m.references_json",
  "m.direction",
  "m.status",
  "m.prior_status",
  "m.folder_id",
  "m.from_name",
  "m.from_address",
  "m.to_json",
  "m.cc_json",
  "m.bcc_json",
  "m.reply_to",
  "m.subject",
  "m.snippet",
  "m.has_remote_images",
  "m.body_r2_key",
  "m.size_bytes",
  "m.read",
  "m.starred",
  "m.draft",
  "m.answered",
  "m.forwarded",
  "m.spam_score",
  "m.spam_verdict",
  "m.spam_reasons_json",
  "m.list_unsubscribe",
  "m.auth_spf",
  "m.auth_dkim",
  "m.auth_dmarc",
  "m.snoozed_until",
  "m.scheduled_at",
  "m.imap_uid",
  "m.bayes_trained_class",
  "m.received_at",
  "m.updated_at",
  "m.version",
].join(", ");

function mapFolder(row: RawFolderRow): MailFolderRecord {
  return {
    id: row.id,
    mailboxId: row.mailbox_id,
    name: row.name,
    color: row.color,
    sortOrder: row.sort_order,
    version: row.version,
    createdAt: row.created_at,
  };
}

function mapLabel(row: RawLabelRow): MailLabelRecord {
  return {
    id: row.id,
    mailboxId: row.mailbox_id,
    name: row.name,
    color: row.color,
    createdAt: row.created_at,
  };
}

function mapMessage(row: RawMessageRow, labels: string[] = []): MailMessageRecord {
  return {
    id: row.id,
    mailboxId: row.mailbox_id,
    threadId: row.thread_id,
    rfcMessageId: row.rfc_message_id,
    inReplyTo: row.in_reply_to,
    references: parseJson<string[]>(row.references_json, []),
    direction: row.direction,
    status: row.status,
    priorStatus: row.prior_status,
    folderId: row.folder_id,
    fromName: row.from_name,
    fromAddress: row.from_address,
    to: parseJson<string[]>(row.to_json, []),
    cc: parseJson<string[]>(row.cc_json, []),
    bcc: parseJson<string[]>(row.bcc_json, []),
    replyTo: row.reply_to,
    subject: row.subject,
    snippet: row.snippet,
    textBody: row.text_body ?? "",
    htmlBody: row.html_body ?? null,
    hasRemoteImages: toBool(row.has_remote_images),
    bodyR2Key: row.body_r2_key,
    sizeBytes: row.size_bytes,
    read: toBool(row.read),
    starred: toBool(row.starred),
    draft: toBool(row.draft),
    answered: toBool(row.answered),
    forwarded: toBool(row.forwarded),
    labels,
    spamScore: row.spam_score,
    spamVerdict: row.spam_verdict,
    spamReasons: parseJson<string[]>(row.spam_reasons_json, []),
    listUnsubscribe: row.list_unsubscribe ?? null,
    authSummary: {
      spf: row.auth_spf,
      dkim: row.auth_dkim,
      dmarc: row.auth_dmarc,
    },
    snoozedUntil: row.snoozed_until,
    scheduledAt: row.scheduled_at,
    imapUid: row.imap_uid ?? null,
    bayesTrainedClass:
      row.bayes_trained_class === "spam" || row.bayes_trained_class === "ham"
        ? row.bayes_trained_class
        : null,
    receivedAt: row.received_at,
    updatedAt: row.updated_at,
    version: row.version,
  };
}

function mapSendJob(row: RawSendJobRow): MailSendJobRecord {
  return {
    id: row.id,
    mailboxId: row.mailbox_id,
    messageId: row.message_id,
    idempotencyKey: row.idempotency_key,
    status: row.status,
    transportId: row.transport_id,
    scheduledAt: row.scheduled_at,
    attempts: row.attempts,
    maxAttempts: row.max_attempts,
    nextAttemptAt: row.next_attempt_at,
    lastError: row.last_error,
    providerMessageId: row.provider_message_id,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapRule(row: RawRuleRow): MailRuleRecord {
  return {
    id: row.id,
    mailboxId: row.mailbox_id,
    name: row.name,
    priority: row.priority,
    matchField: row.match_field,
    matchOperator: row.match_operator,
    matchValue: row.match_value,
    action: row.action,
    actionTarget: row.action_target,
    enabled: toBool(row.enabled),
    hitCount: row.hit_count,
    lastMatchedAt: row.last_matched_at,
    createdAt: row.created_at,
  };
}

function mapTemplate(row: RawTemplateRow): MailTemplateRecord {
  return {
    id: row.id,
    mailboxId: row.mailbox_id,
    name: row.name,
    subject: row.subject,
    textBody: row.text_body,
    htmlBody: row.html_body,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapAttachment(row: RawAttachmentRow): MailAttachmentRecord {
  return {
    id: row.id,
    messageId: row.message_id,
    filename: row.filename,
    mimeType: row.mime_type,
    sizeBytes: row.size_bytes,
    contentId: row.content_id,
    isInline: toBool(row.is_inline),
    r2Key: row.r2_key,
    sha256: row.sha256,
    createdAt: row.created_at,
  };
}

function mapContact(row: RawContactRow): PersonalContactRecord {
  return {
    id: row.id,
    ownerUserId: row.owner_user_id,
    email: row.email,
    displayName: row.display_name,
    source: row.source,
    blocked: toBool(row.blocked),
    avatarUrl: row.avatar_url,
    notes: row.notes,
    lastContactedAt: row.last_contacted_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

interface ParsedMailQuery {
  labels: string[];
  excludedLabels: string[];
  fromTerms: string[];
  excludedFromTerms: string[];
  toTerms: string[];
  excludedToTerms: string[];
  subjectTerms: string[];
  excludedSubjectTerms: string[];
  isRead?: boolean;
  isStarred?: boolean;
  hasAttachment?: boolean;
  afterIso?: string;
  beforeIso?: string;
  freeText: string[];
  excludedText: string[];
}

function normalizeDateFilter(rawValue: string): string | null {
  const trimmed = rawValue.trim();
  if (!trimmed) return null;
  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
    return `${trimmed}T00:00:00.000Z`;
  }
  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) return null;
  return new Date(parsed).toISOString();
}

function parseMailSearchQuery(rawQuery: string): ParsedMailQuery {
  const parsed: ParsedMailQuery = {
    labels: [],
    excludedLabels: [],
    fromTerms: [],
    excludedFromTerms: [],
    toTerms: [],
    excludedToTerms: [],
    subjectTerms: [],
    excludedSubjectTerms: [],
    freeText: [],
    excludedText: [],
  };
  const tokens = rawQuery.match(/-?(?:[a-zA-Z]+:)?"[^"]+"|\S+/g) ?? [];
  for (const rawToken of tokens) {
    const isNegated = rawToken.startsWith("-") && rawToken.length > 1;
    const token = isNegated ? rawToken.slice(1) : rawToken;
    const colonIdx = token.indexOf(":");
    if (colonIdx > 0 && !token.startsWith('"')) {
      const prefix = token.slice(0, colonIdx).toLowerCase();
      const rawValue = token.slice(colonIdx + 1).replace(/^"|"$/g, "");
      if (!rawValue) continue;
      if (prefix === "label") {
        if (isNegated) parsed.excludedLabels.push(rawValue.toLowerCase());
        else parsed.labels.push(rawValue.toLowerCase());
        continue;
      }
      if (prefix === "from") {
        if (isNegated) parsed.excludedFromTerms.push(rawValue);
        else parsed.fromTerms.push(rawValue);
        continue;
      }
      if (prefix === "to") {
        if (isNegated) parsed.excludedToTerms.push(rawValue);
        else parsed.toTerms.push(rawValue);
        continue;
      }
      if (prefix === "subject" || prefix === "title") {
        if (isNegated) parsed.excludedSubjectTerms.push(rawValue);
        else parsed.subjectTerms.push(rawValue);
        continue;
      }
      if (prefix === "after") {
        const iso = normalizeDateFilter(rawValue);
        if (iso) parsed.afterIso = iso;
        continue;
      }
      if (prefix === "before") {
        const iso = normalizeDateFilter(rawValue);
        if (iso) parsed.beforeIso = iso;
        continue;
      }
      if (prefix === "is") {
        const lower = rawValue.toLowerCase();
        if (lower === "read") parsed.isRead = !isNegated;
        else if (lower === "unread") parsed.isRead = isNegated;
        else if (lower === "starred") parsed.isStarred = !isNegated;
        continue;
      }
      if (prefix === "has" && rawValue.toLowerCase() === "attachment") {
        parsed.hasAttachment = !isNegated;
        continue;
      }
    }
    if (isNegated) {
      parsed.excludedText.push(token);
    } else {
      parsed.freeText.push(token);
    }
  }
  return parsed;
}

function buildMailQueryClauses(
  parsed: ParsedMailQuery,
  ftsTable: "mail_fts_a" | "mail_fts_b",
  mailboxId: string,
): { joinSql: string; clauses: string[]; params: unknown[] } {
  const ftsParts: string[] = [];
  for (const term of parsed.fromTerms) {
    const escaped = escapeFtsToken(term);
    if (escaped) ftsParts.push(`sender:${escaped}`);
  }
  for (const term of parsed.toTerms) {
    const escaped = escapeFtsToken(term);
    if (escaped) ftsParts.push(`recipients:${escaped}`);
  }
  for (const term of parsed.subjectTerms) {
    const escaped = escapeFtsToken(term);
    if (escaped) ftsParts.push(`subject:${escaped}`);
  }
  for (const term of parsed.freeText) {
    const escaped = escapeFtsToken(term);
    if (escaped) ftsParts.push(escaped);
  }

  const excludedFtsParts: string[] = [];
  for (const term of parsed.excludedFromTerms) {
    const escaped = escapeFtsToken(term);
    if (escaped) excludedFtsParts.push(`sender:${escaped}`);
  }
  for (const term of parsed.excludedToTerms) {
    const escaped = escapeFtsToken(term);
    if (escaped) excludedFtsParts.push(`recipients:${escaped}`);
  }
  for (const term of parsed.excludedSubjectTerms) {
    const escaped = escapeFtsToken(term);
    if (escaped) excludedFtsParts.push(`subject:${escaped}`);
  }
  for (const term of parsed.excludedText) {
    const escaped = escapeFtsToken(term);
    if (escaped) excludedFtsParts.push(escaped);
  }

  const clauses: string[] = [];
  const params: unknown[] = [];
  let joinSql = "";

  if (ftsParts.length > 0) {
    joinSql = `INNER JOIN ${ftsTable} f ON f.message_id = m.id`;
    clauses.push(`${ftsTable} MATCH ?`);
    params.push(ftsParts.join(" "));
  }

  if (excludedFtsParts.length > 0) {
    clauses.push(
      `m.id NOT IN (SELECT message_id FROM ${ftsTable} WHERE ${ftsTable} MATCH ? AND mailbox_id = ?)`,
    );
    params.push(excludedFtsParts.join(" OR "), mailboxId);
  }

  for (const label of parsed.labels) {
    clauses.push(
      `EXISTS (
        SELECT 1 FROM mail_message_labels ml
        INNER JOIN mail_labels l ON l.id = ml.label_id
        WHERE ml.message_id = m.id AND l.mailbox_id = m.mailbox_id AND l.name = ?
      )`,
    );
    params.push(label);
  }

  for (const label of parsed.excludedLabels) {
    clauses.push(
      `NOT EXISTS (
        SELECT 1 FROM mail_message_labels ml
        INNER JOIN mail_labels l ON l.id = ml.label_id
        WHERE ml.message_id = m.id AND l.mailbox_id = m.mailbox_id AND l.name = ?
      )`,
    );
    params.push(label);
  }

  if (parsed.isRead !== undefined) {
    clauses.push("m.read = ?");
    params.push(fromBool(parsed.isRead));
  }
  if (parsed.isStarred !== undefined) {
    clauses.push("m.starred = ?");
    params.push(fromBool(parsed.isStarred));
  }
  if (parsed.hasAttachment === true) {
    clauses.push("EXISTS (SELECT 1 FROM mail_attachments a WHERE a.message_id = m.id)");
  } else if (parsed.hasAttachment === false) {
    clauses.push("NOT EXISTS (SELECT 1 FROM mail_attachments a WHERE a.message_id = m.id)");
  }
  if (parsed.afterIso) {
    clauses.push("m.received_at >= ?");
    params.push(parsed.afterIso);
  }
  if (parsed.beforeIso) {
    clauses.push("m.received_at < ?");
    params.push(parsed.beforeIso);
  }

  return { joinSql, clauses, params };
}

interface RawDlpReviewRow {
  id: string;
  policy_id: string | null;
  send_job_id: string | null;
  mailbox_id: string | null;
  submitted_by_user_id: string;
  status: DlpReviewRecord["status"];
  matched_rules_json: string;
  reviewer_user_id: string | null;
  reviewer_note: string | null;
  content_hash: string;
  reviewed_at: string | null;
  created_at: string;
}

function mapDlpReview(row: RawDlpReviewRow): DlpReviewRecord {
  return {
    id: row.id,
    policyId: row.policy_id,
    sendJobId: row.send_job_id,
    mailboxId: row.mailbox_id,
    submittedByUserId: row.submitted_by_user_id,
    status: row.status,
    matchedRules: parseJson<string[]>(row.matched_rules_json, []),
    reviewerUserId: row.reviewer_user_id,
    reviewerNote: row.reviewer_note,
    contentHash: row.content_hash,
    reviewedAt: row.reviewed_at,
    createdAt: row.created_at,
  };
}

function normalizeUtcIso(value: string | null | undefined): string | null {
  if (!value) return null;
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) return value;
  return new Date(parsed).toISOString();
}

function isIdempotencyUniqueError(err: unknown): boolean {
  const message = err instanceof Error ? err.message : String(err);
  return /UNIQUE constraint failed.*mail_idempotency_keys|SQLITE_CONSTRAINT_UNIQUE/i.test(message);
}

function escapeFtsToken(token: string): string {
  const cleaned = token.replace(/^"|"$/g, "").replace(/"/g, '""').trim();
  if (!cleaned) return "";
  return `"${cleaned}"`;
}

export class MailRepository {
  readonly #db: D1Database;

  constructor(db: D1Database) {
    this.#db = db;
  }

  // ---- Domains ----

  async createDomain(input: {
    id?: string;
    hostname: string;
    status?: DomainRecord["status"];
    inboundEnabled?: boolean;
    outboundEnabled?: boolean;
    defaultTransportId?: string | null;
  }): Promise<DomainRecord> {
    const id = input.id ?? createId("dom");
    const now = nowIso();
    const hostname = input.hostname.trim().toLowerCase().replace(/\.$/, "");
    await this.#db
      .prepare(
        `INSERT INTO domains (
          id, hostname, status, inbound_enabled, outbound_enabled, default_transport_id, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        hostname,
        input.status ?? "pending",
        fromBool(Boolean(input.inboundEnabled)),
        fromBool(Boolean(input.outboundEnabled)),
        input.defaultTransportId ?? null,
        now,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM domains WHERE id = ?")
      .bind(id)
      .first<RawDomainRow>();
    if (!row) throw new Error("Failed to load created domain.");
    return mapDomain(row);
  }

  async getDomainById(domainId: string): Promise<DomainRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM domains WHERE id = ?")
      .bind(domainId)
      .first<RawDomainRow>();
    return row ? mapDomain(row) : null;
  }

  async getDomainByHostname(hostname: string): Promise<DomainRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM domains WHERE hostname = ?")
      .bind(hostname.trim().toLowerCase().replace(/\.$/, ""))
      .first<RawDomainRow>();
    return row ? mapDomain(row) : null;
  }

  async listDomains(): Promise<DomainRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM domains ORDER BY hostname ASC")
      .all<RawDomainRow>();
    return results.map(mapDomain);
  }

  async updateDomain(
    domainId: string,
    patch: {
      status?: DomainRecord["status"];
      inboundEnabled?: boolean;
      outboundEnabled?: boolean;
      defaultTransportId?: string | null;
      defaultQuotaBytes?: number;
      poolQuotaBytes?: number | null;
      dkimSelector?: string;
      dnsAuditJson?: string;
    },
  ): Promise<DomainRecord | null> {
    const existing = await this.getDomainById(domainId);
    if (!existing) return null;
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE domains SET
          status = ?,
          inbound_enabled = ?,
          outbound_enabled = ?,
          default_transport_id = ?,
          default_quota_bytes = ?,
          pool_quota_bytes = ?,
          dkim_selector = ?,
          dns_audit_json = ?,
          updated_at = ?
         WHERE id = ?`,
      )
      .bind(
        patch.status ?? existing.status,
        fromBool(patch.inboundEnabled ?? existing.inboundEnabled),
        fromBool(patch.outboundEnabled ?? existing.outboundEnabled),
        patch.defaultTransportId !== undefined
          ? patch.defaultTransportId
          : existing.defaultTransportId,
        patch.defaultQuotaBytes ?? existing.defaultQuotaBytes,
        patch.poolQuotaBytes !== undefined ? patch.poolQuotaBytes : existing.poolQuotaBytes,
        patch.dkimSelector ?? existing.dkimSelector,
        patch.dnsAuditJson ?? existing.dnsAuditJson,
        now,
        domainId,
      )
      .run();
    return this.getDomainById(domainId);
  }

  // ---- Domain Rules ----

  async listDomainRules(domainId?: string): Promise<DomainRuleRecord[]> {
    const { results } = domainId
      ? await this.#db
          .prepare(
            "SELECT * FROM domain_rules WHERE domain_id = ? ORDER BY priority DESC, created_at ASC",
          )
          .bind(domainId)
          .all<RawDomainRuleRow>()
      : await this.#db
          .prepare("SELECT * FROM domain_rules ORDER BY priority DESC, created_at ASC")
          .all<RawDomainRuleRow>();
    return results.map(mapDomainRule);
  }

  async createDomainRule(input: {
    id?: string;
    domainId: string;
    priority?: number;
    matchField: string;
    matchOperator: string;
    matchValue: string;
    action: string;
    actionTarget?: string | null;
    keepCopy?: boolean;
    rejectReason?: string | null;
    enabled?: boolean;
  }): Promise<DomainRuleRecord> {
    const id = input.id ?? createId("drul");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO domain_rules (
          id, domain_id, priority, match_field, match_operator, match_value,
          action, action_target, keep_copy, reject_reason, enabled, hit_count, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
      )
      .bind(
        id,
        input.domainId,
        input.priority ?? 100,
        input.matchField,
        input.matchOperator,
        input.matchValue,
        input.action,
        input.actionTarget ?? null,
        fromBool(Boolean(input.keepCopy)),
        input.rejectReason ?? null,
        fromBool(input.enabled ?? true),
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM domain_rules WHERE id = ?")
      .bind(id)
      .first<RawDomainRuleRow>();
    if (!row) throw new Error("Failed to load created domain rule.");
    return mapDomainRule(row);
  }

  async getDomainRuleById(ruleId: string): Promise<DomainRuleRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM domain_rules WHERE id = ?")
      .bind(ruleId)
      .first<RawDomainRuleRow>();
    return row ? mapDomainRule(row) : null;
  }

  async updateDomainRule(
    ruleId: string,
    patch: {
      priority?: number;
      matchField?: string;
      matchOperator?: string;
      matchValue?: string;
      action?: string;
      actionTarget?: string | null;
      keepCopy?: boolean;
      rejectReason?: string | null;
      enabled?: boolean;
    },
  ): Promise<DomainRuleRecord | null> {
    const existing = await this.getDomainRuleById(ruleId);
    if (!existing) return null;
    await this.#db
      .prepare(
        `UPDATE domain_rules SET
          priority = ?,
          match_field = ?,
          match_operator = ?,
          match_value = ?,
          action = ?,
          action_target = ?,
          keep_copy = ?,
          reject_reason = ?,
          enabled = ?
         WHERE id = ?`,
      )
      .bind(
        patch.priority ?? existing.priority,
        patch.matchField ?? existing.matchField,
        patch.matchOperator ?? existing.matchOperator,
        patch.matchValue ?? existing.matchValue,
        patch.action ?? existing.action,
        patch.actionTarget !== undefined ? patch.actionTarget : existing.actionTarget,
        fromBool(patch.keepCopy ?? existing.keepCopy),
        patch.rejectReason !== undefined ? patch.rejectReason : existing.rejectReason,
        fromBool(patch.enabled ?? existing.enabled),
        ruleId,
      )
      .run();
    return this.getDomainRuleById(ruleId);
  }

  async deleteDomainRule(ruleId: string): Promise<boolean> {
    const res = await this.#db.prepare("DELETE FROM domain_rules WHERE id = ?").bind(ruleId).run();
    return (res.meta.changes ?? 0) > 0;
  }

  async recordDomainRuleHit(ruleId: string): Promise<boolean> {
    const res = await this.#db
      .prepare(
        "UPDATE domain_rules SET hit_count = hit_count + 1, last_matched_at = ? WHERE id = ?",
      )
      .bind(nowIso(), ruleId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  // ---- Distribution Lists ----

  async #hydrateDistributionLists(
    rows: RawDistributionListRow[],
  ): Promise<DistributionListRecord[]> {
    if (rows.length === 0) return [];
    const byList = new Map<string, DistributionListMemberRecord[]>();
    const chunkSize = 50;
    for (let i = 0; i < rows.length; i += chunkSize) {
      const chunk = rows.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(",");
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM distribution_list_members
           WHERE list_id IN (${placeholders})
           ORDER BY added_at ASC, member_value ASC`,
        )
        .bind(...chunk.map((r) => r.id))
        .all<RawDistributionListMemberRow>();
      for (const m of results) {
        const list = byList.get(m.list_id) ?? [];
        list.push(mapDistributionListMember(m));
        byList.set(m.list_id, list);
      }
    }
    return rows.map((r) => mapDistributionList(r, byList.get(r.id) ?? []));
  }

  async listDistributionLists(domainId?: string): Promise<DistributionListRecord[]> {
    const { results } = domainId
      ? await this.#db
          .prepare("SELECT * FROM distribution_lists WHERE domain_id = ? ORDER BY local_part ASC")
          .bind(domainId)
          .all<RawDistributionListRow>()
      : await this.#db
          .prepare("SELECT * FROM distribution_lists ORDER BY collision_key ASC")
          .all<RawDistributionListRow>();
    return this.#hydrateDistributionLists(results);
  }

  async createDistributionList(input: {
    id?: string;
    domainId: string;
    domainHostname?: string;
    localPart: string;
    displayName: string;
    ownerUserId: string;
    visibility?: string;
    sendPolicy?: string;
    disabled?: boolean;
    members?: Array<{ memberType: string; memberValue: string; canSend?: boolean }>;
  }): Promise<DistributionListRecord> {
    const id = input.id ?? createId("dls");
    const now = nowIso();
    const localPart = input.localPart.trim().toLowerCase();
    let hostname = input.domainHostname;
    if (!hostname) {
      const domain = await this.getDomainById(input.domainId);
      if (!domain) throw new Error(`Domain not found: ${input.domainId}`);
      hostname = domain.hostname;
    }
    const collisionKey = normalizeCollisionKey(localPart, hostname);
    const statements: D1PreparedStatement[] = [
      this.#db
        .prepare(
          `INSERT INTO distribution_lists (
            id, domain_id, local_part, collision_key, display_name, owner_user_id,
            visibility, send_policy, disabled, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          id,
          input.domainId,
          localPart,
          collisionKey,
          input.displayName.trim(),
          input.ownerUserId,
          input.visibility ?? "members",
          input.sendPolicy ?? "organization",
          fromBool(Boolean(input.disabled)),
          now,
          now,
        ),
    ];

    for (const member of input.members ?? []) {
      const memberValue = member.memberValue.trim();
      if (!memberValue) continue;
      statements.push(
        this.#db
          .prepare(
            `INSERT OR IGNORE INTO distribution_list_members (
              list_id, member_type, member_value, can_send, added_at
            ) VALUES (?, ?, ?, ?, ?)`,
          )
          .bind(id, member.memberType, memberValue, fromBool(member.canSend ?? true), now),
      );
    }

    await this.#db.batch(statements);
    const row = await this.#db
      .prepare("SELECT * FROM distribution_lists WHERE id = ?")
      .bind(id)
      .first<RawDistributionListRow>();
    if (!row) throw new Error("Failed to load created distribution list.");
    const hydrated = await this.#hydrateDistributionLists([row]);
    const list = hydrated[0];
    if (!list) throw new Error("Failed to hydrate created distribution list.");
    return list;
  }

  async updateDistributionList(
    id: string,
    patch: {
      displayName?: string;
      visibility?: string;
      sendPolicy?: string;
      disabled?: boolean;
      members?: Array<{ memberType: string; memberValue: string; canSend?: boolean }>;
    },
  ): Promise<DistributionListRecord | null> {
    const existing = await this.#db
      .prepare("SELECT * FROM distribution_lists WHERE id = ?")
      .bind(id)
      .first<RawDistributionListRow>();
    if (!existing) return null;

    const now = nowIso();
    const statements: D1PreparedStatement[] = [
      this.#db
        .prepare(
          `UPDATE distribution_lists SET
            display_name = ?,
            visibility = ?,
            send_policy = ?,
            disabled = ?,
            updated_at = ?
           WHERE id = ?`,
        )
        .bind(
          patch.displayName !== undefined ? patch.displayName.trim() : existing.display_name,
          patch.visibility ?? existing.visibility,
          patch.sendPolicy ?? existing.send_policy,
          patch.disabled !== undefined ? fromBool(patch.disabled) : existing.disabled,
          now,
          id,
        ),
    ];

    if (patch.members !== undefined) {
      statements.push(
        this.#db.prepare("DELETE FROM distribution_list_members WHERE list_id = ?").bind(id),
      );
      for (const member of patch.members) {
        const memberValue = member.memberValue.trim();
        if (!memberValue) continue;
        statements.push(
          this.#db
            .prepare(
              `INSERT OR IGNORE INTO distribution_list_members (
                list_id, member_type, member_value, can_send, added_at
              ) VALUES (?, ?, ?, ?, ?)`,
            )
            .bind(id, member.memberType, memberValue, fromBool(member.canSend ?? true), now),
        );
      }
    }

    await this.#db.batch(statements);
    const updated = await this.#db
      .prepare("SELECT * FROM distribution_lists WHERE id = ?")
      .bind(id)
      .first<RawDistributionListRow>();
    if (!updated) return null;
    const hydrated = await this.#hydrateDistributionLists([updated]);
    return hydrated[0] ?? null;
  }

  async deleteDistributionList(id: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM distribution_lists WHERE id = ?")
      .bind(id)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  /**
   * Resolves a distribution list by collision key (or email address), expanding nested lists
   * up to depth 8 with cycle detection, enforcing `send_policy` on root and nested lists when
   * sender options are supplied, and capping unique recipients (50) and D1 lookups (16).
   */
  async expandDistributionList(
    collisionKey: string,
    options?: { senderEmail?: string; isOrgSender?: boolean },
  ): Promise<DistributionListExpansionResult> {
    const normalizeKey = (raw: string): string => {
      const trimmed = raw.trim().toLowerCase();
      const atIdx = trimmed.indexOf("@");
      if (atIdx > 0) {
        return normalizeCollisionKey(trimmed.slice(0, atIdx), trimmed.slice(atIdx + 1));
      }
      return trimmed;
    };

    const MAX_DEPTH = MAIL_LIMITS.maxDistributionListDepth; // 8
    const MAX_RECIPIENTS = MAIL_LIMITS.maxDistributionListMembers; // 50
    const MAX_DB_LOOKUPS = 16;

    let dbLookups = 0;
    const canLookup = (): boolean => dbLookups < MAX_DB_LOOKUPS;

    type JoinedListMemberRow = RawDistributionListRow & {
      m_list_id: string | null;
      m_member_type: string | null;
      m_member_value: string | null;
      m_can_send: number | null;
      m_added_at: string | null;
    };

    interface LoadedListWithMembers {
      list: RawDistributionListRow;
      members: RawDistributionListMemberRow[];
    }

    const groupJoinedRows = (rows: JoinedListMemberRow[]): LoadedListWithMembers[] => {
      const map = new Map<string, LoadedListWithMembers>();
      for (const row of rows) {
        let entry = map.get(row.id);
        if (!entry) {
          entry = {
            list: {
              id: row.id,
              domain_id: row.domain_id,
              local_part: row.local_part,
              collision_key: row.collision_key,
              display_name: row.display_name,
              owner_user_id: row.owner_user_id,
              visibility: row.visibility,
              send_policy: row.send_policy,
              disabled: row.disabled,
              created_at: row.created_at,
              updated_at: row.updated_at,
            },
            members: [],
          };
          map.set(row.id, entry);
        }
        if (row.m_list_id && row.m_member_type && row.m_member_value) {
          entry.members.push({
            list_id: row.m_list_id,
            member_type: row.m_member_type,
            member_value: row.m_member_value,
            can_send: row.m_can_send ?? 0,
            added_at: row.m_added_at ?? "",
          });
        }
      }
      return Array.from(map.values());
    };

    const normalizedSender = options?.senderEmail?.trim().toLowerCase() ?? "";
    const senderKey = normalizedSender ? normalizeKey(normalizedSender) : "";
    let senderMailboxIdsPromise: Promise<Set<string>> | null = null;

    const getSenderMailboxIds = async (): Promise<Set<string>> => {
      if (!senderKey || !canLookup()) return new Set();
      if (!senderMailboxIdsPromise) {
        dbLookups += 1;
        senderMailboxIdsPromise = this.#db
          .prepare(
            `SELECT id FROM mailboxes WHERE collision_key = ? AND disabled = 0
             UNION
             SELECT m.id FROM mailbox_aliases a
             INNER JOIN mailboxes m ON m.id = a.mailbox_id
             WHERE a.collision_key = ? AND m.disabled = 0`,
          )
          .bind(senderKey, senderKey)
          .all<{ id: string }>()
          .then(({ results }) => new Set(results.map((r) => r.id)));
      }
      return senderMailboxIdsPromise;
    };

    const isSenderAllowed = async (entry: LoadedListWithMembers): Promise<boolean> => {
      if (options === undefined) return true;
      const policy = (entry.list.send_policy || "organization").trim().toLowerCase();
      if (policy === "public") return true;
      if (policy === "organization") return options.isOrgSender === true;
      if (policy === "senders") {
        if (!normalizedSender) return false;
        let hasMailboxMember = false;
        for (const member of entry.members) {
          if (!toBool(member.can_send)) continue;
          const type = member.member_type.trim().toLowerCase();
          const val = member.member_value.trim();
          if (!val) continue;
          if (type === "mailbox") {
            if (normalizeKey(val) === senderKey) return true;
            hasMailboxMember = true;
          } else if (val.toLowerCase() === normalizedSender || normalizeKey(val) === senderKey) {
            return true;
          }
        }
        if (hasMailboxMember) {
          const senderMbxIds = await getSenderMailboxIds();
          for (const member of entry.members) {
            if (!toBool(member.can_send)) continue;
            if (
              member.member_type.trim().toLowerCase() === "mailbox" &&
              senderMbxIds.has(member.member_value.trim())
            ) {
              return true;
            }
          }
        }
        return false;
      }
      return false;
    };

    if (!canLookup()) {
      return { emails: [], mailboxIds: [], truncated: false, totalRecipientCount: 0 };
    }

    const rootKey = normalizeKey(collisionKey);
    dbLookups += 1;
    const { results: rootJoined } = await this.#db
      .prepare(
        `SELECT dl.*,
                m.list_id AS m_list_id,
                m.member_type AS m_member_type,
                m.member_value AS m_member_value,
                m.can_send AS m_can_send,
                m.added_at AS m_added_at
         FROM distribution_lists dl
         LEFT JOIN distribution_list_members m ON m.list_id = dl.id
         WHERE dl.collision_key = ? AND dl.disabled = 0`,
      )
      .bind(rootKey)
      .all<JoinedListMemberRow>();

    const rootLists = groupJoinedRows(rootJoined);
    const rootEntry = rootLists[0];
    if (!rootEntry || !(await isSenderAllowed(rootEntry))) {
      return { emails: [], mailboxIds: [], truncated: false, totalRecipientCount: 0 };
    }

    const visitedListIds = new Set<string>();
    const rawMailboxValues = new Set<string>();
    const rawEmailCandidates = new Set<string>();
    let rawMemberCapHit = false;

    let frontier: LoadedListWithMembers[] = [rootEntry];
    for (let depth = 0; depth <= MAX_DEPTH && frontier.length > 0; depth++) {
      const nextListIdOrKeyCandidates = new Set<string>();
      const currentEmailMembers = new Map<string, { lowerEmail: string; key: string }>();

      for (const entry of frontier) {
        if (visitedListIds.has(entry.list.id)) continue;
        if (depth > 0 && !(await isSenderAllowed(entry))) continue;
        visitedListIds.add(entry.list.id);

        for (const member of entry.members) {
          const type = member.member_type.trim().toLowerCase();
          const rawVal = member.member_value.trim();
          if (!rawVal) continue;

          if (type === "list" || type === "distribution_list") {
            if (depth < MAX_DEPTH) {
              nextListIdOrKeyCandidates.add(rawVal);
              nextListIdOrKeyCandidates.add(normalizeKey(rawVal));
            }
            continue;
          }

          if (type === "mailbox") {
            if (rawMailboxValues.has(rawVal)) continue;
            if (
              rawMailboxValues.size + rawEmailCandidates.size + currentEmailMembers.size >=
              MAX_RECIPIENTS * 4
            ) {
              rawMemberCapHit = true;
              break;
            }
            rawMailboxValues.add(rawVal);
            continue;
          }

          const lowerEmail = rawVal.toLowerCase();
          const key = normalizeKey(lowerEmail);
          if (rawEmailCandidates.has(lowerEmail) || currentEmailMembers.has(lowerEmail)) {
            continue;
          }
          if (
            rawMailboxValues.size + rawEmailCandidates.size + currentEmailMembers.size >=
            MAX_RECIPIENTS * 4
          ) {
            rawMemberCapHit = true;
            break;
          }
          currentEmailMembers.set(lowerEmail, { lowerEmail, key });
          if (depth < MAX_DEPTH) {
            nextListIdOrKeyCandidates.add(key);
          }
        }
        if (rawMemberCapHit) break;
      }

      const nextFrontier: LoadedListWithMembers[] = [];
      const matchedNestedListKeys = new Set<string>();

      if (depth < MAX_DEPTH && nextListIdOrKeyCandidates.size > 0 && canLookup()) {
        const candidates = Array.from(nextListIdOrKeyCandidates).slice(0, 45);
        const placeholders = candidates.map(() => "?").join(",");
        dbLookups += 1;
        const { results: nestedJoined } = await this.#db
          .prepare(
            `SELECT dl.*,
                    m.list_id AS m_list_id,
                    m.member_type AS m_member_type,
                    m.member_value AS m_member_value,
                    m.can_send AS m_can_send,
                    m.added_at AS m_added_at
             FROM distribution_lists dl
             LEFT JOIN distribution_list_members m ON m.list_id = dl.id
             WHERE dl.disabled = 0
               AND (dl.id IN (${placeholders}) OR dl.collision_key IN (${placeholders}))`,
          )
          .bind(...candidates, ...candidates)
          .all<JoinedListMemberRow>();

        for (const nested of groupJoinedRows(nestedJoined)) {
          matchedNestedListKeys.add(nested.list.collision_key);
          if (!visitedListIds.has(nested.list.id)) {
            nextFrontier.push(nested);
          }
        }
      }

      for (const em of currentEmailMembers.values()) {
        if (matchedNestedListKeys.has(em.key)) continue;
        rawEmailCandidates.add(em.lowerEmail);
      }

      frontier = nextFrontier;
    }

    const emails = new Set<string>();
    const allResolvedEmails = new Set<string>();
    const mailboxIds = new Set<string>();
    const resolvedEmailKeys = new Set<string>();

    let truncated = false;
    const addRecipient = (email: string, mailboxId?: string) => {
      allResolvedEmails.add(email);
      if (emails.size >= MAX_RECIPIENTS && !emails.has(email)) {
        truncated = true;
        return;
      }
      emails.add(email);
      if (mailboxId) mailboxIds.add(mailboxId);
    };

    // Batch-resolve mailbox members & local mailbox email candidates in chunked queries
    const mailboxLookupValues = new Set<string>();
    const mailboxLookupKeys = new Set<string>();
    for (const val of rawMailboxValues) {
      mailboxLookupValues.add(val);
      mailboxLookupKeys.add(normalizeKey(val));
    }
    const emailCandidateList = Array.from(rawEmailCandidates).slice(0, MAX_RECIPIENTS * 4);
    for (const em of emailCandidateList) {
      mailboxLookupKeys.add(normalizeKey(em));
    }

    const allLookupIds = Array.from(mailboxLookupValues);
    const allLookupKeys = Array.from(mailboxLookupKeys);
    const LOOKUP_CHUNK = 45;
    const maxChunks = Math.max(
      Math.ceil(allLookupIds.length / LOOKUP_CHUNK),
      Math.ceil(allLookupKeys.length / LOOKUP_CHUNK),
    );
    for (let chunkIdx = 0; chunkIdx < maxChunks && canLookup(); chunkIdx++) {
      const lookupIds = allLookupIds.slice(chunkIdx * LOOKUP_CHUNK, (chunkIdx + 1) * LOOKUP_CHUNK);
      const lookupKeys = allLookupKeys.slice(
        chunkIdx * LOOKUP_CHUNK,
        (chunkIdx + 1) * LOOKUP_CHUNK,
      );
      if (lookupIds.length === 0 && lookupKeys.length === 0) break;
      const clauses: string[] = [];
      const params: string[] = [];
      if (lookupIds.length > 0) {
        clauses.push(`m.id IN (${lookupIds.map(() => "?").join(",")})`);
        params.push(...lookupIds);
      }
      if (lookupKeys.length > 0) {
        clauses.push(`m.collision_key IN (${lookupKeys.map(() => "?").join(",")})`);
        params.push(...lookupKeys);
      }
      dbLookups += 1;
      const { results: mbxRows } = await this.#db
        .prepare(
          `SELECT m.id, m.local_part, m.collision_key, d.hostname
           FROM mailboxes m
           INNER JOIN domains d ON d.id = m.domain_id
           WHERE m.disabled = 0 AND (${clauses.join(" OR ")})`,
        )
        .bind(...params)
        .all<{ id: string; local_part: string; collision_key: string; hostname: string }>();

      for (const mbx of mbxRows) {
        const canonical = `${mbx.local_part}@${mbx.hostname}`.toLowerCase();
        addRecipient(canonical, mbx.id);
        resolvedEmailKeys.add(mbx.collision_key);
      }
    }

    // Batch-resolve remaining unresolved email candidates against mailbox aliases
    const allRemainingKeys = Array.from(
      new Set(
        emailCandidateList.map((em) => normalizeKey(em)).filter((k) => !resolvedEmailKeys.has(k)),
      ),
    );

    const aliasByKey = new Map<string, string>();
    const ALIAS_CHUNK = 50;
    for (let offset = 0; offset < allRemainingKeys.length && canLookup(); offset += ALIAS_CHUNK) {
      const remainingKeys = allRemainingKeys.slice(offset, offset + ALIAS_CHUNK);
      const placeholders = remainingKeys.map(() => "?").join(",");
      dbLookups += 1;
      const { results: aliasRows } = await this.#db
        .prepare(
          `SELECT a.collision_key, m.id
           FROM mailbox_aliases a
           INNER JOIN mailboxes m ON m.id = a.mailbox_id
           WHERE a.collision_key IN (${placeholders}) AND m.disabled = 0`,
        )
        .bind(...remainingKeys)
        .all<{ collision_key: string; id: string }>();

      for (const row of aliasRows) {
        aliasByKey.set(row.collision_key, row.id);
      }
    }

    for (const lowerEmail of emailCandidateList) {
      const key = normalizeKey(lowerEmail);
      if (resolvedEmailKeys.has(key)) continue;
      const aliasMailboxId = aliasByKey.get(key);
      if (aliasMailboxId) {
        addRecipient(lowerEmail, aliasMailboxId);
      } else {
        addRecipient(lowerEmail);
      }
    }

    const totalRecipientCount = rawMemberCapHit
      ? Math.max(allResolvedEmails.size, MAX_RECIPIENTS + 1)
      : allResolvedEmails.size;
    if (totalRecipientCount > MAX_RECIPIENTS) truncated = true;
    return {
      emails: Array.from(emails).slice(0, MAX_RECIPIENTS),
      mailboxIds: Array.from(mailboxIds),
      truncated,
      totalRecipientCount,
    };
  }

  // ---- Mailboxes & Aliases ----

  async createMailbox(input: {
    id?: string;
    ownerUserId: string;
    domainId: string;
    domainHostname?: string;
    localPart: string;
    displayName: string;
    kind?: "personal" | "shared";
    mirrorAllDomains?: boolean;
    wrappedDekJson?: string;
    storageQuotaBytes?: number;
  }): Promise<MailboxRecord> {
    const id = input.id ?? createId("mbx");
    const now = nowIso();
    const localPart = input.localPart.trim().toLowerCase();
    let hostname = input.domainHostname;
    if (!hostname) {
      const domain = await this.getDomainById(input.domainId);
      if (!domain) throw new Error(`Domain not found: ${input.domainId}`);
      hostname = domain.hostname;
    }
    const collisionKey = normalizeCollisionKey(localPart, hostname);
    await this.#db
      .prepare(
        `INSERT INTO mailboxes (
          id, owner_user_id, domain_id, local_part, collision_key, display_name,
          kind, mirror_all_domains, wrapped_dek_json, storage_quota_bytes, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.ownerUserId,
        input.domainId,
        localPart,
        collisionKey,
        input.displayName.trim(),
        input.kind ?? "personal",
        fromBool(Boolean(input.mirrorAllDomains)),
        input.wrappedDekJson ?? "{}",
        input.storageQuotaBytes ?? 10_737_418_240,
        now,
        now,
      )
      .run();
    const mailbox = await this.getMailboxById(id);
    if (!mailbox) throw new Error("Failed to load created mailbox.");
    return mailbox;
  }

  async getMailboxById(
    id: string,
    options?: { includeDeleted?: boolean },
  ): Promise<MailboxRecord | null> {
    const sql = options?.includeDeleted
      ? "SELECT * FROM mailboxes WHERE id = ?"
      : "SELECT * FROM mailboxes WHERE id = ? AND deleted_at IS NULL";
    const row = await this.#db.prepare(sql).bind(id).first<RawMailboxRow>();
    return row ? mapMailbox(row) : null;
  }

  async listAllMailboxes(options?: { includeDeleted?: boolean }): Promise<MailboxRecord[]> {
    const sql = options?.includeDeleted
      ? "SELECT * FROM mailboxes ORDER BY created_at ASC"
      : "SELECT * FROM mailboxes WHERE deleted_at IS NULL ORDER BY created_at ASC";
    const { results } = await this.#db.prepare(sql).all<RawMailboxRow>();
    return results.map(mapMailbox);
  }

  async softDeleteMailbox(mailboxId: string): Promise<MailboxRecord | null> {
    const now = nowIso();
    const res = await this.#db
      .prepare(
        `UPDATE mailboxes
         SET deleted_at = ?, disabled = 1, updated_at = ?
         WHERE id = ? AND deleted_at IS NULL`,
      )
      .bind(now, now, mailboxId)
      .run();
    if ((res.meta.changes ?? 0) === 0) return null;
    return this.getMailboxById(mailboxId, { includeDeleted: true });
  }

  async hasAddressCollision(collisionKey: string): Promise<{
    conflict: boolean;
    table?: "mailboxes" | "mailbox_aliases" | "distribution_lists";
  }> {
    const mbx = await this.#db
      .prepare("SELECT id FROM mailboxes WHERE collision_key = ? LIMIT 1")
      .bind(collisionKey)
      .first<{ id: string }>();
    if (mbx) return { conflict: true, table: "mailboxes" };

    const alias = await this.#db
      .prepare("SELECT id FROM mailbox_aliases WHERE collision_key = ? LIMIT 1")
      .bind(collisionKey)
      .first<{ id: string }>();
    if (alias) return { conflict: true, table: "mailbox_aliases" };

    const dl = await this.#db
      .prepare("SELECT id FROM distribution_lists WHERE collision_key = ? LIMIT 1")
      .bind(collisionKey)
      .first<{ id: string }>();
    if (dl) return { conflict: true, table: "distribution_lists" };

    return { conflict: false };
  }

  async updateMailbox(
    id: string,
    patch: {
      displayName?: string;
      avatarR2Key?: string | null;
      kind?: "personal" | "shared";
      mirrorAllDomains?: boolean;
      signatureHtml?: string;
      signatureText?: string;
      oooEnabled?: boolean;
      oooSubject?: string;
      oooBody?: string;
      mailboxPreferencesJson?: string;
      disabled?: boolean;
      storageQuotaBytes?: number;
      storageUsedBytes?: number;
    },
  ): Promise<MailboxRecord | null> {
    const existing = await this.getMailboxById(id);
    if (!existing) return null;
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE mailboxes SET
          display_name = ?,
          avatar_r2_key = ?,
          kind = ?,
          mirror_all_domains = ?,
          signature_html = ?,
          signature_text = ?,
          ooo_enabled = ?,
          ooo_subject = ?,
          ooo_body = ?,
          mailbox_preferences_json = ?,
          disabled = ?,
          storage_quota_bytes = ?,
          storage_used_bytes = ?,
          updated_at = ?
         WHERE id = ?`,
      )
      .bind(
        patch.displayName !== undefined ? patch.displayName.trim() : existing.displayName,
        patch.avatarR2Key !== undefined ? patch.avatarR2Key : existing.avatarR2Key,
        patch.kind ?? existing.kind,
        fromBool(patch.mirrorAllDomains ?? existing.mirrorAllDomains),
        patch.signatureHtml ?? existing.signatureHtml,
        patch.signatureText ?? existing.signatureText,
        fromBool(patch.oooEnabled ?? existing.oooEnabled),
        patch.oooSubject ?? existing.oooSubject,
        patch.oooBody ?? existing.oooBody,
        patch.mailboxPreferencesJson ?? existing.mailboxPreferencesJson,
        fromBool(patch.disabled ?? existing.disabled),
        patch.storageQuotaBytes ?? existing.storageQuotaBytes,
        patch.storageUsedBytes ?? existing.storageUsedBytes,
        now,
        id,
      )
      .run();
    return this.getMailboxById(id);
  }

  /**
   * Atomically claims `wrapped_dek_json` for a mailbox if it is unset (`NULL`, `''`, or `'{}'`),
   * then re-reads and returns the winning envelope so concurrent DEK provisioning cannot clobber
   * an already-persisted DEK.
   */
  async claimMailboxDek(
    mailboxId: string,
    dekEnvelopeJson: string,
  ): Promise<{ claimed: boolean; wrappedDekJson: string | null }> {
    const res = await this.#db
      .prepare(
        `UPDATE mailboxes
         SET wrapped_dek_json = ?, updated_at = ?
         WHERE id = ?
           AND (wrapped_dek_json IS NULL OR wrapped_dek_json = '' OR wrapped_dek_json = '{}')`,
      )
      .bind(dekEnvelopeJson, nowIso(), mailboxId)
      .run();
    const row = await this.#db
      .prepare("SELECT wrapped_dek_json FROM mailboxes WHERE id = ?")
      .bind(mailboxId)
      .first<{ wrapped_dek_json: string }>();
    return {
      claimed: (res.meta.changes ?? 0) > 0,
      wrappedDekJson: row?.wrapped_dek_json ?? null,
    };
  }

  async listMailboxGrants(mailboxId: string): Promise<MailboxDelegationRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM mailbox_grants WHERE mailbox_id = ? ORDER BY created_at ASC")
      .bind(mailboxId)
      .all<RawMailboxGrantRow>();
    return results.map(mapMailboxGrant);
  }

  async grantMailboxDelegation(input: {
    id?: string;
    mailboxId: string;
    granteeType?: "user" | "group" | "agent" | string;
    granteeId: string;
    permission: string;
    grantedByUserId: string;
  }): Promise<MailboxDelegationRecord> {
    const id = input.id ?? createId("mbg");
    const granteeType = input.granteeType ?? "user";
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO mailbox_grants (
          id, mailbox_id, grantee_type, grantee_id, permission, granted_by_user_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(mailbox_id, grantee_type, grantee_id, permission) DO NOTHING`,
      )
      .bind(
        id,
        input.mailboxId,
        granteeType,
        input.granteeId,
        input.permission,
        input.grantedByUserId,
        now,
      )
      .run();
    const row = await this.#db
      .prepare(
        `SELECT * FROM mailbox_grants
         WHERE mailbox_id = ? AND grantee_type = ? AND grantee_id = ? AND permission = ?`,
      )
      .bind(input.mailboxId, granteeType, input.granteeId, input.permission)
      .first<RawMailboxGrantRow>();
    if (!row) throw new Error("Failed to load mailbox delegation.");
    return mapMailboxGrant(row);
  }

  async revokeMailboxDelegation(mailboxId: string, grantId: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM mailbox_grants WHERE mailbox_id = ? AND id = ?")
      .bind(mailboxId, grantId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async listActiveMailboxDelegations(
    mailboxId: string,
    userId: string,
  ): Promise<MailboxDelegationRecord[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM mailbox_grants
         WHERE mailbox_id = ?
           AND (
             (grantee_type = 'user' AND grantee_id = ?)
             OR (
               grantee_type = 'group'
               AND grantee_id IN (SELECT group_id FROM scim_group_members WHERE user_id = ?)
             )
           )
         ORDER BY
           CASE permission
             WHEN 'full_access' THEN 1
             WHEN 'send_as' THEN 2
             WHEN 'send_on_behalf' THEN 3
             WHEN 'write' THEN 4
             WHEN 'read' THEN 5
             ELSE 10
           END ASC,
           created_at ASC`,
      )
      .bind(mailboxId, userId, userId)
      .all<RawMailboxGrantRow>();
    return results.map(mapMailboxGrant);
  }

  async getMailboxDelegation(
    mailboxId: string,
    userId: string,
  ): Promise<MailboxDelegationRecord | null> {
    const grants = await this.listActiveMailboxDelegations(mailboxId, userId);
    return grants[0] ?? null;
  }

  async listMailboxesForUser(userId: string): Promise<MailboxRecord[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT DISTINCT m.* FROM mailboxes m
         LEFT JOIN mailbox_grants g ON g.mailbox_id = m.id AND g.grantee_type = 'user' AND g.grantee_id = ?
         WHERE m.deleted_at IS NULL AND (m.owner_user_id = ? OR g.id IS NOT NULL)
         ORDER BY m.created_at ASC`,
      )
      .bind(userId, userId)
      .all<RawMailboxRow>();
    return results.map(mapMailbox);
  }

  /**
   * Operation-filtered readable mailbox discovery (SEC-04):
   * returns ONLY mailboxes owned by `userId` OR delegated (directly or via SCIM group membership)
   * with a read-capable permission — explicitly excluding send-only (`send_as`, `send_on_behalf`, `send`) grants.
   */
  async listReadableMailboxesForUser(userId: string): Promise<MailboxRecord[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT DISTINCT m.* FROM mailboxes m
         LEFT JOIN mailbox_grants g
           ON g.mailbox_id = m.id
           AND LOWER(g.permission) IN (
             'read', 'read_only', 'read_write', 'write', 'manage', 'full', 'full_access', 'admin', 'owner'
           )
           AND (
             (g.grantee_type = 'user' AND g.grantee_id = ?)
             OR (
               g.grantee_type = 'group'
               AND g.grantee_id IN (SELECT group_id FROM scim_group_members WHERE user_id = ?)
             )
           )
         WHERE m.deleted_at IS NULL AND (m.owner_user_id = ? OR g.id IS NOT NULL)
         ORDER BY m.created_at ASC`,
      )
      .bind(userId, userId, userId)
      .all<RawMailboxRow>();
    return results.map(mapMailbox);
  }

  async createMailboxAlias(input: {
    id?: string;
    mailboxId: string;
    domainId: string;
    domainHostname?: string;
    localPart: string;
    isMirror?: boolean;
  }): Promise<MailboxAliasRecord> {
    const id = input.id ?? createId("als");
    const now = nowIso();
    const localPart = input.localPart.trim().toLowerCase();
    let hostname = input.domainHostname;
    if (!hostname) {
      const domain = await this.getDomainById(input.domainId);
      if (!domain) throw new Error(`Domain not found: ${input.domainId}`);
      hostname = domain.hostname;
    }
    const collisionKey = normalizeCollisionKey(localPart, hostname);
    await this.#db
      .prepare(
        `INSERT INTO mailbox_aliases (
          id, mailbox_id, domain_id, local_part, collision_key, is_mirror, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.mailboxId,
        input.domainId,
        localPart,
        collisionKey,
        fromBool(Boolean(input.isMirror)),
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM mailbox_aliases WHERE id = ?")
      .bind(id)
      .first<RawAliasRow>();
    if (!row) throw new Error("Failed to load created alias.");
    return mapAlias(row);
  }

  async createAlias(input: {
    id?: string;
    mailboxId: string;
    domainId: string;
    domainHostname: string;
    localPart: string;
    isMirror?: boolean;
  }): Promise<MailboxAliasRecord> {
    return this.createMailboxAlias(input);
  }

  async listMailboxAliases(mailboxId: string): Promise<MailboxAliasRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM mailbox_aliases WHERE mailbox_id = ? ORDER BY created_at ASC")
      .bind(mailboxId)
      .all<RawAliasRow>();
    return results.map(mapAlias);
  }

  async listAliases(mailboxId: string): Promise<MailboxAliasRecord[]> {
    return this.listMailboxAliases(mailboxId);
  }

  async deleteMailboxAlias(mailboxId: string, aliasId: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM mailbox_aliases WHERE mailbox_id = ? AND id = ?")
      .bind(mailboxId, aliasId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async listSendAsAddresses(mailboxId: string): Promise<string[]> {
    const primary = await this.#db
      .prepare(
        `SELECT m.local_part, m.mirror_all_domains, d.hostname
         FROM mailboxes m
         INNER JOIN domains d ON d.id = m.domain_id
         WHERE m.id = ?`,
      )
      .bind(mailboxId)
      .first<{ local_part: string; mirror_all_domains: number; hostname: string }>();
    if (!primary) return [];

    const addresses = new Set<string>();
    addresses.add(`${primary.local_part}@${primary.hostname}`.toLowerCase());

    const { results: aliases } = await this.#db
      .prepare(
        `SELECT a.local_part, d.hostname
         FROM mailbox_aliases a
         INNER JOIN domains d ON d.id = a.domain_id
         WHERE a.mailbox_id = ?
         ORDER BY a.created_at ASC`,
      )
      .bind(mailboxId)
      .all<{ local_part: string; hostname: string }>();
    for (const alias of aliases) {
      addresses.add(`${alias.local_part}@${alias.hostname}`.toLowerCase());
    }

    if (toBool(primary.mirror_all_domains)) {
      const { results: activeDomains } = await this.#db
        .prepare("SELECT hostname FROM domains WHERE status = 'active' ORDER BY hostname ASC")
        .all<{ hostname: string }>();
      for (const dom of activeDomains) {
        addresses.add(`${primary.local_part}@${dom.hostname}`.toLowerCase());
      }
    }

    return Array.from(addresses);
  }

  // ---- Folders & Labels ----

  async createFolder(input: {
    id?: string;
    mailboxId: string;
    name: string;
    color?: string;
    sortOrder?: number;
  }): Promise<MailFolderRecord> {
    const id = input.id ?? createId("fld");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO mail_folders (id, mailbox_id, name, color, sort_order, version, created_at)
         VALUES (?, ?, ?, ?, ?, 1, ?)`,
      )
      .bind(
        id,
        input.mailboxId,
        input.name.trim(),
        input.color ?? "#4f46e5",
        input.sortOrder ?? 0,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM mail_folders WHERE id = ?")
      .bind(id)
      .first<RawFolderRow>();
    if (!row) throw new Error("Failed to load created folder.");
    return mapFolder(row);
  }

  async listFolders(mailboxId: string): Promise<MailFolderRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM mail_folders WHERE mailbox_id = ? ORDER BY sort_order ASC, name ASC")
      .bind(mailboxId)
      .all<RawFolderRow>();
    return results.map(mapFolder);
  }

  async deleteFolder(mailboxId: string, folderId: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM mail_folders WHERE id = ? AND mailbox_id = ?")
      .bind(folderId, mailboxId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async createLabel(input: {
    id?: string;
    mailboxId: string;
    name: string;
    color?: string;
  }): Promise<MailLabelRecord> {
    const id = input.id ?? createId("lbl");
    const now = nowIso();
    const name = input.name.trim().toLowerCase();
    await this.#db
      .prepare(
        `INSERT INTO mail_labels (id, mailbox_id, name, color, created_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(mailbox_id, name) DO UPDATE SET color = excluded.color`,
      )
      .bind(id, input.mailboxId, name, input.color ?? "#4f46e5", now)
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM mail_labels WHERE mailbox_id = ? AND name = ?")
      .bind(input.mailboxId, name)
      .first<RawLabelRow>();
    if (!row) throw new Error("Failed to load label.");
    return mapLabel(row);
  }

  async listLabels(mailboxId: string): Promise<MailLabelRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM mail_labels WHERE mailbox_id = ? ORDER BY name ASC")
      .bind(mailboxId)
      .all<RawLabelRow>();
    return results.map(mapLabel);
  }

  async setMessageLabels(
    mailboxId: string,
    messageId: string,
    labelNames: string[],
  ): Promise<string[]> {
    const normalized = Array.from(
      new Set(labelNames.map((l) => l.trim().toLowerCase()).filter(Boolean)),
    );
    await this.#db
      .prepare("DELETE FROM mail_message_labels WHERE message_id = ?")
      .bind(messageId)
      .run();
    const now = nowIso();
    for (const name of normalized) {
      const label = await this.createLabel({ mailboxId, name });
      await this.#db
        .prepare(
          "INSERT OR IGNORE INTO mail_message_labels (message_id, label_id, added_at) VALUES (?, ?, ?)",
        )
        .bind(messageId, label.id, now)
        .run();
    }
    return normalized;
  }

  async getMessageLabels(messageId: string): Promise<string[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT l.name FROM mail_labels l
         INNER JOIN mail_message_labels ml ON ml.label_id = l.id
         WHERE ml.message_id = ?
         ORDER BY l.name ASC`,
      )
      .bind(messageId)
      .all<{ name: string }>();
    return results.map((r) => r.name);
  }

  async #hydrateLabels(rows: RawMessageRow[]): Promise<MailMessageRecord[]> {
    if (rows.length === 0) return [];
    const byMsg = new Map<string, string[]>();
    const chunkSize = 50;
    for (let i = 0; i < rows.length; i += chunkSize) {
      const slice = rows.slice(i, i + chunkSize);
      const placeholders = slice.map(() => "?").join(",");
      const { results } = await this.#db
        .prepare(
          `SELECT ml.message_id, l.name
           FROM mail_message_labels ml
           INNER JOIN mail_labels l ON l.id = ml.label_id
           WHERE ml.message_id IN (${placeholders})
           ORDER BY l.name ASC`,
        )
        .bind(...slice.map((r) => r.id))
        .all<{ message_id: string; name: string }>();
      for (const row of results) {
        const list = byMsg.get(row.message_id) ?? [];
        list.push(row.name);
        byMsg.set(row.message_id, list);
      }
    }
    return rows.map((row) => mapMessage(row, byMsg.get(row.id) ?? []));
  }

  // ---- Dual-Slot FTS5 ----

  async getActiveFtsTable(): Promise<"mail_fts_a" | "mail_fts_b"> {
    const row = await this.#db
      .prepare("SELECT active_slot FROM mail_fts_meta WHERE id = 1")
      .first<{ active_slot: string }>();
    return row?.active_slot === "b" ? "mail_fts_b" : "mail_fts_a";
  }

  /**
   * Atomically indexes a message in the active FTS5 slot and updates `mail_fts_map` inside ONE D1 `batch()` (NEW-COST-01).
   * - On brand-new inserts (`isNew: true`), inserts into FTS5 + `mail_fts_map` via `last_insert_rowid()` without touching FTS5 `DELETE`.
   * - On updates (`isNew: false`), deletes prior FTS5 rows via O(1) `mail_fts_map` PK -> `rowid` subquery and removes the map row
   *   before inserting the replacement entry in the same atomic transaction so concurrent writes cannot collide on reused rowids.
   */
  async indexMessageInFts(
    msg: MailMessageRecord,
    options: { isNew?: boolean } = {},
  ): Promise<void> {
    const table = await this.getActiveFtsTable();
    const slot: "a" | "b" = table === "mail_fts_b" ? "b" : "a";
    const senderText = `${msg.fromName} ${msg.fromAddress}`.trim();
    const recipientsText = [...msg.to, ...msg.cc].join(" ");

    const statements: D1PreparedStatement[] = [];
    if (!options.isNew) {
      statements.push(
        this.#db
          .prepare(
            "DELETE FROM mail_fts_a WHERE rowid = (SELECT fts_rowid FROM mail_fts_map WHERE message_id = ? AND slot = 'a')",
          )
          .bind(msg.id),
        this.#db
          .prepare(
            "DELETE FROM mail_fts_b WHERE rowid = (SELECT fts_rowid FROM mail_fts_map WHERE message_id = ? AND slot = 'b')",
          )
          .bind(msg.id),
        this.#db.prepare("DELETE FROM mail_fts_map WHERE message_id = ?").bind(msg.id),
      );
    }

    statements.push(
      this.#db
        .prepare(
          `INSERT INTO ${table} (message_id, mailbox_id, subject, sender, recipients, body_text)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          msg.id,
          msg.mailboxId,
          msg.subject,
          senderText,
          recipientsText,
          truncateUtf8(msg.textBody, MAIL_LIMITS.maxInlineBodyBytes),
        ),
      this.#db
        .prepare(
          `INSERT OR REPLACE INTO mail_fts_map (message_id, slot, fts_rowid)
           VALUES (?, ?, last_insert_rowid())`,
        )
        .bind(msg.id, slot),
    );

    await this.#db.batch(statements);
  }

  /**
   * Atomically removes a message from its mapped FTS5 slot in O(1) using `rowid` lookup via `mail_fts_map` inside ONE D1 `batch()`.
   */
  async removeMessageFromFts(messageId: string): Promise<boolean> {
    const results = await this.#db.batch([
      this.#db
        .prepare(
          "DELETE FROM mail_fts_a WHERE rowid = (SELECT fts_rowid FROM mail_fts_map WHERE message_id = ? AND slot = 'a')",
        )
        .bind(messageId),
      this.#db
        .prepare(
          "DELETE FROM mail_fts_b WHERE rowid = (SELECT fts_rowid FROM mail_fts_map WHERE message_id = ? AND slot = 'b')",
        )
        .bind(messageId),
      this.#db.prepare("DELETE FROM mail_fts_map WHERE message_id = ?").bind(messageId),
    ]);
    return (results[2]?.meta.changes ?? 0) > 0;
  }

  // ---- Persistent IMAP UIDs & Legal Hold Fencing ----

  async getOrInitMailboxUidCounter(
    mailboxId: string,
  ): Promise<{ uidValidity: number; nextUid: number }> {
    const now = nowIso();
    const initialUidValidity = Math.max(1, Math.floor(Date.now() / 1000) & 0x7fffffff);
    await this.#db
      .prepare(
        `INSERT OR IGNORE INTO mailbox_uid_counters (mailbox_id, uid_validity, next_uid, updated_at)
         VALUES (?, ?, 1, ?)`,
      )
      .bind(mailboxId, initialUidValidity, now)
      .run();
    const row = await this.#db
      .prepare("SELECT uid_validity, next_uid FROM mailbox_uid_counters WHERE mailbox_id = ?")
      .bind(mailboxId)
      .first<{ uid_validity: number; next_uid: number }>();
    if (!row) {
      throw new Error(`Failed to initialize IMAP UID counter for mailbox ${mailboxId}.`);
    }
    return {
      uidValidity: row.uid_validity,
      nextUid: row.next_uid,
    };
  }

  async assignImapUid(mailboxId: string): Promise<{ uidValidity: number; uid: number }> {
    const now = nowIso();
    const initialUidValidity = Math.max(1, Math.floor(Date.now() / 1000) & 0x7fffffff);
    await this.#db
      .prepare(
        `INSERT OR IGNORE INTO mailbox_uid_counters (mailbox_id, uid_validity, next_uid, updated_at)
         VALUES (?, ?, 1, ?)`,
      )
      .bind(mailboxId, initialUidValidity, now)
      .run();
    const row = await this.#db
      .prepare(
        `UPDATE mailbox_uid_counters
         SET next_uid = next_uid + 1, updated_at = ?
         WHERE mailbox_id = ?
         RETURNING uid_validity, next_uid - 1 AS uid`,
      )
      .bind(now, mailboxId)
      .first<{ uid_validity: number; uid: number }>();
    if (!row) {
      throw new Error(`Failed to assign IMAP UID for mailbox ${mailboxId}.`);
    }
    return {
      uidValidity: row.uid_validity,
      uid: row.uid,
    };
  }

  /**
   * Checks active `legal_holds` (`global`/`org`, `mailbox`, `user`, `domain`, `message`, `query`)
   * and eDiscovery hold snapshots for `mailboxId` (and optional `messageIds`).
   * When `messageIds` is empty or `options.checkEntireMailbox` is true, checks ALL active holds
   * affecting the mailbox — including message-level holds, active query holds, and eDiscovery
   * snapshots referencing any message in that mailbox.
   * Throws `LegalHoldActiveError` (status 422, code `LEGAL_HOLD_ACTIVE`) if any active hold applies.
   */
  async assertMessagesNotOnLegalHold(
    mailboxId: string,
    messageIds: string[] = [],
    options: { checkEntireMailbox?: boolean } = {},
  ): Promise<void> {
    const { results: activeHolds } = await this.#db
      .prepare(
        `SELECT id, scope_type, scope_id, query_text
         FROM legal_holds
         WHERE status = 'active'`,
      )
      .all<{
        id: string;
        scope_type: string;
        scope_id: string;
        query_text: string | null;
      }>();

    if (activeHolds.length === 0) return;

    const mbxRow = await this.#db
      .prepare("SELECT owner_user_id, domain_id FROM mailboxes WHERE id = ?")
      .bind(mailboxId)
      .first<{ owner_user_id: string; domain_id: string }>();

    const matchesScopeId = (scopeId: string, target: string | undefined): boolean => {
      if (!target) return false;
      const trimmed = scopeId.trim();
      if (!trimmed) return false;
      if (trimmed === target) return true;
      return trimmed
        .split(",")
        .map((s) => s.trim())
        .includes(target);
    };

    const uniqueMsgIds = Array.from(new Set(messageIds.map((id) => id.trim()).filter(Boolean)));
    const checkEntireMailbox = options.checkEntireMailbox === true || uniqueMsgIds.length === 0;
    const matchingHoldIds = new Set<string>();
    const queryHoldsToCheck: Array<{ id: string; queryText: string }> = [];
    const messageHoldMap = new Map<string, string[]>();

    for (const hold of activeHolds) {
      const scopeType = hold.scope_type.trim().toLowerCase();
      if (scopeType === "global" || scopeType === "org") {
        matchingHoldIds.add(hold.id);
      } else if (scopeType === "mailbox") {
        if (matchesScopeId(hold.scope_id, mailboxId)) {
          matchingHoldIds.add(hold.id);
        }
      } else if (scopeType === "user") {
        if (matchesScopeId(hold.scope_id, mbxRow?.owner_user_id)) {
          matchingHoldIds.add(hold.id);
        }
      } else if (scopeType === "domain") {
        if (matchesScopeId(hold.scope_id, mbxRow?.domain_id)) {
          matchingHoldIds.add(hold.id);
        }
      } else if (scopeType === "message") {
        if (
          uniqueMsgIds.length > 0 &&
          uniqueMsgIds.some((mid) => matchesScopeId(hold.scope_id, mid))
        ) {
          matchingHoldIds.add(hold.id);
        } else if (checkEntireMailbox) {
          for (const rawId of hold.scope_id.split(",")) {
            const mid = rawId.trim();
            if (!mid) continue;
            const list = messageHoldMap.get(mid);
            if (list) list.push(hold.id);
            else messageHoldMap.set(mid, [hold.id]);
          }
        }
      } else if (scopeType === "query") {
        const scopeMatches = !hold.scope_id.trim() || matchesScopeId(hold.scope_id, mailboxId);
        if (scopeMatches) {
          const qt = (hold.query_text ?? "").trim();
          if (!qt || checkEntireMailbox) {
            matchingHoldIds.add(hold.id);
          } else if (uniqueMsgIds.length > 0) {
            queryHoldsToCheck.push({ id: hold.id, queryText: qt.toLowerCase() });
          }
        }
      }
    }

    // Check message-level holds referencing any message inside this mailbox when checking entire mailbox.
    if (matchingHoldIds.size === 0 && checkEntireMailbox && messageHoldMap.size > 0) {
      const heldMsgIds = Array.from(messageHoldMap.keys());
      const chunkSize = 50;
      for (let i = 0; i < heldMsgIds.length && matchingHoldIds.size === 0; i += chunkSize) {
        const chunk = heldMsgIds.slice(i, i + chunkSize);
        const placeholders = chunk.map(() => "?").join(",");
        const { results: foundRows } = await this.#db
          .prepare(
            `SELECT id FROM mail_messages
             WHERE mailbox_id = ? AND id IN (${placeholders})`,
          )
          .bind(mailboxId, ...chunk)
          .all<{ id: string }>();
        for (const row of foundRows) {
          for (const hid of messageHoldMap.get(row.id) ?? []) {
            matchingHoldIds.add(hid);
          }
        }
      }
    }

    if (matchingHoldIds.size === 0 && uniqueMsgIds.length > 0 && queryHoldsToCheck.length > 0) {
      const chunkSize = 50;
      for (let i = 0; i < uniqueMsgIds.length && matchingHoldIds.size === 0; i += chunkSize) {
        const chunk = uniqueMsgIds.slice(i, i + chunkSize);
        const placeholders = chunk.map(() => "?").join(",");
        const { results: msgRows } = await this.#db
          .prepare(
            `SELECT id, subject, text_body, from_address, to_json
             FROM mail_messages
             WHERE mailbox_id = ? AND id IN (${placeholders})`,
          )
          .bind(mailboxId, ...chunk)
          .all<{
            id: string;
            subject: string;
            text_body: string;
            from_address: string;
            to_json: string;
          }>();
        for (const msg of msgRows) {
          const haystack =
            `${msg.subject}\n${msg.text_body}\n${msg.from_address}\n${msg.to_json}`.toLowerCase();
          for (const qh of queryHoldsToCheck) {
            if (haystack.includes(qh.queryText)) {
              matchingHoldIds.add(qh.id);
            }
          }
        }
      }
    }

    if (matchingHoldIds.size === 0) {
      const { results: snapRows } = await this.#db
        .prepare(
          `SELECT es.legal_hold_id, es.message_ids_json
           FROM ediscovery_snapshots es
           INNER JOIN legal_holds lh ON lh.id = es.legal_hold_id
           WHERE lh.status = 'active'`,
        )
        .all<{ legal_hold_id: string; message_ids_json: string }>();
      if (uniqueMsgIds.length > 0) {
        for (const snap of snapRows) {
          for (const mid of uniqueMsgIds) {
            if (snap.message_ids_json.includes(`"${mid}"`)) {
              matchingHoldIds.add(snap.legal_hold_id);
            }
          }
        }
      }
      if (matchingHoldIds.size === 0 && checkEntireMailbox && snapRows.length > 0) {
        const snapMsgHoldMap = new Map<string, string[]>();
        for (const snap of snapRows) {
          const parsedIds = parseJson<unknown[]>(snap.message_ids_json, []);
          for (const rawId of parsedIds) {
            if (typeof rawId !== "string" || !rawId.trim()) continue;
            const mid = rawId.trim();
            const list = snapMsgHoldMap.get(mid);
            if (list) list.push(snap.legal_hold_id);
            else snapMsgHoldMap.set(mid, [snap.legal_hold_id]);
          }
        }
        const snapMsgIds = Array.from(snapMsgHoldMap.keys());
        const chunkSize = 50;
        for (let i = 0; i < snapMsgIds.length && matchingHoldIds.size === 0; i += chunkSize) {
          const chunk = snapMsgIds.slice(i, i + chunkSize);
          const placeholders = chunk.map(() => "?").join(",");
          const { results: foundRows } = await this.#db
            .prepare(
              `SELECT id FROM mail_messages
               WHERE mailbox_id = ? AND id IN (${placeholders})`,
            )
            .bind(mailboxId, ...chunk)
            .all<{ id: string }>();
          for (const row of foundRows) {
            for (const hid of snapMsgHoldMap.get(row.id) ?? []) {
              matchingHoldIds.add(hid);
            }
          }
        }
      }
    }

    if (matchingHoldIds.size > 0) {
      throw new LegalHoldActiveError(mailboxId, Array.from(matchingHoldIds));
    }
  }

  // ---- Messages ----

  /**
   * Atomically inserts `mail_messages`, indexes the active FTS5 slot (`mail_fts_a`/`b`), and
   * records `mail_fts_map` via `last_insert_rowid()` inside ONE D1 `batch()` transaction (NEW-COST-01).
   */
  async insertMessage(input: {
    id?: string;
    mailboxId: string;
    threadId?: string;
    rfcMessageId?: string | null;
    inReplyTo?: string | null;
    references?: string[];
    direction: "inbound" | "outbound";
    status: MailMessageStatus;
    folderId?: string | null;
    fromName: string;
    fromAddress: string;
    to: string[];
    cc?: string[];
    bcc?: string[];
    replyTo?: string | null;
    subject: string;
    snippet?: string;
    textBody: string;
    htmlBody?: string | null;
    hasRemoteImages?: boolean;
    read?: boolean;
    starred?: boolean;
    draft?: boolean;
    labels?: string[];
    spamScore?: number;
    spamVerdict?: "inbox" | "suspicious" | "spam";
    spamReasons?: string[];
    listUnsubscribe?: string | null;
    bodyR2Key?: string | null;
    sizeBytes?: number;
    authSpf?: "pass" | "fail" | "none";
    authDkim?: "pass" | "fail" | "none";
    authDmarc?: "pass" | "fail" | "none";
    snoozedUntil?: string | null;
    scheduledAt?: string | null;
    imapUid?: number | null;
    receivedAt?: string;
  }): Promise<MailMessageRecord> {
    const id = input.id ?? createId("msg");
    const threadId = input.threadId ?? createId("thr");
    const now = nowIso();
    const receivedAt = normalizeUtcIso(input.receivedAt) ?? now;
    const snoozedUntil = normalizeUtcIso(input.snoozedUntil);
    const scheduledAt = normalizeUtcIso(input.scheduledAt);
    const snippet = (input.snippet ?? input.textBody.replace(/\s+/g, " ").trim()).slice(0, 200);
    const cappedTextBody = truncateUtf8(input.textBody, MAIL_LIMITS.maxInlineBodyBytes);
    const cappedHtmlBody =
      input.htmlBody === undefined || input.htmlBody === null
        ? null
        : truncateUtf8(input.htmlBody, MAIL_LIMITS.maxInlineBodyBytes);
    // size_bytes keeps the FULL-input byte count (or caller-supplied raw MIME byte count) for honest storage accounting.
    const sizeBytes =
      input.sizeBytes !== undefined && Number.isFinite(input.sizeBytes) && input.sizeBytes >= 0
        ? Math.floor(input.sizeBytes)
        : new TextEncoder().encode(input.textBody + (input.htmlBody ?? "")).byteLength;

    const imapUid =
      input.imapUid !== undefined && input.imapUid !== null
        ? input.imapUid
        : (await this.assignImapUid(input.mailboxId)).uid;

    const ftsTable = await this.getActiveFtsTable();
    const ftsSlot: "a" | "b" = ftsTable === "mail_fts_b" ? "b" : "a";
    const senderText = `${input.fromName} ${input.fromAddress}`.trim();
    const recipientsText = [...input.to, ...(input.cc ?? [])].join(" ");

    const statements: D1PreparedStatement[] = [
      this.#db
        .prepare(
          `INSERT INTO mail_messages (
            id, mailbox_id, thread_id, rfc_message_id, in_reply_to, references_json,
            direction, status, prior_status, folder_id, from_name, from_address,
            to_json, cc_json, bcc_json, reply_to, subject, snippet, text_body, html_body,
            has_remote_images, body_r2_key, size_bytes, read, starred, draft, answered, forwarded,
            spam_score, spam_verdict, spam_reasons_json, list_unsubscribe,
            auth_spf, auth_dkim, auth_dmarc, snoozed_until, scheduled_at, imap_uid,
            received_at, updated_at, version
          ) VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, 0, 0,
            ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?,
            ?, ?, 1
          )`,
        )
        .bind(
          id,
          input.mailboxId,
          threadId,
          input.rfcMessageId ?? null,
          input.inReplyTo ?? null,
          JSON.stringify(input.references ?? []),
          input.direction,
          input.status,
          input.folderId ?? null,
          input.fromName,
          input.fromAddress,
          JSON.stringify(input.to),
          JSON.stringify(input.cc ?? []),
          JSON.stringify(input.bcc ?? []),
          input.replyTo ?? null,
          input.subject,
          snippet,
          cappedTextBody,
          cappedHtmlBody,
          fromBool(Boolean(input.hasRemoteImages)),
          input.bodyR2Key ?? null,
          sizeBytes,
          fromBool(Boolean(input.read)),
          fromBool(Boolean(input.starred)),
          fromBool(Boolean(input.draft)),
          input.spamScore ?? 0,
          input.spamVerdict ?? "inbox",
          JSON.stringify(input.spamReasons ?? []),
          input.listUnsubscribe ?? null,
          input.authSpf ?? "none",
          input.authDkim ?? "none",
          input.authDmarc ?? "none",
          snoozedUntil,
          scheduledAt,
          imapUid,
          receivedAt,
          now,
        ),
      this.#db
        .prepare(
          `INSERT INTO ${ftsTable} (message_id, mailbox_id, subject, sender, recipients, body_text)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .bind(id, input.mailboxId, input.subject, senderText, recipientsText, cappedTextBody),
      this.#db
        .prepare(
          `INSERT OR REPLACE INTO mail_fts_map (message_id, slot, fts_rowid)
           VALUES (?, ?, last_insert_rowid())`,
        )
        .bind(id, ftsSlot),
    ];

    if (input.status !== "deleted" && sizeBytes > 0) {
      statements.push(
        this.#db
          .prepare(
            `UPDATE mailboxes
             SET storage_used_bytes = storage_used_bytes + ?, updated_at = ?
             WHERE id = ?`,
          )
          .bind(sizeBytes, now, input.mailboxId),
      );
    }

    const selectIdx = statements.length;
    statements.push(
      this.#db
        .prepare("SELECT * FROM mail_messages WHERE id = ? AND mailbox_id = ?")
        .bind(id, input.mailboxId),
    );

    const batchResults = await this.#db.batch(statements);

    if (input.labels && input.labels.length > 0) {
      await this.setMessageLabels(input.mailboxId, id, input.labels);
      const insertedWithLabels = await this.getMessageById(input.mailboxId, id);
      if (!insertedWithLabels) throw new Error("Failed to load inserted message.");
      return insertedWithLabels;
    }

    const insertedRow = (batchResults[selectIdx]?.results?.[0] ?? null) as RawMessageRow | null;
    if (!insertedRow) throw new Error("Failed to load inserted message.");
    return mapMessage(insertedRow, []);
  }

  /** Alias for `insertMessage`. */
  async createMessage(
    input: Parameters<MailRepository["insertMessage"]>[0],
  ): Promise<MailMessageRecord> {
    return this.insertMessage(input);
  }

  /** Alias for `insertMessage`. */
  async storeMessage(
    input: Parameters<MailRepository["insertMessage"]>[0],
  ): Promise<MailMessageRecord> {
    return this.insertMessage(input);
  }

  /**
   * Atomically creates a queued outbound send (`mail_messages`, FTS5 + `mail_fts_map`,
   * `mail_send_jobs`, and optional `mail_idempotency_keys`) inside ONE D1 `batch()` transaction (COST-04).
   * - Always stores honest initial status `'queued'` (never `'sent'`).
   * - Normalizes `scheduledAt` to canonical UTC ISO-8601.
   * - On concurrent duplicate `(mailboxId, idempotencyKey)`, the batch rolls back atomically
   *   so zero orphan messages, FTS entries, or duplicate sweepable `mail_send_jobs` survive.
   */
  async createQueuedSendAtomic(
    input: CreateQueuedSendAtomicInput,
  ): Promise<CreateQueuedSendAtomicResult> {
    const now = normalizeUtcIso(input.now) ?? nowIso();
    const scheduledAt = normalizeUtcIso(input.scheduledAt);
    const idempotencyKey =
      input.idempotencyKey && input.idempotencyKey.trim().length > 0
        ? input.idempotencyKey.trim()
        : null;

    const payloadHash = idempotencyKey
      ? (input.payloadHash ??
        (await sha256Hex(
          JSON.stringify({
            mailboxId: input.mailboxId,
            to: input.to,
            cc: input.cc ?? [],
            bcc: input.bcc ?? [],
            subject: input.subject,
            textBody: input.textBody,
            htmlBody: input.htmlBody ?? null,
            scheduledAt,
          }),
        )))
      : null;

    const loadWinningIdempotency = async (): Promise<CreateQueuedSendAtomicResult | null> => {
      if (!idempotencyKey) return null;
      const existing = await this.#db
        .prepare(
          `SELECT payload_hash, message_id, send_job_id, response_json
           FROM mail_idempotency_keys
           WHERE mailbox_id = ? AND idempotency_key = ? AND expires_at > ?`,
        )
        .bind(input.mailboxId, idempotencyKey, now)
        .first<{
          payload_hash: string;
          message_id: string;
          send_job_id: string;
          response_json: string;
        }>();
      if (!existing) return null;
      if (existing.payload_hash !== payloadHash) {
        throw new IdempotencyConflictError();
      }
      const message = await this.getMessageById(input.mailboxId, existing.message_id);
      const jobRow = await this.#db
        .prepare("SELECT * FROM mail_send_jobs WHERE id = ?")
        .bind(existing.send_job_id)
        .first<RawSendJobRow>();
      if (!message || !jobRow) {
        throw new Error("Idempotency record references missing message or send job.");
      }
      return {
        message,
        sendJob: mapSendJob(jobRow),
        replayed: true,
        responseJson: existing.response_json,
      };
    };

    const existingReplay = await loadWinningIdempotency();
    if (existingReplay) return existingReplay;

    const rateParams = input.sendRateLimit
      ? normalizeSendRateParams({
          userId: input.sendRateLimit.userId,
          mailboxId: input.mailboxId,
          recipientCount: input.to.length + (input.cc?.length ?? 0) + (input.bcc?.length ?? 0),
          perMinute: input.sendRateLimit.perMinute,
          perHour: input.sendRateLimit.perHour,
          perDay: input.sendRateLimit.perDay,
          now,
        })
      : null;

    const messageId = input.messageId ?? createId("msg");
    const sendJobId = input.sendJobId ?? createId("job");
    const threadId = input.threadId ?? createId("thr");
    const uniqueAttachmentIds = Array.from(
      new Set((input.attachmentIds ?? []).map((v) => v.trim()).filter(Boolean)),
    );
    const snippet = (input.snippet ?? input.textBody.replace(/\s+/g, " ").trim()).slice(0, 200);
    const cappedTextBody = truncateUtf8(input.textBody, MAIL_LIMITS.maxInlineBodyBytes);
    const cappedHtmlBody =
      input.htmlBody === undefined || input.htmlBody === null
        ? null
        : truncateUtf8(input.htmlBody, MAIL_LIMITS.maxInlineBodyBytes);
    // size_bytes keeps the FULL-input byte count for honest storage accounting.
    const sizeBytes =
      utf8ByteLength(input.textBody) + (input.htmlBody ? utf8ByteLength(input.htmlBody) : 0);
    const { uid: imapUid } = await this.assignImapUid(input.mailboxId);
    const ftsTable = await this.getActiveFtsTable();
    const ftsSlot: "a" | "b" = ftsTable === "mail_fts_b" ? "b" : "a";
    const senderText = `${input.fromName} ${input.fromAddress}`.trim();
    const recipientsText = [...input.to, ...(input.cc ?? [])].join(" ");
    const maxAttempts = Math.max(1, Math.trunc(input.maxAttempts ?? 5));
    const responseJson =
      input.responseJson ?? JSON.stringify({ messageId, sendJobId, status: "queued" });
    const nowMs = Date.parse(now);
    const expiresAt =
      normalizeUtcIso(input.idempotencyExpiresAt) ??
      new Date((Number.isNaN(nowMs) ? Date.now() : nowMs) + 24 * 60 * 60 * 1000).toISOString();

    const statements: D1PreparedStatement[] = [];
    if (idempotencyKey) {
      statements.push(
        this.#db
          .prepare(
            `DELETE FROM mail_idempotency_keys
             WHERE mailbox_id = ? AND idempotency_key = ? AND expires_at <= ?`,
          )
          .bind(input.mailboxId, idempotencyKey, now),
      );
    }

    statements.push(
      this.#db
        .prepare(
          `INSERT INTO mail_messages (
            id, mailbox_id, thread_id, rfc_message_id, in_reply_to, references_json,
            direction, status, prior_status, folder_id, from_name, from_address,
            to_json, cc_json, bcc_json, reply_to, subject, snippet, text_body, html_body,
            has_remote_images, body_r2_key, size_bytes, read, starred, draft, answered, forwarded,
            spam_score, spam_verdict, auth_spf, auth_dkim, auth_dmarc, snoozed_until, scheduled_at, imap_uid,
            received_at, updated_at, version
          ) VALUES (
            ?, ?, ?, ?, ?, ?, 'outbound', 'queued', NULL, NULL, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, 1, 0, 0, 0, 0,
            0, 'inbox', 'none', 'none', 'none', NULL, ?, ?,
            ?, ?, 1
          )`,
        )
        .bind(
          messageId,
          input.mailboxId,
          threadId,
          input.rfcMessageId ?? null,
          input.inReplyTo ?? null,
          JSON.stringify(input.references ?? []),
          input.fromName,
          input.fromAddress,
          JSON.stringify(input.to),
          JSON.stringify(input.cc ?? []),
          JSON.stringify(input.bcc ?? []),
          input.replyTo ?? null,
          input.subject,
          snippet,
          cappedTextBody,
          cappedHtmlBody,
          fromBool(Boolean(input.hasRemoteImages)),
          input.bodyR2Key ?? null,
          sizeBytes,
          scheduledAt,
          imapUid,
          now,
          now,
        ),
      this.#db
        .prepare(
          `INSERT INTO ${ftsTable} (message_id, mailbox_id, subject, sender, recipients, body_text)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          messageId,
          input.mailboxId,
          input.subject,
          senderText,
          recipientsText,
          cappedTextBody,
        ),
      this.#db
        .prepare(
          `INSERT OR REPLACE INTO mail_fts_map (message_id, slot, fts_rowid)
           VALUES (?, ?, last_insert_rowid())`,
        )
        .bind(messageId, ftsSlot),
      this.#db
        .prepare(
          `INSERT INTO mail_send_jobs (
            id, mailbox_id, message_id, idempotency_key, status, transport_id, scheduled_at,
            attempts, max_attempts, created_at, updated_at
          ) VALUES (?, ?, ?, ?, 'queued', ?, ?, 0, ?, ?, ?)`,
        )
        .bind(
          sendJobId,
          input.mailboxId,
          messageId,
          idempotencyKey,
          input.transportId ?? null,
          scheduledAt,
          maxAttempts,
          now,
          now,
        ),
      this.#db
        .prepare(
          `UPDATE mailboxes
           SET storage_used_bytes = storage_used_bytes + ?, updated_at = ?
           WHERE id = ?`,
        )
        .bind(sizeBytes, now, input.mailboxId),
    );

    if (idempotencyKey && payloadHash) {
      statements.push(
        this.#db
          .prepare(
            `INSERT INTO mail_idempotency_keys (
              id, mailbox_id, idempotency_key, payload_hash, message_id, send_job_id,
              response_json, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .bind(
            createId("idk"),
            input.mailboxId,
            idempotencyKey,
            payloadHash,
            messageId,
            sendJobId,
            responseJson,
            expiresAt,
            now,
          ),
      );
    }

    if (uniqueAttachmentIds.length > 0) {
      statements.push(
        ...this.#buildAtomicAttachmentBindStatements(
          input.mailboxId,
          uniqueAttachmentIds,
          messageId,
          now,
        ),
      );
    }

    if (rateParams) {
      statements.push(buildConditionalSendRateInsertStatement(this.#db, rateParams));
    }

    const msgSelectIdx = statements.length;
    statements.push(
      this.#db
        .prepare("SELECT * FROM mail_messages WHERE id = ? AND mailbox_id = ?")
        .bind(messageId, input.mailboxId),
    );
    const jobSelectIdx = statements.length;
    statements.push(this.#db.prepare("SELECT * FROM mail_send_jobs WHERE id = ?").bind(sendJobId));
    const attSelectIdx = uniqueAttachmentIds.length > 0 ? statements.length : -1;
    if (uniqueAttachmentIds.length > 0) {
      statements.push(
        this.#db
          .prepare("SELECT * FROM mail_attachments WHERE message_id = ? ORDER BY created_at ASC")
          .bind(messageId),
      );
    }

    let batchResults: D1Result<unknown>[];
    try {
      batchResults = await this.#db.batch(statements);
    } catch (err) {
      const rateConstraintHit = Boolean(rateParams) && isSendRateLimitConstraintError(err);
      const attachmentConstraintHit =
        uniqueAttachmentIds.length > 0 && isAttachmentBindingConstraintError(err);
      if (
        idempotencyKey &&
        (isIdempotencyUniqueError(err) || rateConstraintHit || attachmentConstraintHit)
      ) {
        const winner = await loadWinningIdempotency();
        if (winner) {
          return winner;
        }
      }
      if (attachmentConstraintHit) {
        throw new AttachmentBindingError(uniqueAttachmentIds.length, 0);
      }
      if (rateParams && rateConstraintHit) {
        const counts = await this.getSendRateCounts(
          rateParams.userId,
          rateParams.mailboxId,
          rateParams.nowMs,
        );
        throw new SendRateLimitExceededError({
          exceededWindow: resolveExceededSendRateWindow(
            counts,
            rateParams.recipientCount,
            rateParams.limits,
          ),
          counts,
          limits: rateParams.limits,
        });
      }
      throw err;
    }

    const msgRow = (batchResults[msgSelectIdx]?.results?.[0] ?? null) as RawMessageRow | null;
    const jobRow = (batchResults[jobSelectIdx]?.results?.[0] ?? null) as RawSendJobRow | null;
    if (!msgRow || !jobRow) {
      throw new Error("Failed to load created queued outbound send.");
    }
    const boundAttachments =
      attSelectIdx >= 0
        ? ((batchResults[attSelectIdx]?.results ?? []) as RawAttachmentRow[]).map(mapAttachment)
        : [];
    return {
      message: mapMessage(msgRow, []),
      sendJob: mapSendJob(jobRow),
      boundAttachments,
      replayed: false,
      responseJson,
    };
  }

  /**
   * Idempotent outbound send creation (delegates to atomic `createQueuedSendAtomic`):
   * - Always creates honest `'queued'` status (never `'sent'`).
   * - Replays identical `(mailboxId, idempotencyKey, payloadHash)` without duplicating messages/jobs.
   * - Rejects same key with mismatched payload via `IdempotencyConflictError`.
   */
  async sendWithIdempotency(input: {
    mailboxId: string;
    idempotencyKey: string;
    fromName: string;
    fromAddress: string;
    to: string[];
    cc?: string[];
    bcc?: string[];
    subject: string;
    textBody: string;
    htmlBody?: string | null;
    scheduledAt?: string | null;
    transportId?: string | null;
  }): Promise<{ message: MailMessageRecord; sendJob: MailSendJobRecord; replayed: boolean }> {
    const result = await this.createQueuedSendAtomic(input);
    return {
      message: result.message,
      sendJob: result.sendJob,
      replayed: result.replayed,
    };
  }

  /**
   * Atomically creates a DLP-held outbound send (`mail_messages` with `status = 'awaiting_dlp'`,
   * FTS5 + `mail_fts_map`, `mail_send_jobs` with `status = 'awaiting_dlp'`, `dlp_reviews` with
   * `status = 'pending'`, and optional `mail_idempotency_keys`) inside ONE D1 `batch()` (SEC-11).
   * Guarantees partial commits, orphan FTS entries, and duplicate DLP reviews are impossible.
   */
  async createHeldDlpSendAtomic(
    input: CreateHeldDlpSendAtomicInput,
  ): Promise<CreateHeldDlpSendAtomicResult> {
    const now = normalizeUtcIso(input.now) ?? nowIso();
    const scheduledAt = normalizeUtcIso(input.scheduledAt);
    const idempotencyKey =
      input.idempotencyKey && input.idempotencyKey.trim().length > 0
        ? input.idempotencyKey.trim()
        : null;

    const payloadHash = idempotencyKey
      ? (input.payloadHash ??
        (await sha256Hex(
          JSON.stringify({
            mailboxId: input.mailboxId,
            to: input.to,
            cc: input.cc ?? [],
            bcc: input.bcc ?? [],
            subject: input.subject,
            textBody: input.textBody,
            htmlBody: input.htmlBody ?? null,
            scheduledAt,
          }),
        )))
      : null;

    const loadWinningHeld = async (): Promise<CreateHeldDlpSendAtomicResult | null> => {
      if (!idempotencyKey) return null;
      const existing = await this.#db
        .prepare(
          `SELECT payload_hash, message_id, send_job_id, response_json
           FROM mail_idempotency_keys
           WHERE mailbox_id = ? AND idempotency_key = ? AND expires_at > ?`,
        )
        .bind(input.mailboxId, idempotencyKey, now)
        .first<{
          payload_hash: string;
          message_id: string;
          send_job_id: string;
          response_json: string;
        }>();
      if (!existing) return null;
      if (existing.payload_hash !== payloadHash) {
        throw new IdempotencyConflictError();
      }
      const message = await this.getMessageById(input.mailboxId, existing.message_id);
      const jobRow = await this.#db
        .prepare("SELECT * FROM mail_send_jobs WHERE id = ?")
        .bind(existing.send_job_id)
        .first<RawSendJobRow>();
      const reviewRow = await this.#db
        .prepare("SELECT * FROM dlp_reviews WHERE send_job_id = ? ORDER BY created_at DESC LIMIT 1")
        .bind(existing.send_job_id)
        .first<RawDlpReviewRow>();
      if (!message || !jobRow) {
        throw new Error("Idempotency record references missing held message or send job.");
      }
      return {
        message,
        sendJob: mapSendJob(jobRow),
        review: reviewRow ? mapDlpReview(reviewRow) : null,
        replayed: true,
        responseJson: existing.response_json,
      };
    };

    const existingReplay = await loadWinningHeld();
    if (existingReplay) return existingReplay;

    if (input.sendRateLimit) {
      await assertSendRateWithinLimits(
        this.#db,
        normalizeSendRateParams({
          userId: input.sendRateLimit.userId,
          mailboxId: input.mailboxId,
          recipientCount: input.to.length + (input.cc?.length ?? 0) + (input.bcc?.length ?? 0),
          perMinute: input.sendRateLimit.perMinute,
          perHour: input.sendRateLimit.perHour,
          perDay: input.sendRateLimit.perDay,
          now,
        }),
      );
    }

    const messageId = input.messageId ?? createId("msg");
    const sendJobId = input.sendJobId ?? createId("job");
    const reviewId = input.reviewId ?? createId("dlr");
    const threadId = input.threadId ?? createId("thr");
    const uniqueAttachmentIds = Array.from(
      new Set((input.attachmentIds ?? []).map((v) => v.trim()).filter(Boolean)),
    );
    const snippet = (input.snippet ?? input.textBody.replace(/\s+/g, " ").trim()).slice(0, 200);
    const cappedTextBody = truncateUtf8(input.textBody, MAIL_LIMITS.maxInlineBodyBytes);
    const cappedHtmlBody =
      input.htmlBody === undefined || input.htmlBody === null
        ? null
        : truncateUtf8(input.htmlBody, MAIL_LIMITS.maxInlineBodyBytes);
    // size_bytes keeps the FULL-input byte count for honest storage accounting.
    const sizeBytes =
      utf8ByteLength(input.textBody) + (input.htmlBody ? utf8ByteLength(input.htmlBody) : 0);
    const { uid: imapUid } = await this.assignImapUid(input.mailboxId);
    const ftsTable = await this.getActiveFtsTable();
    const ftsSlot: "a" | "b" = ftsTable === "mail_fts_b" ? "b" : "a";
    const senderText = `${input.fromName} ${input.fromAddress}`.trim();
    const recipientsText = [...input.to, ...(input.cc ?? [])].join(" ");
    const responseJson =
      input.responseJson ??
      input.buildResponseJson?.({ messageId, sendJobId, reviewId }) ??
      JSON.stringify({ status: "awaiting_dlp", messageId, sendJobId, reviewId });
    const nowMs = Date.parse(now);
    const expiresAt =
      normalizeUtcIso(input.idempotencyExpiresAt) ??
      new Date((Number.isNaN(nowMs) ? Date.now() : nowMs) + 24 * 60 * 60 * 1000).toISOString();

    const statements: D1PreparedStatement[] = [];
    if (idempotencyKey) {
      statements.push(
        this.#db
          .prepare(
            `DELETE FROM mail_idempotency_keys
             WHERE mailbox_id = ? AND idempotency_key = ? AND expires_at <= ?`,
          )
          .bind(input.mailboxId, idempotencyKey, now),
      );
    }

    statements.push(
      this.#db
        .prepare(
          `INSERT INTO mail_messages (
            id, mailbox_id, thread_id, rfc_message_id, in_reply_to, references_json,
            direction, status, prior_status, folder_id, from_name, from_address,
            to_json, cc_json, bcc_json, reply_to, subject, snippet, text_body, html_body,
            has_remote_images, body_r2_key, size_bytes, read, starred, draft, answered, forwarded,
            spam_score, spam_verdict, auth_spf, auth_dkim, auth_dmarc, snoozed_until, scheduled_at, imap_uid,
            received_at, updated_at, version
          ) VALUES (
            ?, ?, ?, ?, ?, ?, 'outbound', 'awaiting_dlp', NULL, NULL, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, 1, 0, 0, 0, 0,
            0, 'inbox', 'none', 'none', 'none', NULL, ?, ?,
            ?, ?, 1
          )`,
        )
        .bind(
          messageId,
          input.mailboxId,
          threadId,
          input.rfcMessageId ?? null,
          input.inReplyTo ?? null,
          JSON.stringify(input.references ?? []),
          input.fromName,
          input.fromAddress,
          JSON.stringify(input.to),
          JSON.stringify(input.cc ?? []),
          JSON.stringify(input.bcc ?? []),
          input.replyTo ?? null,
          input.subject,
          snippet,
          cappedTextBody,
          cappedHtmlBody,
          fromBool(Boolean(input.hasRemoteImages)),
          input.bodyR2Key ?? null,
          sizeBytes,
          scheduledAt,
          imapUid,
          now,
          now,
        ),
      this.#db
        .prepare(
          `INSERT INTO ${ftsTable} (message_id, mailbox_id, subject, sender, recipients, body_text)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          messageId,
          input.mailboxId,
          input.subject,
          senderText,
          recipientsText,
          cappedTextBody,
        ),
      this.#db
        .prepare(
          `INSERT OR REPLACE INTO mail_fts_map (message_id, slot, fts_rowid)
           VALUES (?, ?, last_insert_rowid())`,
        )
        .bind(messageId, ftsSlot),
      this.#db
        .prepare(
          `INSERT INTO mail_send_jobs (
            id, mailbox_id, message_id, idempotency_key, status, transport_id, scheduled_at,
            attempts, max_attempts, created_at, updated_at
          ) VALUES (?, ?, ?, ?, 'awaiting_dlp', ?, ?, 0, 5, ?, ?)`,
        )
        .bind(
          sendJobId,
          input.mailboxId,
          messageId,
          idempotencyKey,
          input.transportId ?? null,
          scheduledAt,
          now,
          now,
        ),
      this.#db
        .prepare(
          `INSERT INTO dlp_reviews (
            id, policy_id, send_job_id, mailbox_id, submitted_by_user_id, status,
            matched_rules_json, redacted_evidence_json, content_hash, created_at
          ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)`,
        )
        .bind(
          reviewId,
          input.policyId ?? null,
          sendJobId,
          input.mailboxId,
          input.submittedByUserId,
          JSON.stringify(input.matchedRules),
          input.redactedEvidenceJson ?? "{}",
          input.contentHash,
          now,
        ),
      this.#db
        .prepare(
          `UPDATE mailboxes
           SET storage_used_bytes = storage_used_bytes + ?, updated_at = ?
           WHERE id = ?`,
        )
        .bind(sizeBytes, now, input.mailboxId),
    );

    if (idempotencyKey && payloadHash) {
      statements.push(
        this.#db
          .prepare(
            `INSERT INTO mail_idempotency_keys (
              id, mailbox_id, idempotency_key, payload_hash, message_id, send_job_id,
              response_json, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .bind(
            createId("idk"),
            input.mailboxId,
            idempotencyKey,
            payloadHash,
            messageId,
            sendJobId,
            responseJson,
            expiresAt,
            now,
          ),
      );
    }

    if (uniqueAttachmentIds.length > 0) {
      statements.push(
        ...this.#buildAtomicAttachmentBindStatements(
          input.mailboxId,
          uniqueAttachmentIds,
          messageId,
          now,
        ),
      );
    }

    const msgSelectIdx = statements.length;
    statements.push(
      this.#db
        .prepare("SELECT * FROM mail_messages WHERE id = ? AND mailbox_id = ?")
        .bind(messageId, input.mailboxId),
    );
    const jobSelectIdx = statements.length;
    statements.push(this.#db.prepare("SELECT * FROM mail_send_jobs WHERE id = ?").bind(sendJobId));
    const reviewSelectIdx = statements.length;
    statements.push(this.#db.prepare("SELECT * FROM dlp_reviews WHERE id = ?").bind(reviewId));
    const attSelectIdx = uniqueAttachmentIds.length > 0 ? statements.length : -1;
    if (uniqueAttachmentIds.length > 0) {
      statements.push(
        this.#db
          .prepare("SELECT * FROM mail_attachments WHERE message_id = ? ORDER BY created_at ASC")
          .bind(messageId),
      );
    }

    let batchResults: D1Result<unknown>[];
    try {
      batchResults = await this.#db.batch(statements);
    } catch (err) {
      const attachmentConstraintHit =
        uniqueAttachmentIds.length > 0 && isAttachmentBindingConstraintError(err);
      if (idempotencyKey && (isIdempotencyUniqueError(err) || attachmentConstraintHit)) {
        const winner = await loadWinningHeld();
        if (winner) return winner;
      }
      if (attachmentConstraintHit) {
        throw new AttachmentBindingError(uniqueAttachmentIds.length, 0);
      }
      throw err;
    }

    const msgRow = (batchResults[msgSelectIdx]?.results?.[0] ?? null) as RawMessageRow | null;
    const jobRow = (batchResults[jobSelectIdx]?.results?.[0] ?? null) as RawSendJobRow | null;
    const reviewRow = (batchResults[reviewSelectIdx]?.results?.[0] ??
      null) as RawDlpReviewRow | null;
    if (!msgRow || !jobRow || !reviewRow) {
      throw new Error("Failed to load created held DLP send.");
    }
    const boundAttachments =
      attSelectIdx >= 0
        ? ((batchResults[attSelectIdx]?.results ?? []) as RawAttachmentRow[]).map(mapAttachment)
        : [];
    return {
      message: mapMessage(msgRow, []),
      sendJob: mapSendJob(jobRow),
      review: mapDlpReview(reviewRow),
      boundAttachments,
      replayed: false,
      responseJson,
    };
  }

  /**
   * Atomically updates both `mail_send_jobs` and `mail_messages` delivery outcome state inside
   * ONE D1 `batch()` transaction so job and message status never drift apart (COST-04).
   */
  async updateOutboundOutcomeAtomic(input: UpdateOutboundOutcomeAtomicInput): Promise<void> {
    const updatedAt = normalizeUtcIso(input.updatedAt) ?? normalizeUtcIso(input.sentAt) ?? nowIso();
    const nextAttemptAt = normalizeUtcIso(input.nextAttemptAt);
    const lastError = input.lastError ? input.lastError.slice(0, 500) : null;

    await this.#db.batch([
      this.#db
        .prepare(
          `UPDATE mail_send_jobs
           SET status = ?,
               provider_message_id = COALESCE(?, provider_message_id),
               last_error = ?,
               next_attempt_at = ?,
               updated_at = ?
           WHERE id = ?`,
        )
        .bind(
          input.jobStatus,
          input.providerMessageId ?? null,
          lastError,
          nextAttemptAt,
          updatedAt,
          input.jobId,
        ),
      this.#db
        .prepare(
          `UPDATE mail_messages
           SET status = ?, updated_at = ?, version = version + 1
           WHERE id = ? AND status != 'deleted'`,
        )
        .bind(input.messageStatus, updatedAt, input.messageId),
    ]);
  }

  async getMessageById(mailboxId: string, messageId: string): Promise<MailMessageRecord | null> {
    const row = await this.#db
      .prepare(
        "SELECT * FROM mail_messages WHERE mailbox_id = ? AND id = ? AND status != 'deleted'",
      )
      .bind(mailboxId, messageId)
      .first<RawMessageRow>();
    if (!row) return null;
    const labels = await this.getMessageLabels(row.id);
    return mapMessage(row, labels);
  }

  /**
   * Indexed inbound deduplication & RFC threading parent lookup (NEW-COST-02).
   * Backed by `idx_mail_messages_mailbox_rfc_id (mailbox_id, rfc_message_id)`.
   */
  async findMessagesByRfcMessageIds(
    mailboxId: string,
    rfcIds: string[],
  ): Promise<MailMessageRecord[]> {
    const uniqueIds = Array.from(new Set(rfcIds.map((id) => id.trim()).filter(Boolean)));
    if (uniqueIds.length === 0) return [];
    const chunkSize = 50;
    const rawRows: RawMessageRow[] = [];
    for (let i = 0; i < uniqueIds.length; i += chunkSize) {
      const chunk = uniqueIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(",");
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM mail_messages
           WHERE mailbox_id = ? AND rfc_message_id IN (${placeholders})
           ORDER BY received_at DESC, id DESC`,
        )
        .bind(mailboxId, ...chunk)
        .all<RawMessageRow>();
      rawRows.push(...results);
    }
    return this.#hydrateLabels(rawRows);
  }

  /**
   * Lightweight inbound threading/dedup projection selecting ONLY `id`, `thread_id`,
   * `rfc_message_id`, and `body_r2_key` (zero `text_body`, `html_body`, or label hydration)
   * using `idx_mail_messages_mailbox_rfc_id` in <=50-bind chunks (NEW-COST-02).
   */
  async findThreadStubsByRfcMessageIds(
    mailboxId: string,
    rfcIds: string[],
  ): Promise<MailThreadStub[]> {
    const uniqueIds = Array.from(new Set(rfcIds.map((id) => id.trim()).filter(Boolean)));
    if (uniqueIds.length === 0) return [];
    const chunkSize = 50;
    const stubs: MailThreadStub[] = [];
    for (let i = 0; i < uniqueIds.length; i += chunkSize) {
      const chunk = uniqueIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(",");
      const { results } = await this.#db
        .prepare(
          `SELECT id, thread_id, rfc_message_id, body_r2_key
           FROM mail_messages
           WHERE mailbox_id = ? AND rfc_message_id IN (${placeholders})
           ORDER BY received_at DESC, id DESC`,
        )
        .bind(mailboxId, ...chunk)
        .all<{
          id: string;
          thread_id: string;
          rfc_message_id: string;
          body_r2_key: string | null;
        }>();
      for (const row of results) {
        stubs.push({
          id: row.id,
          threadId: row.thread_id,
          rfcMessageId: row.rfc_message_id,
          bodyR2Key: row.body_r2_key,
        });
      }
    }
    return stubs;
  }

  /**
   * Fetches mailbox messages by IDs chunked into batches of <= 50 parameters so queries always
   * remain well under Cloudflare D1's 100-bind limit (NEW-COST-06).
   */
  async listMessagesByIdsChunked(
    mailboxId: string,
    ids: string[],
    options: { includeBody?: boolean } = {},
  ): Promise<MailMessageRecord[]> {
    const uniqueIds = Array.from(new Set(ids.map((id) => id.trim()).filter(Boolean)));
    if (uniqueIds.length === 0) return [];

    const selectColumns = options.includeBody === false ? MESSAGE_METADATA_COLUMNS : "m.*";
    const chunkSize = 50;
    const rawRows: RawMessageRow[] = [];

    for (let i = 0; i < uniqueIds.length; i += chunkSize) {
      const chunk = uniqueIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(",");
      const { results } = await this.#db
        .prepare(
          `SELECT ${selectColumns}
           FROM mail_messages m
           WHERE m.mailbox_id = ? AND m.status != 'deleted' AND m.id IN (${placeholders})`,
        )
        .bind(mailboxId, ...chunk)
        .all<RawMessageRow>();
      rawRows.push(...results);
    }

    const hydrated = await this.#hydrateLabels(rawRows);
    const byId = new Map(hydrated.map((m) => [m.id, m]));
    const ordered: MailMessageRecord[] = [];
    for (const id of uniqueIds) {
      const msg = byId.get(id);
      if (msg) ordered.push(msg);
    }
    return ordered;
  }

  /**
   * Direct attachment lookup by R2 object key backed by unique index `idx_mail_attachments_r2_key` (NEW-COST-08).
   */
  async getAttachmentByR2Key(r2Key: string): Promise<MailAttachmentRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM mail_attachments WHERE r2_key = ?")
      .bind(r2Key)
      .first<RawAttachmentRow>();
    return row ? mapAttachment(row) : null;
  }

  async listMessages(input: {
    mailboxId: string;
    status?: MailMessageStatus;
    statuses?: MailMessageStatus[];
    folderId?: string | null;
    label?: string;
    unreadOnly?: boolean;
    starredOnly?: boolean;
    snoozedOnly?: boolean;
    excludeSnoozed?: boolean;
    excludeTrashed?: boolean;
    threadId?: string;
    q?: string;
    limit?: number;
    cursor?: string;
    /** When `false`, omits `text_body` and `html_body` from the D1 SELECT to reduce row transfer size. Defaults to `true`. */
    includeBody?: boolean;
  }): Promise<{ items: MailMessageRecord[]; nextCursor: string | null }> {
    const limit = Math.min(Math.max(input.limit ?? 50, 1), 100);
    const clauses = ["m.mailbox_id = ?", "m.status != 'deleted'"];
    const params: unknown[] = [input.mailboxId];
    let joinSql = "";
    const now = nowIso();

    if (input.q && input.q.trim().length > 0) {
      const parsed = parseMailSearchQuery(input.q);
      const ftsTable = await this.getActiveFtsTable();
      const built = buildMailQueryClauses(parsed, ftsTable, input.mailboxId);
      joinSql = built.joinSql;
      clauses.push(...built.clauses);
      params.push(...built.params);
    }

    if (input.status) {
      clauses.push("m.status = ?");
      params.push(input.status);
    } else if (input.statuses && input.statuses.length > 0) {
      clauses.push(`m.status IN (${input.statuses.map(() => "?").join(", ")})`);
      params.push(...input.statuses);
    }
    if (input.excludeTrashed) {
      clauses.push("m.status != 'trashed'");
    }
    if (input.folderId === null) {
      clauses.push("m.folder_id IS NULL");
    } else if (input.folderId) {
      clauses.push("m.folder_id = ?");
      params.push(input.folderId);
    }
    if (input.unreadOnly) {
      clauses.push("m.read = 0");
    }
    if (input.starredOnly) {
      clauses.push("m.starred = 1");
    }
    if (input.snoozedOnly) {
      clauses.push("m.snoozed_until IS NOT NULL AND m.snoozed_until > ?");
      params.push(now);
    } else if (input.excludeSnoozed) {
      clauses.push("(m.snoozed_until IS NULL OR m.snoozed_until <= ?)");
      params.push(now);
    }
    if (input.threadId) {
      clauses.push("m.thread_id = ?");
      params.push(input.threadId);
    }
    if (input.label) {
      clauses.push(
        `EXISTS (
          SELECT 1 FROM mail_message_labels ml
          INNER JOIN mail_labels l ON l.id = ml.label_id
          WHERE ml.message_id = m.id AND l.mailbox_id = m.mailbox_id AND l.name = ?
        )`,
      );
      params.push(input.label.trim().toLowerCase());
    }
    if (input.cursor) {
      const [cursorTs, cursorId] = input.cursor.split("|");
      if (cursorTs && cursorId) {
        clauses.push("(m.received_at < ? OR (m.received_at = ? AND m.id < ?))");
        params.push(cursorTs, cursorTs, cursorId);
      }
    }

    const selectColumns = input.includeBody === false ? MESSAGE_METADATA_COLUMNS : "m.*";
    const sql = `SELECT ${selectColumns} FROM mail_messages m
      ${joinSql}
      WHERE ${clauses.join(" AND ")}
      ORDER BY m.received_at DESC, m.id DESC
      LIMIT ?`;
    params.push(limit + 1);

    const { results } = await this.#db
      .prepare(sql)
      .bind(...params)
      .all<RawMessageRow>();
    const hasMore = results.length > limit;
    const pageRows = hasMore ? results.slice(0, limit) : results;
    const items = await this.#hydrateLabels(pageRows);
    const last = pageRows[pageRows.length - 1];
    const nextCursor = hasMore && last ? `${last.received_at}|${last.id}` : null;
    return { items, nextCursor };
  }

  async listThreadMessages(mailboxId: string, threadId: string): Promise<MailMessageRecord[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM mail_messages
         WHERE mailbox_id = ? AND thread_id = ? AND status != 'deleted'
         ORDER BY received_at ASC, id ASC`,
      )
      .bind(mailboxId, threadId)
      .all<RawMessageRow>();
    return this.#hydrateLabels(results);
  }

  /**
   * Full-text search backed by active FTS5 slot (`mail_fts_a` / `mail_fts_b`)
   * with structured `label:`, `from:`, `to:`, `subject:`, `is:`, `has:attachment`,
   * `after:`, `before:`, quoted phrases, and `-negated` filters.
   */
  async searchMessages(
    mailboxId: string,
    query: string,
    options: { limit?: number; includeBody?: boolean } = {},
  ): Promise<MailMessageRecord[]> {
    const limit = Math.min(Math.max(options.limit ?? 50, 1), 100);
    const parsed = parseMailSearchQuery(query);
    const ftsTable = await this.getActiveFtsTable();
    const built = buildMailQueryClauses(parsed, ftsTable, mailboxId);

    const clauses = ["m.mailbox_id = ?", "m.status != 'deleted'", ...built.clauses];
    const params: unknown[] = [mailboxId, ...built.params, limit];

    const selectColumns = options.includeBody === false ? MESSAGE_METADATA_COLUMNS : "m.*";
    const sql = `SELECT ${selectColumns} FROM mail_messages m
      ${built.joinSql}
      WHERE ${clauses.join(" AND ")}
      ORDER BY m.received_at DESC, m.id DESC
      LIMIT ?`;

    const { results } = await this.#db
      .prepare(sql)
      .bind(...params)
      .all<RawMessageRow>();
    return this.#hydrateLabels(results);
  }

  async updateMessage(
    mailboxId: string,
    messageId: string,
    patch: {
      read?: boolean;
      starred?: boolean;
      answered?: boolean;
      forwarded?: boolean;
      status?: MailMessageStatus;
      folderId?: string | null;
      snoozedUntil?: string | null;
      labels?: string[];
      subject?: string;
      textBody?: string;
      htmlBody?: string | null;
      bodyR2Key?: string | null;
      snippet?: string;
    },
  ): Promise<MailMessageRecord | null> {
    const existing = await this.getMessageById(mailboxId, messageId);
    if (!existing) return null;

    const nextStatus = patch.status ?? existing.status;
    if (nextStatus === "deleted") {
      await this.assertMessagesNotOnLegalHold(mailboxId, [messageId]);
    }
    let nextPriorStatus = existing.priorStatus;
    let nextSnoozedUntil =
      patch.snoozedUntil !== undefined ? patch.snoozedUntil : existing.snoozedUntil;

    if (patch.status === "trashed" && existing.status !== "trashed") {
      nextPriorStatus = existing.status;
      nextSnoozedUntil = null;
    }

    const nextSubject = patch.subject ?? existing.subject;
    const bodyUpdated =
      patch.textBody !== undefined || patch.htmlBody !== undefined || patch.bodyR2Key !== undefined;
    const nextTextBody =
      patch.textBody !== undefined
        ? truncateUtf8(patch.textBody, MAIL_LIMITS.maxInlineBodyBytes)
        : existing.textBody;
    const nextHtmlBody =
      patch.htmlBody !== undefined
        ? patch.htmlBody === null
          ? null
          : truncateUtf8(patch.htmlBody, MAIL_LIMITS.maxInlineBodyBytes)
        : existing.htmlBody;
    const nextBodyR2Key = patch.bodyR2Key !== undefined ? patch.bodyR2Key : existing.bodyR2Key;
    const nextSnippet =
      patch.snippet !== undefined
        ? patch.snippet
        : patch.textBody !== undefined
          ? nextTextBody.replace(/\s+/g, " ").trim().slice(0, 200)
          : existing.snippet;

    const whereClause =
      nextStatus === "deleted"
        ? `WHERE id = ? AND mailbox_id = ? AND ${SQL_MAIL_MESSAGE_NOT_ON_LEGAL_HOLD}`
        : `WHERE id = ? AND mailbox_id = ?`;

    const updateSql = bodyUpdated
      ? `UPDATE mail_messages SET
          read = ?,
          starred = ?,
          answered = ?,
          forwarded = ?,
          status = ?,
          prior_status = ?,
          folder_id = ?,
          snoozed_until = ?,
          subject = ?,
          snippet = ?,
          text_body = ?,
          html_body = ?,
          body_r2_key = ?,
          updated_at = ?,
          version = version + 1
         ${whereClause}`
      : `UPDATE mail_messages SET
          read = ?,
          starred = ?,
          answered = ?,
          forwarded = ?,
          status = ?,
          prior_status = ?,
          folder_id = ?,
          snoozed_until = ?,
          subject = ?,
          snippet = ?,
          updated_at = ?,
          version = version + 1
         ${whereClause}`;

    const updateParams = bodyUpdated
      ? [
          fromBool(patch.read ?? existing.read),
          fromBool(patch.starred ?? existing.starred),
          fromBool(patch.answered ?? existing.answered),
          fromBool(patch.forwarded ?? existing.forwarded),
          nextStatus,
          nextPriorStatus,
          patch.folderId !== undefined ? patch.folderId : existing.folderId,
          nextSnoozedUntil,
          nextSubject,
          nextSnippet,
          nextTextBody,
          nextHtmlBody,
          nextBodyR2Key,
          nowIso(),
          messageId,
          mailboxId,
        ]
      : [
          fromBool(patch.read ?? existing.read),
          fromBool(patch.starred ?? existing.starred),
          fromBool(patch.answered ?? existing.answered),
          fromBool(patch.forwarded ?? existing.forwarded),
          nextStatus,
          nextPriorStatus,
          patch.folderId !== undefined ? patch.folderId : existing.folderId,
          nextSnoozedUntil,
          nextSubject,
          nextSnippet,
          nowIso(),
          messageId,
          mailboxId,
        ];

    const updateRes = await this.#db
      .prepare(updateSql)
      .bind(...updateParams)
      .run();

    if (nextStatus === "deleted" && (updateRes.meta.changes ?? 0) === 0) {
      const stillPresent = await this.#db
        .prepare("SELECT id FROM mail_messages WHERE id = ? AND mailbox_id = ?")
        .bind(messageId, mailboxId)
        .first<{ id: string }>();
      if (stillPresent) {
        await this.assertMessagesNotOnLegalHold(mailboxId, [messageId]);
        throw new LegalHoldActiveError(mailboxId, ["legal_hold_active"]);
      }
      return null;
    }

    if (patch.labels !== undefined) {
      await this.setMessageLabels(mailboxId, messageId, patch.labels);
    }

    if (nextStatus === "deleted") {
      await this.removeMessageFromFts(messageId);
      return null;
    }

    const updated = await this.getMessageById(mailboxId, messageId);
    if (updated && (patch.subject !== undefined || patch.textBody !== undefined)) {
      await this.indexMessageInFts(updated, { isNew: false });
    }
    return updated;
  }

  /**
   * Atomically purges a message in a single D1 `batch()` deriving cleanup keys and
   * reclaimed bytes strictly from the live transactional snapshot:
   *  1. Reads the live `mail_messages` and `mail_attachments` rows inside the transaction (fenced by legal holds).
   *  2. Enqueues body + attachment R2 keys into durable `r2_cleanup_outbox` (fenced by legal holds).
   *  3. Decrements `mailboxes.storage_used_bytes` from the live transactional rows (fenced by legal holds).
   *  4. Removes FTS5 entries from both slots via `mail_fts_map` (fenced by legal holds).
   *  5. Deletes the `mail_messages` row (cascading `mail_attachments`, fenced by legal holds).
   *
   * Callers should only attempt immediate R2 deletion AFTER this returns `deleted: true`,
   * clearing succeeded keys from `r2_cleanup_outbox` and leaving failed keys for cron retry.
   */
  async purgeMessageAtomic(
    mailboxId: string,
    messageId: string,
    reason = "user_purge",
  ): Promise<{
    deleted: boolean;
    bodyR2Key: string | null;
    attachmentR2Keys: string[];
    reclaimedBytes: number;
  }> {
    await this.assertMessagesNotOnLegalHold(mailboxId, [messageId]);

    const batchNow = nowIso();
    const results = await this.#db.batch([
      this.#db
        .prepare(
          `SELECT mail_messages.body_r2_key, mail_messages.size_bytes
           FROM mail_messages
           WHERE mail_messages.id = ? AND mail_messages.mailbox_id = ?
             AND ${SQL_MAIL_MESSAGE_NOT_ON_LEGAL_HOLD}`,
        )
        .bind(messageId, mailboxId),
      this.#db
        .prepare(
          `SELECT a.r2_key, a.size_bytes
           FROM mail_attachments a
           INNER JOIN mail_messages ON mail_messages.id = a.message_id
           WHERE a.message_id = ? AND mail_messages.mailbox_id = ?
             AND ${SQL_MAIL_MESSAGE_NOT_ON_LEGAL_HOLD}`,
        )
        .bind(messageId, mailboxId),
      this.#db
        .prepare(
          `INSERT OR IGNORE INTO r2_cleanup_outbox (id, bucket, r2_key, reason, created_at)
           SELECT 'r2c_' || lower(hex(randomblob(8))), 'mail', mail_messages.body_r2_key, ?, ?
           FROM mail_messages
           WHERE mail_messages.id = ? AND mail_messages.mailbox_id = ?
             AND mail_messages.body_r2_key IS NOT NULL
             AND mail_messages.body_r2_key != ''
             AND ${SQL_MAIL_MESSAGE_NOT_ON_LEGAL_HOLD}`,
        )
        .bind(reason, batchNow, messageId, mailboxId),
      this.#db
        .prepare(
          `INSERT OR IGNORE INTO r2_cleanup_outbox (id, bucket, r2_key, reason, created_at)
           SELECT 'r2c_' || lower(hex(randomblob(8))), 'mail', a.r2_key, ?, ?
           FROM mail_attachments a
           INNER JOIN mail_messages ON mail_messages.id = a.message_id
           WHERE a.message_id = ? AND mail_messages.mailbox_id = ?
             AND a.r2_key IS NOT NULL
             AND a.r2_key != ''
             AND ${SQL_MAIL_MESSAGE_NOT_ON_LEGAL_HOLD}`,
        )
        .bind(reason, batchNow, messageId, mailboxId),
      this.#db
        .prepare(
          `UPDATE mailboxes
           SET storage_used_bytes = MAX(
                 0,
                 storage_used_bytes - (
                   SELECT COALESCE(m.size_bytes, 0) + COALESCE((
                     SELECT SUM(a.size_bytes) FROM mail_attachments a WHERE a.message_id = m.id
                   ), 0)
                   FROM mail_messages m
                   WHERE m.id = ? AND m.mailbox_id = ?
                 )
               ),
               updated_at = ?
           WHERE id = ?
             AND EXISTS (
               SELECT 1 FROM mail_messages
               WHERE mail_messages.id = ? AND mail_messages.mailbox_id = ?
                 AND ${SQL_MAIL_MESSAGE_NOT_ON_LEGAL_HOLD}
             )`,
        )
        .bind(messageId, mailboxId, batchNow, mailboxId, messageId, mailboxId),
      this.#db
        .prepare(
          `DELETE FROM mail_fts_a
           WHERE rowid = (
             SELECT fm.fts_rowid FROM mail_fts_map fm
             INNER JOIN mail_messages ON mail_messages.id = fm.message_id
             WHERE fm.message_id = ? AND fm.slot = 'a' AND mail_messages.mailbox_id = ?
               AND ${SQL_MAIL_MESSAGE_NOT_ON_LEGAL_HOLD}
           )`,
        )
        .bind(messageId, mailboxId),
      this.#db
        .prepare(
          `DELETE FROM mail_fts_b
           WHERE rowid = (
             SELECT fm.fts_rowid FROM mail_fts_map fm
             INNER JOIN mail_messages ON mail_messages.id = fm.message_id
             WHERE fm.message_id = ? AND fm.slot = 'b' AND mail_messages.mailbox_id = ?
               AND ${SQL_MAIL_MESSAGE_NOT_ON_LEGAL_HOLD}
           )`,
        )
        .bind(messageId, mailboxId),
      this.#db
        .prepare(
          `DELETE FROM mail_messages
           WHERE id = ? AND mailbox_id = ?
             AND ${SQL_MAIL_MESSAGE_NOT_ON_LEGAL_HOLD}`,
        )
        .bind(messageId, mailboxId),
    ]);

    const deleted = (results[7]?.meta.changes ?? 0) > 0;
    if (!deleted) {
      const stillPresent = await this.#db
        .prepare("SELECT id FROM mail_messages WHERE id = ? AND mailbox_id = ?")
        .bind(messageId, mailboxId)
        .first<{ id: string }>();
      if (stillPresent) {
        await this.assertMessagesNotOnLegalHold(mailboxId, [messageId]);
        throw new LegalHoldActiveError(mailboxId, ["legal_hold_active"]);
      }
      return { deleted: false, bodyR2Key: null, attachmentR2Keys: [], reclaimedBytes: 0 };
    }

    const msgRows = (results[0]?.results ?? []) as Array<{
      body_r2_key: string | null;
      size_bytes: number;
    }>;
    const attRows = (results[1]?.results ?? []) as Array<{
      r2_key: string;
      size_bytes: number;
    }>;
    const deletedMsg = msgRows[0];
    const bodyR2Key =
      deletedMsg?.body_r2_key && deletedMsg.body_r2_key.length > 0 ? deletedMsg.body_r2_key : null;
    const attachmentR2Keys = attRows.map((r) => r.r2_key).filter((k) => Boolean(k));
    const attachmentBytes = attRows.reduce((sum, r) => sum + (Number(r.size_bytes) || 0), 0);
    const reclaimedBytes = (Number(deletedMsg?.size_bytes) || 0) + attachmentBytes;

    return {
      deleted: true,
      bodyR2Key,
      attachmentR2Keys,
      reclaimedBytes,
    };
  }

  async isBodyR2KeyReferenced(r2Key: string): Promise<boolean> {
    if (!r2Key) return false;
    const row = await this.#db
      .prepare(
        `SELECT 1 AS found FROM mail_messages WHERE body_r2_key = ?
         UNION ALL
         SELECT 1 AS found FROM mail_drafts WHERE body_r2_key = ?
         LIMIT 1`,
      )
      .bind(r2Key, r2Key)
      .first<{ found: number }>();
    return Boolean(row);
  }

  async enqueueR2CleanupOutbox(
    bucket: "mail" | "backup",
    r2Key: string,
    reason = "cleanup",
  ): Promise<void> {
    if (!r2Key) return;
    await this.#db
      .prepare(
        `INSERT OR IGNORE INTO r2_cleanup_outbox (id, bucket, r2_key, reason, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .bind(createId("r2c"), bucket, r2Key, reason, nowIso())
      .run();
  }

  async clearR2CleanupOutboxByKeys(bucket: "mail" | "backup", r2Keys: string[]): Promise<void> {
    const uniqueKeys = Array.from(new Set(r2Keys.filter((k) => Boolean(k))));
    if (uniqueKeys.length === 0) return;
    const chunkSize = 50;
    for (let i = 0; i < uniqueKeys.length; i += chunkSize) {
      const chunk = uniqueKeys.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(", ");
      await this.#db
        .prepare(`DELETE FROM r2_cleanup_outbox WHERE bucket = ? AND r2_key IN (${placeholders})`)
        .bind(bucket, ...chunk)
        .run();
    }
  }

  /**
   * Permanently deletes a message and removes its FTS5 entry via O(1) `mail_fts_map` rowid lookup
   * atomically in a single D1 `batch()` (NEW-COST-01).
   * Enforces active legal-hold fencing, durable R2 cleanup outbox enqueue, and retry-safe quota accounting.
   */
  async deleteMessage(mailboxId: string, messageId: string): Promise<boolean> {
    const res = await this.purgeMessageAtomic(mailboxId, messageId, "user_delete");
    return res.deleted;
  }

  async getFolderSummaries(mailboxId: string): Promise<MailFolderSummary[]> {
    const now = nowIso();
    const { results: counts } = await this.#db
      .prepare(
        `SELECT 'msg' AS row_kind,
                status,
                folder_id,
                CASE WHEN snoozed_until IS NOT NULL AND snoozed_until > ? THEN 1 ELSE 0 END AS is_snoozed,
                COUNT(*) AS total,
                COALESCE(SUM(CASE WHEN read = 0 THEN 1 ELSE 0 END), 0) AS unread,
                COALESCE(SUM(CASE WHEN starred = 1 AND status != 'trashed' THEN 1 ELSE 0 END), 0) AS starred_total,
                COALESCE(SUM(CASE WHEN starred = 1 AND status != 'trashed' AND read = 0 THEN 1 ELSE 0 END), 0) AS starred_unread
         FROM mail_messages
         WHERE mailbox_id = ? AND status != 'deleted'
         GROUP BY status, folder_id, is_snoozed
         UNION ALL
         SELECT 'drafts' AS row_kind,
                'draft' AS status,
                NULL AS folder_id,
                0 AS is_snoozed,
                COUNT(*) AS total,
                0 AS unread,
                0 AS starred_total,
                0 AS starred_unread
         FROM mail_drafts
         WHERE mailbox_id = ?`,
      )
      .bind(now, mailboxId, mailboxId)
      .all<{
        row_kind: "msg" | "drafts";
        status: string;
        folder_id: string | null;
        is_snoozed: number;
        total: number;
        unread: number;
        starred_total: number;
        starred_unread: number;
      }>();

    const byStatus = new Map<string, { total: number; unread: number }>();
    const byFolder = new Map<string, { total: number; unread: number }>();
    const inboxCounts = { total: 0, unread: 0 };
    const starredCounts = { total: 0, unread: 0 };
    const snoozedCounts = { total: 0, unread: 0 };
    let draftTableCount = 0;

    for (const row of counts) {
      if (row.row_kind === "drafts") {
        draftTableCount += row.total;
        continue;
      }

      starredCounts.total += row.starred_total;
      starredCounts.unread += row.starred_unread;

      if (row.is_snoozed === 1 && row.status !== "trashed") {
        snoozedCounts.total += row.total;
        snoozedCounts.unread += row.unread;
      }

      if (row.status === "received") {
        if (row.folder_id === null && row.is_snoozed === 0) {
          inboxCounts.total += row.total;
          inboxCounts.unread += row.unread;
        }
      } else {
        const statusEntry = byStatus.get(row.status) ?? { total: 0, unread: 0 };
        statusEntry.total += row.total;
        statusEntry.unread += row.unread;
        byStatus.set(row.status, statusEntry);
      }

      if (row.folder_id !== null) {
        const folderEntry = byFolder.get(row.folder_id) ?? { total: 0, unread: 0 };
        folderEntry.total += row.total;
        folderEntry.unread += row.unread;
        byFolder.set(row.folder_id, folderEntry);
      }
    }

    const legacyDrafts = byStatus.get("draft");
    const draftsCounts = {
      total: draftTableCount + (legacyDrafts?.total ?? 0),
      unread: legacyDrafts?.unread ?? 0,
    };

    const summaries: MailFolderSummary[] = [
      {
        id: "inbox",
        name: "Inbox",
        kind: "system",
        unreadCount: inboxCounts.unread,
        totalCount: inboxCounts.total,
      },
      {
        id: "starred",
        name: "Starred",
        kind: "system",
        unreadCount: starredCounts.unread,
        totalCount: starredCounts.total,
      },
      {
        id: "snoozed",
        name: "Snoozed",
        kind: "system",
        unreadCount: snoozedCounts.unread,
        totalCount: snoozedCounts.total,
      },
      {
        id: "sent",
        name: "Sent",
        kind: "system",
        unreadCount: (byStatus.get("sent")?.unread ?? 0) + (byStatus.get("queued")?.unread ?? 0),
        totalCount: (byStatus.get("sent")?.total ?? 0) + (byStatus.get("queued")?.total ?? 0),
      },
      {
        id: "drafts",
        name: "Drafts",
        kind: "system",
        unreadCount: draftsCounts.unread,
        totalCount: draftsCounts.total,
      },
      {
        id: "archived",
        name: "Archive",
        kind: "system",
        unreadCount: byStatus.get("archived")?.unread ?? 0,
        totalCount: byStatus.get("archived")?.total ?? 0,
      },
      {
        id: "spam",
        name: "Spam",
        kind: "system",
        unreadCount: byStatus.get("spam")?.unread ?? 0,
        totalCount: byStatus.get("spam")?.total ?? 0,
      },
      {
        id: "trashed",
        name: "Trash",
        kind: "system",
        unreadCount: byStatus.get("trashed")?.unread ?? 0,
        totalCount: byStatus.get("trashed")?.total ?? 0,
      },
    ];

    const customFolders = await this.listFolders(mailboxId);
    for (const folder of customFolders) {
      const c = byFolder.get(folder.id);
      summaries.push({
        id: folder.id,
        name: folder.name,
        kind: "custom",
        color: folder.color,
        unreadCount: c?.unread ?? 0,
        totalCount: c?.total ?? 0,
      });
    }

    return summaries;
  }

  /** Alias for `getFolderSummaries` backed by a single grouped count query. */
  async getFolderCounts(mailboxId: string): Promise<MailFolderSummary[]> {
    return this.getFolderSummaries(mailboxId);
  }

  // ---- Rules, Templates, Personal Contacts ----

  async createMailRule(input: {
    id?: string;
    mailboxId: string;
    name: string;
    priority?: number;
    matchField: MailRuleRecord["matchField"];
    matchOperator: MailRuleRecord["matchOperator"];
    matchValue: string;
    action: MailRuleRecord["action"];
    actionTarget?: string | null;
  }): Promise<MailRuleRecord> {
    const id = input.id ?? createId("rul");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO mail_rules (
          id, mailbox_id, name, priority, match_field, match_operator, match_value,
          action, action_target, enabled, hit_count, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?)`,
      )
      .bind(
        id,
        input.mailboxId,
        input.name,
        input.priority ?? 100,
        input.matchField,
        input.matchOperator,
        input.matchValue,
        input.action,
        input.actionTarget ?? null,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM mail_rules WHERE id = ?")
      .bind(id)
      .first<RawRuleRow>();
    if (!row) throw new Error("Failed to load created mail rule.");
    return mapRule(row);
  }

  async listMailRules(mailboxId: string): Promise<MailRuleRecord[]> {
    const { results } = await this.#db
      .prepare(
        "SELECT * FROM mail_rules WHERE mailbox_id = ? ORDER BY priority DESC, created_at ASC",
      )
      .bind(mailboxId)
      .all<RawRuleRow>();
    return results.map(mapRule);
  }

  async listEnabledMailboxRules(mailboxId: string): Promise<MailRuleRecord[]> {
    const { results } = await this.#db
      .prepare(
        "SELECT * FROM mail_rules WHERE mailbox_id = ? AND enabled = 1 ORDER BY priority DESC, created_at ASC",
      )
      .bind(mailboxId)
      .all<RawRuleRow>();
    return results.map(mapRule);
  }

  async getMailRuleById(mailboxId: string, ruleId: string): Promise<MailRuleRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM mail_rules WHERE id = ? AND mailbox_id = ?")
      .bind(ruleId, mailboxId)
      .first<RawRuleRow>();
    return row ? mapRule(row) : null;
  }

  async updateMailRule(
    mailboxId: string,
    ruleId: string,
    patch: {
      name?: string;
      priority?: number;
      matchField?: MailRuleRecord["matchField"];
      matchOperator?: MailRuleRecord["matchOperator"];
      matchValue?: string;
      action?: MailRuleRecord["action"];
      actionTarget?: string | null;
      enabled?: boolean;
    },
  ): Promise<MailRuleRecord | null> {
    const existing = await this.getMailRuleById(mailboxId, ruleId);
    if (!existing) return null;
    await this.#db
      .prepare(
        `UPDATE mail_rules SET
          name = ?,
          priority = ?,
          match_field = ?,
          match_operator = ?,
          match_value = ?,
          action = ?,
          action_target = ?,
          enabled = ?
         WHERE id = ? AND mailbox_id = ?`,
      )
      .bind(
        patch.name !== undefined ? patch.name.trim() : existing.name,
        patch.priority ?? existing.priority,
        patch.matchField ?? existing.matchField,
        patch.matchOperator ?? existing.matchOperator,
        patch.matchValue ?? existing.matchValue,
        patch.action ?? existing.action,
        patch.actionTarget !== undefined ? patch.actionTarget : existing.actionTarget,
        fromBool(patch.enabled ?? existing.enabled),
        ruleId,
        mailboxId,
      )
      .run();
    return this.getMailRuleById(mailboxId, ruleId);
  }

  async updateMailRuleHit(ruleId: string): Promise<boolean> {
    const res = await this.#db
      .prepare("UPDATE mail_rules SET hit_count = hit_count + 1, last_matched_at = ? WHERE id = ?")
      .bind(nowIso(), ruleId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async createTemplate(input: {
    id?: string;
    mailboxId: string;
    name: string;
    subject: string;
    textBody: string;
    htmlBody?: string | null;
  }): Promise<MailTemplateRecord> {
    const id = input.id ?? createId("tpl");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO mail_templates (id, mailbox_id, name, subject, text_body, html_body, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.mailboxId,
        input.name.trim(),
        input.subject,
        input.textBody,
        input.htmlBody ?? null,
        now,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM mail_templates WHERE id = ?")
      .bind(id)
      .first<RawTemplateRow>();
    if (!row) throw new Error("Failed to load created template.");
    return mapTemplate(row);
  }

  async listTemplates(mailboxId: string): Promise<MailTemplateRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM mail_templates WHERE mailbox_id = ? ORDER BY name ASC")
      .bind(mailboxId)
      .all<RawTemplateRow>();
    return results.map(mapTemplate);
  }

  async getTemplateById(mailboxId: string, templateId: string): Promise<MailTemplateRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM mail_templates WHERE id = ? AND mailbox_id = ?")
      .bind(templateId, mailboxId)
      .first<RawTemplateRow>();
    return row ? mapTemplate(row) : null;
  }

  async updateTemplate(
    mailboxId: string,
    templateId: string,
    patch: {
      name?: string;
      subject?: string;
      textBody?: string;
      htmlBody?: string | null;
    },
  ): Promise<MailTemplateRecord | null> {
    const existing = await this.getTemplateById(mailboxId, templateId);
    if (!existing) return null;
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE mail_templates SET
          name = ?,
          subject = ?,
          text_body = ?,
          html_body = ?,
          updated_at = ?
         WHERE id = ? AND mailbox_id = ?`,
      )
      .bind(
        patch.name !== undefined ? patch.name.trim() : existing.name,
        patch.subject ?? existing.subject,
        patch.textBody ?? existing.textBody,
        patch.htmlBody !== undefined ? patch.htmlBody : existing.htmlBody,
        now,
        templateId,
        mailboxId,
      )
      .run();
    return this.getTemplateById(mailboxId, templateId);
  }

  async deleteTemplate(mailboxId: string, templateId: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM mail_templates WHERE id = ? AND mailbox_id = ?")
      .bind(templateId, mailboxId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  // ---- Drafts CRUD (with optimistic revision concurrency) ----

  async listDrafts(mailboxId: string, limit = 500): Promise<DraftRecord[]> {
    const { results } = await this.#db
      .prepare(
        "SELECT * FROM mail_drafts WHERE mailbox_id = ? ORDER BY updated_at DESC, id DESC LIMIT ?",
      )
      .bind(mailboxId, Math.min(500, Math.max(1, Math.trunc(limit) || 1)))
      .all<RawDraftRow>();
    return results.map(mapDraft);
  }

  async getDraft(mailboxId: string, draftId: string): Promise<DraftRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM mail_drafts WHERE mailbox_id = ? AND id = ?")
      .bind(mailboxId, draftId)
      .first<RawDraftRow>();
    return row ? mapDraft(row) : null;
  }

  async upsertDraft(input: {
    id?: string;
    draftId?: string;
    mailboxId: string;
    ownerUserId: string;
    fromAddress?: string;
    to?: string[];
    cc?: string[];
    bcc?: string[];
    subject?: string;
    textBody?: string;
    htmlBody?: string | null;
    bodyR2Key?: string | null;
    inReplyTo?: string | null;
    references?: string[];
    attachmentIds?: string[];
    scheduledAt?: string | null;
    expectedRevision?: number;
    locked?: boolean;
  }): Promise<DraftRecord> {
    const id = input.id ?? input.draftId ?? createId("drf");
    const now = nowIso();
    const existing = await this.getDraft(input.mailboxId, id);

    if (existing) {
      if (input.expectedRevision !== undefined && existing.version !== input.expectedRevision) {
        throw new DraftRevisionConflictError(existing.version, input.expectedRevision);
      }

      const scheduledAt =
        input.scheduledAt !== undefined ? normalizeUtcIso(input.scheduledAt) : existing.scheduledAt;
      const bodyUpdated =
        input.textBody !== undefined ||
        input.htmlBody !== undefined ||
        input.bodyR2Key !== undefined;

      const selectUpdatedStmt = this.#db
        .prepare("SELECT * FROM mail_drafts WHERE id = ? AND mailbox_id = ?")
        .bind(id, input.mailboxId);

      if (!bodyUpdated) {
        // Metadata-only update: leave text_body, html_body, and body_r2_key untouched in SQL
        // so concurrent body updates and their R2 keys are never clobbered.
        const metaUpdateSql =
          input.expectedRevision !== undefined
            ? `UPDATE mail_drafts SET
                from_address = ?,
                to_json = ?,
                cc_json = ?,
                bcc_json = ?,
                subject = ?,
                in_reply_to = ?,
                references_json = ?,
                attachment_ids_json = ?,
                scheduled_at = ?,
                locked = ?,
                version = version + 1,
                updated_at = ?
               WHERE id = ? AND mailbox_id = ? AND version = ?`
            : `UPDATE mail_drafts SET
                from_address = ?,
                to_json = ?,
                cc_json = ?,
                bcc_json = ?,
                subject = ?,
                in_reply_to = ?,
                references_json = ?,
                attachment_ids_json = ?,
                scheduled_at = ?,
                locked = ?,
                version = version + 1,
                updated_at = ?
               WHERE id = ? AND mailbox_id = ?`;

        const metaParams: unknown[] = [
          input.fromAddress ?? existing.fromAddress,
          JSON.stringify(input.to ?? existing.to),
          JSON.stringify(input.cc ?? existing.cc),
          JSON.stringify(input.bcc ?? existing.bcc),
          input.subject ?? existing.subject,
          input.inReplyTo !== undefined ? input.inReplyTo : existing.inReplyTo,
          JSON.stringify(input.references ?? existing.references),
          JSON.stringify(input.attachmentIds ?? existing.attachmentIds),
          scheduledAt,
          fromBool(input.locked ?? existing.locked),
          now,
          id,
          input.mailboxId,
        ];
        if (input.expectedRevision !== undefined) {
          metaParams.push(input.expectedRevision);
        }

        const batchResults = await this.#db.batch([
          this.#db.prepare(metaUpdateSql).bind(...metaParams),
          selectUpdatedStmt,
        ]);
        const res = batchResults[0];
        const updatedRow = (batchResults[1]?.results?.[0] ?? null) as RawDraftRow | null;

        if ((res?.meta.changes ?? 0) === 0 && input.expectedRevision !== undefined) {
          throw new DraftRevisionConflictError(updatedRow?.version ?? 0, input.expectedRevision);
        }
        if (!updatedRow) throw new Error("Failed to load updated draft.");
        return mapDraft(updatedRow);
      }

      const nextTextBody = truncateUtf8(
        input.textBody ?? existing.textBody,
        MAIL_LIMITS.maxInlineBodyBytes,
      );
      const rawNextHtml = input.htmlBody !== undefined ? input.htmlBody : existing.htmlBody;
      const nextHtmlBody =
        rawNextHtml === null || rawNextHtml === undefined
          ? null
          : truncateUtf8(rawNextHtml, MAIL_LIMITS.maxInlineBodyBytes);
      const nextBodyR2Key = input.bodyR2Key !== undefined ? input.bodyR2Key : existing.bodyR2Key;

      const updateSql =
        input.expectedRevision !== undefined
          ? `UPDATE mail_drafts SET
              from_address = ?,
              to_json = ?,
              cc_json = ?,
              bcc_json = ?,
              subject = ?,
              text_body = ?,
              html_body = ?,
              body_r2_key = ?,
              in_reply_to = ?,
              references_json = ?,
              attachment_ids_json = ?,
              scheduled_at = ?,
              locked = ?,
              version = version + 1,
              updated_at = ?
             WHERE id = ? AND mailbox_id = ? AND version = ?`
          : `UPDATE mail_drafts SET
              from_address = ?,
              to_json = ?,
              cc_json = ?,
              bcc_json = ?,
              subject = ?,
              text_body = ?,
              html_body = ?,
              body_r2_key = ?,
              in_reply_to = ?,
              references_json = ?,
              attachment_ids_json = ?,
              scheduled_at = ?,
              locked = ?,
              version = version + 1,
              updated_at = ?
             WHERE id = ? AND mailbox_id = ?`;

      const bindParams: unknown[] = [
        input.fromAddress ?? existing.fromAddress,
        JSON.stringify(input.to ?? existing.to),
        JSON.stringify(input.cc ?? existing.cc),
        JSON.stringify(input.bcc ?? existing.bcc),
        input.subject ?? existing.subject,
        nextTextBody,
        nextHtmlBody,
        nextBodyR2Key,
        input.inReplyTo !== undefined ? input.inReplyTo : existing.inReplyTo,
        JSON.stringify(input.references ?? existing.references),
        JSON.stringify(input.attachmentIds ?? existing.attachmentIds),
        scheduledAt,
        fromBool(input.locked ?? existing.locked),
        now,
        id,
        input.mailboxId,
      ];
      if (input.expectedRevision !== undefined) {
        bindParams.push(input.expectedRevision);
      }

      const outboxSql =
        input.expectedRevision !== undefined
          ? `INSERT OR IGNORE INTO r2_cleanup_outbox (id, bucket, r2_key, reason, created_at)
             SELECT 'r2c_' || lower(hex(randomblob(8))), 'mail', body_r2_key, 'draft_replace', ?
             FROM mail_drafts
             WHERE id = ? AND mailbox_id = ? AND version = ?
               AND body_r2_key IS NOT NULL
               AND body_r2_key != ''
               AND body_r2_key != COALESCE(?, '')`
          : `INSERT OR IGNORE INTO r2_cleanup_outbox (id, bucket, r2_key, reason, created_at)
             SELECT 'r2c_' || lower(hex(randomblob(8))), 'mail', body_r2_key, 'draft_replace', ?
             FROM mail_drafts
             WHERE id = ? AND mailbox_id = ?
               AND body_r2_key IS NOT NULL
               AND body_r2_key != ''
               AND body_r2_key != COALESCE(?, '')`;

      const outboxBindParams: unknown[] =
        input.expectedRevision !== undefined
          ? [now, id, input.mailboxId, input.expectedRevision, nextBodyR2Key]
          : [now, id, input.mailboxId, nextBodyR2Key];

      const batchResults = await this.#db.batch([
        this.#db.prepare(outboxSql).bind(...outboxBindParams),
        this.#db.prepare(updateSql).bind(...bindParams),
        selectUpdatedStmt,
      ]);
      const res = batchResults[1];
      const updatedRow = (batchResults[2]?.results?.[0] ?? null) as RawDraftRow | null;

      if ((res?.meta.changes ?? 0) === 0 && input.expectedRevision !== undefined) {
        throw new DraftRevisionConflictError(updatedRow?.version ?? 0, input.expectedRevision);
      }

      if (!updatedRow) throw new Error("Failed to load updated draft.");
      return mapDraft(updatedRow);
    }

    if (input.expectedRevision !== undefined && input.expectedRevision > 0) {
      throw new DraftRevisionConflictError(0, input.expectedRevision);
    }

    const cappedTextBody = truncateUtf8(input.textBody ?? "", MAIL_LIMITS.maxInlineBodyBytes);
    const cappedHtmlBody =
      input.htmlBody === undefined || input.htmlBody === null
        ? null
        : truncateUtf8(input.htmlBody, MAIL_LIMITS.maxInlineBodyBytes);

    const insertBatch = await this.#db.batch([
      this.#db
        .prepare(
          `INSERT INTO mail_drafts (
            id, mailbox_id, owner_user_id, from_address, to_json, cc_json, bcc_json,
            subject, text_body, html_body, body_r2_key, in_reply_to, references_json, attachment_ids_json,
            scheduled_at, version, locked, created_at, updated_at
          )
          SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?
          WHERE (SELECT COUNT(*) FROM mail_drafts WHERE mailbox_id = ?) < ?`,
        )
        .bind(
          id,
          input.mailboxId,
          input.ownerUserId,
          input.fromAddress ?? "",
          JSON.stringify(input.to ?? []),
          JSON.stringify(input.cc ?? []),
          JSON.stringify(input.bcc ?? []),
          input.subject ?? "",
          cappedTextBody,
          cappedHtmlBody,
          input.bodyR2Key ?? null,
          input.inReplyTo ?? null,
          JSON.stringify(input.references ?? []),
          JSON.stringify(input.attachmentIds ?? []),
          normalizeUtcIso(input.scheduledAt),
          fromBool(Boolean(input.locked)),
          now,
          now,
          input.mailboxId,
          MAX_DRAFTS_PER_MAILBOX,
        ),
      this.#db
        .prepare("SELECT * FROM mail_drafts WHERE id = ? AND mailbox_id = ?")
        .bind(id, input.mailboxId),
    ]);

    if ((insertBatch[0]?.meta.changes ?? 0) === 0) {
      throw new DraftLimitExceededError(input.mailboxId, MAX_DRAFTS_PER_MAILBOX);
    }

    const createdRow = (insertBatch[1]?.results?.[0] ?? null) as RawDraftRow | null;
    if (!createdRow) throw new Error("Failed to load created draft.");
    return mapDraft(createdRow);
  }

  async deleteDraft(mailboxId: string, draftId: string): Promise<boolean> {
    await this.assertMessagesNotOnLegalHold(mailboxId);
    const batchNow = nowIso();
    const results = await this.#db.batch([
      this.#db
        .prepare(
          `INSERT OR IGNORE INTO r2_cleanup_outbox (id, bucket, r2_key, reason, created_at)
           SELECT 'r2c_' || lower(hex(randomblob(8))), 'mail', mail_drafts.body_r2_key, 'draft_delete', ?
           FROM mail_drafts
           WHERE mailbox_id = ? AND id = ?
             AND body_r2_key IS NOT NULL
             AND body_r2_key != ''
             AND ${SQL_MAIL_DRAFT_NOT_ON_LEGAL_HOLD}`,
        )
        .bind(batchNow, mailboxId, draftId),
      this.#db
        .prepare(
          `DELETE FROM mail_drafts
           WHERE mailbox_id = ? AND id = ?
             AND ${SQL_MAIL_DRAFT_NOT_ON_LEGAL_HOLD}`,
        )
        .bind(mailboxId, draftId),
    ]);
    const deleted = (results[1]?.meta.changes ?? 0) > 0;
    if (!deleted) {
      const stillPresent = await this.#db
        .prepare("SELECT id FROM mail_drafts WHERE mailbox_id = ? AND id = ?")
        .bind(mailboxId, draftId)
        .first<{ id: string }>();
      if (stillPresent) {
        await this.assertMessagesNotOnLegalHold(mailboxId);
        throw new LegalHoldActiveError(mailboxId, ["legal_hold_active"]);
      }
    }
    return deleted;
  }

  // ---- Uploaded / Staged & Inbound Attachments ----

  async insertUploadedAttachment(input: {
    id?: string;
    mailboxId: string;
    uploadedByUserId: string;
    draftId?: string | null;
    messageId?: string | null;
    filename: string;
    mimeType: string;
    sizeBytes: number;
    contentId?: string | null;
    isInline?: boolean;
    r2Key: string;
    sha256?: string;
  }): Promise<UploadedAttachmentRecord> {
    const id = input.id ?? createId("uatt");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO mail_uploaded_attachments (
          id, mailbox_id, uploaded_by_user_id, draft_id, message_id,
          filename, mime_type, size_bytes, content_id, is_inline, r2_key, sha256, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.mailboxId,
        input.uploadedByUserId,
        input.draftId ?? null,
        input.messageId ?? null,
        input.filename,
        input.mimeType,
        input.sizeBytes,
        input.contentId ?? null,
        fromBool(Boolean(input.isInline)),
        input.r2Key,
        input.sha256 ?? "",
        now,
      )
      .run();
    const record = await this.getUploadedAttachment(id);
    if (!record) throw new Error("Failed to load uploaded attachment.");
    return record;
  }

  async getUploadedAttachment(id: string): Promise<UploadedAttachmentRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM mail_uploaded_attachments WHERE id = ?")
      .bind(id)
      .first<RawUploadedAttachmentRow>();
    return row ? mapUploadedAttachment(row) : null;
  }

  async listUploadedAttachmentsByIds(
    mailboxId: string,
    ids: string[],
  ): Promise<UploadedAttachmentRecord[]> {
    const uniqueIds = Array.from(new Set(ids.map((i) => i.trim()).filter(Boolean)));
    if (uniqueIds.length === 0) return [];
    const chunkSize = 50;
    const rows: RawUploadedAttachmentRow[] = [];
    for (let i = 0; i < uniqueIds.length; i += chunkSize) {
      const chunk = uniqueIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(",");
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM mail_uploaded_attachments
           WHERE mailbox_id = ? AND id IN (${placeholders})`,
        )
        .bind(mailboxId, ...chunk)
        .all<RawUploadedAttachmentRow>();
      rows.push(...results);
    }
    const byId = new Map(rows.map((r) => [r.id, mapUploadedAttachment(r)]));
    const ordered: UploadedAttachmentRecord[] = [];
    for (const id of uniqueIds) {
      const item = byId.get(id);
      if (item) ordered.push(item);
    }
    return ordered;
  }

  /**
   * Fences a just-created outbound message + send job whose attachment binding failed:
   * flips the job and the message to a non-sendable terminal state inside one batch so the
   * scheduled outbox sweep (`WHERE status = 'queued'`) and the queue consumer can never
   * deliver the message without its requested attachments. Only `queued`/`awaiting_dlp`
   * rows are fenced; an already-sent or submitting job is left untouched. Returns true
   * when a job row was actually fenced.
   */
  async failOutboundSendForAttachmentBinding(
    mailboxId: string,
    messageId: string,
    sendJobId: string,
    reason: string,
  ): Promise<boolean> {
    const now = nowIso();
    const safeReason = reason.slice(0, 500);
    const results = await this.#db.batch([
      this.#db
        .prepare(
          `UPDATE mail_send_jobs
           SET status = 'failed', last_error = ?, updated_at = ?
           WHERE id = ? AND mailbox_id = ? AND message_id = ? AND status IN ('queued', 'awaiting_dlp')`,
        )
        .bind(safeReason, now, sendJobId, mailboxId, messageId),
      this.#db
        .prepare(
          `UPDATE mail_messages
           SET status = 'failed', draft = 0, scheduled_at = NULL, updated_at = ?, version = version + 1
           WHERE id = ? AND mailbox_id = ? AND status IN ('queued', 'awaiting_dlp')`,
        )
        .bind(now, messageId, mailboxId),
    ]);
    return (results[0]?.meta.changes ?? 0) > 0;
  }

  /**
   * Builds atomic D1 batch statements that bind each requested uploaded attachment ID
   * to `messageId` within `mailboxId`.
   *
   * Eligibility rules (enforced atomically inside SQL):
   * - Unbound staged uploads (`mail_uploaded_attachments.message_id IS NULL`) belonging to `mailboxId`
   *   with no conflicting `mail_attachments` row.
   * - Existing `mail_attachments` rows already belonging to `messageId` itself, OR belonging to a
   *   `draft` / `cancelled` message in the same `mailboxId`.
   * - Rows belonging to another mailbox or to any active/completed message (`queued`, `submitting`,
   *   `sent`, `received`, `awaiting_dlp`, `failed`, etc.) are never reassigned; the invariant guard
   *   triggers `NOT NULL constraint failed: mail_attachments.message_id` and rolls back the batch.
   */
  #buildAtomicAttachmentBindStatements(
    mailboxId: string,
    uniqueAttachmentIds: string[],
    messageId: string,
    now: string,
  ): D1PreparedStatement[] {
    const stmts: D1PreparedStatement[] = [];
    for (const attId of uniqueAttachmentIds) {
      stmts.push(
        this.#db
          .prepare(
            `UPDATE mail_attachments
             SET message_id = ?
             WHERE id = ?
               AND EXISTS (
                 SELECT 1 FROM mail_uploaded_attachments u
                 WHERE u.id = mail_attachments.id AND u.mailbox_id = ?
               )
               AND EXISTS (
                 SELECT 1 FROM mail_messages hm
                 WHERE hm.id = mail_attachments.message_id
                   AND hm.mailbox_id = ?
                   AND (hm.id = ? OR hm.status IN ('draft', 'cancelled'))
               )`,
          )
          .bind(messageId, attId, mailboxId, mailboxId, messageId),
        this.#db
          .prepare(
            `INSERT OR IGNORE INTO mail_attachments (
               id, message_id, filename, mime_type, size_bytes, content_id, is_inline, r2_key, sha256, created_at
             )
             SELECT u.id, ?, u.filename, u.mime_type, u.size_bytes, u.content_id, u.is_inline, u.r2_key, u.sha256, ?
             FROM mail_uploaded_attachments u
             WHERE u.id = ?
               AND u.mailbox_id = ?
               AND (
                 u.message_id IS NULL
                 OR u.message_id = ?
                 OR EXISTS (
                   SELECT 1 FROM mail_messages hm
                   WHERE hm.id = u.message_id
                     AND hm.mailbox_id = ?
                     AND hm.status IN ('draft', 'cancelled')
                 )
               )`,
          )
          .bind(messageId, now, attId, mailboxId, messageId, mailboxId),
        this.#db
          .prepare(
            `INSERT INTO mail_attachments (
               id, message_id, filename, mime_type, size_bytes, content_id, is_inline, r2_key, sha256, created_at
             )
             SELECT ?, NULL, '', '', 0, NULL, 0, '', '', ?
             WHERE NOT EXISTS (
               SELECT 1 FROM mail_attachments a
               WHERE a.id = ? AND a.message_id = ?
             )`,
          )
          .bind(attId, now, attId, messageId),
        this.#db
          .prepare(
            `UPDATE mail_uploaded_attachments
             SET message_id = ?
             WHERE id = ? AND mailbox_id = ?`,
          )
          .bind(messageId, attId, mailboxId),
      );
    }
    return stmts;
  }

  async bindUploadedAttachmentsToMessage(
    mailboxId: string,
    ids: string[],
    messageId: string,
  ): Promise<MailAttachmentRecord[]> {
    const requestedUniqueIds = Array.from(new Set(ids.map((v) => v.trim()).filter(Boolean)));
    if (requestedUniqueIds.length === 0) return [];
    const requestedSet = new Set(requestedUniqueIds);

    // Target message must exist and belong to the requested mailbox.
    const targetMsg = await this.#db
      .prepare("SELECT id, mailbox_id FROM mail_messages WHERE id = ?")
      .bind(messageId)
      .first<{ id: string; mailbox_id: string }>();
    if (!targetMsg) {
      throw new AttachmentBindingError(
        requestedUniqueIds.length,
        0,
        `Attachment binding failed: target message ${messageId} does not exist.`,
      );
    }
    if (targetMsg.mailbox_id !== mailboxId) {
      throw new AttachmentBindingError(
        requestedUniqueIds.length,
        0,
        "Attachment binding failed: target message belongs to a different mailbox.",
      );
    }

    // Ownership and lifecycle check for any existing mail_attachments rows:
    // rows may only be bound if unbound, already on this target message, or held by
    // a draft/cancelled message within the same mailbox.
    const existingHolders = await this.#db
      .prepare(
        "SELECT a.id AS id, a.message_id AS message_id, m.mailbox_id AS mailbox_id, m.status AS status " +
          "FROM mail_attachments a " +
          "INNER JOIN mail_messages m ON m.id = a.message_id " +
          "WHERE a.id IN (" +
          requestedUniqueIds.map(() => "?").join(",") +
          ")",
      )
      .bind(...requestedUniqueIds)
      .all<{ id: string; message_id: string; mailbox_id: string; status: string }>();

    for (const holder of existingHolders.results) {
      if (holder.mailbox_id !== mailboxId) {
        throw new AttachmentBindingError(
          requestedUniqueIds.length,
          0,
          "Attachment binding failed: a requested attachment belongs to another mailbox.",
        );
      }
      if (
        holder.message_id !== messageId &&
        holder.status !== "draft" &&
        holder.status !== "cancelled"
      ) {
        throw new AttachmentBindingError(
          requestedUniqueIds.length,
          0,
          `Attachment binding failed: attachment ${holder.id} is already bound to an active or completed message.`,
        );
      }
    }

    const now = nowIso();
    const statements = this.#buildAtomicAttachmentBindStatements(
      mailboxId,
      requestedUniqueIds,
      messageId,
      now,
    );
    try {
      await this.#db.batch(statements);
    } catch (err) {
      if (isAttachmentBindingConstraintError(err)) {
        throw new AttachmentBindingError(requestedUniqueIds.length, 0);
      }
      throw err;
    }

    const boundAll = await this.listMessageAttachments(messageId);
    const boundRequested = boundAll.filter((a) => requestedSet.has(a.id));
    if (boundRequested.length !== requestedUniqueIds.length) {
      throw new AttachmentBindingError(requestedUniqueIds.length, boundRequested.length);
    }
    return boundRequested;
  }

  async insertInboundAttachment(input: {
    id?: string;
    messageId: string;
    filename: string;
    mimeType: string;
    sizeBytes: number;
    contentId?: string | null;
    isInline?: boolean;
    r2Key: string;
    sha256?: string;
  }): Promise<MailAttachmentRecord> {
    const id = input.id ?? createId("att");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO mail_attachments (
          id, message_id, filename, mime_type, size_bytes, content_id, is_inline, r2_key, sha256, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.messageId,
        input.filename,
        input.mimeType,
        input.sizeBytes,
        input.contentId ?? null,
        fromBool(Boolean(input.isInline)),
        input.r2Key,
        input.sha256 ?? "",
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM mail_attachments WHERE id = ?")
      .bind(id)
      .first<RawAttachmentRow>();
    if (!row) throw new Error("Failed to load inserted attachment.");
    return mapAttachment(row);
  }

  /**
   * Atomically inserts all copied/inbound attachment metadata rows for a message and charges
   * their aggregate `size_bytes` to `mailboxes.storage_used_bytes` inside ONE D1 `batch()`.
   * Guarantees partial failure leaves zero uncharged attachment rows in D1.
   */
  async insertInboundAttachmentsAtomic(
    mailboxId: string,
    messageId: string,
    attachments: Array<{
      id?: string;
      filename: string;
      mimeType: string;
      sizeBytes: number;
      contentId?: string | null;
      isInline?: boolean;
      r2Key: string;
      sha256?: string;
    }>,
  ): Promise<void> {
    if (attachments.length === 0) return;
    const now = nowIso();
    let totalBytes = 0;
    const statements: D1PreparedStatement[] = [];
    for (const att of attachments) {
      const id = att.id ?? createId("att");
      const sizeBytes =
        Number.isFinite(att.sizeBytes) && att.sizeBytes > 0 ? Math.floor(att.sizeBytes) : 0;
      totalBytes += sizeBytes;
      statements.push(
        this.#db
          .prepare(
            `INSERT INTO mail_attachments (
              id, message_id, filename, mime_type, size_bytes, content_id, is_inline, r2_key, sha256, created_at
            ) VALUES (
              ?,
              (SELECT m.id FROM mail_messages m INNER JOIN mailboxes mb ON mb.id = m.mailbox_id WHERE m.id = ? AND m.mailbox_id = ?),
              ?, ?, ?, ?, ?, ?, ?, ?
            )`,
          )
          .bind(
            id,
            messageId,
            mailboxId,
            att.filename,
            att.mimeType,
            sizeBytes,
            att.contentId ?? null,
            fromBool(Boolean(att.isInline)),
            att.r2Key,
            att.sha256 ?? "",
            now,
          ),
      );
    }
    if (totalBytes > 0) {
      statements.push(
        this.#db
          .prepare(
            `UPDATE mailboxes
             SET storage_used_bytes = storage_used_bytes + ?, updated_at = ?
             WHERE id = ? AND EXISTS (SELECT 1 FROM mail_messages WHERE id = ? AND mailbox_id = ?)`,
          )
          .bind(totalBytes, now, mailboxId, messageId, mailboxId),
      );
    }
    await this.#db.batch(statements);
  }

  async listMessageAttachments(messageId: string): Promise<MailAttachmentRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM mail_attachments WHERE message_id = ? ORDER BY created_at ASC")
      .bind(messageId)
      .all<RawAttachmentRow>();
    return results.map(mapAttachment);
  }

  // ---- Naive Bayes & Sender Reputation ----

  async setMessageBayesTrainedClass(
    mailboxId: string,
    messageId: string,
    trainedClass: "spam" | "ham" | null,
  ): Promise<void> {
    await this.#db
      .prepare(
        "UPDATE mail_messages SET bayes_trained_class = ?, updated_at = ? WHERE id = ? AND mailbox_id = ?",
      )
      .bind(trainedClass, nowIso(), messageId, mailboxId)
      .run();
  }

  /**
   * Trains per-mailbox Naive Bayes tokens with reversible class tracking via `mail_messages.bayes_trained_class`:
   * decrements the previous trained class (if any) before incrementing the new target class.
   */
  async trainMessageBayesWithTracking(
    mailboxId: string,
    messageId: string,
    tokens: string[],
    targetClass: "spam" | "ham",
  ): Promise<{
    previousClass: "spam" | "ham" | null;
    targetClass: "spam" | "ham";
    updated: boolean;
  }> {
    const row = await this.#db
      .prepare("SELECT bayes_trained_class FROM mail_messages WHERE id = ? AND mailbox_id = ?")
      .bind(messageId, mailboxId)
      .first<{ bayes_trained_class: string | null }>();
    const previousClass: "spam" | "ham" | null =
      row?.bayes_trained_class === "spam" || row?.bayes_trained_class === "ham"
        ? row.bayes_trained_class
        : null;
    if (previousClass === targetClass) {
      return { previousClass, targetClass, updated: false };
    }
    await this.trainMessageSpamFeedback(mailboxId, tokens, targetClass, previousClass ?? undefined);
    await this.setMessageBayesTrainedClass(mailboxId, messageId, targetClass);
    return { previousClass, targetClass, updated: true };
  }

  async trainMessageSpamFeedback(
    mailboxId: string,
    tokens: string[],
    targetClass: "spam" | "ham",
    previousClass?: "spam" | "ham",
  ): Promise<void> {
    if (previousClass === targetClass) return;
    const uniqueTokens = Array.from(
      new Set(tokens.map((t) => t.trim().toLowerCase()).filter(Boolean)),
    );
    if (uniqueTokens.length === 0) return;

    const spamDelta = (targetClass === "spam" ? 1 : 0) - (previousClass === "spam" ? 1 : 0);
    const hamDelta = (targetClass === "ham" ? 1 : 0) - (previousClass === "ham" ? 1 : 0);
    const initialSpam = Math.max(0, spamDelta);
    const initialHam = Math.max(0, hamDelta);
    const now = nowIso();

    const chunkSize = 50;
    for (let i = 0; i < uniqueTokens.length; i += chunkSize) {
      const chunk = uniqueTokens.slice(i, i + chunkSize);
      const statements = chunk.map((token) =>
        this.#db
          .prepare(
            `INSERT INTO spam_bayes_tokens (mailbox_id, token, ham_count, spam_count, updated_at)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(mailbox_id, token) DO UPDATE SET
               ham_count = MAX(0, spam_bayes_tokens.ham_count + ?),
               spam_count = MAX(0, spam_bayes_tokens.spam_count + ?),
               updated_at = excluded.updated_at`,
          )
          .bind(mailboxId, token, initialHam, initialSpam, now, hamDelta, spamDelta),
      );
      await this.#db.batch(statements);
    }
  }

  async loadMailboxBayesModel(mailboxId: string): Promise<MailboxBayesModel> {
    const { results } = await this.#db
      .prepare("SELECT token, ham_count, spam_count FROM spam_bayes_tokens WHERE mailbox_id = ?")
      .bind(mailboxId)
      .all<{ token: string; ham_count: number; spam_count: number }>();
    const tokens: Record<string, { spam: number; ham: number }> = {};
    for (const row of results) {
      tokens[row.token] = { spam: row.spam_count, ham: row.ham_count };
    }
    return { tokens };
  }

  /**
   * Loads only the matched Bayes tokens for a message (capped at 200 unique tokens),
   * avoiding full-table scans of `spam_bayes_tokens` on inbound mail delivery.
   */
  async loadMailboxBayesModelForTokens(
    mailboxId: string,
    tokens: string[],
  ): Promise<MailboxBayesModel> {
    const uniqueTokens = Array.from(
      new Set(tokens.map((t) => t.trim().toLowerCase()).filter(Boolean)),
    ).slice(0, 200);
    if (uniqueTokens.length === 0) {
      return { tokens: {} };
    }
    const matched: Record<string, { spam: number; ham: number }> = {};
    const chunkSize = 50;
    for (let i = 0; i < uniqueTokens.length; i += chunkSize) {
      const chunk = uniqueTokens.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(",");
      const { results } = await this.#db
        .prepare(
          `SELECT token, ham_count, spam_count
           FROM spam_bayes_tokens
           WHERE mailbox_id = ? AND token IN (${placeholders})`,
        )
        .bind(mailboxId, ...chunk)
        .all<{ token: string; ham_count: number; spam_count: number }>();
      for (const row of results) {
        matched[row.token] = { spam: row.spam_count, ham: row.ham_count };
      }
    }
    return { tokens: matched };
  }

  async updateSenderReputation(
    mailboxId: string,
    kind: string,
    keyHash: string,
    isSpam: boolean,
  ): Promise<SenderReputationResult> {
    const now = nowIso();
    const spamInc = isSpam ? 1 : 0;
    const hamInc = isSpam ? 0 : 1;

    await this.#db
      .prepare(
        `INSERT INTO spam_reputation (
          id, mailbox_id, kind, key_hash, ham_count, spam_count, score_adjustment, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(mailbox_id, kind, key_hash) DO UPDATE SET
          ham_count = spam_reputation.ham_count + ?,
          spam_count = spam_reputation.spam_count + ?,
          score_adjustment = MAX(
            -30,
            MIN(40, ((spam_reputation.spam_count + ?) - (spam_reputation.ham_count + ?)) * 5)
          ),
          updated_at = excluded.updated_at`,
      )
      .bind(
        createId("rep"),
        mailboxId,
        kind,
        keyHash,
        hamInc,
        spamInc,
        (spamInc - hamInc) * 5,
        now,
        hamInc,
        spamInc,
        spamInc,
        hamInc,
      )
      .run();

    const row = await this.#db
      .prepare(
        "SELECT ham_count, spam_count, score_adjustment FROM spam_reputation WHERE mailbox_id = ? AND kind = ? AND key_hash = ?",
      )
      .bind(mailboxId, kind, keyHash)
      .first<{ ham_count: number; spam_count: number; score_adjustment: number }>();
    if (!row) throw new Error("Failed to load updated sender reputation.");
    return {
      hamCount: row.ham_count,
      spamCount: row.spam_count,
      scoreAdjustment: row.score_adjustment,
    };
  }

  async getSenderReputationScore(mailboxId: string, keyHashes: string[]): Promise<number> {
    const uniqueHashes = Array.from(new Set(keyHashes.map((h) => h.trim()).filter(Boolean)));
    if (uniqueHashes.length === 0) return 0;
    let total = 0;
    const chunkSize = 50;
    for (let i = 0; i < uniqueHashes.length; i += chunkSize) {
      const chunk = uniqueHashes.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(",");
      const row = await this.#db
        .prepare(
          `SELECT COALESCE(SUM(score_adjustment), 0) AS total
           FROM spam_reputation
           WHERE mailbox_id = ? AND key_hash IN (${placeholders})`,
        )
        .bind(mailboxId, ...chunk)
        .first<{ total: number }>();
      total += row?.total ?? 0;
    }
    return total;
  }

  // ---- Personal Contacts & Sender Blocklist ----

  async upsertPersonalContact(input: {
    ownerUserId: string;
    email: string;
    displayName?: string;
    source?: "manual" | "collected";
    blocked?: boolean;
    avatarUrl?: string | null;
    notes?: string;
  }): Promise<PersonalContactRecord>;
  async upsertPersonalContact(
    ownerUserId: string,
    input: {
      email: string;
      displayName?: string;
      source?: "manual" | "collected";
      blocked?: boolean;
      avatarUrl?: string | null;
      notes?: string;
    },
  ): Promise<PersonalContactRecord>;
  async upsertPersonalContact(
    ownerOrInput:
      | string
      | {
          ownerUserId: string;
          email: string;
          displayName?: string;
          source?: "manual" | "collected";
          blocked?: boolean;
          avatarUrl?: string | null;
          notes?: string;
        },
    maybeInput?: {
      email: string;
      displayName?: string;
      source?: "manual" | "collected";
      blocked?: boolean;
      avatarUrl?: string | null;
      notes?: string;
    },
  ): Promise<PersonalContactRecord> {
    const ownerUserId = typeof ownerOrInput === "string" ? ownerOrInput : ownerOrInput.ownerUserId;
    const input = typeof ownerOrInput === "string" ? maybeInput : ownerOrInput;
    if (!input) throw new Error("Missing contact input.");

    const id = createId("cnt");
    const now = nowIso();
    const email = input.email.trim().toLowerCase();
    await this.#db
      .prepare(
        `INSERT INTO personal_contacts (
          id, owner_user_id, email, display_name, source, blocked, avatar_url, notes, last_contacted_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(owner_user_id, email) DO UPDATE SET
          display_name = CASE
            WHEN excluded.source = 'manual' OR (personal_contacts.source = 'collected' AND excluded.display_name != '')
            THEN excluded.display_name
            ELSE personal_contacts.display_name
          END,
          source = CASE WHEN personal_contacts.source = 'manual' THEN 'manual' ELSE excluded.source END,
          blocked = COALESCE(?, personal_contacts.blocked),
          avatar_url = COALESCE(excluded.avatar_url, personal_contacts.avatar_url),
          notes = CASE WHEN excluded.notes != '' THEN excluded.notes ELSE personal_contacts.notes END,
          last_contacted_at = excluded.last_contacted_at,
          updated_at = excluded.updated_at`,
      )
      .bind(
        id,
        ownerUserId,
        email,
        input.displayName ?? "",
        input.source ?? "collected",
        fromBool(Boolean(input.blocked)),
        input.avatarUrl ?? null,
        input.notes ?? "",
        now,
        now,
        now,
        input.blocked !== undefined ? fromBool(input.blocked) : null,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM personal_contacts WHERE owner_user_id = ? AND email = ?")
      .bind(ownerUserId, email)
      .first<RawContactRow>();
    if (!row) throw new Error("Failed to load personal contact.");
    return mapContact(row);
  }

  async listPersonalContacts(
    ownerUserId: string,
    search?: string,
  ): Promise<PersonalContactRecord[]> {
    if (search && search.trim().length > 0) {
      const pattern = `%${search.trim().toLowerCase()}%`;
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM personal_contacts
           WHERE owner_user_id = ? AND (LOWER(email) LIKE ? OR LOWER(display_name) LIKE ?)
           ORDER BY display_name ASC, email ASC`,
        )
        .bind(ownerUserId, pattern, pattern)
        .all<RawContactRow>();
      return results.map(mapContact);
    }
    const { results } = await this.#db
      .prepare(
        "SELECT * FROM personal_contacts WHERE owner_user_id = ? ORDER BY display_name ASC, email ASC",
      )
      .bind(ownerUserId)
      .all<RawContactRow>();
    return results.map(mapContact);
  }

  async deletePersonalContact(ownerUserId: string, id: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM personal_contacts WHERE owner_user_id = ? AND id = ?")
      .bind(ownerUserId, id)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async setSenderBlocked(
    ownerUserId: string,
    email: string,
    blocked: boolean,
  ): Promise<PersonalContactRecord> {
    return this.upsertPersonalContact(ownerUserId, {
      email: email.trim().toLowerCase(),
      blocked,
      source: "collected",
    });
  }

  async isSenderBlocked(ownerUserId: string, email: string): Promise<boolean> {
    const normalized = email.trim().toLowerCase();
    if (!normalized) return false;
    const atIdx = normalized.indexOf("@");
    const domain = atIdx >= 0 ? normalized.slice(atIdx + 1) : normalized;
    const row = await this.#db
      .prepare(
        `SELECT 1 AS hit FROM personal_contacts
         WHERE owner_user_id = ? AND blocked = 1 AND (email = ? OR email = ?)
         LIMIT 1`,
      )
      .bind(ownerUserId, normalized, domain)
      .first<{ hit: number }>();
    return Boolean(row?.hit);
  }

  async collectCorrespondentsFromMessage(
    ownerUserId: string,
    addresses: Array<string | { email: string; displayName?: string }>,
  ): Promise<number> {
    const MAX_CORRESPONDENTS_PER_MESSAGE = 20;
    const parsed = new Map<string, string>();
    for (const entry of addresses) {
      let email = "";
      let displayName = "";
      if (typeof entry === "string") {
        const trimmed = entry.trim();
        const angleMatch = trimmed.match(/^(?:"?([^"<]+)"?\s*)?<([^>]+)>$/);
        if (angleMatch) {
          displayName = (angleMatch[1] ?? "").trim();
          email = (angleMatch[2] ?? "").trim().toLowerCase();
        } else {
          email = trimmed.toLowerCase();
        }
      } else {
        email = entry.email.trim().toLowerCase();
        displayName = (entry.displayName ?? "").trim();
      }
      if (!email?.includes("@")) continue;
      if (parsed.has(email)) {
        if (!parsed.get(email) && displayName) {
          parsed.set(email, displayName);
        }
        continue;
      }
      if (parsed.size >= MAX_CORRESPONDENTS_PER_MESSAGE) break;
      parsed.set(email, displayName);
    }

    let count = 0;
    for (const [email, displayName] of parsed.entries()) {
      await this.upsertPersonalContact(ownerUserId, {
        email,
        displayName,
        source: "collected",
      });
      count += 1;
    }
    return count;
  }

  // ---- OOO Cooldown, Send Rate Limits, Storage Quotas, Snooze Wake, JMAP State & FTS5 Rebuild ----

  async canSendOooReply(
    mailboxId: string,
    senderEmail: string,
    nowMs: number = Date.now(),
    cooldownMs: number = 24 * 60 * 60 * 1000,
  ): Promise<boolean> {
    const normalized = senderEmail.trim().toLowerCase();
    if (!normalized) return false;
    const row = await this.#db
      .prepare("SELECT replied_at FROM ooo_reply_log WHERE mailbox_id = ? AND sender_email = ?")
      .bind(mailboxId, normalized)
      .first<{ replied_at: string }>();
    if (!row) return true;
    const repliedMs = Date.parse(row.replied_at);
    if (Number.isNaN(repliedMs)) return true;
    return nowMs - repliedMs >= cooldownMs;
  }

  async recordOooReply(
    mailboxId: string,
    senderEmail: string,
    nowIsoStr: string = nowIso(),
  ): Promise<void> {
    const normalized = senderEmail.trim().toLowerCase();
    if (!normalized) return;
    const repliedAt = normalizeUtcIso(nowIsoStr) ?? nowIso();
    await this.#db
      .prepare(
        `INSERT INTO ooo_reply_log (mailbox_id, sender_email, replied_at)
         VALUES (?, ?, ?)
         ON CONFLICT(mailbox_id, sender_email) DO UPDATE SET replied_at = excluded.replied_at`,
      )
      .bind(mailboxId, normalized, repliedAt)
      .run();
  }

  async recordSendRateEvent(
    userId: string,
    mailboxId: string,
    recipientCount: number,
    nowIsoStr: string = nowIso(),
  ): Promise<void> {
    const count = Math.max(1, Math.trunc(recipientCount));
    const createdAt = normalizeUtcIso(nowIsoStr) ?? nowIso();
    await this.#db
      .prepare(
        `INSERT INTO mail_send_rate_events (id, user_id, mailbox_id, recipient_count, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .bind(createId("sre"), userId, mailboxId, count, createdAt)
      .run();
  }

  async getSendRateCounts(
    userId: string,
    mailboxId: string,
    nowMs: number = Date.now(),
  ): Promise<SendRateCounts> {
    return querySendRateCounts(this.#db, userId, mailboxId, nowMs);
  }

  async decrementStorageUsed(mailboxId: string, bytes: number): Promise<number> {
    const amount = Math.max(0, Math.trunc(bytes) || 0);
    if (amount === 0) return 0;
    const res = await this.#db
      .prepare(
        "UPDATE mailboxes SET storage_used_bytes = MAX(0, storage_used_bytes - ?), updated_at = ? WHERE id = ?",
      )
      .bind(amount, nowIso(), mailboxId)
      .run();
    return res.meta.changes ?? 0;
  }

  /**
   * Read-only lookup of purge metadata (body/attachment R2 keys + reclaimable bytes)
   * for a message. Does NOT mutate `storage_used_bytes` or delete rows; use
   * `purgeMessageAtomic` for atomic deletion with retry-safe quota accounting.
   */
  async purgeMessageMetadata(
    mailboxId: string,
    messageId: string,
  ): Promise<{
    bodyR2Key: string | null;
    attachmentR2Keys: string[];
    reclaimedBytes: number;
  } | null> {
    const msgRow = await this.#db
      .prepare("SELECT body_r2_key, size_bytes FROM mail_messages WHERE id = ? AND mailbox_id = ?")
      .bind(messageId, mailboxId)
      .first<{ body_r2_key: string | null; size_bytes: number }>();
    if (!msgRow) return null;
    const { results } = await this.#db
      .prepare("SELECT r2_key, size_bytes FROM mail_attachments WHERE message_id = ?")
      .bind(messageId)
      .all<{ r2_key: string; size_bytes: number }>();
    const attachmentR2Keys = results.map((r) => r.r2_key);
    const attachmentBytes = results.reduce((sum, r) => sum + (r.size_bytes || 0), 0);
    const reclaimedBytes = (msgRow.size_bytes || 0) + attachmentBytes;
    return { bodyR2Key: msgRow.body_r2_key ?? null, attachmentR2Keys, reclaimedBytes };
  }

  async recountMailboxStorageUsed(mailboxId: string): Promise<number> {
    const msgRow = await this.#db
      .prepare(
        `SELECT COALESCE(SUM(size_bytes), 0) AS total
         FROM mail_messages
         WHERE mailbox_id = ? AND status != 'deleted'`,
      )
      .bind(mailboxId)
      .first<{ total: number }>();

    const attRow = await this.#db
      .prepare(
        `SELECT COALESCE(SUM(a.size_bytes), 0) AS total
         FROM mail_attachments a
         INNER JOIN mail_messages m ON m.id = a.message_id
         WHERE m.mailbox_id = ? AND m.status != 'deleted'`,
      )
      .bind(mailboxId)
      .first<{ total: number }>();

    const stagedRow = await this.#db
      .prepare(
        `SELECT COALESCE(SUM(size_bytes), 0) AS total
         FROM mail_uploaded_attachments
         WHERE mailbox_id = ? AND message_id IS NULL`,
      )
      .bind(mailboxId)
      .first<{ total: number }>();

    const totalBytes = (msgRow?.total ?? 0) + (attRow?.total ?? 0) + (stagedRow?.total ?? 0);
    await this.#db
      .prepare("UPDATE mailboxes SET storage_used_bytes = ?, updated_at = ? WHERE id = ?")
      .bind(totalBytes, nowIso(), mailboxId)
      .run();
    return totalBytes;
  }

  async recountAllMailboxStorageUsed(): Promise<Record<string, number>> {
    const mailboxes = await this.listAllMailboxes();
    const totals: Record<string, number> = {};
    for (const mbx of mailboxes) {
      totals[mbx.id] = await this.recountMailboxStorageUsed(mbx.id);
    }
    return totals;
  }

  async reserveSendRateAtomic(
    input: ReserveSendRateAtomicInput,
  ): Promise<ReserveSendRateAtomicResult> {
    const params = normalizeSendRateParams(input);
    const {
      eventId,
      userId,
      mailboxId,
      recipientCount: count,
      limits,
      now,
      nowMs,
      minuteAgo,
      hourAgo,
      dayAgo,
    } = params;
    const [userCountStmt, mailboxCountStmt] = buildSendRateCountStatements(
      this.#db,
      userId,
      mailboxId,
      nowMs,
    );

    const results = await this.#db.batch([
      this.#db
        .prepare(
          `INSERT INTO mail_send_rate_events (id, user_id, mailbox_id, recipient_count, created_at)
           SELECT ?, ?, ?, ?, ?
           WHERE (
             ? <= 0
             OR (
               SELECT COALESCE(SUM(recipient_count), 0)
               FROM mail_send_rate_events
               WHERE user_id = ? AND created_at >= ?
             ) + ? <= ?
           )
           AND (
             ? <= 0
             OR (
               SELECT COALESCE(SUM(recipient_count), 0)
               FROM mail_send_rate_events
               WHERE user_id = ? AND created_at >= ?
             ) + ? <= ?
           )
           AND (
             ? <= 0
             OR (
               SELECT COALESCE(SUM(recipient_count), 0)
               FROM mail_send_rate_events
               WHERE user_id = ? AND created_at >= ?
             ) + ? <= ?
           )
           AND (
             ? <= 0
             OR (
               SELECT COALESCE(SUM(recipient_count), 0)
               FROM mail_send_rate_events
               WHERE mailbox_id = ? AND created_at >= ?
             ) + ? <= ?
           )
           AND (
             ? <= 0
             OR (
               SELECT COALESCE(SUM(recipient_count), 0)
               FROM mail_send_rate_events
               WHERE mailbox_id = ? AND created_at >= ?
             ) + ? <= ?
           )
           RETURNING id`,
        )
        .bind(
          eventId,
          userId,
          mailboxId,
          count,
          now,
          limits.perMinute,
          userId,
          minuteAgo,
          count,
          limits.perMinute,
          limits.perHour,
          userId,
          hourAgo,
          count,
          limits.perHour,
          limits.perDay,
          userId,
          dayAgo,
          count,
          limits.perDay,
          limits.perHour,
          mailboxId,
          hourAgo,
          count,
          limits.perHour,
          limits.perDay,
          mailboxId,
          dayAgo,
          count,
          limits.perDay,
        ),
      userCountStmt,
      mailboxCountStmt,
    ]);

    const rows = (results[0]?.results ?? []) as Array<{ id: string }>;
    const userRow = (results[1]?.results?.[0] ?? null) as {
      last_minute?: number;
      last_hour?: number;
      last_day?: number;
    } | null;
    const mailboxRow = (results[2]?.results?.[0] ?? null) as {
      last_hour?: number;
      last_day?: number;
    } | null;
    const counts = parseSendRateCountRows(userRow, mailboxRow);
    if (rows.length === 1) {
      return { reserved: true, eventId, counts };
    }

    const exceededWindow = resolveExceededSendRateWindow(counts, count, limits);
    return { reserved: false, eventId: null, counts, exceededWindow };
  }

  async releaseSendRateReservation(eventId: string): Promise<void> {
    await this.#db.prepare("DELETE FROM mail_send_rate_events WHERE id = ?").bind(eventId).run();
  }

  async wakeExpiredSnoozes(nowIsoStr: string = nowIso()): Promise<number> {
    const now = normalizeUtcIso(nowIsoStr) ?? nowIso();
    const res = await this.#db
      .prepare(
        `UPDATE mail_messages
         SET snoozed_until = NULL,
             status = 'received',
             updated_at = ?,
             version = version + 1
         WHERE snoozed_until IS NOT NULL
           AND snoozed_until <= ?
           AND status != 'deleted'`,
      )
      .bind(now, now)
      .run();
    return res.meta.changes ?? 0;
  }

  async bumpJmapState(mailboxId: string, kind: "email" | "mailbox"): Promise<JmapStateRecord> {
    const now = nowIso();
    if (kind === "email") {
      await this.#db
        .prepare(
          `INSERT INTO jmap_state_counters (mailbox_id, email_state, mailbox_state, updated_at)
           VALUES (?, 2, 1, ?)
           ON CONFLICT(mailbox_id) DO UPDATE SET
             email_state = jmap_state_counters.email_state + 1,
             updated_at = excluded.updated_at`,
        )
        .bind(mailboxId, now)
        .run();
    } else {
      await this.#db
        .prepare(
          `INSERT INTO jmap_state_counters (mailbox_id, email_state, mailbox_state, updated_at)
           VALUES (?, 1, 2, ?)
           ON CONFLICT(mailbox_id) DO UPDATE SET
             mailbox_state = jmap_state_counters.mailbox_state + 1,
             updated_at = excluded.updated_at`,
        )
        .bind(mailboxId, now)
        .run();
    }
    return this.getJmapState(mailboxId);
  }

  async getJmapState(mailboxId: string): Promise<JmapStateRecord> {
    const row = await this.#db
      .prepare("SELECT * FROM jmap_state_counters WHERE mailbox_id = ?")
      .bind(mailboxId)
      .first<RawJmapStateRow>();
    if (!row) {
      return {
        mailboxId,
        emailState: 1,
        mailboxState: 1,
        updatedAt: "1970-01-01T00:00:00.000Z",
      };
    }
    return mapJmapState(row);
  }

  async getFtsStatus(): Promise<FtsStatusRecord> {
    const meta = await this.#db
      .prepare(
        "SELECT active_slot, rebuilding_slot, last_rebuilt_at, updated_at FROM mail_fts_meta WHERE id = 1",
      )
      .first<{
        active_slot: string;
        rebuilding_slot: string | null;
        last_rebuilt_at: string | null;
        updated_at: string;
      }>();

    const activeSlot: "a" | "b" = meta?.active_slot === "b" ? "b" : "a";
    const rebuildingSlot: "a" | "b" | null =
      meta?.rebuilding_slot === "a" || meta?.rebuilding_slot === "b" ? meta.rebuilding_slot : null;

    const countRow = await this.#db
      .prepare("SELECT COUNT(*) AS cnt FROM mail_fts_map WHERE slot = ?")
      .bind(activeSlot)
      .first<{ cnt: number }>();

    const { results: jobRows } = await this.#db
      .prepare("SELECT * FROM fts_rebuild_jobs ORDER BY created_at DESC LIMIT 20")
      .all<RawFtsRebuildJobRow>();

    return {
      activeSlot,
      rebuildingSlot,
      lastRebuiltAt: meta?.last_rebuilt_at ?? null,
      updatedAt: meta?.updated_at ?? "1970-01-01T00:00:00.000Z",
      indexedCount: countRow?.cnt ?? 0,
      recentJobs: jobRows.map(mapFtsRebuildJob),
    };
  }

  async rebuildFtsIndex(startedByUserId: string): Promise<FtsRebuildJobRecord> {
    const activeTable = await this.getActiveFtsTable();
    const targetSlot: "a" | "b" = activeTable === "mail_fts_a" ? "b" : "a";
    const targetTable = targetSlot === "b" ? "mail_fts_b" : "mail_fts_a";
    const jobId = createId("fts");
    const startedAt = nowIso();

    const totalRow = await this.#db
      .prepare("SELECT COUNT(*) AS cnt FROM mail_messages WHERE status != 'deleted'")
      .first<{ cnt: number }>();
    const totalCount = totalRow?.cnt ?? 0;

    await this.#db.batch([
      this.#db
        .prepare(
          `INSERT INTO fts_rebuild_jobs (
            id, target_slot, status, processed_count, total_count, started_by_user_id, created_at
          ) VALUES (?, ?, 'running', 0, ?, ?, ?)`,
        )
        .bind(jobId, targetSlot, totalCount, startedByUserId, startedAt),
      this.#db
        .prepare("UPDATE mail_fts_meta SET rebuilding_slot = ?, updated_at = ? WHERE id = 1")
        .bind(targetSlot, startedAt),
    ]);

    try {
      await this.#db.prepare(`DELETE FROM ${targetTable}`).run();

      const pageSize = 100;
      let lastId = "";
      let processedCount = 0;

      while (true) {
        const { results: rows } = await this.#db
          .prepare(
            `SELECT id, mailbox_id, from_name, from_address, to_json, cc_json, subject, text_body
             FROM mail_messages
             WHERE status != 'deleted' AND id > ?
             ORDER BY id ASC
             LIMIT ?`,
          )
          .bind(lastId, pageSize)
          .all<{
            id: string;
            mailbox_id: string;
            from_name: string;
            from_address: string;
            to_json: string;
            cc_json: string;
            subject: string;
            text_body: string;
          }>();

        if (rows.length === 0) break;

        const insertStmts = rows.map((row) => {
          const senderText = `${row.from_name} ${row.from_address}`.trim();
          const to = parseJson<string[]>(row.to_json, []);
          const cc = parseJson<string[]>(row.cc_json, []);
          const recipientsText = [...to, ...cc].join(" ");
          return this.#db
            .prepare(
              `INSERT INTO ${targetTable} (message_id, mailbox_id, subject, sender, recipients, body_text)
               VALUES (?, ?, ?, ?, ?, ?)`,
            )
            .bind(
              row.id,
              row.mailbox_id,
              row.subject,
              senderText,
              recipientsText,
              truncateUtf8(row.text_body, MAIL_LIMITS.maxInlineBodyBytes),
            );
        });

        await this.#db.batch(insertStmts);
        processedCount += rows.length;
        const tail = rows[rows.length - 1];
        if (!tail) break;
        lastId = tail.id;
      }

      const completedAt = nowIso();
      await this.#db.batch([
        this.#db.prepare("DELETE FROM mail_fts_map"),
        this.#db
          .prepare(
            `INSERT INTO mail_fts_map (message_id, slot, fts_rowid)
             SELECT message_id, ?, rowid FROM ${targetTable}`,
          )
          .bind(targetSlot),
        this.#db
          .prepare(
            `UPDATE mail_fts_meta
             SET active_slot = ?, rebuilding_slot = NULL, last_rebuilt_at = ?, updated_at = ?
             WHERE id = 1`,
          )
          .bind(targetSlot, completedAt, completedAt),
        this.#db
          .prepare(
            `UPDATE fts_rebuild_jobs
             SET status = 'completed', processed_count = ?, total_count = ?, completed_at = ?
             WHERE id = ?`,
          )
          .bind(processedCount, Math.max(totalCount, processedCount), completedAt, jobId),
      ]);

      const completedRow = await this.#db
        .prepare("SELECT * FROM fts_rebuild_jobs WHERE id = ?")
        .bind(jobId)
        .first<RawFtsRebuildJobRow>();
      if (!completedRow) throw new Error("Failed to load completed FTS rebuild job.");
      return mapFtsRebuildJob(completedRow);
    } catch (err) {
      const errorMessage = err instanceof Error ? err.message : String(err);
      const failedAt = nowIso();
      await this.#db.batch([
        this.#db
          .prepare("UPDATE mail_fts_meta SET rebuilding_slot = NULL, updated_at = ? WHERE id = 1")
          .bind(failedAt),
        this.#db
          .prepare(
            `UPDATE fts_rebuild_jobs
             SET status = 'failed', last_error = ?, completed_at = ?
             WHERE id = ?`,
          )
          .bind(errorMessage.slice(0, 500), failedAt, jobId),
      ]);
      throw err;
    }
  }

  // ---- Verified User Mailbox Forwarding ----

  async getMailboxForwarding(mailboxId: string): Promise<MailboxForwardingRecord | null> {
    const row = await this.#db
      .prepare(
        `SELECT id, mailbox_id, forward_to_email, keep_copy, verified, expires_at, created_at, updated_at
         FROM mailbox_forwarding
         WHERE mailbox_id = ?`,
      )
      .bind(mailboxId)
      .first<{
        id: string;
        mailbox_id: string;
        forward_to_email: string;
        keep_copy: number;
        verified: number;
        expires_at: string | null;
        created_at: string;
        updated_at: string;
      }>();
    if (!row) return null;
    return {
      id: row.id,
      mailboxId: row.mailbox_id,
      forwardToEmail: row.forward_to_email,
      keepCopy: toBool(row.keep_copy),
      verified: toBool(row.verified),
      expiresAt: row.expires_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  async listMailboxForwardings(mailboxId: string): Promise<MailboxForwardingRecord[]> {
    const rec = await this.getMailboxForwarding(mailboxId);
    return rec ? [rec] : [];
  }

  async upsertMailboxForwarding(input: {
    id?: string;
    mailboxId: string;
    forwardToEmail: string;
    keepCopy?: boolean;
    verificationTokenHash: string;
    expiresAt: string;
  }): Promise<MailboxForwardingRecord> {
    const id = input.id ?? createId("fwd");
    const now = nowIso();
    const forwardTo = input.forwardToEmail.trim().toLowerCase();
    await this.#db
      .prepare(
        `INSERT INTO mailbox_forwarding (
          id, mailbox_id, forward_to_email, keep_copy, verified, verification_token_hash, expires_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?)
        ON CONFLICT(mailbox_id) DO UPDATE SET
          forward_to_email = excluded.forward_to_email,
          keep_copy = excluded.keep_copy,
          verified = 0,
          verification_token_hash = excluded.verification_token_hash,
          expires_at = excluded.expires_at,
          updated_at = excluded.updated_at`,
      )
      .bind(
        id,
        input.mailboxId,
        forwardTo,
        fromBool(input.keepCopy ?? true),
        input.verificationTokenHash,
        input.expiresAt,
        now,
        now,
      )
      .run();
    const rec = await this.getMailboxForwarding(input.mailboxId);
    if (!rec) throw new Error("Failed to load mailbox forwarding record.");
    return rec;
  }

  async verifyMailboxForwarding(tokenHash: string): Promise<MailboxForwardingRecord | null> {
    const now = nowIso();
    const row = await this.#db
      .prepare(
        `UPDATE mailbox_forwarding
         SET verified = 1, verification_token_hash = NULL, expires_at = NULL, updated_at = ?
         WHERE verification_token_hash = ?
           AND verified = 0
           AND (expires_at IS NULL OR expires_at > ?)
         RETURNING id, mailbox_id, forward_to_email, keep_copy, verified, expires_at, created_at, updated_at`,
      )
      .bind(now, tokenHash, now)
      .first<{
        id: string;
        mailbox_id: string;
        forward_to_email: string;
        keep_copy: number;
        verified: number;
        expires_at: string | null;
        created_at: string;
        updated_at: string;
      }>();
    if (!row) return null;
    return {
      id: row.id,
      mailboxId: row.mailbox_id,
      forwardToEmail: row.forward_to_email,
      keepCopy: toBool(row.keep_copy),
      verified: toBool(row.verified),
      expiresAt: row.expires_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  async deleteMailboxForwarding(mailboxId: string, forwardingId: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM mailbox_forwarding WHERE mailbox_id = ? AND id = ?")
      .bind(mailboxId, forwardingId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  // ---- Cloudflare DNS Snapshots ----

  async createCloudflareDnsSnapshot(input: {
    id?: string;
    domainId: string;
    zoneId: string;
    priorRecords: unknown[];
    conflictAcknowledged: boolean;
    status: string;
    lastError?: string | null;
  }): Promise<CloudflareDnsSnapshotRecord> {
    const id = input.id ?? createId("cfdns");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO cloudflare_dns_snapshots (
          id, domain_id, zone_id, prior_records_json, conflict_acknowledged, status, last_error, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.domainId,
        input.zoneId,
        JSON.stringify(input.priorRecords),
        fromBool(input.conflictAcknowledged),
        input.status,
        input.lastError ?? null,
        now,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM cloudflare_dns_snapshots WHERE id = ?")
      .bind(id)
      .first<{
        id: string;
        domain_id: string;
        zone_id: string;
        prior_records_json: string;
        conflict_acknowledged: number;
        status: string;
        last_error: string | null;
        created_at: string;
        updated_at: string;
      }>();
    if (!row) throw new Error("Failed to load Cloudflare DNS snapshot.");
    return {
      id: row.id,
      domainId: row.domain_id,
      zoneId: row.zone_id,
      priorRecords: parseJson<unknown[]>(row.prior_records_json, []),
      conflictAcknowledged: toBool(row.conflict_acknowledged),
      status: row.status,
      lastError: row.last_error,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  async updateCloudflareDnsSnapshot(
    snapshotId: string,
    patch: {
      zoneId?: string;
      status: string;
      lastError?: string | null;
    },
  ): Promise<CloudflareDnsSnapshotRecord | null> {
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE cloudflare_dns_snapshots
         SET zone_id = COALESCE(?, zone_id),
             status = ?,
             last_error = ?,
             updated_at = ?
         WHERE id = ?`,
      )
      .bind(patch.zoneId ?? null, patch.status, patch.lastError ?? null, now, snapshotId)
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM cloudflare_dns_snapshots WHERE id = ?")
      .bind(snapshotId)
      .first<{
        id: string;
        domain_id: string;
        zone_id: string;
        prior_records_json: string;
        conflict_acknowledged: number;
        status: string;
        last_error: string | null;
        created_at: string;
        updated_at: string;
      }>();
    if (!row) return null;
    return {
      id: row.id,
      domainId: row.domain_id,
      zoneId: row.zone_id,
      priorRecords: parseJson<unknown[]>(row.prior_records_json, []),
      conflictAcknowledged: toBool(row.conflict_acknowledged),
      status: row.status,
      lastError: row.last_error,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  async listCloudflareDnsSnapshots(domainId: string): Promise<CloudflareDnsSnapshotRecord[]> {
    const { results } = await this.#db
      .prepare(
        "SELECT * FROM cloudflare_dns_snapshots WHERE domain_id = ? ORDER BY created_at DESC LIMIT 50",
      )
      .bind(domainId)
      .all<{
        id: string;
        domain_id: string;
        zone_id: string;
        prior_records_json: string;
        conflict_acknowledged: number;
        status: string;
        last_error: string | null;
        created_at: string;
        updated_at: string;
      }>();
    return results.map((row) => ({
      id: row.id,
      domainId: row.domain_id,
      zoneId: row.zone_id,
      priorRecords: parseJson<unknown[]>(row.prior_records_json, []),
      conflictAcknowledged: toBool(row.conflict_acknowledged),
      status: row.status,
      lastError: row.last_error,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    }));
  }

  // ---- Contact Card Revisions & Address Book Grants ----

  async recordContactCardRevision(input: {
    id?: string;
    cardId: string;
    addressBookId: string;
    uid: string;
    rawVcard: string;
    createdAt?: string;
  }): Promise<ContactCardRevisionRecord> {
    const id = input.id ?? createId("ccrev");
    const createdAt = input.createdAt ?? nowIso();
    const sizeBytes = new TextEncoder().encode(input.rawVcard).byteLength;
    await this.#db
      .prepare(
        `INSERT INTO contact_card_revisions (
          id, card_id, address_book_id, uid, raw_vcard, size_bytes, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(id, input.cardId, input.addressBookId, input.uid, input.rawVcard, sizeBytes, createdAt)
      .run();
    return {
      id,
      cardId: input.cardId,
      addressBookId: input.addressBookId,
      uid: input.uid,
      rawVcard: input.rawVcard,
      sizeBytes,
      createdAt,
    };
  }

  async listContactCardRevisions(
    addressBookId: string,
    cardId?: string,
  ): Promise<ContactCardRevisionRecord[]> {
    const { results } = cardId
      ? await this.#db
          .prepare(
            "SELECT * FROM contact_card_revisions WHERE address_book_id = ? AND card_id = ? ORDER BY created_at DESC LIMIT 100",
          )
          .bind(addressBookId, cardId)
          .all<{
            id: string;
            card_id: string;
            address_book_id: string;
            uid: string;
            raw_vcard: string;
            size_bytes: number;
            created_at: string;
          }>()
      : await this.#db
          .prepare(
            "SELECT * FROM contact_card_revisions WHERE address_book_id = ? ORDER BY created_at DESC LIMIT 100",
          )
          .bind(addressBookId)
          .all<{
            id: string;
            card_id: string;
            address_book_id: string;
            uid: string;
            raw_vcard: string;
            size_bytes: number;
            created_at: string;
          }>();
    return results.map((row) => ({
      id: row.id,
      cardId: row.card_id,
      addressBookId: row.address_book_id,
      uid: row.uid,
      rawVcard: row.raw_vcard,
      sizeBytes: row.size_bytes,
      createdAt: row.created_at,
    }));
  }

  async pruneContactCardRevisions(addressBookId: string, olderThanDays = 30): Promise<number> {
    const safeDays = Math.max(0, olderThanDays);
    const cutoffIso = new Date(Date.now() - safeDays * 86_400_000).toISOString();
    const res = await this.#db
      .prepare("DELETE FROM contact_card_revisions WHERE address_book_id = ? AND created_at <= ?")
      .bind(addressBookId, cutoffIso)
      .run();
    return res.meta.changes ?? 0;
  }

  async listAddressBookGrants(addressBookId: string): Promise<AddressBookGrantRecord[]> {
    const { results } = await this.#db
      .prepare(
        "SELECT * FROM address_book_grants WHERE address_book_id = ? ORDER BY created_at ASC",
      )
      .bind(addressBookId)
      .all<{
        id: string;
        address_book_id: string;
        grantee_type: "user" | "group";
        grantee_id: string;
        permission: "read" | "write";
        granted_by_user_id: string;
        created_at: string;
      }>();
    return results.map((row) => ({
      id: row.id,
      addressBookId: row.address_book_id,
      granteeType: row.grantee_type,
      granteeId: row.grantee_id,
      permission: row.permission,
      grantedByUserId: row.granted_by_user_id,
      createdAt: row.created_at,
    }));
  }

  async upsertAddressBookGrant(input: {
    id?: string;
    addressBookId: string;
    granteeType?: "user" | "group";
    granteeId: string;
    permission: "read" | "write";
    grantedByUserId: string;
  }): Promise<AddressBookGrantRecord> {
    const id = input.id ?? createId("abg");
    const granteeType = input.granteeType ?? "user";
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO address_book_grants (
          id, address_book_id, grantee_type, grantee_id, permission, granted_by_user_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(address_book_id, grantee_type, grantee_id) DO UPDATE SET
          permission = excluded.permission,
          granted_by_user_id = excluded.granted_by_user_id`,
      )
      .bind(
        id,
        input.addressBookId,
        granteeType,
        input.granteeId,
        input.permission,
        input.grantedByUserId,
        now,
      )
      .run();
    const row = await this.#db
      .prepare(
        `SELECT * FROM address_book_grants
         WHERE address_book_id = ? AND grantee_type = ? AND grantee_id = ?`,
      )
      .bind(input.addressBookId, granteeType, input.granteeId)
      .first<{
        id: string;
        address_book_id: string;
        grantee_type: "user" | "group";
        grantee_id: string;
        permission: "read" | "write";
        granted_by_user_id: string;
        created_at: string;
      }>();
    if (!row) throw new Error("Failed to load address book grant.");
    return {
      id: row.id,
      addressBookId: row.address_book_id,
      granteeType: row.grantee_type,
      granteeId: row.grantee_id,
      permission: row.permission,
      grantedByUserId: row.granted_by_user_id,
      createdAt: row.created_at,
    };
  }

  async deleteAddressBookGrant(addressBookId: string, grantId: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM address_book_grants WHERE address_book_id = ? AND id = ?")
      .bind(addressBookId, grantId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }
}
