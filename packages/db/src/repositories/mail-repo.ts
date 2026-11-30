import type { MailFolderSummary } from "@tower/contracts";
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

export class IdempotencyConflictError extends Error {
  constructor(message = "Idempotency key was already used with a different payload.") {
    super(message);
    this.name = "IdempotencyConflictError";
  }
}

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
  kind: "personal" | "shared";
  mirrorAllDomains: boolean;
  wrappedDekJson: string;
  disabled: boolean;
  storageQuotaBytes: number;
  storageUsedBytes: number;
  createdAt: string;
  updatedAt: string;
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
  authSummary: {
    spf: "pass" | "fail" | "none";
    dkim: "pass" | "fail" | "none";
    dmarc: "pass" | "fail" | "none";
  };
  snoozedUntil: string | null;
  scheduledAt: string | null;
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
  hasRemoteImages?: boolean;
  scheduledAt?: string | null;
  transportId?: string | null;
  maxAttempts?: number;
  now?: string;
}

export interface CreateQueuedSendAtomicResult {
  message: MailMessageRecord;
  sendJob: MailSendJobRecord;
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
  hasRemoteImages?: boolean;
  scheduledAt?: string | null;
  transportId?: string | null;
  policyId?: string | null;
  submittedByUserId: string;
  matchedRules: string[];
  redactedEvidenceJson?: string;
  contentHash: string;
  now?: string;
}

export interface CreateHeldDlpSendAtomicResult {
  message: MailMessageRecord;
  sendJob: MailSendJobRecord;
  review: DlpReviewRecord | null;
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
  kind: MailboxRecord["kind"];
  mirror_all_domains: number;
  wrapped_dek_json: string;
  disabled: number;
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
  auth_spf: "pass" | "fail" | "none";
  auth_dkim: "pass" | "fail" | "none";
  auth_dmarc: "pass" | "fail" | "none";
  snoozed_until: string | null;
  scheduled_at: string | null;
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
    kind: row.kind,
    mirrorAllDomains: toBool(row.mirror_all_domains),
    wrappedDekJson: row.wrapped_dek_json,
    disabled: toBool(row.disabled),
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
  "m.auth_spf",
  "m.auth_dkim",
  "m.auth_dmarc",
  "m.snoozed_until",
  "m.scheduled_at",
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
    authSummary: {
      spf: row.auth_spf,
      dkim: row.auth_dkim,
      dmarc: row.auth_dmarc,
    },
    snoozedUntil: row.snoozed_until,
    scheduledAt: row.scheduled_at,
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
  fromTerms: string[];
  toTerms: string[];
  subjectTerms: string[];
  isRead?: boolean;
  isStarred?: boolean;
  hasAttachment?: boolean;
  freeText: string[];
}

function parseMailSearchQuery(rawQuery: string): ParsedMailQuery {
  const parsed: ParsedMailQuery = {
    labels: [],
    fromTerms: [],
    toTerms: [],
    subjectTerms: [],
    freeText: [],
  };
  const tokens = rawQuery.match(/"[^"]+"|\S+/g) ?? [];
  for (const token of tokens) {
    const colonIdx = token.indexOf(":");
    if (colonIdx > 0 && !token.startsWith('"')) {
      const prefix = token.slice(0, colonIdx).toLowerCase();
      const rawValue = token.slice(colonIdx + 1).replace(/^"|"$/g, "");
      if (!rawValue) continue;
      if (prefix === "label") {
        parsed.labels.push(rawValue.toLowerCase());
        continue;
      }
      if (prefix === "from") {
        parsed.fromTerms.push(rawValue);
        continue;
      }
      if (prefix === "to") {
        parsed.toTerms.push(rawValue);
        continue;
      }
      if (prefix === "subject" || prefix === "title") {
        parsed.subjectTerms.push(rawValue);
        continue;
      }
      if (prefix === "is") {
        const lower = rawValue.toLowerCase();
        if (lower === "read") parsed.isRead = true;
        else if (lower === "unread") parsed.isRead = false;
        else if (lower === "starred") parsed.isStarred = true;
        continue;
      }
      if (prefix === "has" && rawValue.toLowerCase() === "attachment") {
        parsed.hasAttachment = true;
        continue;
      }
    }
    parsed.freeText.push(token);
  }
  return parsed;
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

  // ---- Mailboxes & Aliases ----

  async createMailbox(input: {
    id?: string;
    ownerUserId: string;
    domainId: string;
    domainHostname: string;
    localPart: string;
    displayName: string;
    kind?: "personal" | "shared";
    wrappedDekJson?: string;
    storageQuotaBytes?: number;
  }): Promise<MailboxRecord> {
    const id = input.id ?? createId("mbx");
    const now = nowIso();
    const localPart = input.localPart.trim().toLowerCase();
    const collisionKey = normalizeCollisionKey(localPart, input.domainHostname);
    await this.#db
      .prepare(
        `INSERT INTO mailboxes (
          id, owner_user_id, domain_id, local_part, collision_key, display_name,
          kind, wrapped_dek_json, storage_quota_bytes, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.ownerUserId,
        input.domainId,
        localPart,
        collisionKey,
        input.displayName.trim(),
        input.kind ?? "personal",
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

  async getMailboxById(id: string): Promise<MailboxRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM mailboxes WHERE id = ?")
      .bind(id)
      .first<RawMailboxRow>();
    return row ? mapMailbox(row) : null;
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
         WHERE m.owner_user_id = ? OR g.id IS NOT NULL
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
         WHERE m.owner_user_id = ? OR g.id IS NOT NULL
         ORDER BY m.created_at ASC`,
      )
      .bind(userId, userId, userId)
      .all<RawMailboxRow>();
    return results.map(mapMailbox);
  }

  async createAlias(input: {
    id?: string;
    mailboxId: string;
    domainId: string;
    domainHostname: string;
    localPart: string;
    isMirror?: boolean;
  }): Promise<MailboxAliasRecord> {
    const id = input.id ?? createId("als");
    const now = nowIso();
    const localPart = input.localPart.trim().toLowerCase();
    const collisionKey = normalizeCollisionKey(localPart, input.domainHostname);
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

  async listAliases(mailboxId: string): Promise<MailboxAliasRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM mailbox_aliases WHERE mailbox_id = ? ORDER BY created_at ASC")
      .bind(mailboxId)
      .all<RawAliasRow>();
    return results.map(mapAlias);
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
        .bind(msg.id, msg.mailboxId, msg.subject, senderText, recipientsText, msg.textBody),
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
    authSpf?: "pass" | "fail" | "none";
    authDkim?: "pass" | "fail" | "none";
    authDmarc?: "pass" | "fail" | "none";
    scheduledAt?: string | null;
    receivedAt?: string;
  }): Promise<MailMessageRecord> {
    const id = input.id ?? createId("msg");
    const threadId = input.threadId ?? createId("thr");
    const now = nowIso();
    const receivedAt = normalizeUtcIso(input.receivedAt) ?? now;
    const scheduledAt = normalizeUtcIso(input.scheduledAt);
    const snippet = (input.snippet ?? input.textBody.replace(/\s+/g, " ").trim()).slice(0, 200);
    const sizeBytes = new TextEncoder().encode(input.textBody + (input.htmlBody ?? "")).byteLength;

    const ftsTable = await this.getActiveFtsTable();
    const ftsSlot: "a" | "b" = ftsTable === "mail_fts_b" ? "b" : "a";
    const senderText = `${input.fromName} ${input.fromAddress}`.trim();
    const recipientsText = [...input.to, ...(input.cc ?? [])].join(" ");

    await this.#db.batch([
      this.#db
        .prepare(
          `INSERT INTO mail_messages (
            id, mailbox_id, thread_id, rfc_message_id, in_reply_to, references_json,
            direction, status, prior_status, folder_id, from_name, from_address,
            to_json, cc_json, bcc_json, reply_to, subject, snippet, text_body, html_body,
            has_remote_images, body_r2_key, size_bytes, read, starred, draft, answered, forwarded,
            spam_score, spam_verdict, auth_spf, auth_dkim, auth_dmarc, snoozed_until, scheduled_at,
            received_at, updated_at, version
          ) VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?,
            ?, NULL, ?, ?, ?, ?, 0, 0,
            ?, ?, ?, ?, ?, NULL, ?,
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
          input.textBody,
          input.htmlBody ?? null,
          fromBool(Boolean(input.hasRemoteImages)),
          sizeBytes,
          fromBool(Boolean(input.read)),
          fromBool(Boolean(input.starred)),
          fromBool(Boolean(input.draft)),
          input.spamScore ?? 0,
          input.spamVerdict ?? "inbox",
          input.authSpf ?? "none",
          input.authDkim ?? "none",
          input.authDmarc ?? "none",
          scheduledAt,
          receivedAt,
          now,
        ),
      this.#db
        .prepare(
          `INSERT INTO ${ftsTable} (message_id, mailbox_id, subject, sender, recipients, body_text)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .bind(id, input.mailboxId, input.subject, senderText, recipientsText, input.textBody),
      this.#db
        .prepare(
          `INSERT OR REPLACE INTO mail_fts_map (message_id, slot, fts_rowid)
           VALUES (?, ?, last_insert_rowid())`,
        )
        .bind(id, ftsSlot),
    ]);

    if (input.labels && input.labels.length > 0) {
      await this.setMessageLabels(input.mailboxId, id, input.labels);
    }

    const inserted = await this.getMessageById(input.mailboxId, id);
    if (!inserted) throw new Error("Failed to load inserted message.");
    return inserted;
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

    const messageId = input.messageId ?? createId("msg");
    const sendJobId = input.sendJobId ?? createId("job");
    const threadId = input.threadId ?? createId("thr");
    const snippet = (input.snippet ?? input.textBody.replace(/\s+/g, " ").trim()).slice(0, 200);
    const sizeBytes = new TextEncoder().encode(input.textBody + (input.htmlBody ?? "")).byteLength;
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
            spam_score, spam_verdict, auth_spf, auth_dkim, auth_dmarc, snoozed_until, scheduled_at,
            received_at, updated_at, version
          ) VALUES (
            ?, ?, ?, ?, ?, ?, 'outbound', 'queued', NULL, NULL, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?,
            ?, NULL, ?, 1, 0, 0, 0, 0,
            0, 'inbox', 'none', 'none', 'none', NULL, ?,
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
          input.textBody,
          input.htmlBody ?? null,
          fromBool(Boolean(input.hasRemoteImages)),
          sizeBytes,
          scheduledAt,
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
          input.textBody,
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

    try {
      await this.#db.batch(statements);
    } catch (err) {
      if (idempotencyKey && isIdempotencyUniqueError(err)) {
        const winner = await loadWinningIdempotency();
        if (winner) return winner;
      }
      throw err;
    }

    const message = await this.getMessageById(input.mailboxId, messageId);
    const jobRow = await this.#db
      .prepare("SELECT * FROM mail_send_jobs WHERE id = ?")
      .bind(sendJobId)
      .first<RawSendJobRow>();
    if (!message || !jobRow) {
      throw new Error("Failed to load created queued outbound send.");
    }
    return {
      message,
      sendJob: mapSendJob(jobRow),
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

    const messageId = input.messageId ?? createId("msg");
    const sendJobId = input.sendJobId ?? createId("job");
    const reviewId = input.reviewId ?? createId("dlr");
    const threadId = input.threadId ?? createId("thr");
    const snippet = (input.snippet ?? input.textBody.replace(/\s+/g, " ").trim()).slice(0, 200);
    const sizeBytes = new TextEncoder().encode(input.textBody + (input.htmlBody ?? "")).byteLength;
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
            spam_score, spam_verdict, auth_spf, auth_dkim, auth_dmarc, snoozed_until, scheduled_at,
            received_at, updated_at, version
          ) VALUES (
            ?, ?, ?, ?, ?, ?, 'outbound', 'awaiting_dlp', NULL, NULL, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?,
            ?, NULL, ?, 1, 0, 0, 0, 0,
            0, 'inbox', 'none', 'none', 'none', NULL, ?,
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
          input.textBody,
          input.htmlBody ?? null,
          fromBool(Boolean(input.hasRemoteImages)),
          sizeBytes,
          scheduledAt,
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
          input.textBody,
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

    try {
      await this.#db.batch(statements);
    } catch (err) {
      if (idempotencyKey && isIdempotencyUniqueError(err)) {
        const winner = await loadWinningHeld();
        if (winner) return winner;
      }
      throw err;
    }

    const message = await this.getMessageById(input.mailboxId, messageId);
    const jobRow = await this.#db
      .prepare("SELECT * FROM mail_send_jobs WHERE id = ?")
      .bind(sendJobId)
      .first<RawSendJobRow>();
    const reviewRow = await this.#db
      .prepare("SELECT * FROM dlp_reviews WHERE id = ?")
      .bind(reviewId)
      .first<RawDlpReviewRow>();
    if (!message || !jobRow || !reviewRow) {
      throw new Error("Failed to load created held DLP send.");
    }
    return {
      message,
      sendJob: mapSendJob(jobRow),
      review: mapDlpReview(reviewRow),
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
    folderId?: string;
    label?: string;
    unreadOnly?: boolean;
    starredOnly?: boolean;
    threadId?: string;
    limit?: number;
    cursor?: string;
    /** When `false`, omits `text_body` and `html_body` from the D1 SELECT to reduce row transfer size. Defaults to `true`. */
    includeBody?: boolean;
  }): Promise<{ items: MailMessageRecord[]; nextCursor: string | null }> {
    const limit = Math.min(Math.max(input.limit ?? 50, 1), 100);
    const clauses = ["m.mailbox_id = ?", "m.status != 'deleted'"];
    const params: unknown[] = [input.mailboxId];

    if (input.status) {
      clauses.push("m.status = ?");
      params.push(input.status);
    }
    if (input.folderId) {
      clauses.push("m.folder_id = ?");
      params.push(input.folderId);
    }
    if (input.unreadOnly) {
      clauses.push("m.read = 0");
    }
    if (input.starredOnly) {
      clauses.push("m.starred = 1");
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

  /**
   * Full-text search backed by active FTS5 slot (`mail_fts_a` / `mail_fts_b`)
   * with structured `label:`, `from:`, `to:`, `subject:`, `is:`, and `has:attachment` filters.
   */
  async searchMessages(
    mailboxId: string,
    query: string,
    options: { limit?: number; includeBody?: boolean } = {},
  ): Promise<MailMessageRecord[]> {
    const limit = Math.min(Math.max(options.limit ?? 50, 1), 100);
    const parsed = parseMailSearchQuery(query);
    const ftsTable = await this.getActiveFtsTable();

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

    const clauses = ["m.mailbox_id = ?", "m.status != 'deleted'"];
    const params: unknown[] = [mailboxId];
    let joinSql = "";

    if (ftsParts.length > 0) {
      joinSql = `INNER JOIN ${ftsTable} f ON f.message_id = m.id`;
      clauses.push(`${ftsTable} MATCH ?`);
      params.push(ftsParts.join(" "));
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

    if (parsed.isRead !== undefined) {
      clauses.push("m.read = ?");
      params.push(fromBool(parsed.isRead));
    }
    if (parsed.isStarred !== undefined) {
      clauses.push("m.starred = ?");
      params.push(fromBool(parsed.isStarred));
    }
    if (parsed.hasAttachment) {
      clauses.push("EXISTS (SELECT 1 FROM mail_attachments a WHERE a.message_id = m.id)");
    }

    const selectColumns = options.includeBody === false ? MESSAGE_METADATA_COLUMNS : "m.*";
    const sql = `SELECT ${selectColumns} FROM mail_messages m
      ${joinSql}
      WHERE ${clauses.join(" AND ")}
      ORDER BY m.received_at DESC, m.id DESC
      LIMIT ?`;
    params.push(limit);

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
      snippet?: string;
    },
  ): Promise<MailMessageRecord | null> {
    const existing = await this.getMessageById(mailboxId, messageId);
    if (!existing) return null;

    const nextStatus = patch.status ?? existing.status;
    let nextPriorStatus = existing.priorStatus;
    let nextSnoozedUntil =
      patch.snoozedUntil !== undefined ? patch.snoozedUntil : existing.snoozedUntil;

    if (patch.status === "trashed" && existing.status !== "trashed") {
      nextPriorStatus = existing.status;
      nextSnoozedUntil = null;
    }

    const nextSubject = patch.subject ?? existing.subject;
    const nextTextBody = patch.textBody ?? existing.textBody;
    const nextHtmlBody = patch.htmlBody !== undefined ? patch.htmlBody : existing.htmlBody;
    const nextSnippet =
      patch.snippet !== undefined
        ? patch.snippet
        : patch.textBody !== undefined
          ? nextTextBody.replace(/\s+/g, " ").trim().slice(0, 200)
          : existing.snippet;

    await this.#db
      .prepare(
        `UPDATE mail_messages SET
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
          updated_at = ?,
          version = version + 1
         WHERE id = ? AND mailbox_id = ?`,
      )
      .bind(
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
        nowIso(),
        messageId,
        mailboxId,
      )
      .run();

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
   * Permanently deletes a message and removes its FTS5 entry via O(1) `mail_fts_map` rowid lookup
   * atomically in a single D1 `batch()` (NEW-COST-01).
   */
  async deleteMessage(mailboxId: string, messageId: string): Promise<boolean> {
    const results = await this.#db.batch([
      this.#db
        .prepare(
          `DELETE FROM mail_fts_a
           WHERE rowid = (
             SELECT fm.fts_rowid FROM mail_fts_map fm
             INNER JOIN mail_messages m ON m.id = fm.message_id
             WHERE fm.message_id = ? AND fm.slot = 'a' AND m.mailbox_id = ?
           )`,
        )
        .bind(messageId, mailboxId),
      this.#db
        .prepare(
          `DELETE FROM mail_fts_b
           WHERE rowid = (
             SELECT fm.fts_rowid FROM mail_fts_map fm
             INNER JOIN mail_messages m ON m.id = fm.message_id
             WHERE fm.message_id = ? AND fm.slot = 'b' AND m.mailbox_id = ?
           )`,
        )
        .bind(messageId, mailboxId),
      this.#db
        .prepare("DELETE FROM mail_messages WHERE id = ? AND mailbox_id = ?")
        .bind(messageId, mailboxId),
    ]);
    return (results[2]?.meta.changes ?? 0) > 0;
  }

  async getFolderSummaries(mailboxId: string): Promise<MailFolderSummary[]> {
    const { results: counts } = await this.#db
      .prepare(
        `SELECT status, folder_id, COUNT(*) AS total, COALESCE(SUM(CASE WHEN read = 0 THEN 1 ELSE 0 END), 0) AS unread
         FROM mail_messages
         WHERE mailbox_id = ? AND status != 'deleted'
         GROUP BY status, folder_id`,
      )
      .bind(mailboxId)
      .all<{ status: string; folder_id: string | null; total: number; unread: number }>();

    const byStatus = new Map<string, { total: number; unread: number }>();
    const byFolder = new Map<string, { total: number; unread: number }>();
    for (const row of counts) {
      const statusEntry = byStatus.get(row.status) ?? { total: 0, unread: 0 };
      statusEntry.total += row.total;
      statusEntry.unread += row.unread;
      byStatus.set(row.status, statusEntry);

      if (row.folder_id !== null) {
        const folderEntry = byFolder.get(row.folder_id) ?? { total: 0, unread: 0 };
        folderEntry.total += row.total;
        folderEntry.unread += row.unread;
        byFolder.set(row.folder_id, folderEntry);
      }
    }

    const systemDefs: Array<{ id: string; name: string; status: string }> = [
      { id: "inbox", name: "Inbox", status: "received" },
      { id: "sent", name: "Sent", status: "sent" },
      { id: "drafts", name: "Drafts", status: "draft" },
      { id: "archived", name: "Archive", status: "archived" },
      { id: "spam", name: "Spam", status: "spam" },
      { id: "trashed", name: "Trash", status: "trashed" },
    ];

    const summaries: MailFolderSummary[] = systemDefs.map((def) => {
      const c = byStatus.get(def.status);
      return {
        id: def.id,
        name: def.name,
        kind: "system",
        unreadCount: c?.unread ?? 0,
        totalCount: c?.total ?? 0,
      };
    });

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

  async deleteTemplate(mailboxId: string, templateId: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM mail_templates WHERE id = ? AND mailbox_id = ?")
      .bind(templateId, mailboxId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async upsertPersonalContact(input: {
    ownerUserId: string;
    email: string;
    displayName?: string;
    source?: "manual" | "collected";
    blocked?: boolean;
    notes?: string;
  }): Promise<PersonalContactRecord> {
    const id = createId("cnt");
    const now = nowIso();
    const email = input.email.trim().toLowerCase();
    await this.#db
      .prepare(
        `INSERT INTO personal_contacts (
          id, owner_user_id, email, display_name, source, blocked, notes, last_contacted_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(owner_user_id, email) DO UPDATE SET
          display_name = CASE
            WHEN excluded.source = 'manual' OR personal_contacts.source = 'collected'
            THEN excluded.display_name
            ELSE personal_contacts.display_name
          END,
          source = CASE WHEN personal_contacts.source = 'manual' THEN 'manual' ELSE excluded.source END,
          blocked = COALESCE(?, personal_contacts.blocked),
          notes = CASE WHEN excluded.notes != '' THEN excluded.notes ELSE personal_contacts.notes END,
          last_contacted_at = excluded.last_contacted_at,
          updated_at = excluded.updated_at`,
      )
      .bind(
        id,
        input.ownerUserId,
        email,
        input.displayName ?? "",
        input.source ?? "collected",
        fromBool(Boolean(input.blocked)),
        input.notes ?? "",
        now,
        now,
        now,
        input.blocked !== undefined ? fromBool(input.blocked) : null,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM personal_contacts WHERE owner_user_id = ? AND email = ?")
      .bind(input.ownerUserId, email)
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
}
