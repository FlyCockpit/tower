import { DurableObject } from "cloudflare:workers";
import { handle } from "@astrojs/cloudflare/handler";
import { isReservedBackendPath } from "@tower/api";
import {
  CHAT_MEDIA_LIMITS,
  isSafeWebhookUrl,
  MAIL_LIMITS,
  type PushSubscriptionInput,
} from "@tower/contracts";
import {
  type AwsSesV2Config,
  assertTransition,
  type BackupChunkSummary,
  buildOutboundMimeWithAttachments,
  type CloudflareEdgeConfig,
  type CloudflareEmailBinding,
  composeMimeMessage,
  type DomainRule,
  evaluateAnomalyThreshold,
  evaluateDomainRules,
  evaluateMailboxRules,
  extractDmarcXmlFromAttachment,
  extractTopmostAuthenticationResultsHeader,
  finalizeChunkedBackupManifest,
  formatSiemNdjsonBatch,
  generateAuditCheckpointKeypair,
  hasAlignedAuthPass,
  hasAlignedDkimOrDmarcPass,
  hasAlignedSpfOrDkimPass,
  importBackupAesKey,
  isAutomatedOrBulkInbound,
  isExcludedBackupTable,
  isValidSingleEmailAddress,
  MAX_BACKUP_CHUNK_PLAINTEXT_BYTES,
  type MailboxRule,
  MimeError,
  type NaiveBayesModel,
  OUTBOUND_MAIL_MACHINE,
  type OutboundMailEvent,
  type OutboundMailState,
  type OutboundSendPayload,
  type OutboundSendResult,
  openAesGcmText,
  parseDmarcAggregateXml,
  parseIcalendar,
  parseInboundFeedbackReport,
  parseMimeMessage,
  parseTrustedAuthResults,
  type RealtimeKitProviderConfig,
  type ResendTransportConfig,
  type ResolvedKekRing,
  type RuleOperator,
  resolveKekRing,
  type SealedEnvelope,
  sanitizeEmailHtml,
  scoreSpam,
  sealAesGcm,
  sealBackupChunk,
  sendViaAwsSesV2,
  sendViaCloudflareEdge,
  sendViaResend,
  sendWebPush,
  sha256Hex,
  signAuditCheckpoint,
  signBackupManifest,
  signSiemBatch,
  signWebhookPayload,
  stopRealtimeRecording,
  toBase64,
  tokenizeForBayes,
  transition,
  verifyAuditCheckpoint,
  type WebhookSecretRing,
  type WebPushPayload,
} from "@tower/core";
import {
  AuthRepository,
  CalendarMeetingRepository,
  ChatAgentRepository,
  createId,
  createTowerObjectStores,
  type DomainRuleRecord,
  exceedsInlineBodyLimit,
  FileShareRepository,
  generateStorageDek,
  IdpOpsRepository,
  isBodyOffloadR2Key,
  isMailboxBodyR2Key,
  MailRepository,
  normalizeCollisionKey,
  nowIso,
  type PutEncryptedObjectResult,
  sanitizeDlqPayloadValue,
  type TowerEnvBindings,
  truncateUtf8,
  WormOverwriteForbiddenError,
} from "@tower/db";
import { getSharedTowerApi } from "./lib/tower-api-instance.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

const SAFE_SQLITE_TABLE_NAME = /^[a-zA-Z_][a-zA-Z0-9_]*$/;

const OUTBOUND_WEBHOOK_TIMEOUT_MS = 10_000;
const MIN_RETRY_DELAY_SECONDS = 5;
const MAX_RETRY_DELAY_SECONDS = 900;
const MAINTENANCE_PRUNE_BATCH_LIMIT = 500;
const STALE_SENDING_CLAIM_MS = 5 * 60_000;
const STALE_SENDING_UNKNOWN_ERROR =
  "Dispatch outcome unknown after Worker interruption; manual review required before retry";
const OUTBOX_SWEEP_BATCH_LIMIT = 50;
const OUTBOX_SWEEP_PER_STATUS_LIMIT = 25;
const ALL_RECIPIENTS_SUPPRESSED_ERROR = "All recipients suppressed prior to dispatch";
const SESSION_COOKIE_NAME = "tower_session";
const HOST_SESSION_COOKIE_NAME = "__Host-tower_session";
const MAX_WS_FRAME_BYTES = 16 * 1024;
const WS_CLOSE_SESSION_EXPIRED = 4001;
const WS_CLOSE_REMOVED_FROM_CHANNEL = 4003;
const MAX_INBOUND_FORWARDS_PER_MESSAGE = 25;
const R2_CLEANUP_OUTBOX_DRAIN_LIMIT = 50;
const MAX_INBOUND_FANOUT_MAILBOXES = 100;
const MAX_AUTO_COLLECT_CORRESPONDENTS = 20;
const SCHEDULED_PRUNE_TABLES = [
  "sessions",
  "email_otp_challenges",
  "mail_idempotency_keys",
  "idp_auth_codes",
  "login_tickets",
  "passkey_challenges",
  "saml_pending_requests",
  "upstream_sso_states",
  "password_reset_tokens",
  "step_up_challenges",
] as const;

const READ_DELEGATION_PERMISSIONS = new Set<string>([
  "read",
  "read_only",
  "read_write",
  "write",
  "manage",
  "full",
  "full_access",
  "admin",
  "owner",
]);

const OUTBOUND_MAIL_STATES_SET = new Set<string>(OUTBOUND_MAIL_MACHINE.states);
const CLAIMED_OUTBOUND_STATE = assertTransition(OUTBOUND_MAIL_MACHINE, "queued", "CLAIM_DISPATCH");
const INTERRUPTED_OUTBOUND_STATE = assertTransition(
  OUTBOUND_MAIL_MACHINE,
  CLAIMED_OUTBOUND_STATE,
  "WORKER_INTERRUPTED",
);

function isOutboundMailState(value: string): value is OutboundMailState {
  return OUTBOUND_MAIL_STATES_SET.has(value);
}

function extractNormalizedEmail(recipient: string): string {
  const trimmed = recipient.trim();
  const angleMatch = /<([^<>]+)>/.exec(trimmed);
  return (angleMatch?.[1] ?? trimmed).trim().toLowerCase();
}

type PersistedOutboundJobStatus = "sent" | "failed" | "unknown" | "retry_scheduled";
type PersistedOutboundMessageStatus = "sent" | "failed" | "unknown" | "queued";

function resolveOutboundOutcomeTransition(
  fromState: OutboundMailState,
  event: Extract<
    OutboundMailEvent,
    | "PROVIDER_ACCEPTED"
    | "PROVIDER_RETRYABLE_ERROR"
    | "PROVIDER_PERMANENT_ERROR"
    | "PROVIDER_AMBIGUOUS_ERROR"
    | "RECIPIENTS_SUPPRESSED"
    | "WORKER_INTERRUPTED"
  >,
): {
  jobStatus: PersistedOutboundJobStatus;
  messageStatus: PersistedOutboundMessageStatus;
} {
  const nextState = assertTransition(OUTBOUND_MAIL_MACHINE, fromState, event);
  switch (nextState) {
    case "sent":
      return { jobStatus: "sent", messageStatus: "sent" };
    case "retry_scheduled":
      return { jobStatus: "retry_scheduled", messageStatus: "queued" };
    case "failed":
      return { jobStatus: "failed", messageStatus: "failed" };
    case "unknown":
      return { jobStatus: "unknown", messageStatus: "unknown" };
    default:
      throw new Error(
        `Unexpected outbound mail outcome state "${nextState}" for event "${event}" from "${fromState}"`,
      );
  }
}

interface TowerRuntimeEnv extends TowerEnvBindings {
  SEND_EMAIL?: CloudflareEmailBinding;
  USER_REALTIME_HUB?: DurableObjectNamespace;
  CHAT_ROOM_HUB?: DurableObjectNamespace;
  DEPLOYMENT_COORDINATOR?: DurableObjectNamespace;
  MEETING_ROOM_HUB?: DurableObjectNamespace;
  TOWER_ENCRYPTION_KEY?: string;
  TOWER_KEK_PREVIOUS?: string;
  TOWER_BOOTSTRAP_SECRET?: string;
  TOWER_DEV_DEMO?: string;
  TOWER_STRICT_AUTH?: string;
  TOWER_TRUSTED_AUTHSERV_ID?: string;
  OUTBOUND_MAIL_QUEUE?: Queue;
  WEB_PUSH_QUEUE?: Queue;
  WEBHOOK_QUEUE?: Queue;
}

export interface WebPushQueueJob {
  type: "web_push";
  subscription: PushSubscriptionInput;
  payload: WebPushPayload;
}

export interface OutboundWebhookQueueJob {
  type: "outbound_webhook";
  url: string;
  event?: string;
  deliveryId?: string;
  payload: string | Record<string, unknown>;
  secret: string | WebhookSecretRing;
  timestampSeconds?: number;
  headers?: Record<string, string>;
}

export type OutboundMailTransportSpec =
  | {
      kind: "ses";
      config: Omit<AwsSesV2Config, "fetchImpl" | "now">;
    }
  | {
      kind: "resend";
      config: Omit<ResendTransportConfig, "fetchImpl">;
    }
  | {
      kind: "edge";
      config?:
        | {
            mode: "api";
            accountId: string;
            apiToken: string;
            maxMessageBytes?: number;
            timeoutMs?: number;
          }
        | {
            mode: "binding";
            binding?: CloudflareEmailBinding;
            maxMessageBytes?: number;
          };
    };

export interface OutboundMailIdsQueueJob {
  type: "outbound_mail";
  jobId: string;
  messageId: string;
  mailboxId: string;
}

export interface OutboundMailInlineQueueJob {
  type: "outbound_mail";
  jobId?: string;
  messageId?: string;
  mailboxId?: string;
  payload: OutboundSendPayload;
  transport: OutboundMailTransportSpec;
}

export type OutboundMailQueueJob = OutboundMailIdsQueueJob | OutboundMailInlineQueueJob;

export interface EmailOtpQueueJob {
  type: "email_otp";
  to: string;
  subject?: string;
  textBody?: string;
  code?: string;
  challengeId?: string;
  userId?: string;
  purpose?: string;
  expiresAt?: string;
}

export type TowerQueueJob =
  WebPushQueueJob | OutboundWebhookQueueJob | OutboundMailQueueJob | EmailOtpQueueJob;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isWebhookSecret(value: unknown): value is string | WebhookSecretRing {
  if (typeof value === "string") {
    return value.length > 0;
  }
  if (!isRecord(value)) return false;
  return (
    typeof value.active === "string" &&
    value.active.length > 0 &&
    (value.previous === undefined || typeof value.previous === "string")
  );
}

function isWebPushQueueJob(value: unknown): value is WebPushQueueJob {
  if (!isRecord(value) || value.type !== "web_push") return false;
  const sub = isRecord(value.subscription) ? value.subscription : undefined;
  const keys = sub && isRecord(sub.keys) ? sub.keys : undefined;
  const payload = isRecord(value.payload) ? value.payload : undefined;
  return (
    typeof sub?.endpoint === "string" &&
    typeof keys?.p256dh === "string" &&
    typeof keys?.auth === "string" &&
    typeof payload?.title === "string" &&
    typeof payload?.body === "string"
  );
}

function isOutboundWebhookQueueJob(value: unknown): value is OutboundWebhookQueueJob {
  if (!isRecord(value) || value.type !== "outbound_webhook") return false;
  const hasValidPayload = typeof value.payload === "string" || isRecord(value.payload);
  return (
    typeof value.url === "string" &&
    hasValidPayload &&
    isWebhookSecret(value.secret) &&
    (value.event === undefined || typeof value.event === "string") &&
    (value.deliveryId === undefined || typeof value.deliveryId === "string") &&
    (value.timestampSeconds === undefined ||
      (typeof value.timestampSeconds === "number" &&
        Number.isInteger(value.timestampSeconds) &&
        value.timestampSeconds >= 0))
  );
}

function isOutboundMailTransportSpec(value: unknown): value is OutboundMailTransportSpec {
  if (!isRecord(value) || typeof value.kind !== "string") return false;
  if (value.kind === "ses") {
    return (
      isRecord(value.config) &&
      typeof value.config.region === "string" &&
      typeof value.config.accessKeyId === "string" &&
      typeof value.config.secretAccessKey === "string"
    );
  }
  if (value.kind === "resend") {
    return (
      isRecord(value.config) &&
      typeof value.config.apiKey === "string" &&
      typeof value.config.dataResidencyDisclosureAccepted === "boolean"
    );
  }
  if (value.kind === "edge") {
    if (value.config === undefined) return true;
    if (!isRecord(value.config)) return false;
    if (value.config.mode === "api") {
      return (
        typeof value.config.accountId === "string" && typeof value.config.apiToken === "string"
      );
    }
    if (value.config.mode === "binding") {
      return true;
    }
  }
  return false;
}

function isOutboundMailIdsQueueJob(value: unknown): value is OutboundMailIdsQueueJob {
  if (!isRecord(value) || value.type !== "outbound_mail") return false;
  return (
    value.payload === undefined &&
    value.transport === undefined &&
    typeof value.jobId === "string" &&
    value.jobId.length > 0 &&
    typeof value.messageId === "string" &&
    value.messageId.length > 0 &&
    typeof value.mailboxId === "string" &&
    value.mailboxId.length > 0
  );
}

function isOutboundMailInlineQueueJob(value: unknown): value is OutboundMailInlineQueueJob {
  if (!isRecord(value) || value.type !== "outbound_mail") return false;
  const payload = isRecord(value.payload) ? value.payload : undefined;
  return (
    payload !== undefined &&
    (value.jobId === undefined || typeof value.jobId === "string") &&
    (value.messageId === undefined || typeof value.messageId === "string") &&
    (value.mailboxId === undefined || typeof value.mailboxId === "string") &&
    typeof payload.from === "string" &&
    isStringArray(payload.to) &&
    isOutboundMailTransportSpec(value.transport)
  );
}

function isOutboundMailQueueJob(value: unknown): value is OutboundMailQueueJob {
  return isOutboundMailIdsQueueJob(value) || isOutboundMailInlineQueueJob(value);
}

function isEmailOtpQueueJob(value: unknown): value is EmailOtpQueueJob {
  if (!isRecord(value) || value.type !== "email_otp") return false;
  if (typeof value.to !== "string" || !value.to.trim().includes("@")) return false;
  const hasTextBody = typeof value.textBody === "string" && value.textBody.trim().length > 0;
  const hasCode = typeof value.code === "string" && value.code.trim().length > 0;
  return (
    (hasTextBody || hasCode) &&
    (value.subject === undefined || typeof value.subject === "string") &&
    (value.expiresAt === undefined || typeof value.expiresAt === "string") &&
    (value.challengeId === undefined || typeof value.challengeId === "string") &&
    (value.userId === undefined || typeof value.userId === "string") &&
    (value.purpose === undefined || typeof value.purpose === "string")
  );
}

function encodeToArrayBufferBytes(input: string): Uint8Array<ArrayBuffer> {
  const encoded = textEncoder.encode(input);
  const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  out.set(encoded);
  return out;
}

function computeBackoffSeconds(attempts: number | undefined): number {
  const step = Math.max(0, (attempts ?? 1) - 1);
  return Math.min(30 * 2 ** step, MAX_RETRY_DELAY_SECONDS);
}

function parseRetryAfterSeconds(headerValue: string | null): number | undefined {
  if (!headerValue) return undefined;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const parsed = Number.parseInt(trimmed, 10);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : undefined;
  }
  const timestamp = Date.parse(trimmed);
  if (Number.isFinite(timestamp)) {
    return Math.max(0, Math.ceil((timestamp - Date.now()) / 1000));
  }
  return undefined;
}

function clampRetryDelay(seconds: number): number {
  if (!Number.isFinite(seconds)) return 30;
  return Math.max(MIN_RETRY_DELAY_SECONDS, Math.min(Math.round(seconds), MAX_RETRY_DELAY_SECONDS));
}

interface InboundMailboxTarget {
  id: string;
  ownerUserId: string;
  domainId: string;
  domainHostname: string;
  localPart: string;
  collisionKey: string;
  displayName: string;
  wrappedDekJson: string;
  storageQuotaBytes: number;
  storageUsedBytes: number;
  oooEnabled: boolean;
  oooSubject: string;
  oooBody: string;
  mailboxPreferencesJson: string;
}

type InboundMailboxDbRow = {
  id: string;
  owner_user_id: string;
  domain_id: string;
  domain_hostname: string;
  local_part: string;
  collision_key: string;
  display_name: string;
  wrapped_dek_json: string;
  storage_quota_bytes: number;
  storage_used_bytes: number;
  ooo_enabled: number;
  ooo_subject: string;
  ooo_body: string;
  mailbox_preferences_json?: string | null;
};

interface ParsedMailboxPreferences {
  spamFilterEnabled: boolean;
  autoMoveHighSpam: boolean;
  oooStartDate: string | null;
  oooEndDate: string | null;
}

function parseMailboxPreferences(raw: string | null | undefined): ParsedMailboxPreferences {
  let obj: Record<string, unknown> = {};
  if (raw?.trim()) {
    try {
      const parsed: unknown = JSON.parse(raw);
      if (isRecord(parsed)) obj = parsed;
    } catch {
      // Ignore malformed JSON preferences
    }
  }
  const oooStartRaw = typeof obj.oooStartDate === "string" ? obj.oooStartDate.trim() : "";
  const oooEndRaw = typeof obj.oooEndDate === "string" ? obj.oooEndDate.trim() : "";
  return {
    spamFilterEnabled: obj.spamFilterEnabled !== false,
    autoMoveHighSpam: obj.autoMoveHighSpam !== false,
    oooStartDate: oooStartRaw || null,
    oooEndDate: oooEndRaw || null,
  };
}

function isWithinOooDateWindow(prefs: ParsedMailboxPreferences, nowMs: number): boolean {
  if (prefs.oooStartDate) {
    const startMs = Date.parse(prefs.oooStartDate);
    if (Number.isFinite(startMs) && nowMs < startMs) {
      return false;
    }
  }
  if (prefs.oooEndDate) {
    const endMs = Date.parse(prefs.oooEndDate);
    if (Number.isFinite(endMs) && nowMs > endMs) {
      return false;
    }
  }
  return true;
}

function hasForwardLoopHeader(headers: Record<string, string[]>): boolean {
  const autoSubmitted = (headers["auto-submitted"]?.[0] ?? "").trim().toLowerCase();
  if (autoSubmitted && autoSubmitted !== "no") {
    return true;
  }
  if (headers["x-tower-forwarded"] && headers["x-tower-forwarded"].length > 0) {
    return true;
  }
  return false;
}

async function allocateNextImapUid(db: D1Database, mailboxId: string): Promise<number> {
  const now = nowIso();
  const uidValidity = Math.max(1, Math.floor(Date.now() / 1000));
  const results = await db.batch([
    db
      .prepare(
        `INSERT OR IGNORE INTO mailbox_uid_counters (mailbox_id, uid_validity, next_uid, updated_at)
         VALUES (?, ?, 1, ?)`,
      )
      .bind(mailboxId, uidValidity, now),
    db
      .prepare(
        `UPDATE mailbox_uid_counters
         SET next_uid = next_uid + 1, updated_at = ?
         WHERE mailbox_id = ?`,
      )
      .bind(now, mailboxId),
    db
      .prepare(
        "SELECT next_uid - 1 AS allocated_uid FROM mailbox_uid_counters WHERE mailbox_id = ?",
      )
      .bind(mailboxId),
  ]);
  const selectRes = results[2] as D1Result<{ allocated_uid: number }> | undefined;
  const allocated = selectRes?.results?.[0]?.allocated_uid;
  return typeof allocated === "number" && Number.isFinite(allocated) && allocated >= 1
    ? allocated
    : 1;
}

function mapInboundMailboxRow(row: InboundMailboxDbRow): InboundMailboxTarget {
  return {
    id: row.id,
    ownerUserId: row.owner_user_id,
    domainId: row.domain_id,
    domainHostname: row.domain_hostname,
    localPart: row.local_part,
    collisionKey: row.collision_key,
    displayName: row.display_name,
    wrappedDekJson: row.wrapped_dek_json,
    storageQuotaBytes: Number(row.storage_quota_bytes ?? 0),
    storageUsedBytes: Number(row.storage_used_bytes ?? 0),
    oooEnabled: Boolean(row.ooo_enabled),
    oooSubject: row.ooo_subject ?? "",
    oooBody: row.ooo_body ?? "",
    mailboxPreferencesJson: row.mailbox_preferences_json ?? "{}",
  };
}

/**
 * Resolves the unified deployment 256-bit AES-GCM KEK read/write keyring using the exact
 * precedence (`TOWER_ENCRYPTION_KEY`, `TOWER_KEK_PRIMARY`, `TOWER_KEK_PREVIOUS`, `TOWER_AUTH_SECRET`)
 * and consistent SHA-256 key derivation (`resolveKekRing` from `@tower/core`).
 */
async function resolveDeploymentKekRing(env: TowerRuntimeEnv): Promise<ResolvedKekRing> {
  return resolveKekRing({
    TOWER_ENCRYPTION_KEY: env.TOWER_ENCRYPTION_KEY,
    TOWER_KEK_PRIMARY: env.TOWER_KEK_PRIMARY,
    TOWER_KEK_PREVIOUS: env.TOWER_KEK_PREVIOUS,
    TOWER_AUTH_SECRET: env.TOWER_AUTH_SECRET,
  });
}

function getCandidateKeks(kekOrRing: ResolvedKekRing | string): {
  primary: string | null;
  keys: string[];
} {
  if (typeof kekOrRing === "string") {
    return { primary: kekOrRing, keys: [kekOrRing] };
  }
  return kekOrRing;
}

async function openAesGcmTextWithRing(
  kekOrRing: ResolvedKekRing | string,
  envelope: SealedEnvelope,
  aad: string,
): Promise<string> {
  const { keys } = getCandidateKeks(kekOrRing);
  let lastErr: unknown = null;
  for (const keyB64 of keys) {
    try {
      return await openAesGcmText(keyB64, envelope, aad);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr instanceof Error
    ? lastErr
    : new Error("Failed to decrypt envelope with configured KEK ring");
}

/**
 * Unwraps an existing per-mailbox DEK across the versioned KEK read keyring or atomically
 * claims a freshly wrapped DEK in D1 sealed under the active primary KEK.
 * Fails closed if an existing wrapped DEK cannot be decrypted under any configured KEK.
 */
async function getOrClaimMailboxDek(
  mailRepo: MailRepository,
  mailbox: Pick<InboundMailboxTarget, "id" | "wrappedDekJson">,
  kekOrRing: ResolvedKekRing | string,
): Promise<string> {
  const { primary } = getCandidateKeks(kekOrRing);
  const aad = `mailbox_dek:${mailbox.id}`;
  const rawWrapped = mailbox.wrappedDekJson?.trim() ?? "";

  if (rawWrapped && rawWrapped !== "{}") {
    const envelope = JSON.parse(rawWrapped) as SealedEnvelope;
    if (!envelope || typeof envelope.ct !== "string" || typeof envelope.iv !== "string") {
      throw new Error("Invalid wrapped mailbox DEK envelope");
    }
    return openAesGcmTextWithRing(kekOrRing, envelope, aad);
  }

  if (!primary) {
    throw new Error("Deployment primary encryption key is not configured");
  }
  const candidateDek = generateStorageDek();
  const sealed = await sealAesGcm(primary, "kek_v1", candidateDek, aad);
  const claim = await mailRepo.claimMailboxDek(mailbox.id, JSON.stringify(sealed));
  if (claim.claimed) {
    return candidateDek;
  }
  if (!claim.wrappedDekJson || claim.wrappedDekJson === "{}") {
    throw new Error("Failed to claim or load wrapped mailbox DEK");
  }
  const winnerEnvelope = JSON.parse(claim.wrappedDekJson) as SealedEnvelope;
  return openAesGcmTextWithRing(kekOrRing, winnerEnvelope, aad);
}

async function loadInboundMailboxById(
  db: D1Database,
  mailboxId: string,
): Promise<InboundMailboxTarget | null> {
  const row = await db
    .prepare(
      `SELECT m.id, m.owner_user_id, m.domain_id, d.hostname AS domain_hostname,
              m.local_part, m.collision_key, m.display_name, m.wrapped_dek_json,
              m.storage_quota_bytes, m.storage_used_bytes, m.ooo_enabled, m.ooo_subject, m.ooo_body,
              m.mailbox_preferences_json
       FROM mailboxes m
       INNER JOIN domains d ON d.id = m.domain_id
       WHERE m.id = ? AND m.disabled = 0 AND d.status = 'active' AND d.inbound_enabled = 1
       LIMIT 1`,
    )
    .bind(mailboxId)
    .first<InboundMailboxDbRow>();
  return row ? mapInboundMailboxRow(row) : null;
}

async function resolveInboundMailbox(
  db: D1Database,
  recipientAddress: string,
  domainIsActiveInbound = false,
): Promise<InboundMailboxTarget | null> {
  const trimmed = recipientAddress.trim();
  const at = trimmed.lastIndexOf("@");
  if (at <= 0 || at >= trimmed.length - 1) {
    return null;
  }
  const localPart = trimmed.slice(0, at);
  const domain = trimmed.slice(at + 1);
  const collisionKey = normalizeCollisionKey(localPart, domain);

  const direct = await db
    .prepare(
      `SELECT m.id, m.owner_user_id, m.domain_id, d.hostname AS domain_hostname,
              m.local_part, m.collision_key, m.display_name, m.wrapped_dek_json,
              m.storage_quota_bytes, m.storage_used_bytes, m.ooo_enabled, m.ooo_subject, m.ooo_body,
              m.mailbox_preferences_json
       FROM mailboxes m
       INNER JOIN domains d ON d.id = m.domain_id
       WHERE m.collision_key = ? AND m.disabled = 0 AND d.status = 'active' AND d.inbound_enabled = 1
       LIMIT 1`,
    )
    .bind(collisionKey)
    .first<InboundMailboxDbRow>();

  if (direct) {
    return mapInboundMailboxRow(direct);
  }

  const aliasMatch = await db
    .prepare(
      `SELECT m.id, m.owner_user_id, m.domain_id, d.hostname AS domain_hostname,
              m.local_part, m.collision_key, m.display_name, m.wrapped_dek_json,
              m.storage_quota_bytes, m.storage_used_bytes, m.ooo_enabled, m.ooo_subject, m.ooo_body,
              m.mailbox_preferences_json
       FROM mailbox_aliases a
       INNER JOIN mailboxes m ON m.id = a.mailbox_id
       INNER JOIN domains d ON d.id = a.domain_id
       WHERE a.collision_key = ? AND m.disabled = 0 AND d.status = 'active' AND d.inbound_enabled = 1
       LIMIT 1`,
    )
    .bind(collisionKey)
    .first<InboundMailboxDbRow>();

  if (aliasMatch) {
    return mapInboundMailboxRow(aliasMatch);
  }

  // Match active mailboxes with mirror_all_domains = 1 across any active inbound domain.
  if (domainIsActiveInbound) {
    const mirrorMatch = await db
      .prepare(
        `SELECT m.id, m.owner_user_id, m.domain_id, d.hostname AS domain_hostname,
                m.local_part, m.collision_key, m.display_name, m.wrapped_dek_json,
                m.storage_quota_bytes, m.storage_used_bytes, m.ooo_enabled, m.ooo_subject, m.ooo_body,
                m.mailbox_preferences_json
         FROM mailboxes m
         INNER JOIN domains d ON d.id = m.domain_id
         WHERE lower(m.local_part) = ? AND m.mirror_all_domains = 1 AND m.disabled = 0
         ORDER BY m.created_at ASC
         LIMIT 1`,
      )
      .bind(localPart.trim().toLowerCase())
      .first<InboundMailboxDbRow>();
    if (mirrorMatch) {
      return mapInboundMailboxRow(mirrorMatch);
    }
  }

  return null;
}

function normalizeRuleOperator(op: string): RuleOperator {
  switch (op) {
    case "contains":
    case "exact":
    case "starts_with":
    case "ends_with":
    case "*":
    case "regex":
      return op;
    default:
      return "contains";
  }
}

function mapDomainRuleRecordToCore(rule: DomainRuleRecord): DomainRule {
  const field: DomainRule["field"] = rule.matchField === "sender" ? "sender" : "recipient";
  const action: DomainRule["action"] =
    rule.action === "reject" || rule.action === "forward" || rule.action === "store"
      ? rule.action
      : "store";
  return {
    id: rule.id,
    enabled: rule.enabled,
    priority: rule.priority,
    field,
    operator: normalizeRuleOperator(rule.matchOperator),
    pattern: rule.matchValue,
    action,
    ...(rule.rejectReason ? { rejectReason: rule.rejectReason } : {}),
    ...(action === "forward" && rule.actionTarget ? { forwardTarget: rule.actionTarget } : {}),
    ...(action === "forward" ? { keepCopy: rule.keepCopy } : {}),
    ...(action === "store" && rule.actionTarget ? { storeMailboxId: rule.actionTarget } : {}),
  };
}

async function unwrapSealedSecretText(
  rawEnvelopeJson: string,
  kekOrRing: ResolvedKekRing | string,
  candidateAads: string[],
): Promise<string | null> {
  const trimmed = rawEnvelopeJson.trim();
  if (!trimmed || trimmed === "{}") return null;
  let envelope: SealedEnvelope;
  try {
    envelope = JSON.parse(trimmed) as SealedEnvelope;
  } catch {
    return null;
  }
  if (!envelope || typeof envelope.ct !== "string" || typeof envelope.iv !== "string") {
    return null;
  }
  const { keys } = getCandidateKeks(kekOrRing);
  for (const keyB64 of keys) {
    for (const aad of candidateAads) {
      try {
        return await openAesGcmText(keyB64, envelope, aad);
      } catch {
        // Try next AAD / KEK candidate
      }
    }
  }
  return null;
}

function parseIpv4ToUint32Worker(ip: string): number | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number.parseInt(part, 10);
    if (n < 0 || n > 255) return null;
    acc = ((acc << 8) | n) >>> 0;
  }
  return acc >>> 0;
}

function parseIpv6ToBigIntWorker(ip: string): bigint | null {
  let clean = ip.trim().toLowerCase();
  if (clean.startsWith("[") && clean.endsWith("]")) {
    clean = clean.slice(1, -1);
  }
  const zoneIdx = clean.indexOf("%");
  if (zoneIdx >= 0) clean = clean.slice(0, zoneIdx);
  if (!clean?.includes(":")) return null;

  const doubleColonParts = clean.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseSegmentList = (seg: string): number[] | null => {
    if (!seg) return [];
    const tokens = seg.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i] ?? "";
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4ToUint32Worker(tok);
        if (v4 === null) return null;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(Number.parseInt(tok, 16));
      }
    }
    return out;
  };

  let groups: number[];
  if (doubleColonParts.length === 1) {
    const parsed = parseSegmentList(doubleColonParts[0] ?? "");
    if (parsed?.length !== 8) return null;
    groups = parsed;
  } else {
    const left = parseSegmentList(doubleColonParts[0] ?? "");
    const right = parseSegmentList(doubleColonParts[1] ?? "");
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  }

  let acc = 0n;
  for (const g of groups) {
    acc = (acc << 16n) | BigInt(g);
  }
  return acc;
}

function isIpMatchingEntryWorker(clientIp: string, entry: string): boolean {
  const trimmedEntry = entry.trim();
  if (!trimmedEntry) return false;

  const slashIdx = trimmedEntry.indexOf("/");
  if (slashIdx < 0) {
    const clientV4 = parseIpv4ToUint32Worker(clientIp);
    const entryV4 = parseIpv4ToUint32Worker(trimmedEntry);
    if (clientV4 !== null && entryV4 !== null) {
      return clientV4 === entryV4;
    }
    const clientV6 = parseIpv6ToBigIntWorker(clientIp);
    const entryV6 = parseIpv6ToBigIntWorker(trimmedEntry);
    if (clientV6 !== null && entryV6 !== null) {
      return clientV6 === entryV6;
    }
    return false;
  }

  const baseIp = trimmedEntry.slice(0, slashIdx).trim();
  const prefixStr = trimmedEntry.slice(slashIdx + 1).trim();
  if (!/^\d{1,3}$/.test(prefixStr)) return false;
  const prefix = Number.parseInt(prefixStr, 10);

  const clientV4 = parseIpv4ToUint32Worker(clientIp);
  const baseV4 = parseIpv4ToUint32Worker(baseIp);
  if (clientV4 !== null && baseV4 !== null) {
    if (prefix < 0 || prefix > 32) return false;
    if (prefix === 0) return true;
    const mask = (~0 << (32 - prefix)) >>> 0;
    return (clientV4 & mask) >>> 0 === (baseV4 & mask) >>> 0;
  }

  const clientV6 = parseIpv6ToBigIntWorker(clientIp);
  const baseV6 = parseIpv6ToBigIntWorker(baseIp);
  if (clientV6 !== null && baseV6 !== null) {
    if (prefix < 0 || prefix > 128) return false;
    if (prefix === 0) return true;
    const shift = BigInt(128 - prefix);
    return clientV6 >> shift === baseV6 >> shift;
  }

  return false;
}

function extractTrustedClientIpWorker(request: Request, env: TowerRuntimeEnv): string | null {
  const cfIp = request.headers.get("cf-connecting-ip")?.trim();
  if (cfIp) return cfIp;
  if (!env.TOWER_DB) {
    const xff = request.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
    if (xff) return xff;
  }
  return null;
}

function isClientIpAllowedWorker(clientIp: string | null, allowlist: readonly string[]): boolean {
  if (allowlist.length === 0) return true;
  if (!clientIp) return false;
  return allowlist.some((entry) => isIpMatchingEntryWorker(clientIp, entry));
}

async function checkWebSocketIpAllowlists(
  request: Request,
  env: TowerRuntimeEnv,
  userRole: string,
): Promise<Response | null> {
  if (!env.TOWER_DB) return null;
  const authRepo = new AuthRepository(env.TOWER_DB);
  const allRules = await authRepo.listIpAllowlists();
  if (allRules.length === 0) return null;

  const orgCidrs = allRules.filter((r) => r.enabled && r.scopeType === "org").map((r) => r.cidr);
  const adminCidrs = allRules
    .filter((r) => r.enabled && r.scopeType === "admin")
    .map((r) => r.cidr);

  if (orgCidrs.length === 0 && adminCidrs.length === 0) return null;

  const clientIp = extractTrustedClientIpWorker(request, env);
  if (orgCidrs.length > 0 && !isClientIpAllowedWorker(clientIp, orgCidrs)) {
    return Response.json(
      {
        error: "Client IP is not permitted by organization IP allowlist",
        code: "IP_ALLOWLIST_DENIED",
      },
      { status: 403 },
    );
  }

  const isAdmin = userRole === "super_admin" || userRole === "admin" || userRole === "owner";
  if (adminCidrs.length > 0 && isAdmin && !isClientIpAllowedWorker(clientIp, adminCidrs)) {
    return Response.json(
      {
        error: "Client IP is not permitted by admin IP allowlist",
        code: "IP_ALLOWLIST_DENIED",
      },
      { status: 403 },
    );
  }

  return null;
}

async function userHasInboundMailboxReadAccess(
  db: D1Database,
  userId: string,
  mailbox: Pick<InboundMailboxTarget, "id" | "ownerUserId">,
): Promise<boolean> {
  if (mailbox.ownerUserId === userId) {
    return true;
  }
  const { results } = await db
    .prepare(
      `SELECT permission FROM mailbox_grants g
       WHERE g.mailbox_id = ?
         AND (
           (g.grantee_type = 'user' AND g.grantee_id = ?)
           OR (
             g.grantee_type = 'group'
             AND g.grantee_id IN (SELECT group_id FROM scim_group_members WHERE user_id = ?)
           )
         )`,
    )
    .bind(mailbox.id, userId, userId)
    .all<{ permission: string }>();
  return results.some((row) =>
    READ_DELEGATION_PERMISSIONS.has(row.permission.trim().toLowerCase()),
  );
}

function extractEmailDomainNormalized(address: string): string {
  const trimmed = address.trim().toLowerCase();
  const angleMatch = trimmed.match(/<([^<>]+)>/);
  const email = (angleMatch?.[1] ?? trimmed).trim().toLowerCase();
  const atIdx = email.lastIndexOf("@");
  if (atIdx <= 0) return "";
  return email.slice(atIdx + 1).replace(/\.$/, "");
}

function parseDmarcRuaUriList(rawList: string, out: Set<string>): void {
  for (const part of rawList.split(",")) {
    const entry = part.trim();
    if (!/^mailto:/i.test(entry)) continue;
    let body = entry.slice("mailto:".length).trim();
    // Strip optional RFC 7489 size limit suffix: "!" 1*DIGIT [ "k" / "m" / "g" / "t" ]
    body = body.replace(/!\d+[kmgt]?$/i, "").trim();
    // Strip optional mailto query parameters (?subject=...)
    const qIdx = body.indexOf("?");
    if (qIdx >= 0) {
      body = body.slice(0, qIdx).trim();
    }
    try {
      body = decodeURIComponent(body);
    } catch {
      // Keep raw value if percent-encoding is malformed
    }
    const normalized = body.trim().toLowerCase();
    if (
      normalized.length > 0 &&
      normalized.includes("@") &&
      !/\s/.test(normalized) &&
      !normalized.startsWith("@") &&
      !normalized.endsWith("@")
    ) {
      out.add(normalized);
    }
  }
}

function configuredDmarcRuaAddresses(dnsAuditJson: string | null): Set<string> {
  const addresses = new Set<string>();
  if (!dnsAuditJson) return addresses;

  // Only explicitly configured `rua=mailto:` entries contribute.
  // Do NOT admit hardcoded default local parts (e.g. dmarc@ / rua@) or arbitrary
  // bare "@" strings from observed DNS values.
  const addRuaFromRecord = (v: unknown): void => {
    if (typeof v !== "string") return;
    const tagRe = /\brua\s*=\s*([^;"\r\n]+)/gi;
    for (const match of v.matchAll(tagRe)) {
      if (match[1]) {
        parseDmarcRuaUriList(match[1], addresses);
      }
    }
  };

  const addExplicitRuaValue = (v: unknown): void => {
    if (typeof v === "string") {
      if (/\brua\s*=/i.test(v)) {
        addRuaFromRecord(v);
      } else {
        parseDmarcRuaUriList(v, addresses);
      }
    } else if (Array.isArray(v)) {
      for (const item of v) {
        addExplicitRuaValue(item);
      }
    }
  };

  try {
    const parsed = JSON.parse(dnsAuditJson) as Record<string, unknown>;
    let usedExplicit = false;
    for (const key of ["rua", "ruaAddresses", "dmarcRua"]) {
      if (parsed[key] !== undefined) {
        addExplicitRuaValue(parsed[key]);
        usedExplicit = true;
      }
    }
    if (!usedExplicit) {
      const records = Array.isArray(parsed.records) ? parsed.records : null;
      if (records) {
        for (const rec of records as Array<Record<string, unknown>>) {
          if (!rec || typeof rec !== "object") continue;
          const expected = typeof rec.expectedValue === "string" ? rec.expectedValue : "";
          addRuaFromRecord(expected);
          if (/\brua\s*=\s*mailto:/i.test(expected)) {
            const observed = Array.isArray(rec.observedValues) ? rec.observedValues : [];
            for (const v of observed) addRuaFromRecord(v);
          }
        }
      } else {
        addRuaFromRecord(dnsAuditJson);
      }
    }
  } catch {
    // Malformed audit JSON contributes no configured rua addresses.
  }

  return addresses;
}

function normalizeAuthStatus(value: string): "pass" | "fail" | "none" {
  if (value === "pass") return "pass";
  if (value === "fail" || value === "softfail") return "fail";
  return "none";
}

interface RealtimeSessionIdentity {
  userId: string;
  userRole: string;
  sessionId: string;
  expiresAt: number;
}

interface UserSocketAttachment {
  userId: string;
  sessionId: string;
  expiresAt: number;
  channelId?: string;
}

function isDomainAligned(signedDomain: string, senderDomain: string): boolean {
  const s = signedDomain
    .trim()
    .toLowerCase()
    .replace(/^\.+|\.+$/g, "");
  const f = senderDomain
    .trim()
    .toLowerCase()
    .replace(/^\.+|\.+$/g, "");
  if (!s || !f) return false;
  return s === f || f.endsWith(`.${s}`);
}

/**
 * Verifies DKIM/DMARC domain alignment on a trusted topmost Authentication-Results header
 * for an inbound sender address (`fromAddress` and optional `envelopeFrom`).
 */
function isSenderAuthAlignedForItip(
  authHeader: string | null,
  auth: { spf: string; dkim: string; dmarc: string; trusted?: boolean },
  fromAddress: string,
  envelopeFrom: string,
): boolean {
  if (auth.trusted === false) return false;
  const fromNorm = fromAddress.trim().toLowerCase();
  const atIdx = fromNorm.lastIndexOf("@");
  if (atIdx <= 0 || atIdx === fromNorm.length - 1) return false;
  const fromDomain = fromNorm.slice(atIdx + 1);
  if (!fromDomain) return false;

  const envNorm = envelopeFrom.trim().toLowerCase();
  const envAt = envNorm.lastIndexOf("@");
  const envDomain = envAt > 0 && envAt < envNorm.length - 1 ? envNorm.slice(envAt + 1) : "";

  if (!authHeader) return false;
  // Split RFC 8601 Authentication-Results into method clauses after authserv-id
  const clauses = authHeader.split(";").slice(1);

  let dkimAlignedPass = false;
  let hasDkimPassClause = false;
  let dmarcAlignedPass = false;

  for (const rawClause of clauses) {
    const clause = rawClause.trim();
    if (!clause) continue;
    const lower = clause.toLowerCase();

    if (/^dkim\s*=\s*pass\b/.test(lower)) {
      hasDkimPassClause = true;
      const dMatch = /\bheader\.d\s*=\s*([a-z0-9.-]+)/i.exec(clause);
      const iMatch = /\bheader\.i\s*=\s*[^@\s;]*@([a-z0-9.-]+)/i.exec(clause);
      const dkimDomain = (dMatch?.[1] ?? iMatch?.[1] ?? "").trim().toLowerCase();
      if (dkimDomain && isDomainAligned(dkimDomain, fromDomain)) {
        dkimAlignedPass = true;
      }
    }

    if (/^dmarc\s*=\s*pass\b/.test(lower)) {
      const hfMatch = /\bheader\.from\s*=\s*([a-z0-9.-]+)/i.exec(clause);
      const headerFromDomain = (hfMatch?.[1] ?? "").trim().toLowerCase();
      if (!headerFromDomain || isDomainAligned(headerFromDomain, fromDomain)) {
        dmarcAlignedPass = true;
      }
    }
  }

  // If DMARC passed with trusted authserv-id, verify any explicit DKIM signing domain also aligns
  // (or at least DMARC itself aligned RFC5322.From)
  if (auth.dmarc === "pass" && dmarcAlignedPass) {
    if (hasDkimPassClause && !dkimAlignedPass) {
      return false;
    }
    return true;
  }

  // Without DMARC pass, require strict DKIM pass aligned with fromDomain AND matching envelopeFrom domain
  if (auth.dkim === "pass" && dkimAlignedPass) {
    if (envDomain && !isDomainAligned(envDomain, fromDomain)) {
      return false;
    }
    return true;
  }

  return false;
}

function isLocalLoopbackHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase();
  return (
    host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host.endsWith(".localhost")
  );
}

function extractSessionCookieFromRequest(request: Request): string | null {
  const raw = request.headers.get("Cookie");
  if (!raw) return null;

  let isHttps = true;
  let isLocalHttp = false;
  try {
    const url = new URL(request.url);
    isHttps = url.protocol === "https:";
    isLocalHttp = url.protocol === "http:" && isLocalLoopbackHost(url.hostname);
  } catch {
    isHttps = true;
  }

  let hostToken: string | null = null;
  let legacyToken: string | null = null;
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (!value) continue;
    if (name === HOST_SESSION_COOKIE_NAME) {
      try {
        hostToken = decodeURIComponent(value);
      } catch {
        return null;
      }
    } else if (name === SESSION_COOKIE_NAME) {
      try {
        legacyToken = decodeURIComponent(value);
      } catch {
        return null;
      }
    }
  }

  // SEC-16: On HTTPS requests, strictly read __Host-tower_session only (matching context.ts).
  if (isHttps) {
    return hostToken;
  }
  if (isLocalHttp) {
    return hostToken ?? legacyToken;
  }
  return hostToken;
}

async function resolveRealtimeSession(
  request: Request,
  env: TowerRuntimeEnv,
): Promise<RealtimeSessionIdentity | null> {
  const cookieToken = extractSessionCookieFromRequest(request);
  if (cookieToken) {
    if (!env.TOWER_DB) {
      return null;
    }
    const tokenHash = await sha256Hex(cookieToken);
    const authRepo = new AuthRepository(env.TOWER_DB);
    const found = await authRepo.getActiveSessionByTokenHash(tokenHash, nowIso());
    if (!found || found.user.disabled) {
      return null;
    }
    const parsedExpiry = Date.parse(found.session.expiresAt);
    const expiresAt = Number.isFinite(parsedExpiry)
      ? parsedExpiry
      : Date.now() + 30 * 24 * 60 * 60 * 1000;
    if (expiresAt <= Date.now()) {
      return null;
    }
    return {
      userId: found.user.id,
      userRole: found.user.role,
      sessionId: found.session.id,
      expiresAt,
    };
  }

  // SEC-01: TOWER_STRICT_AUTH strictly takes precedence over TOWER_DEV_DEMO.
  if (env.TOWER_STRICT_AUTH === "true") {
    return null;
  }

  // Demo mode is strictly opt-in and only allowed when no invalid cookie was presented.
  if (env.TOWER_DEV_DEMO === "true") {
    let userId = "usr_demo_admin";
    let userRole = "admin";
    if (env.TOWER_DB) {
      const authRepo = new AuthRepository(env.TOWER_DB);
      const demoAdmin = await authRepo.getUserById("usr_demo_admin");
      if (demoAdmin && !demoAdmin.disabled) {
        userId = demoAdmin.id;
        userRole = demoAdmin.role;
      }
    }
    return {
      userId,
      userRole,
      sessionId: "ses_demo",
      expiresAt: Date.now() + 24 * 60 * 60 * 1000,
    };
  }

  return null;
}

async function readStreamWithCap(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number,
): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel("Message exceeds maximum allowed size");
        throw new MimeError(
          "RAW_TOO_LARGE",
          `Inbound email size exceeds maximum limit of ${maxBytes} bytes`,
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

async function handleWebPushJob(
  msg: Message<unknown>,
  job: WebPushQueueJob,
  env: TowerEnvBindings,
): Promise<void> {
  if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY || !env.VAPID_SUBJECT) {
    msg.ack();
    return;
  }

  try {
    const result = await sendWebPush(job.subscription, job.payload, {
      publicKey: env.VAPID_PUBLIC_KEY,
      privateKey: env.VAPID_PRIVATE_KEY,
      subject: env.VAPID_SUBJECT,
    });

    if (result.stale || result.status === 404 || result.status === 410) {
      if (env.TOWER_DB && job.subscription?.endpoint) {
        await new IdpOpsRepository(env.TOWER_DB)
          .prunePushSubscriptionByEndpoint(job.subscription.endpoint)
          .catch(() => {});
      }
      msg.ack();
    } else if (result.ok) {
      msg.ack();
    } else if (result.status === 429 || result.status >= 500) {
      msg.retry({ delaySeconds: clampRetryDelay(computeBackoffSeconds(msg.attempts)) });
    } else {
      msg.ack();
    }
  } catch (err) {
    const text = err instanceof Error ? err.message : "";
    if (text.includes("disallowed endpoint") || text.includes("Invalid")) {
      msg.ack();
    } else {
      msg.retry({ delaySeconds: clampRetryDelay(computeBackoffSeconds(msg.attempts)) });
    }
  }
}

async function handleOutboundWebhookJob(
  msg: Message<unknown>,
  job: OutboundWebhookQueueJob,
  env: TowerRuntimeEnv,
): Promise<void> {
  const attempts = Math.max(1, msg.attempts ?? 1);
  const recordAttempt = async (input: {
    status: "delivered" | "retrying" | "failed";
    httpStatus?: number | null;
    lastError?: string | null;
    nextAttemptAt?: string | null;
    deliveredAt?: string | null;
  }): Promise<void> => {
    if (!env.TOWER_DB || !job.deliveryId) return;
    await new IdpOpsRepository(env.TOWER_DB)
      .recordWebhookDeliveryAttempt({
        deliveryId: job.deliveryId,
        status: input.status,
        attempts,
        httpStatus: input.httpStatus ?? null,
        lastError: input.lastError ?? null,
        nextAttemptAt: input.nextAttemptAt ?? null,
        deliveredAt: input.deliveredAt ?? null,
      })
      .catch(() => {});
  };

  if (!isSafeWebhookUrl(job.url)) {
    console.warn(
      JSON.stringify({
        event: "queue.outbound_webhook.blocked_unsafe_url",
        deliveryId: job.deliveryId ?? null,
      }),
    );
    await recordAttempt({
      status: "failed",
      httpStatus: null,
      lastError: "Blocked unsafe webhook URL",
    });
    msg.ack();
    return;
  }

  const rawBody = typeof job.payload === "string" ? job.payload : JSON.stringify(job.payload);
  const payloadBytes = encodeToArrayBufferBytes(rawBody);

  let signed: Awaited<ReturnType<typeof signWebhookPayload>>;
  try {
    signed = await signWebhookPayload(payloadBytes, job.secret, job.timestampSeconds);
  } catch {
    await recordAttempt({
      status: "failed",
      httpStatus: null,
      lastError: "Webhook payload signing failed",
    });
    msg.ack();
    return;
  }

  const headers = new Headers();
  if (job.headers) {
    for (const [key, value] of Object.entries(job.headers)) {
      const lower = key.toLowerCase();
      if (
        lower === "host" ||
        lower === "content-length" ||
        lower === "x-tower-signature" ||
        lower === "x-tower-timestamp"
      ) {
        continue;
      }
      headers.set(key, value);
    }
  }
  if (!headers.has("content-type")) {
    headers.set("content-type", "application/json; charset=utf-8");
  }
  headers.set("x-tower-signature", signed.headerValue);
  headers.set("x-tower-timestamp", String(signed.timestamp));
  if (job.event) {
    headers.set("x-tower-event", job.event);
  }
  if (job.deliveryId) {
    headers.set("x-tower-delivery", job.deliveryId);
  }

  try {
    const response = await fetch(job.url, {
      method: "POST",
      headers,
      body: payloadBytes,
      redirect: "manual",
      signal: AbortSignal.timeout(OUTBOUND_WEBHOOK_TIMEOUT_MS),
    });

    if (response.ok) {
      await recordAttempt({
        status: "delivered",
        httpStatus: response.status,
        lastError: null,
        nextAttemptAt: null,
        deliveredAt: nowIso(),
      });
      msg.ack();
    } else if (response.status === 429 || response.status >= 500) {
      const responseExcerpt = (await response.text().catch(() => "")).trim().slice(0, 300);
      const retryAfter = parseRetryAfterSeconds(response.headers.get("retry-after"));
      const delaySeconds = clampRetryDelay(retryAfter ?? computeBackoffSeconds(msg.attempts));
      const nextAttemptAt = new Date(Date.now() + delaySeconds * 1000).toISOString();
      await recordAttempt({
        status: "retrying",
        httpStatus: response.status,
        lastError: responseExcerpt
          ? `HTTP ${response.status}: ${responseExcerpt}`
          : `HTTP ${response.status}`,
        nextAttemptAt,
        deliveredAt: null,
      });
      msg.retry({ delaySeconds });
    } else {
      // Permanent 4xx failure (400/401/403/404/410/422 etc.)
      const responseExcerpt = (await response.text().catch(() => "")).trim().slice(0, 300);
      await recordAttempt({
        status: "failed",
        httpStatus: response.status,
        lastError: responseExcerpt
          ? `HTTP ${response.status}: ${responseExcerpt}`
          : `HTTP ${response.status}`,
        nextAttemptAt: null,
        deliveredAt: null,
      });
      msg.ack();
    }
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : "Webhook delivery network error";
    const message = rawMsg.toLowerCase();
    if (message.includes("redirect")) {
      // Redirects are strictly prohibited for outbound webhooks
      await recordAttempt({
        status: "failed",
        httpStatus: null,
        lastError: "Redirects are prohibited for outbound webhooks",
      });
      msg.ack();
    } else {
      const delaySeconds = clampRetryDelay(computeBackoffSeconds(msg.attempts));
      const nextAttemptAt = new Date(Date.now() + delaySeconds * 1000).toISOString();
      await recordAttempt({
        status: "retrying",
        httpStatus: null,
        lastError: rawMsg.slice(0, 300),
        nextAttemptAt,
      });
      msg.retry({ delaySeconds });
    }
  }
}

async function enqueueOutboundMailWebhookEvent(
  env: TowerRuntimeEnv,
  eventType: "message.failed" | "message.suppressed",
  mailboxId: string,
  details: Record<string, unknown>,
): Promise<void> {
  if (!env.TOWER_DB || !env.WEBHOOK_QUEUE) return;
  try {
    const kekRing = await resolveDeploymentKekRing(env);
    if (kekRing.keys.length === 0) return;

    const db = env.TOWER_DB;
    const idpOpsRepo = new IdpOpsRepository(db);
    const hooks = await idpOpsRepo.listEnabledWebhooksForEvent(
      eventType,
      mailboxId !== "org" ? mailboxId : null,
    );
    if (hooks.length === 0) return;

    const mailboxTarget =
      mailboxId !== "org" ? await loadInboundMailboxById(db, mailboxId).catch(() => null) : null;

    for (const hook of hooks) {
      if (!isSafeWebhookUrl(hook.url)) continue;

      const ownerRow = await db
        .prepare("SELECT id, role, disabled FROM users WHERE id = ? LIMIT 1")
        .bind(hook.ownerUserId)
        .first<{ id: string; role: string; disabled: number }>();
      if (!ownerRow || ownerRow.disabled === 1) continue;

      if (hook.mailboxId === null) {
        if (
          ownerRow.role !== "super_admin" &&
          ownerRow.role !== "admin" &&
          ownerRow.role !== "owner"
        ) {
          continue;
        }
      } else {
        if (hook.mailboxId !== mailboxId) continue;
        if (mailboxTarget) {
          const canRead = await userHasInboundMailboxReadAccess(
            db,
            hook.ownerUserId,
            mailboxTarget,
          );
          if (!canRead) continue;
        }
      }

      const secretRow = await db
        .prepare("SELECT secret_envelope_json FROM webhook_subscriptions WHERE id = ? LIMIT 1")
        .bind(hook.id)
        .first<{ secret_envelope_json: string }>();
      if (!secretRow?.secret_envelope_json) continue;
      const signingSecret = await unwrapSealedSecretText(secretRow.secret_envelope_json, kekRing, [
        `webhook:${hook.ownerUserId}`,
        `webhook:${hook.id}`,
        "",
      ]);
      if (!signingSecret) continue;

      const payload: Record<string, unknown> = {
        event: eventType,
        mailboxId,
        occurredAt: nowIso(),
        ...details,
      };
      const delivery = await idpOpsRepo.createWebhookDelivery({
        subscriptionId: hook.id,
        eventType,
        payloadJson: JSON.stringify(payload),
        status: "pending",
        attempts: 0,
      });
      await env.WEBHOOK_QUEUE.send({
        type: "outbound_webhook",
        url: hook.url,
        event: eventType,
        deliveryId: delivery.id,
        payload,
        secret: signingSecret,
      });
    }
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "queue.outbound_mail.webhook_emit_error",
        eventType,
        mailboxId,
        error: err instanceof Error ? err.message.slice(0, 200) : "Failed to emit outbound webhook",
      }),
    );
  }
}

function parseJsonStringArray(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    return isStringArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function parseJsonObject(raw: string | null | undefined): Record<string, unknown> {
  if (!raw) return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    return isRecord(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function readNonEmptyString(record: Record<string, unknown>, key: string): string | undefined {
  const value = record[key];
  if (typeof value === "string" && value.trim().length > 0) {
    return value.trim();
  }
  return undefined;
}

function readFirstNonEmptyString(
  record: Record<string, unknown>,
  keys: readonly string[],
): string | undefined {
  for (const key of keys) {
    const value = readNonEmptyString(record, key);
    if (value !== undefined) return value;
  }
  return undefined;
}

interface HydratedSendJobRow {
  id: string;
  mailbox_id: string;
  message_id: string | null;
  idempotency_key: string | null;
  status: string;
  transport_id: string | null;
  transactional_account_id: string | null;
  attempts: number;
  max_attempts: number;
}

interface HydratedMailMessageRow {
  id: string;
  mailbox_id: string;
  rfc_message_id: string | null;
  in_reply_to: string | null;
  references_json: string;
  from_name: string;
  from_address: string;
  to_json: string;
  cc_json: string;
  bcc_json: string;
  reply_to: string | null;
  subject: string;
  text_body: string;
  html_body: string | null;
  body_r2_key: string | null;
}

interface HydratedMailboxRow {
  id: string;
  owner_user_id: string;
  domain_id: string;
  local_part: string;
  display_name: string;
  disabled: number;
  wrapped_dek_json: string;
  domain_hostname: string | null;
  default_transport_id: string | null;
  domain_status: string | null;
  domain_outbound_enabled: number | null;
}

interface HydratedOutboundTransportRow {
  id: string;
  name: string;
  kind: string;
  config_json: string;
  secret_ref: string | null;
  secret_envelope_json: string | null;
  is_default: number;
  enabled: number;
  data_residency_accepted: number;
}

async function unwrapTransportSecretEnvelope(
  transport: HydratedOutboundTransportRow,
  kekRing: ResolvedKekRing,
): Promise<Record<string, unknown>> {
  const rawEnvelope = transport.secret_envelope_json?.trim() ?? "";
  if (!rawEnvelope || rawEnvelope === "{}") {
    return {};
  }
  if (kekRing.keys.length === 0) {
    throw new Error("Deployment encryption key is not configured to unwrap transport secrets");
  }
  const envelope = JSON.parse(rawEnvelope) as SealedEnvelope;
  if (!envelope || typeof envelope.ct !== "string" || typeof envelope.iv !== "string") {
    throw new Error("Invalid outbound transport secret envelope");
  }

  const candidateAads: string[] = [
    `transport:${transport.id}`,
    `outbound_transport:${transport.id}`,
    `outbound_transport:${transport.name}`,
    `transport:${transport.name}`,
    "",
  ];

  let decrypted: string | null = null;
  for (const keyB64 of kekRing.keys) {
    for (const aad of candidateAads) {
      try {
        decrypted = await openAesGcmText(keyB64, envelope, aad);
        break;
      } catch {
        // Try next AAD / KEK candidate
      }
    }
    if (decrypted !== null) break;
  }
  if (decrypted === null) {
    throw new Error("Failed to decrypt outbound transport secret envelope");
  }

  try {
    const parsed: unknown = JSON.parse(decrypted);
    if (isRecord(parsed)) {
      return parsed;
    }
  } catch {
    // Plain string secret value
  }
  return { __rawSecret: decrypted };
}

async function resolveTransportSpecFromDb(
  db: D1Database,
  env: TowerRuntimeEnv,
  preferredTransportIds: Array<string | null | undefined>,
): Promise<
  | { ok: true; spec: OutboundMailTransportSpec }
  | { ok: false; errorCode: string; errorMessage: string }
> {
  let transportRow: HydratedOutboundTransportRow | null = null;

  for (const transportId of preferredTransportIds) {
    if (!transportId) continue;
    transportRow = await db
      .prepare("SELECT * FROM outbound_transports WHERE id = ? AND enabled = 1 LIMIT 1")
      .bind(transportId)
      .first<HydratedOutboundTransportRow>();
    if (transportRow) break;
  }

  if (!transportRow) {
    transportRow = await db
      .prepare(
        "SELECT * FROM outbound_transports WHERE enabled = 1 ORDER BY is_default DESC, created_at ASC LIMIT 1",
      )
      .first<HydratedOutboundTransportRow>();
  }

  if (!transportRow) {
    if (env.SEND_EMAIL) {
      return { ok: true, spec: { kind: "edge", config: { mode: "binding" } } };
    }
    return {
      ok: false,
      errorCode: "no_outbound_transport",
      errorMessage: "No enabled outbound transport is configured",
    };
  }

  const baseConfig = parseJsonObject(transportRow.config_json);
  let unwrappedSecrets: Record<string, unknown> = {};
  try {
    const kekRing = await resolveDeploymentKekRing(env);
    unwrappedSecrets = await unwrapTransportSecretEnvelope(transportRow, kekRing);
  } catch (err) {
    return {
      ok: false,
      errorCode: "transport_secret_unwrap_failed",
      errorMessage:
        err instanceof Error ? err.message.slice(0, 256) : "Failed to unwrap transport secrets",
    };
  }

  // NEW-SEC-03: Merge unwrapped secrets (including apiToken & sessionToken) over base config,
  // ignoring empty placeholder strings so sealed credentials always win cleanly.
  const merged: Record<string, unknown> = { ...baseConfig };
  for (const [key, value] of Object.entries(unwrappedSecrets)) {
    if (
      value !== undefined &&
      value !== null &&
      (typeof value !== "string" || value.trim().length > 0)
    ) {
      merged[key] = value;
    }
  }
  const rawSecret = readNonEmptyString(merged, "__rawSecret");
  const normalizedKind = transportRow.kind.trim().toLowerCase();

  if (normalizedKind === "aws_ses" || normalizedKind === "ses") {
    const region = readFirstNonEmptyString(merged, ["region"]);
    const accessKeyId = readFirstNonEmptyString(merged, ["accessKeyId", "access_key_id"]);
    const secretAccessKey =
      readFirstNonEmptyString(merged, ["secretAccessKey", "secret_access_key"]) ?? rawSecret;
    const sessionToken = readFirstNonEmptyString(merged, ["sessionToken", "session_token"]);
    const configurationSetName = readFirstNonEmptyString(merged, [
      "configurationSetName",
      "configuration_set_name",
    ]);
    if (!region || !accessKeyId || !secretAccessKey) {
      return {
        ok: false,
        errorCode: "incomplete_ses_transport",
        errorMessage: "AWS SES transport is missing region, accessKeyId, or secretAccessKey",
      };
    }
    return {
      ok: true,
      spec: {
        kind: "ses",
        config: {
          region,
          accessKeyId,
          secretAccessKey,
          ...(sessionToken ? { sessionToken } : {}),
          ...(configurationSetName ? { configurationSetName } : {}),
        },
      },
    };
  }

  if (normalizedKind === "resend") {
    const apiKey = readFirstNonEmptyString(merged, ["apiKey", "api_key"]) ?? rawSecret;
    const disclosureAccepted = Boolean(
      transportRow.data_residency_accepted ||
        merged.dataResidencyDisclosureAccepted === true ||
        merged.dataResidencyAccepted === true,
    );
    if (!apiKey) {
      return {
        ok: false,
        errorCode: "incomplete_resend_transport",
        errorMessage: "Resend transport is missing apiKey",
      };
    }
    return {
      ok: true,
      spec: {
        kind: "resend",
        config: {
          apiKey,
          dataResidencyDisclosureAccepted: disclosureAccepted,
        },
      },
    };
  }

  if (normalizedKind === "edge_email" || normalizedKind === "edge") {
    const accountId = readFirstNonEmptyString(merged, ["accountId", "account_id"]);
    const apiToken = readFirstNonEmptyString(merged, ["apiToken", "api_token"]) ?? rawSecret;
    const maxMessageBytes =
      typeof merged.maxMessageBytes === "number" && Number.isFinite(merged.maxMessageBytes)
        ? merged.maxMessageBytes
        : undefined;
    if (merged.mode !== "binding" && accountId && apiToken) {
      return {
        ok: true,
        spec: {
          kind: "edge",
          config: {
            mode: "api",
            accountId,
            apiToken,
            ...(maxMessageBytes !== undefined ? { maxMessageBytes } : {}),
          },
        },
      };
    }
    return {
      ok: true,
      spec: {
        kind: "edge",
        config: {
          mode: "binding",
          ...(maxMessageBytes !== undefined ? { maxMessageBytes } : {}),
        },
      },
    };
  }

  return {
    ok: false,
    errorCode: "unsupported_transport_kind",
    errorMessage: `Unsupported outbound transport kind: ${transportRow.kind}`,
  };
}

let cachedCloudflareEmailMessageCtor:
  | (new (
      from: string,
      to: string,
      raw: string,
    ) => unknown)
  | null
  | undefined;

async function getCloudflareEmailMessageCtor(): Promise<
  (new (from: string, to: string, raw: string) => unknown) | null
> {
  if (cachedCloudflareEmailMessageCtor !== undefined) {
    return cachedCloudflareEmailMessageCtor;
  }
  try {
    const specifier = "cloudflare:email";
    const mod = (await import(/* @vite-ignore */ specifier)) as {
      EmailMessage?: new (from: string, to: string, raw: string) => unknown;
    };
    cachedCloudflareEmailMessageCtor =
      typeof mod?.EmailMessage === "function" ? mod.EmailMessage : null;
  } catch {
    cachedCloudflareEmailMessageCtor = null;
  }
  return cachedCloudflareEmailMessageCtor;
}

async function dispatchOutboundMail(
  payload: OutboundSendPayload,
  transport: OutboundMailTransportSpec,
  env: TowerRuntimeEnv,
): Promise<OutboundSendResult> {
  switch (transport.kind) {
    case "ses":
      return sendViaAwsSesV2(payload, transport.config);
    case "resend":
      return sendViaResend(payload, transport.config);
    case "edge": {
      const cfg = transport.config;
      if (cfg?.mode === "api") {
        return sendViaCloudflareEdge(payload, cfg);
      }
      const binding = (cfg?.mode === "binding" ? cfg.binding : undefined) ?? env.SEND_EMAIL;
      if (!binding) {
        return {
          outcome: "permanent_failed",
          errorCode: "missing_edge_binding",
          errorMessage: "Cloudflare Edge Email binding is not configured",
        };
      }
      const EmailMessageCtor = await getCloudflareEmailMessageCtor();
      const edgeConfig: CloudflareEdgeConfig = {
        mode: "binding",
        binding,
        ...(EmailMessageCtor
          ? {
              buildRawEmailMessage: (from: string, to: string, rawMime: string) =>
                new EmailMessageCtor(from, to, rawMime),
            }
          : { preferStructured: Boolean(payload.subject && (payload.text || payload.html)) }),
        ...(cfg?.maxMessageBytes !== undefined ? { maxMessageBytes: cfg.maxMessageBytes } : {}),
      };
      return sendViaCloudflareEdge(payload, edgeConfig);
    }
  }
}

async function persistOutboundMailOutcome(
  db: D1Database | undefined,
  ids: { jobId?: string; messageId?: string | null },
  update: {
    jobStatus: "sent" | "failed" | "unknown" | "retry_scheduled";
    messageStatus: "sent" | "failed" | "unknown" | "queued";
    providerMessageId?: string | null;
    lastError?: string | null;
    nextAttemptAt?: string | null;
  },
): Promise<void> {
  if (!db) return;
  const now = nowIso();

  // COST-04: Update both mail_send_jobs and mail_messages atomically in ONE D1 db.batch()
  // so delivery job state and message status never drift apart.
  if (ids.jobId && ids.messageId) {
    try {
      const mailRepo = new MailRepository(db);
      await mailRepo.updateOutboundOutcomeAtomic({
        jobId: ids.jobId,
        messageId: ids.messageId,
        jobStatus: update.jobStatus,
        messageStatus: update.messageStatus,
        providerMessageId: update.providerMessageId ?? null,
        lastError: update.lastError ?? null,
        nextAttemptAt: update.nextAttemptAt ?? null,
        updatedAt: now,
      });
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "queue.outbound_mail.db_atomic_outcome_error",
          jobId: ids.jobId,
          messageId: ids.messageId,
          jobStatus: update.jobStatus,
          messageStatus: update.messageStatus,
          providerMessageId: update.providerMessageId ?? null,
          error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
        }),
      );
      throw err;
    }
    return;
  }

  if (ids.jobId) {
    try {
      await db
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
          update.jobStatus,
          update.providerMessageId ?? null,
          update.lastError ? update.lastError.slice(0, 500) : null,
          update.nextAttemptAt ?? null,
          now,
          ids.jobId,
        )
        .run();
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "queue.outbound_mail.db_job_update_error",
          jobId: ids.jobId,
          jobStatus: update.jobStatus,
          providerMessageId: update.providerMessageId ?? null,
          error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
        }),
      );
      throw err;
    }
  }

  if (ids.messageId) {
    try {
      await db
        .prepare(
          `UPDATE mail_messages
           SET status = ?, updated_at = ?, version = version + 1
           WHERE id = ? AND status != 'deleted'`,
        )
        .bind(update.messageStatus, now, ids.messageId)
        .run();
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "queue.outbound_mail.db_message_update_error",
          messageId: ids.messageId,
          messageStatus: update.messageStatus,
          providerMessageId: update.providerMessageId ?? null,
          error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
        }),
      );
      throw err;
    }
  }
}

async function persistNonSentOutcomeOrRetry(
  msg: Message<unknown>,
  db: D1Database | undefined,
  ids: { jobId?: string; messageId?: string | null },
  update: {
    jobStatus: "failed" | "retry_scheduled";
    messageStatus: "failed" | "queued";
    lastError?: string | null;
    nextAttemptAt?: string | null;
  },
  attemptsForBackoff: number | undefined,
): Promise<boolean> {
  try {
    await persistOutboundMailOutcome(db, ids, update);
    return true;
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "queue.outbound_mail.durable_outcome_retry",
        jobId: ids.jobId ?? null,
        messageId: ids.messageId ?? null,
        targetJobStatus: update.jobStatus,
        error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
      }),
    );
    msg.retry({ delaySeconds: clampRetryDelay(computeBackoffSeconds(attemptsForBackoff)) });
    return false;
  }
}

async function handleOutboundMailJob(
  msg: Message<unknown>,
  job: OutboundMailQueueJob,
  env: TowerRuntimeEnv,
): Promise<void> {
  let resolvedMessageId: string | null = job.messageId ?? null;
  let resolvedMailboxId: string = job.mailboxId ?? "org";
  let resolvedTransactionalAccountId: string | null = null;
  let hydratedMailboxForDek: Pick<InboundMailboxTarget, "id" | "wrappedDekJson"> | null = null;
  let hydratedDekB64: string | null = null;
  let payload: OutboundSendPayload;
  let transport: OutboundMailTransportSpec;
  let currentAttempts = msg.attempts ?? 1;
  let maxAttempts = 5;
  let currentMailState: OutboundMailState = CLAIMED_OUTBOUND_STATE;
  let recomposeHydratedMime:
    | ((recipients: { to: string[]; cc: string[]; bcc: string[] }) => string)
    | null = null;

  // Verify both claimable statuses legally transition to CLAIMED_OUTBOUND_STATE via OUTBOUND_MAIL_MACHINE.
  const canClaimQueued = transition(OUTBOUND_MAIL_MACHINE, "queued", "CLAIM_DISPATCH").ok;
  const canClaimRetry = transition(OUTBOUND_MAIL_MACHINE, "retry_scheduled", "CLAIM_DISPATCH").ok;
  if (!canClaimQueued || !canClaimRetry) {
    throw new Error("OUTBOUND_MAIL_MACHINE claim transitions are misconfigured");
  }

  if (isOutboundMailIdsQueueJob(job)) {
    if (!env.TOWER_DB) {
      console.error(
        JSON.stringify({
          event: "queue.outbound_mail.missing_db_binding",
          jobId: job.jobId,
          messageId: job.messageId,
        }),
      );
      msg.ack();
      return;
    }

    // 1. Atomically claim dispatch in D1 ONLY when due (scheduled_at & next_attempt_at gated)
    // so future-scheduled emails are never dispatched early and concurrent deliveries cannot double-send.
    const claimNow = nowIso();
    const claimResult = await env.TOWER_DB.prepare(
      `UPDATE mail_send_jobs
       SET status = ?, attempts = attempts + 1, updated_at = ?
       WHERE id = ?
         AND status IN ('queued', 'retry_scheduled')
         AND (scheduled_at IS NULL OR scheduled_at <= ?)
         AND (next_attempt_at IS NULL OR next_attempt_at <= ?)`,
    )
      .bind(CLAIMED_OUTBOUND_STATE, claimNow, job.jobId, claimNow, claimNow)
      .run();

    if ((claimResult.meta?.changes ?? 0) !== 1) {
      // Leave future-scheduled (or already claimed/completed) jobs intact and ack cleanly;
      // the scheduled outbox sweep will enqueue due jobs once scheduled_at / next_attempt_at arrives.
      msg.ack();
      return;
    }

    // 2. Hydrate mail_send_jobs, mail_messages, mailboxes, and configured active outbound_transports.
    const [jobRow, messageRow, mailboxRow] = await Promise.all([
      env.TOWER_DB.prepare(
        `SELECT id, mailbox_id, message_id, idempotency_key, status, transport_id,
                transactional_account_id, attempts, max_attempts
         FROM mail_send_jobs WHERE id = ? LIMIT 1`,
      )
        .bind(job.jobId)
        .first<HydratedSendJobRow>(),
      env.TOWER_DB.prepare(
        `SELECT id, mailbox_id, rfc_message_id, in_reply_to, references_json,
                from_name, from_address, to_json, cc_json, bcc_json, reply_to,
                subject, text_body, html_body, body_r2_key
         FROM mail_messages WHERE id = ? AND mailbox_id = ? AND status != 'deleted' LIMIT 1`,
      )
        .bind(job.messageId, job.mailboxId)
        .first<HydratedMailMessageRow>(),
      env.TOWER_DB.prepare(
        `SELECT m.id, m.owner_user_id, m.domain_id, m.local_part, m.display_name, m.disabled,
                m.wrapped_dek_json, d.hostname AS domain_hostname, d.default_transport_id,
                d.status AS domain_status, d.outbound_enabled AS domain_outbound_enabled
         FROM mailboxes m
         LEFT JOIN domains d ON d.id = m.domain_id
         WHERE m.id = ?
         LIMIT 1`,
      )
        .bind(job.mailboxId)
        .first<HydratedMailboxRow>(),
    ]);

    if (jobRow && isOutboundMailState(jobRow.status)) {
      currentMailState = jobRow.status;
    }

    if (!jobRow || !messageRow || !mailboxRow || mailboxRow.disabled === 1) {
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_PERMANENT_ERROR",
      );
      const persisted = await persistNonSentOutcomeOrRetry(
        msg,
        env.TOWER_DB,
        { jobId: job.jobId, messageId: job.messageId },
        {
          jobStatus: outcome.jobStatus as "failed",
          messageStatus: outcome.messageStatus as "failed",
          lastError:
            !mailboxRow || mailboxRow.disabled === 1
              ? "Mailbox is missing or disabled"
              : "Outbound message or send job record not found",
        },
        msg.attempts,
      );
      if (persisted) {
        msg.ack();
      }
      return;
    }

    if (currentMailState !== CLAIMED_OUTBOUND_STATE) {
      // Defensive guard: never dispatch or overwrite a job outside the claimed "sending" state.
      msg.ack();
      return;
    }

    resolvedMessageId = messageRow.id;
    resolvedMailboxId = mailboxRow.id;
    resolvedTransactionalAccountId = jobRow.transactional_account_id ?? null;

    const to = parseJsonStringArray(messageRow.to_json);
    const cc = parseJsonStringArray(messageRow.cc_json);
    const bcc = parseJsonStringArray(messageRow.bcc_json);
    const references = parseJsonStringArray(messageRow.references_json);
    const fromAddress =
      messageRow.from_address.trim() ||
      `${mailboxRow.local_part}@${mailboxRow.domain_hostname ?? "tower.local"}`;
    const fromName = messageRow.from_name.trim() || mailboxRow.display_name.trim();

    // Enforce outbound domain controls on the effective sender domain (covers primary and send-as).
    const effectiveSenderDomain = extractEmailDomainNormalized(fromAddress);
    const mailboxDomainHostname = (mailboxRow.domain_hostname ?? "").trim().toLowerCase();
    let effectiveDomainAllowed = false;
    if (effectiveSenderDomain && effectiveSenderDomain === mailboxDomainHostname) {
      effectiveDomainAllowed =
        mailboxRow.domain_status === "active" && mailboxRow.domain_outbound_enabled === 1;
    } else if (effectiveSenderDomain) {
      const senderDomainRow = await env.TOWER_DB.prepare(
        "SELECT status, outbound_enabled FROM domains WHERE LOWER(hostname) = ? LIMIT 1",
      )
        .bind(effectiveSenderDomain)
        .first<{ status: string; outbound_enabled: number }>();
      if (senderDomainRow) {
        effectiveDomainAllowed =
          senderDomainRow.status === "active" && senderDomainRow.outbound_enabled === 1;
      } else if (resolvedTransactionalAccountId) {
        effectiveDomainAllowed =
          mailboxRow.domain_status === "active" && mailboxRow.domain_outbound_enabled === 1;
      }
    }

    if (!effectiveDomainAllowed) {
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_PERMANENT_ERROR",
      );
      const persisted = await persistNonSentOutcomeOrRetry(
        msg,
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus as "failed",
          messageStatus: outcome.messageStatus as "failed",
          lastError: "Sending domain is inactive or outbound disabled",
        },
        currentAttempts,
      );
      if (persisted) {
        msg.ack();
      }
      return;
    }
    hydratedMailboxForDek = { id: mailboxRow.id, wrappedDekJson: mailboxRow.wrapped_dek_json };
    currentAttempts = jobRow.attempts;
    maxAttempts = Math.max(1, jobRow.max_attempts || 5);

    const resolvedTransport = await resolveTransportSpecFromDb(env.TOWER_DB, env, [
      jobRow.transport_id,
      mailboxRow.default_transport_id,
    ]);
    if (!resolvedTransport.ok) {
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_PERMANENT_ERROR",
      );
      const persisted = await persistNonSentOutcomeOrRetry(
        msg,
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus as "failed",
          messageStatus: outcome.messageStatus as "failed",
          lastError: `${resolvedTransport.errorCode}: ${resolvedTransport.errorMessage}`,
        },
        currentAttempts,
      );
      if (persisted) {
        msg.ack();
      }
      return;
    }
    transport = resolvedTransport.spec;

    // Hydrate full offloaded body (if body_r2_key is set) and any linked mail_attachments from MAIL_BUCKET.
    const mailRepo = new MailRepository(env.TOWER_DB);
    const linkedAttachments = await mailRepo.listMessageAttachments(messageRow.id);
    const hasOffloadedBody = isBodyOffloadR2Key(messageRow.body_r2_key);
    let resolvedTextBody = messageRow.text_body;
    let resolvedHtmlBody: string | null = messageRow.html_body;

    if (hasOffloadedBody) {
      if (!isMailboxBodyR2Key(mailboxRow.id, messageRow.body_r2_key)) {
        const outcome = resolveOutboundOutcomeTransition(
          currentMailState,
          "PROVIDER_PERMANENT_ERROR",
        );
        const persisted = await persistNonSentOutcomeOrRetry(
          msg,
          env.TOWER_DB,
          { jobId: job.jobId, messageId: resolvedMessageId },
          {
            jobStatus: outcome.jobStatus as "failed",
            messageStatus: outcome.messageStatus as "failed",
            lastError: "Offloaded message body key does not belong to sender mailbox",
          },
          currentAttempts,
        );
        if (persisted) msg.ack();
        return;
      }
      if (!env.MAIL_BUCKET) {
        const outcome = resolveOutboundOutcomeTransition(
          currentMailState,
          "PROVIDER_PERMANENT_ERROR",
        );
        const persisted = await persistNonSentOutcomeOrRetry(
          msg,
          env.TOWER_DB,
          { jobId: job.jobId, messageId: resolvedMessageId },
          {
            jobStatus: outcome.jobStatus as "failed",
            messageStatus: outcome.messageStatus as "failed",
            lastError: "Body storage unavailable: MAIL_BUCKET binding is not configured",
          },
          currentAttempts,
        );
        if (persisted) msg.ack();
        return;
      }
    }

    const hydratedAttachments: Array<{
      filename: string;
      mimeType: string;
      contentBase64: string;
      contentId?: string;
      isInline?: boolean;
      rawBytes: Uint8Array;
    }> = [];
    let calendarIcs: string | undefined;

    let attachmentFailure: string | null = null;
    if (linkedAttachments.length > 0 && !env.MAIL_BUCKET) {
      // Fail closed: attachments exist but cannot be read without the bucket.
      // Sending would deliver the message incomplete while marking it sent.
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_PERMANENT_ERROR",
      );
      const persisted = await persistNonSentOutcomeOrRetry(
        msg,
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus as "failed",
          messageStatus: outcome.messageStatus as "failed",
          lastError: `Attachment storage unavailable: MAIL_BUCKET binding is not configured (${linkedAttachments.length} linked attachments)`,
        },
        currentAttempts,
      );
      if (persisted) {
        msg.ack();
      }
      return;
    }

    const needsMailboxR2Decrypt =
      Boolean(env.MAIL_BUCKET) && (hasOffloadedBody || linkedAttachments.length > 0);
    if (needsMailboxR2Decrypt && env.MAIL_BUCKET) {
      if (linkedAttachments.length > 0) {
        // Cost/DoS guard: enforce attachment count and aggregate size cap BEFORE reading/decrypting R2 blobs.
        const totalLinkedBytes = linkedAttachments.reduce(
          (sum, att) => sum + Math.max(0, Number(att.sizeBytes ?? 0)),
          0,
        );
        if (
          linkedAttachments.length > MAIL_LIMITS.maxAttachments ||
          totalLinkedBytes > MAIL_LIMITS.maxTotalAttachmentsBytes
        ) {
          const outcome = resolveOutboundOutcomeTransition(
            currentMailState,
            "PROVIDER_PERMANENT_ERROR",
          );
          const persisted = await persistNonSentOutcomeOrRetry(
            msg,
            env.TOWER_DB,
            { jobId: job.jobId, messageId: resolvedMessageId },
            {
              jobStatus: outcome.jobStatus as "failed",
              messageStatus: outcome.messageStatus as "failed",
              lastError: `Outbound attachments exceed limits (${linkedAttachments.length} files, ${totalLinkedBytes} bytes)`,
            },
            currentAttempts,
          );
          if (persisted) {
            msg.ack();
          }
          return;
        }
      }

      const kekRing = await resolveDeploymentKekRing(env);
      if (kekRing.keys.length === 0) {
        const outcome = resolveOutboundOutcomeTransition(
          currentMailState,
          "PROVIDER_PERMANENT_ERROR",
        );
        const persisted = await persistNonSentOutcomeOrRetry(
          msg,
          env.TOWER_DB,
          { jobId: job.jobId, messageId: resolvedMessageId },
          {
            jobStatus: outcome.jobStatus as "failed",
            messageStatus: outcome.messageStatus as "failed",
            lastError: "Deployment encryption key not configured to decrypt outbound mail content",
          },
          currentAttempts,
        );
        if (persisted) {
          msg.ack();
        }
        return;
      }

      let dekB64: string;
      try {
        dekB64 = await getOrClaimMailboxDek(
          mailRepo,
          { id: mailboxRow.id, wrappedDekJson: mailboxRow.wrapped_dek_json },
          kekRing,
        );
        hydratedDekB64 = dekB64;
      } catch (err) {
        const outcome = resolveOutboundOutcomeTransition(
          currentMailState,
          "PROVIDER_PERMANENT_ERROR",
        );
        const persisted = await persistNonSentOutcomeOrRetry(
          msg,
          env.TOWER_DB,
          { jobId: job.jobId, messageId: resolvedMessageId },
          {
            jobStatus: outcome.jobStatus as "failed",
            messageStatus: outcome.messageStatus as "failed",
            lastError:
              err instanceof Error
                ? `attachment_dek_failed: ${err.message.slice(0, 200)}`
                : "attachment_dek_failed",
          },
          currentAttempts,
        );
        if (persisted) {
          msg.ack();
        }
        return;
      }

      const stores = createTowerObjectStores({
        MAIL_BUCKET: env.MAIL_BUCKET,
        ARCHIVE_BUCKET: env.ARCHIVE_BUCKET ?? env.MAIL_BUCKET,
        BACKUP_BUCKET: env.BACKUP_BUCKET ?? env.MAIL_BUCKET,
      });

      if (hasOffloadedBody && messageRow.body_r2_key) {
        try {
          const decryptedBody = await stores.mail.getEncryptedObject(
            mailboxRow.id,
            dekB64,
            "body",
            messageRow.body_r2_key,
          );
          const parsedBody = JSON.parse(textDecoder.decode(decryptedBody.bytes)) as {
            textBody?: unknown;
            htmlBody?: unknown;
          };
          if (typeof parsedBody.textBody !== "string") {
            throw new Error("Offloaded body payload missing textBody");
          }
          resolvedTextBody = parsedBody.textBody;
          resolvedHtmlBody = typeof parsedBody.htmlBody === "string" ? parsedBody.htmlBody : null;
        } catch (err) {
          const outcome = resolveOutboundOutcomeTransition(
            currentMailState,
            "PROVIDER_PERMANENT_ERROR",
          );
          const persisted = await persistNonSentOutcomeOrRetry(
            msg,
            env.TOWER_DB,
            { jobId: job.jobId, messageId: resolvedMessageId },
            {
              jobStatus: outcome.jobStatus as "failed",
              messageStatus: outcome.messageStatus as "failed",
              lastError:
                "Body hydrate failed: " +
                (err instanceof Error ? err.message.slice(0, 200) : "Decrypt failed"),
            },
            currentAttempts,
          );
          if (persisted) msg.ack();
          return;
        }
      }

      for (const att of linkedAttachments) {
        try {
          const decrypted = await stores.mail.getEncryptedObject(
            mailboxRow.id,
            dekB64,
            "attachment",
            att.r2Key,
          );
          const lowerMime = (att.mimeType.split(";")[0] ?? "").trim().toLowerCase();
          if (
            !calendarIcs &&
            (lowerMime === "text/calendar" || att.filename.toLowerCase().endsWith(".ics"))
          ) {
            calendarIcs = textDecoder.decode(decrypted.bytes);
          }
          hydratedAttachments.push({
            filename: att.filename,
            mimeType: att.mimeType || "application/octet-stream",
            contentBase64: toBase64(decrypted.bytes),
            ...(att.contentId ? { contentId: att.contentId } : {}),
            isInline: att.isInline,
            rawBytes: decrypted.bytes,
          });
        } catch (err) {
          attachmentFailure = err instanceof Error ? err.message : "Decrypt failed";
          console.error(
            JSON.stringify({
              event: "queue.outbound_mail.attachment_decrypt_error",
              jobId: job.jobId,
              messageId: resolvedMessageId,
              attachmentId: att.id,
              error: err instanceof Error ? err.message.slice(0, 200) : "Decrypt failed",
            }),
          );
        }
      }
    }

    if (attachmentFailure !== null) {
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_PERMANENT_ERROR",
      );
      const persisted = await persistNonSentOutcomeOrRetry(
        msg,
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus as "failed",
          messageStatus: outcome.messageStatus as "failed",
          lastError: "Attachment decrypt failed: " + attachmentFailure.slice(0, 200),
        },
        currentAttempts,
      );
      if (persisted) msg.ack();
      return;
    }

    const formattedFrom = fromName
      ? `"${fromName.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}" <${fromAddress}>`
      : fromAddress;

    recomposeHydratedMime = (recipients) => {
      if (recipients.to.length + recipients.cc.length > 0) {
        return buildOutboundMimeWithAttachments({
          from: formattedFrom,
          to: recipients.to,
          ...(recipients.cc.length > 0 ? { cc: recipients.cc } : {}),
          subject: messageRow.subject,
          text: resolvedTextBody,
          ...(resolvedHtmlBody ? { html: resolvedHtmlBody } : {}),
          ...(messageRow.in_reply_to ? { inReplyTo: messageRow.in_reply_to } : {}),
          ...(references.length > 0 ? { references } : {}),
          ...(messageRow.rfc_message_id ? { messageId: messageRow.rfc_message_id } : {}),
          ...(hydratedAttachments.length > 0
            ? {
                attachments: hydratedAttachments.map((a) => ({
                  filename: a.filename,
                  mimeType: a.mimeType,
                  contentBase64: a.contentBase64,
                  ...(a.contentId ? { contentId: a.contentId } : {}),
                  isInline: a.isInline,
                })),
              }
            : {}),
          ...(calendarIcs ? { calendarIcs } : {}),
        });
      }

      // BCC-only fallback (RFC 5322 To/Cc empty; BCC stays envelope-only)
      return composeMimeMessage({
        from: { name: fromName, address: fromAddress },
        to: recipients.to,
        cc: recipients.cc,
        bcc: recipients.bcc,
        ...(messageRow.reply_to ? { replyTo: messageRow.reply_to } : {}),
        subject: messageRow.subject,
        text: resolvedTextBody,
        ...(resolvedHtmlBody ? { html: resolvedHtmlBody } : {}),
        ...(messageRow.rfc_message_id ? { messageId: messageRow.rfc_message_id } : {}),
        ...(messageRow.in_reply_to ? { inReplyTo: messageRow.in_reply_to } : {}),
        references,
        ...(hydratedAttachments.length > 0
          ? {
              attachments: hydratedAttachments.map((a) => ({
                filename: a.filename,
                contentType: a.mimeType,
                content: a.rawBytes,
                ...(a.contentId ? { contentId: a.contentId } : {}),
                disposition: a.isInline ? ("inline" as const) : ("attachment" as const),
              })),
            }
          : {}),
      }).raw;
    };

    payload = {
      from: fromAddress,
      to,
      ...(cc.length > 0 ? { cc } : {}),
      ...(bcc.length > 0 ? { bcc } : {}),
      ...(messageRow.reply_to ? { replyTo: messageRow.reply_to } : {}),
      subject: messageRow.subject,
      text: resolvedTextBody,
      ...(resolvedHtmlBody ? { html: resolvedHtmlBody } : {}),
      ...(jobRow.idempotency_key ? { idempotencyKey: jobRow.idempotency_key } : {}),
    };
  } else {
    // Inline payload path (used by forwarding, OOO, and direct unit tests)
    payload = job.payload;
    transport = job.transport;

    if (env.TOWER_DB && job.jobId) {
      try {
        const claimNow = nowIso();
        const claimResult = await env.TOWER_DB.prepare(
          `UPDATE mail_send_jobs
           SET status = ?, attempts = attempts + 1, updated_at = ?
           WHERE id = ?
             AND status IN ('queued', 'retry_scheduled')
             AND (scheduled_at IS NULL OR scheduled_at <= ?)
             AND (next_attempt_at IS NULL OR next_attempt_at <= ?)`,
        )
          .bind(CLAIMED_OUTBOUND_STATE, claimNow, job.jobId, claimNow, claimNow)
          .run();

        const existing = await env.TOWER_DB.prepare(
          "SELECT id, message_id, status, attempts, max_attempts, transactional_account_id FROM mail_send_jobs WHERE id = ? LIMIT 1",
        )
          .bind(job.jobId)
          .first<{
            id: string;
            message_id: string | null;
            status: string;
            attempts: number;
            max_attempts: number;
            transactional_account_id: string | null;
          }>();

        if (existing) {
          if ((claimResult.meta?.changes ?? 0) !== 1) {
            msg.ack();
            return;
          }
          if (isOutboundMailState(existing.status)) {
            currentMailState = existing.status;
          }
          if (currentMailState !== CLAIMED_OUTBOUND_STATE) {
            msg.ack();
            return;
          }
          if (!resolvedMessageId && existing.message_id) {
            resolvedMessageId = existing.message_id;
          }
          if (!resolvedTransactionalAccountId && existing.transactional_account_id) {
            resolvedTransactionalAccountId = existing.transactional_account_id;
          }
          currentAttempts = existing.attempts;
          maxAttempts = Math.max(1, existing.max_attempts || 5);
        }
      } catch (err) {
        console.error(
          JSON.stringify({
            event: "queue.outbound_mail.db_preflight_error",
            jobId: job.jobId,
            error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
          }),
        );
        msg.retry({ delaySeconds: clampRetryDelay(computeBackoffSeconds(msg.attempts)) });
        return;
      }
    }

    // Enforce outbound domain controls on the effective sender domain for inline payloads (forwarding/OOO).
    if (env.TOWER_DB) {
      const inlineSenderDomain = extractEmailDomainNormalized(payload.from);
      const inlineDomainRow = inlineSenderDomain
        ? await env.TOWER_DB.prepare(
            "SELECT status, outbound_enabled FROM domains WHERE LOWER(hostname) = ? LIMIT 1",
          )
            .bind(inlineSenderDomain)
            .first<{ status: string; outbound_enabled: number }>()
        : null;
      let inlineDomainBlocked = false;
      if (inlineDomainRow) {
        inlineDomainBlocked =
          inlineDomainRow.status !== "active" || inlineDomainRow.outbound_enabled !== 1;
      } else {
        const anyDomainRow = await env.TOWER_DB.prepare(
          "SELECT 1 AS has_row FROM domains LIMIT 1",
        ).first<{ has_row: number }>();
        if (anyDomainRow) {
          inlineDomainBlocked = true;
        }
      }
      if (inlineDomainBlocked) {
        const outcome = resolveOutboundOutcomeTransition(
          currentMailState,
          "PROVIDER_PERMANENT_ERROR",
        );
        const persisted = await persistNonSentOutcomeOrRetry(
          msg,
          env.TOWER_DB,
          { jobId: job.jobId, messageId: resolvedMessageId },
          {
            jobStatus: outcome.jobStatus as "failed",
            messageStatus: outcome.messageStatus as "failed",
            lastError: "Sending domain is inactive or outbound disabled",
          },
          currentAttempts,
        );
        if (persisted) {
          msg.ack();
        }
        return;
      }
    }
  }

  // Dispatch-time transactional account & owner active check before calling external transport.
  if (env.TOWER_DB && resolvedTransactionalAccountId) {
    try {
      const txStatusRow = await env.TOWER_DB.prepare(
        `SELECT a.disabled AS account_disabled, u.disabled AS owner_disabled
         FROM transactional_accounts a
         LEFT JOIN users u ON u.id = a.owner_user_id
         WHERE a.id = ?
         LIMIT 1`,
      )
        .bind(resolvedTransactionalAccountId)
        .first<{ account_disabled: number; owner_disabled: number | null }>();
      if (
        txStatusRow?.account_disabled !== 0 ||
        txStatusRow.owner_disabled === null ||
        txStatusRow.owner_disabled !== 0
      ) {
        const outcome = resolveOutboundOutcomeTransition(currentMailState, "RECIPIENTS_SUPPRESSED");
        const persisted = await persistNonSentOutcomeOrRetry(
          msg,
          env.TOWER_DB,
          { jobId: job.jobId, messageId: resolvedMessageId },
          {
            jobStatus: outcome.jobStatus as "failed",
            messageStatus: outcome.messageStatus as "failed",
            lastError: "Transactional account or owner is inactive/disabled",
          },
          currentAttempts,
        );
        if (!persisted) return;
        msg.ack();
        return;
      }
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "queue.outbound_mail.tx_account_check_error",
          jobId: job.jobId ?? null,
          transactionalAccountId: resolvedTransactionalAccountId,
          error: err instanceof Error ? err.message.slice(0, 200) : "Transactional check failed",
        }),
      );
      msg.retry({ delaySeconds: clampRetryDelay(computeBackoffSeconds(currentAttempts)) });
      return;
    }
  }

  // SEC-07: Dispatch-time suppression re-check right BEFORE calling any external mail transport.
  if (env.TOWER_DB) {
    const allRecipients = [
      ...payload.to,
      ...(payload.cc ?? []),
      ...(payload.bcc ?? []),
      ...(payload.envelopeRecipients ?? []),
    ];
    if (allRecipients.length > 0) {
      let suppressedEmails: Set<string>;
      try {
        const idpOpsRepo = new IdpOpsRepository(env.TOWER_DB);
        suppressedEmails = await idpOpsRepo.listActiveSuppressedEmails(
          allRecipients.map(extractNormalizedEmail),
          undefined,
          resolvedTransactionalAccountId
            ? { scopeType: "transactional_account", scopeId: resolvedTransactionalAccountId }
            : undefined,
        );
      } catch (err) {
        console.error(
          JSON.stringify({
            event: "queue.outbound_mail.suppression_check_error",
            jobId: job.jobId ?? null,
            messageId: resolvedMessageId,
            error: err instanceof Error ? err.message.slice(0, 200) : "Suppression lookup failed",
          }),
        );
        msg.retry({ delaySeconds: clampRetryDelay(computeBackoffSeconds(currentAttempts)) });
        return;
      }

      if (suppressedEmails.size > 0) {
        const filteredTo = payload.to.filter(
          (addr) => !suppressedEmails.has(extractNormalizedEmail(addr)),
        );
        const filteredCc = (payload.cc ?? []).filter(
          (addr) => !suppressedEmails.has(extractNormalizedEmail(addr)),
        );
        const filteredBcc = (payload.bcc ?? []).filter(
          (addr) => !suppressedEmails.has(extractNormalizedEmail(addr)),
        );
        const filteredEnvelope = payload.envelopeRecipients?.filter(
          (addr) => !suppressedEmails.has(extractNormalizedEmail(addr)),
        );
        const remainingCount =
          filteredEnvelope !== undefined
            ? filteredEnvelope.length
            : filteredTo.length + filteredCc.length + filteredBcc.length;

        if (remainingCount === 0) {
          const outcome = resolveOutboundOutcomeTransition(
            currentMailState,
            "RECIPIENTS_SUPPRESSED",
          );
          const persisted = await persistNonSentOutcomeOrRetry(
            msg,
            env.TOWER_DB,
            { jobId: job.jobId, messageId: resolvedMessageId },
            {
              jobStatus: outcome.jobStatus as "failed",
              messageStatus: outcome.messageStatus as "failed",
              lastError: ALL_RECIPIENTS_SUPPRESSED_ERROR,
              nextAttemptAt: null,
            },
            currentAttempts,
          );
          if (persisted) {
            await enqueueOutboundMailWebhookEvent(env, "message.suppressed", resolvedMailboxId, {
              jobId: job.jobId ?? null,
              messageId: resolvedMessageId,
              suppressedRecipients: Array.from(suppressedEmails),
              reason: ALL_RECIPIENTS_SUPPRESSED_ERROR,
            });
            console.info(
              JSON.stringify({
                event: "queue.outbound_mail.all_recipients_suppressed",
                jobId: job.jobId ?? null,
                messageId: resolvedMessageId,
                suppressedCount: suppressedEmails.size,
              }),
            );
            msg.ack();
          }
          return;
        }

        const { cc: _oldCc, bcc: _oldBcc, envelopeRecipients: _oldEnv, ...restPayload } = payload;
        payload = {
          ...restPayload,
          to: filteredTo,
          ...(filteredCc.length > 0 ? { cc: filteredCc } : {}),
          ...(filteredBcc.length > 0 ? { bcc: filteredBcc } : {}),
          ...(filteredEnvelope !== undefined ? { envelopeRecipients: filteredEnvelope } : {}),
        };
      }
    }
  }

  // Compose MIME after dispatch-time suppression filtering so raw headers & envelope match cleanly.
  if (recomposeHydratedMime) {
    try {
      const composedRaw = recomposeHydratedMime({
        to: [...payload.to],
        cc: [...(payload.cc ?? [])],
        bcc: [...(payload.bcc ?? [])],
      });
      payload = { ...payload, rawMime: composedRaw };
    } catch (err) {
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_PERMANENT_ERROR",
      );
      const persisted = await persistNonSentOutcomeOrRetry(
        msg,
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus as "failed",
          messageStatus: outcome.messageStatus as "failed",
          lastError:
            err instanceof Error
              ? `mime_compose_failed: ${err.message.slice(0, 256)}`
              : "mime_compose_failed",
        },
        currentAttempts,
      );
      if (persisted) {
        msg.ack();
      }
      return;
    }
  }

  // WORM compliance journaling choke point: when wormJournalingEnabled is true and ARCHIVE_BUCKET
  // is configured, journal the FINAL composed RFC 5322 MIME (including attachments!) idempotently
  // at `outbound/<messageId>` BEFORE submitting to any external transport.
  if (env.TOWER_DB && env.ARCHIVE_BUCKET) {
    const idpOpsRepo = new IdpOpsRepository(env.TOWER_DB);
    const workspaceSettings = await idpOpsRepo.getWorkspaceSettings().catch(() => null);
    if (workspaceSettings?.wormJournalingEnabled) {
      try {
        const kekRing = await resolveDeploymentKekRing(env);
        if (!kekRing.primary) {
          throw new Error("Deployment encryption key is not configured for WORM journaling");
        }
        const fallbackReplyTo = Array.isArray(payload.replyTo)
          ? payload.replyTo[0]
          : payload.replyTo;
        const finalRawMime =
          payload.rawMime ??
          composeMimeMessage({
            from: { name: "", address: payload.from },
            to: [...payload.to],
            cc: [...(payload.cc ?? [])],
            bcc: [...(payload.bcc ?? [])],
            ...(fallbackReplyTo ? { replyTo: fallbackReplyTo } : {}),
            subject: payload.subject ?? "",
            text: payload.text ?? "",
            ...(payload.html ? { html: payload.html } : {}),
          }).raw;
        const finalMimeBytes =
          typeof finalRawMime === "string"
            ? textEncoder.encode(finalRawMime)
            : new Uint8Array(finalRawMime);
        const contentSha256 = await sha256Hex(finalMimeBytes);
        const wormMessageId =
          resolvedMessageId ??
          (job.jobId ? `job_${job.jobId}` : `inline_${contentSha256.slice(0, 24)}`);
        const wormKey = `outbound/${wormMessageId}`;

        let wormKeyMaterial = hydratedDekB64;
        if (!wormKeyMaterial && hydratedMailboxForDek) {
          const mailRepo = new MailRepository(env.TOWER_DB);
          wormKeyMaterial = await getOrClaimMailboxDek(mailRepo, hydratedMailboxForDek, kekRing);
        }
        if (!wormKeyMaterial) {
          wormKeyMaterial = kekRing.primary;
        }

        const wormStores = createTowerObjectStores({
          MAIL_BUCKET: env.MAIL_BUCKET ?? env.ARCHIVE_BUCKET,
          ARCHIVE_BUCKET: env.ARCHIVE_BUCKET,
          BACKUP_BUCKET: env.BACKUP_BUCKET ?? env.ARCHIVE_BUCKET,
        });
        try {
          await wormStores.archive.putEncryptedObject(
            resolvedMailboxId,
            wormKeyMaterial,
            "compliance_archive",
            finalMimeBytes,
            "message/rfc822",
            {
              key: wormKey,
              customMetadata: {
                direction: "outbound",
                messageId: wormMessageId,
                contentSha256,
              },
            },
          );
        } catch (wormErr) {
          if (!(wormErr instanceof WormOverwriteForbiddenError)) {
            throw wormErr;
          }
        }

        const alreadyJournaled = await idpOpsRepo.hasWormJournalEntryByR2Key(wormKey);
        if (!alreadyJournaled) {
          await idpOpsRepo.appendWormJournalEntry({
            direction: "outbound",
            mailboxId: resolvedMailboxId,
            messageId: wormMessageId,
            r2Key: wormKey,
            contentSha256,
            sizeBytes: finalMimeBytes.byteLength,
          });
        }
      } catch (wormErr) {
        // Fail-closed compliance: NEVER dispatch to external transport when WORM journaling fails.
        const errorText =
          wormErr instanceof Error ? wormErr.message.slice(0, 250) : "Outbound WORM journal failed";
        console.error(
          JSON.stringify({
            event: "queue.outbound_mail.worm_journal_failed",
            jobId: job.jobId ?? null,
            messageId: resolvedMessageId,
            error: errorText,
          }),
        );
        const delaySeconds = clampRetryDelay(computeBackoffSeconds(currentAttempts));
        const nextAttemptAt = new Date(Date.now() + delaySeconds * 1000).toISOString();
        const outcome = resolveOutboundOutcomeTransition(
          currentMailState,
          "PROVIDER_RETRYABLE_ERROR",
        );
        const persisted = await persistNonSentOutcomeOrRetry(
          msg,
          env.TOWER_DB,
          { jobId: job.jobId, messageId: resolvedMessageId },
          {
            jobStatus: outcome.jobStatus as "retry_scheduled",
            messageStatus: outcome.messageStatus as "queued",
            lastError: `worm_journal_failed: ${errorText}`,
            nextAttemptAt,
          },
          currentAttempts,
        );
        if (persisted) {
          msg.retry({ delaySeconds });
        }
        return;
      }
    }
  }

  let result: OutboundSendResult;
  try {
    result = await dispatchOutboundMail(payload, transport, env);
  } catch (err) {
    // Unexpected post-dispatch failure is ambiguous; never blindly auto-retry.
    const errorMessage =
      err instanceof Error ? err.message.slice(0, 200) : "Unknown transport error";
    const outcome = resolveOutboundOutcomeTransition(currentMailState, "PROVIDER_AMBIGUOUS_ERROR");
    await persistOutboundMailOutcome(
      env.TOWER_DB,
      { jobId: job.jobId, messageId: resolvedMessageId },
      {
        jobStatus: outcome.jobStatus,
        messageStatus: outcome.messageStatus,
        lastError: errorMessage,
      },
    );
    console.warn(
      JSON.stringify({
        event: "queue.outbound_mail.unknown_exception",
        jobId: job.jobId ?? null,
        messageId: resolvedMessageId,
        transport: transport.kind,
        error: errorMessage,
      }),
    );
    msg.ack();
    return;
  }

  switch (result.outcome) {
    case "sent": {
      const outcome = resolveOutboundOutcomeTransition(currentMailState, "PROVIDER_ACCEPTED");
      // Durable write: if D1 fails after provider acceptance, propagate the error instead of silently acking.
      await persistOutboundMailOutcome(
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus,
          messageStatus: outcome.messageStatus,
          providerMessageId: result.providerMessageId ?? null,
          lastError: null,
          nextAttemptAt: null,
        },
      );
      msg.ack();
      break;
    }
    case "permanent_failed": {
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_PERMANENT_ERROR",
      );
      const failureReason = result.errorMessage ?? result.errorCode ?? "Permanent delivery failure";
      const persisted = await persistNonSentOutcomeOrRetry(
        msg,
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus as "failed",
          messageStatus: outcome.messageStatus as "failed",
          lastError: failureReason,
          nextAttemptAt: null,
        },
        currentAttempts,
      );
      if (persisted) {
        await enqueueOutboundMailWebhookEvent(env, "message.failed", resolvedMailboxId, {
          jobId: job.jobId ?? null,
          messageId: resolvedMessageId,
          transport: transport.kind,
          errorCode: result.errorCode ?? "permanent_failed",
          errorMessage: failureReason,
          httpStatus: result.httpStatus ?? null,
        });
        msg.ack();
      }
      break;
    }
    case "retryable_failed": {
      if (currentAttempts >= maxAttempts) {
        const outcome = resolveOutboundOutcomeTransition(
          currentMailState,
          "PROVIDER_PERMANENT_ERROR",
        );
        const failureReason =
          result.errorMessage ??
          result.errorCode ??
          "Retry limit exhausted after transient delivery failure";
        const persisted = await persistNonSentOutcomeOrRetry(
          msg,
          env.TOWER_DB,
          { jobId: job.jobId, messageId: resolvedMessageId },
          {
            jobStatus: outcome.jobStatus as "failed",
            messageStatus: outcome.messageStatus as "failed",
            lastError: failureReason,
            nextAttemptAt: null,
          },
          currentAttempts,
        );
        if (persisted) {
          await enqueueOutboundMailWebhookEvent(env, "message.failed", resolvedMailboxId, {
            jobId: job.jobId ?? null,
            messageId: resolvedMessageId,
            transport: transport.kind,
            errorCode: result.errorCode ?? "retry_exhausted",
            errorMessage: failureReason,
            httpStatus: result.httpStatus ?? null,
          });
          msg.ack();
        }
        break;
      }
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_RETRYABLE_ERROR",
      );
      const delaySeconds = clampRetryDelay(
        result.retryAfterSeconds ?? computeBackoffSeconds(currentAttempts),
      );
      const nextAttemptAt = new Date(Date.now() + delaySeconds * 1000).toISOString();
      const persisted = await persistNonSentOutcomeOrRetry(
        msg,
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus as "retry_scheduled",
          messageStatus: outcome.messageStatus as "queued",
          lastError: result.errorMessage ?? result.errorCode ?? "Retryable delivery failure",
          nextAttemptAt,
        },
        currentAttempts,
      );
      if (persisted) {
        msg.retry({ delaySeconds });
      }
      break;
    }
    case "unknown": {
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_AMBIGUOUS_ERROR",
      );
      // CRITICAL INVARIANT: Never blindly auto-retry ambiguous provider outcomes
      // (timeouts, 5xx, partial acceptance) to avoid duplicate email delivery.
      // Durable write: propagate D1 error instead of silently acking if outcome cannot be recorded.
      await persistOutboundMailOutcome(
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus,
          messageStatus: outcome.messageStatus,
          lastError: result.errorMessage ?? result.errorCode ?? "Ambiguous provider outcome",
          nextAttemptAt: null,
        },
      );
      console.warn(
        JSON.stringify({
          event: "queue.outbound_mail.unknown_outcome",
          jobId: job.jobId ?? null,
          messageId: resolvedMessageId,
          transport: transport.kind,
          errorCode: result.errorCode ?? "unknown",
          httpStatus: result.httpStatus ?? null,
        }),
      );
      msg.ack();
      break;
    }
  }
}

async function resolveOtpSenderDomain(env: TowerRuntimeEnv): Promise<string> {
  const configuredMailDomain = env.TOWER_MAIL_DOMAIN?.trim();
  if (configuredMailDomain) {
    return configuredMailDomain;
  }
  if (env.TOWER_DB) {
    try {
      const domainRow = await env.TOWER_DB.prepare(
        "SELECT hostname FROM domains WHERE status = 'active' AND outbound_enabled = 1 ORDER BY created_at ASC LIMIT 1",
      ).first<{ hostname: string }>();
      if (domainRow?.hostname?.trim()) {
        return domainRow.hostname.trim();
      }
    } catch {
      // Fall back to configured primary domain when lookup fails
    }
  }
  const configuredPrimary = env.TOWER_PRIMARY_DOMAIN?.trim();
  if (configuredPrimary) {
    return configuredPrimary;
  }
  return "tower.local";
}

async function handleEmailOtpJob(
  msg: Message<unknown>,
  job: EmailOtpQueueJob,
  env: TowerRuntimeEnv,
): Promise<void> {
  if (job.expiresAt) {
    const expiryMs = Date.parse(job.expiresAt);
    if (Number.isFinite(expiryMs) && expiryMs <= Date.now()) {
      console.info(
        JSON.stringify({
          event: "queue.email_otp.expired_skipped",
          challengeId: job.challengeId ?? null,
        }),
      );
      msg.ack();
      return;
    }
  }

  let transportSpec: OutboundMailTransportSpec;
  if (env.TOWER_DB) {
    const resolved = await resolveTransportSpecFromDb(env.TOWER_DB, env, []);
    if (!resolved.ok) {
      // SEC-09: Never silently ack undeliverable email_otp messages when no outbound transport
      // is configured — retry with delay so queue max_retries surfaces the failure to DLQ.
      console.error(
        JSON.stringify({
          event: "queue.email_otp.transport_unavailable",
          challengeId: job.challengeId ?? null,
          attempts: msg.attempts ?? 1,
          errorCode: resolved.errorCode,
          errorMessage: resolved.errorMessage,
          action: "retry",
          delaySeconds: 60,
        }),
      );
      msg.retry({ delaySeconds: 60 });
      return;
    }
    transportSpec = resolved.spec;
  } else if (env.SEND_EMAIL) {
    transportSpec = { kind: "edge", config: { mode: "binding" } };
  } else {
    console.error(
      JSON.stringify({
        event: "queue.email_otp.no_transport_binding",
        challengeId: job.challengeId ?? null,
        attempts: msg.attempts ?? 1,
        action: "retry",
        delaySeconds: 60,
      }),
    );
    msg.retry({ delaySeconds: 60 });
    return;
  }

  const recipient = job.to.trim();
  const appName = env.TOWER_APP_NAME?.trim() || "Cockpit Tower";
  const senderDomain = await resolveOtpSenderDomain(env);
  const fromAddress = `no-reply@${senderDomain}`;
  const subject = job.subject?.trim() || `${appName} verification code`;
  const textBody =
    job.textBody?.trim() ||
    `Your ${appName} one-time verification code is ${job.code?.trim() ?? ""}. It expires in 10 minutes.`;

  let composedRaw: string;
  try {
    const composed = composeMimeMessage({
      from: { name: appName, address: fromAddress },
      to: [recipient],
      subject,
      text: textBody,
    });
    composedRaw = composed.raw;
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "queue.email_otp.compose_failed",
        challengeId: job.challengeId ?? null,
        error: err instanceof Error ? err.message.slice(0, 200) : "MIME compose failed",
      }),
    );
    msg.ack();
    return;
  }

  const payload: OutboundSendPayload = {
    from: fromAddress,
    to: [recipient],
    subject,
    text: textBody,
    rawMime: composedRaw,
    ...(job.challengeId ? { idempotencyKey: `email_otp:${job.challengeId}` } : {}),
  };

  let result: OutboundSendResult;
  try {
    result = await dispatchOutboundMail(payload, transportSpec, env);
  } catch (err) {
    console.warn(
      JSON.stringify({
        event: "queue.email_otp.unknown_exception",
        challengeId: job.challengeId ?? null,
        transport: transportSpec.kind,
        error: err instanceof Error ? err.message.slice(0, 200) : "Unknown transport error",
      }),
    );
    msg.ack();
    return;
  }

  switch (result.outcome) {
    case "sent":
      console.info(
        JSON.stringify({
          event: "queue.email_otp.sent",
          challengeId: job.challengeId ?? null,
          transport: transportSpec.kind,
          providerMessageId: result.providerMessageId ?? null,
        }),
      );
      msg.ack();
      break;
    case "permanent_failed":
      console.error(
        JSON.stringify({
          event: "queue.email_otp.permanent_failed",
          challengeId: job.challengeId ?? null,
          transport: transportSpec.kind,
          errorCode: result.errorCode ?? "permanent_failed",
        }),
      );
      msg.ack();
      break;
    case "retryable_failed": {
      const attempts = msg.attempts ?? 1;
      if (attempts >= 5) {
        console.error(
          JSON.stringify({
            event: "queue.email_otp.retry_exhausted",
            challengeId: job.challengeId ?? null,
            transport: transportSpec.kind,
            errorCode: result.errorCode ?? "retryable_failed",
          }),
        );
        msg.ack();
      } else {
        const delaySeconds = clampRetryDelay(
          result.retryAfterSeconds ?? computeBackoffSeconds(attempts),
        );
        msg.retry({ delaySeconds });
      }
      break;
    }
    case "unknown":
      console.warn(
        JSON.stringify({
          event: "queue.email_otp.unknown_outcome",
          challengeId: job.challengeId ?? null,
          transport: transportSpec.kind,
          errorCode: result.errorCode ?? "unknown",
        }),
      );
      msg.ack();
      break;
  }
}

function broadcastJsonToSockets(
  sockets: WebSocket[],
  payload: unknown,
  exclude?: WebSocket,
): { delivered: number; failed: number } {
  const serialized = JSON.stringify(payload);
  let delivered = 0;
  let failed = 0;
  for (const socket of sockets) {
    if (exclude && socket === exclude) continue;
    try {
      socket.send(serialized);
      delivered += 1;
    } catch {
      failed += 1;
    }
  }
  return { delivered, failed };
}

function getWebSocketFrameByteLength(message: string | ArrayBuffer): number {
  return typeof message === "string" ? textEncoder.encode(message).byteLength : message.byteLength;
}

function readSocketAttachment(ws: WebSocket): Partial<UserSocketAttachment> | null {
  try {
    const raw = ws.deserializeAttachment();
    return isRecord(raw) ? (raw as Partial<UserSocketAttachment>) : null;
  } catch {
    return null;
  }
}

/**
 * SEC-16: Fail-closed session validation for hibernated UserRealtimeHub / RoomHub sockets.
 * Missing, unreadable, non-finite, or expired attachment metadata is treated as expired.
 */
function hasValidActiveSocketSession(ws: WebSocket, nowMs = Date.now()): boolean {
  const attachment = readSocketAttachment(ws);
  if (!attachment) return false;
  return (
    typeof attachment.expiresAt === "number" &&
    Number.isFinite(attachment.expiresAt) &&
    attachment.expiresAt > nowMs
  );
}

/**
 * Revalidates attached WebSocket sessions' `expiresAt` AND checks live session revocation
 * against D1 (`sessions.revoked_at IS NULL`, `sessions.expires_at > now`, `users.disabled = 0`)
 * so revoked sessions immediately stop receiving events on UserRealtimeHub, ChatRoomHub,
 * and MeetingRoomHub.
 */
async function filterLiveActiveSockets(
  sockets: WebSocket[],
  env: TowerEnvBindings,
  nowMs = Date.now(),
  options?: { channelId?: string },
): Promise<{ activeSockets: WebSocket[]; expiredClosed: number; revokedClosed: number }> {
  const candidateSockets: Array<{ socket: WebSocket; sessionId: string; userId: string }> = [];
  let expiredClosed = 0;
  let revokedClosed = 0;

  for (const socket of sockets) {
    if (!hasValidActiveSocketSession(socket, nowMs)) {
      try {
        socket.close(WS_CLOSE_SESSION_EXPIRED, "Session expired");
      } catch {
        // Socket already closed
      }
      expiredClosed += 1;
      continue;
    }
    const attachment = readSocketAttachment(socket);
    const sessionId = typeof attachment?.sessionId === "string" ? attachment.sessionId.trim() : "";
    const userId = typeof attachment?.userId === "string" ? attachment.userId.trim() : "";
    if (!sessionId) {
      try {
        socket.close(WS_CLOSE_SESSION_EXPIRED, "Session invalid");
      } catch {
        // Socket already closed
      }
      expiredClosed += 1;
      continue;
    }
    candidateSockets.push({ socket, sessionId, userId });
  }

  if (candidateSockets.length === 0 || !env.TOWER_DB) {
    return {
      activeSockets: candidateSockets.map((item) => item.socket),
      expiredClosed,
      revokedClosed,
    };
  }

  const dbSessionIds = Array.from(
    new Set(
      candidateSockets
        .map((item) => item.sessionId)
        .filter((sid) => sid.length > 0 && sid !== "ses_demo"),
    ),
  );

  const liveSessionIds = new Set<string>();
  const nowIsoStr = new Date(nowMs).toISOString();
  const chunkSize = 49;
  for (let i = 0; i < dbSessionIds.length; i += chunkSize) {
    const chunk = dbSessionIds.slice(i, i + chunkSize);
    const placeholders = chunk.map(() => "?").join(", ");
    const { results } = await env.TOWER_DB.prepare(
      `SELECT s.id
       FROM sessions s
       INNER JOIN users u ON u.id = s.user_id
       WHERE s.id IN (${placeholders})
         AND s.revoked_at IS NULL
         AND s.expires_at > ?
         AND u.disabled = 0
         AND s.auth_generation = u.auth_generation`,
    )
      .bind(...chunk, nowIsoStr)
      .all<{ id: string }>();
    for (const row of results) {
      liveSessionIds.add(row.id);
    }
  }

  let liveCandidates = candidateSockets.filter((item) => {
    if (item.sessionId !== "ses_demo" && !liveSessionIds.has(item.sessionId)) {
      try {
        item.socket.close(WS_CLOSE_SESSION_EXPIRED, "Session revoked");
      } catch {
        // Socket already closed
      }
      revokedClosed += 1;
      return false;
    }
    return true;
  });

  // Re-verify live chat_channel_members membership for private/DM/archived channels before delivery
  // so removed members never receive another frame even if eviction raced with a broadcast.
  const targetChannelId = options?.channelId?.trim() ?? "";
  if (targetChannelId && liveCandidates.length > 0) {
    const channelRow = await env.TOWER_DB.prepare(
      "SELECT id, kind, archived FROM chat_channels WHERE id = ? LIMIT 1",
    )
      .bind(targetChannelId)
      .first<{ id: string; kind: string; archived: number }>();

    if (channelRow?.kind !== "public" || channelRow.archived !== 0) {
      const memberUserIds = new Set<string>();
      if (channelRow) {
        const userIds = Array.from(
          new Set(liveCandidates.map((item) => item.userId).filter((uid) => uid.length > 0)),
        );
        for (let i = 0; i < userIds.length; i += chunkSize) {
          const chunk = userIds.slice(i, i + chunkSize);
          const placeholders = chunk.map(() => "?").join(", ");
          const { results } = await env.TOWER_DB.prepare(
            `SELECT user_id FROM chat_channel_members
             WHERE channel_id = ? AND user_id IN (${placeholders})`,
          )
            .bind(targetChannelId, ...chunk)
            .all<{ user_id: string }>();
          for (const row of results) {
            memberUserIds.add(row.user_id);
          }
        }
      }

      liveCandidates = liveCandidates.filter((item) => {
        if (!item.userId || !memberUserIds.has(item.userId)) {
          try {
            item.socket.close(WS_CLOSE_REMOVED_FROM_CHANNEL, "Removed from channel");
          } catch {
            // Socket already closed
          }
          revokedClosed += 1;
          return false;
        }
        return true;
      });
    }
  }

  return {
    activeSockets: liveCandidates.map((item) => item.socket),
    expiredClosed,
    revokedClosed,
  };
}

function isInternalBroadcastPath(pathname: string): boolean {
  return pathname.endsWith("/__internal/broadcast") || pathname.endsWith("/broadcast");
}

function handleHubSocketMessage(
  hubName: string,
  ws: WebSocket,
  message: string | ArrayBuffer,
): void {
  if (getWebSocketFrameByteLength(message) > MAX_WS_FRAME_BYTES) {
    try {
      ws.close(1009, "Frame too large");
    } catch {
      // Socket already closed
    }
    return;
  }
  // Security: never relay arbitrary client-sent WebSocket frames to other sockets.
  // Server broadcasts only arrive via internal authenticated HTTP POST calls.
  if (typeof message !== "string") {
    return;
  }
  if (message === "ping") {
    try {
      ws.send("pong");
    } catch {
      // Socket already closed
    }
    return;
  }
  try {
    const parsed: unknown = JSON.parse(message);
    if (isRecord(parsed) && parsed.type === "ping") {
      ws.send(JSON.stringify({ type: "pong", hub: hubName, ts: new Date().toISOString() }));
    }
  } catch {
    // Ignore non-control or malformed frames safely without broadcasting
  }
}

async function handleHubHttpRequest(
  hubName: string,
  ctx: DurableObjectState,
  request: Request,
  extraStatusFields?: Record<string, unknown>,
): Promise<Response> {
  const url = new URL(request.url);

  if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
    ctx.acceptWebSocket(server);
    return new Response(null, { status: 101, webSocket: client });
  }

  if (request.method === "POST" && isInternalBroadcastPath(url.pathname)) {
    let payload: unknown;
    try {
      payload = await request.json();
    } catch {
      return Response.json({ error: "Invalid JSON broadcast payload" }, { status: 400 });
    }
    const result = broadcastJsonToSockets(ctx.getWebSockets(), {
      hub: hubName,
      ts: new Date().toISOString(),
      event: payload,
    });
    return Response.json({ ok: true, hub: hubName, ...result });
  }

  // Default / GET /status
  const activeSockets = ctx.getWebSockets().length;
  return Response.json({
    hub: hubName,
    activeSockets,
    ...extraStatusFields,
    timestamp: new Date().toISOString(),
  });
}

/**
 * Per-user realtime WebSocket hub (presence, active-tab push suppression, ordered replay).
 */
export class UserRealtimeHub extends DurableObject<TowerEnvBindings> {
  constructor(ctx: DurableObjectState, env: TowerEnvBindings) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      const userId = request.headers.get("X-Tower-User-Id")?.trim() ?? "";
      const sessionId = request.headers.get("X-Tower-Session-Id")?.trim() ?? "";
      const rawExpiresAt = request.headers.get("X-Tower-Session-Expires-At")?.trim() ?? "";
      const parsedExpiresAt = /^\d+$/.test(rawExpiresAt)
        ? Number.parseInt(rawExpiresAt, 10)
        : Date.parse(rawExpiresAt);

      if (!userId || !sessionId || !Number.isFinite(parsedExpiresAt)) {
        return Response.json(
          { error: "Missing internal session metadata for WebSocket upgrade" },
          { status: 401 },
        );
      }
      if (parsedExpiresAt <= Date.now()) {
        return Response.json({ error: "Session expired" }, { status: 401 });
      }

      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
      this.ctx.acceptWebSocket(server);
      const attachment: UserSocketAttachment = {
        userId,
        sessionId,
        expiresAt: parsedExpiresAt,
      };
      server.serializeAttachment(attachment);
      return new Response(null, { status: 101, webSocket: client });
    }

    if (request.method === "POST" && url.pathname.endsWith("/revoke-session")) {
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return Response.json({ error: "Invalid JSON revoke-session payload" }, { status: 400 });
      }
      const sessionId =
        isRecord(body) && typeof body.sessionId === "string" ? body.sessionId.trim() : "";
      if (!sessionId) {
        return Response.json({ error: "sessionId is required" }, { status: 400 });
      }
      let revokedSockets = 0;
      for (const socket of this.ctx.getWebSockets()) {
        const attachment = readSocketAttachment(socket);
        if (attachment?.sessionId === sessionId) {
          try {
            socket.close(WS_CLOSE_SESSION_EXPIRED, "Session revoked");
          } catch {
            // Socket already closed
          }
          revokedSockets += 1;
        }
      }
      return Response.json({
        ok: true,
        hub: "UserRealtimeHub",
        sessionId,
        revokedSockets,
      });
    }

    if (request.method === "POST" && isInternalBroadcastPath(url.pathname)) {
      let payload: unknown;
      try {
        payload = await request.json();
      } catch {
        return Response.json({ error: "Invalid JSON broadcast payload" }, { status: 400 });
      }
      // SEC-16: Fail-closed session expiry & live D1 revocation enforcement before broadcasting.
      const { activeSockets, expiredClosed, revokedClosed } = await filterLiveActiveSockets(
        this.ctx.getWebSockets(),
        this.env,
        Date.now(),
      );
      const result = broadcastJsonToSockets(activeSockets, {
        hub: "UserRealtimeHub",
        ts: new Date().toISOString(),
        event: payload,
      });
      return Response.json({
        ok: true,
        hub: "UserRealtimeHub",
        ...result,
        expiredClosed,
        revokedClosed,
      });
    }

    return handleHubHttpRequest("UserRealtimeHub", this.ctx, request);
  }

  override webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): void {
    // SEC-16 / COST-09: Fail-closed session validation on every incoming client frame.
    if (!hasValidActiveSocketSession(ws)) {
      try {
        ws.close(WS_CLOSE_SESSION_EXPIRED, "Session expired");
      } catch {
        // Socket already closed
      }
      return;
    }

    // Reject oversized frames (> 16 KiB) immediately.
    if (getWebSocketFrameByteLength(message) > MAX_WS_FRAME_BYTES) {
      try {
        ws.close(1009, "Frame too large");
      } catch {
        // Socket already closed
      }
      return;
    }

    // Only control ping frames are handled on UserRealtimeHub; ignore non-control payloads safely.
    if (typeof message !== "string") {
      return;
    }
    if (message === "ping") {
      try {
        ws.send("pong");
      } catch {
        // Socket closed
      }
      return;
    }
    try {
      const parsed: unknown = JSON.parse(message);
      if (isRecord(parsed) && parsed.type === "ping") {
        ws.send(
          JSON.stringify({
            type: "pong",
            hub: "UserRealtimeHub",
            ts: new Date().toISOString(),
          }),
        );
      }
    } catch {
      // Ignore malformed or non-control payloads safely without broadcasting
    }
  }

  override webSocketClose(ws: WebSocket, code: number, reason: string): void {
    try {
      ws.close(code, reason);
    } catch {
      // Socket already closed
    }
  }

  override webSocketError(ws: WebSocket): void {
    try {
      ws.close(1011, "WebSocket error");
    } catch {
      // Socket already closed
    }
  }
}

async function handleAuthenticatedRoomHubHttpRequest(
  hubName: string,
  ctx: DurableObjectState,
  env: TowerEnvBindings,
  request: Request,
  extraStatusFields?: Record<string, unknown>,
): Promise<Response> {
  const url = new URL(request.url);

  if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
    const userId = request.headers.get("X-Tower-User-Id")?.trim() ?? "";
    const sessionId = request.headers.get("X-Tower-Session-Id")?.trim() ?? "";
    const rawExpiresAt = request.headers.get("X-Tower-Session-Expires-At")?.trim() ?? "";
    const parsedExpiresAt = /^\d+$/.test(rawExpiresAt)
      ? Number.parseInt(rawExpiresAt, 10)
      : Date.parse(rawExpiresAt);

    if (!userId || !sessionId || !Number.isFinite(parsedExpiresAt)) {
      return Response.json(
        { error: "Missing internal session metadata for WebSocket upgrade" },
        { status: 401 },
      );
    }
    if (parsedExpiresAt <= Date.now()) {
      return Response.json({ error: "Session expired" }, { status: 401 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
    ctx.acceptWebSocket(server);
    const roomIdHeader = request.headers.get("X-Tower-Room-Id")?.trim() ?? "";
    const chatPathMatch = /^\/ws\/chat\/([^/]+)$/.exec(url.pathname);
    const channelId =
      hubName === "ChatRoomHub"
        ? roomIdHeader || (chatPathMatch?.[1] ? decodeURIComponent(chatPathMatch[1]) : "")
        : "";
    const attachment: UserSocketAttachment = {
      userId,
      sessionId,
      expiresAt: parsedExpiresAt,
      ...(channelId ? { channelId } : {}),
    };
    server.serializeAttachment(attachment);
    return new Response(null, { status: 101, webSocket: client });
  }

  if (request.method === "POST" && url.pathname.endsWith("/evict-user")) {
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return Response.json({ error: "Invalid JSON evict-user payload" }, { status: 400 });
    }
    const userId = isRecord(body) && typeof body.userId === "string" ? body.userId.trim() : "";
    const channelId =
      isRecord(body) && typeof body.channelId === "string" ? body.channelId.trim() : "";
    if (!userId) {
      return Response.json({ error: "userId is required" }, { status: 400 });
    }
    let evictedSockets = 0;
    for (const socket of ctx.getWebSockets()) {
      const attachment = readSocketAttachment(socket);
      if (
        attachment?.userId === userId &&
        (!channelId || !attachment.channelId || attachment.channelId === channelId)
      ) {
        try {
          socket.close(WS_CLOSE_REMOVED_FROM_CHANNEL, "Removed from channel");
        } catch {
          // Socket already closed
        }
        evictedSockets += 1;
      }
    }
    return Response.json({
      ok: true,
      hub: hubName,
      channelId: channelId || null,
      userId,
      evictedSockets,
    });
  }

  if (request.method === "POST" && url.pathname.endsWith("/revoke-session")) {
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return Response.json({ error: "Invalid JSON revoke-session payload" }, { status: 400 });
    }
    const sessionId =
      isRecord(body) && typeof body.sessionId === "string" ? body.sessionId.trim() : "";
    if (!sessionId) {
      return Response.json({ error: "sessionId is required" }, { status: 400 });
    }
    let revokedSockets = 0;
    for (const socket of ctx.getWebSockets()) {
      const attachment = readSocketAttachment(socket);
      if (attachment?.sessionId === sessionId) {
        try {
          socket.close(WS_CLOSE_SESSION_EXPIRED, "Session revoked");
        } catch {
          // Socket already closed
        }
        revokedSockets += 1;
      }
    }
    return Response.json({
      ok: true,
      hub: hubName,
      sessionId,
      revokedSockets,
    });
  }

  if (request.method === "POST" && url.pathname.endsWith("/revoke-user")) {
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return Response.json({ error: "Invalid JSON revoke-user payload" }, { status: 400 });
    }
    const userId = isRecord(body) && typeof body.userId === "string" ? body.userId.trim() : "";
    if (!userId) {
      return Response.json({ error: "userId is required" }, { status: 400 });
    }
    let revokedSockets = 0;
    for (const socket of ctx.getWebSockets()) {
      const attachment = readSocketAttachment(socket);
      if (attachment?.userId === userId) {
        try {
          socket.close(WS_CLOSE_SESSION_EXPIRED, "Room access revoked");
        } catch {
          // Socket already closed
        }
        revokedSockets += 1;
      }
    }
    return Response.json({
      ok: true,
      hub: hubName,
      userId,
      revokedSockets,
    });
  }

  if (request.method === "POST" && isInternalBroadcastPath(url.pathname)) {
    let payload: unknown;
    try {
      payload = await request.json();
    } catch {
      return Response.json({ error: "Invalid JSON broadcast payload" }, { status: 400 });
    }
    const sockets = ctx.getWebSockets();
    let effectiveChannelId = "";
    if (hubName === "ChatRoomHub") {
      if (isRecord(payload) && typeof payload.channelId === "string" && payload.channelId.trim()) {
        effectiveChannelId = payload.channelId.trim();
      } else if (url.searchParams.get("channelId")?.trim()) {
        effectiveChannelId = url.searchParams.get("channelId")?.trim() ?? "";
      } else if (request.headers.get("X-Tower-Room-Id")?.trim()) {
        effectiveChannelId = request.headers.get("X-Tower-Room-Id")?.trim() ?? "";
      } else {
        for (const s of sockets) {
          const att = readSocketAttachment(s);
          if (att?.channelId) {
            effectiveChannelId = att.channelId;
            break;
          }
        }
      }
    }
    // Revalidate attached sessions' expiresAt, live session revocation, AND private channel
    // membership in D1 before broadcasting.
    const { activeSockets, expiredClosed, revokedClosed } = await filterLiveActiveSockets(
      sockets,
      env,
      Date.now(),
      effectiveChannelId ? { channelId: effectiveChannelId } : undefined,
    );
    const result = broadcastJsonToSockets(activeSockets, {
      hub: hubName,
      ts: new Date().toISOString(),
      event: payload,
    });
    return Response.json({
      ok: true,
      hub: hubName,
      ...result,
      expiredClosed,
      revokedClosed,
    });
  }

  const activeSockets = ctx
    .getWebSockets()
    .filter((socket) => hasValidActiveSocketSession(socket)).length;
  return Response.json({
    hub: hubName,
    activeSockets,
    ...extraStatusFields,
    timestamp: new Date().toISOString(),
  });
}

function handleAuthenticatedRoomSocketMessage(
  hubName: string,
  ws: WebSocket,
  message: string | ArrayBuffer,
): void {
  if (!hasValidActiveSocketSession(ws)) {
    try {
      ws.close(WS_CLOSE_SESSION_EXPIRED, "Session expired");
    } catch {
      // Socket already closed
    }
    return;
  }
  handleHubSocketMessage(hubName, ws, message);
}

/**
 * Per-channel / per-DM Durable Object for real-time team messaging & agent presence.
 * Mirrors UserRealtimeHub WebSocket Hibernation with fail-closed session enforcement.
 */
export class ChatRoomHub extends DurableObject<TowerEnvBindings> {
  constructor(ctx: DurableObjectState, env: TowerEnvBindings) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  override async fetch(request: Request): Promise<Response> {
    return handleAuthenticatedRoomHubHttpRequest("ChatRoomHub", this.ctx, this.env, request);
  }

  override webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): void {
    handleAuthenticatedRoomSocketMessage("ChatRoomHub", ws, message);
  }

  override webSocketClose(ws: WebSocket, code: number, reason: string): void {
    try {
      ws.close(code, reason);
    } catch {
      // Socket already closed
    }
    const validSockets = this.ctx
      .getWebSockets()
      .filter((socket) => hasValidActiveSocketSession(socket));
    broadcastJsonToSockets(validSockets, {
      type: "presence.update",
      hub: "ChatRoomHub",
      activeSockets: validSockets.length,
      ts: new Date().toISOString(),
    });
  }

  override webSocketError(ws: WebSocket): void {
    try {
      ws.close(1011, "WebSocket error");
    } catch {
      // Socket already closed
    }
  }
}

interface TokenBucketState {
  tokens: number;
  lastRefillMs: number;
  limit: number;
  windowSeconds: number;
}

/**
 * Singleton coordinator for token-bucket rate limiting, cron minute dedup, and quota reservations.
 */
export class DeploymentCoordinator extends DurableObject<TowerEnvBindings> {
  #sqlInitialized = false;

  #ensureRateLimitTable(): boolean {
    const storage = this.ctx.storage as DurableObjectStorage & {
      sql?: SqlStorage;
    };
    if (!storage.sql) {
      return false;
    }
    if (!this.#sqlInitialized) {
      storage.sql.exec(
        `CREATE TABLE IF NOT EXISTS rate_limit_buckets (
          bucket_key TEXT PRIMARY KEY,
          tokens REAL NOT NULL,
          last_refill_ms INTEGER NOT NULL,
          limit_count INTEGER NOT NULL,
          window_seconds INTEGER NOT NULL
        )`,
      );
      this.#sqlInitialized = true;
    }
    return true;
  }

  async #checkRateLimit(
    key: string,
    limit: number,
    windowSeconds: number,
  ): Promise<{ allowed: boolean; remaining: number; retryAfterSeconds: number }> {
    const nowMs = Date.now();
    const refillPerMs = limit / (windowSeconds * 1000);
    const storage = this.ctx.storage as DurableObjectStorage & {
      sql?: SqlStorage;
    };

    if (this.#ensureRateLimitTable() && storage.sql) {
      const existingRows = storage.sql
        .exec<{
          tokens: number;
          last_refill_ms: number;
        }>(
          "SELECT tokens, last_refill_ms FROM rate_limit_buckets WHERE bucket_key = ? LIMIT 1",
          key,
        )
        .toArray();
      const existing = existingRows[0];

      let currentTokens = limit;
      if (existing) {
        const elapsedMs = Math.max(0, nowMs - Number(existing.last_refill_ms));
        currentTokens = Math.min(limit, Number(existing.tokens) + elapsedMs * refillPerMs);
      }

      if (currentTokens >= 1) {
        const nextTokens = currentTokens - 1;
        storage.sql.exec(
          `INSERT INTO rate_limit_buckets (bucket_key, tokens, last_refill_ms, limit_count, window_seconds)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(bucket_key) DO UPDATE SET
             tokens = excluded.tokens,
             last_refill_ms = excluded.last_refill_ms,
             limit_count = excluded.limit_count,
             window_seconds = excluded.window_seconds`,
          key,
          nextTokens,
          nowMs,
          limit,
          windowSeconds,
        );
        return {
          allowed: true,
          remaining: Math.max(0, Math.floor(nextTokens)),
          retryAfterSeconds: 0,
        };
      }

      const missingTokens = 1 - currentTokens;
      const retryAfterSeconds = Math.max(1, Math.ceil(missingTokens / (refillPerMs * 1000)));
      storage.sql.exec(
        `INSERT INTO rate_limit_buckets (bucket_key, tokens, last_refill_ms, limit_count, window_seconds)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(bucket_key) DO UPDATE SET
           tokens = excluded.tokens,
           last_refill_ms = excluded.last_refill_ms,
           limit_count = excluded.limit_count,
           window_seconds = excluded.window_seconds`,
        key,
        currentTokens,
        nowMs,
        limit,
        windowSeconds,
      );
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds,
      };
    }

    // Fallback to DO key-value storage when SQLite storage is not enabled.
    const storageKey = `rl:${key}`;
    const existing = await this.ctx.storage.get<TokenBucketState>(storageKey);
    let currentTokens = limit;
    if (existing) {
      const elapsedMs = Math.max(0, nowMs - existing.lastRefillMs);
      currentTokens = Math.min(limit, existing.tokens + elapsedMs * refillPerMs);
    }

    if (currentTokens >= 1) {
      const nextTokens = currentTokens - 1;
      await this.ctx.storage.put<TokenBucketState>(storageKey, {
        tokens: nextTokens,
        lastRefillMs: nowMs,
        limit,
        windowSeconds,
      });
      return {
        allowed: true,
        remaining: Math.max(0, Math.floor(nextTokens)),
        retryAfterSeconds: 0,
      };
    }

    const missingTokens = 1 - currentTokens;
    const retryAfterSeconds = Math.max(1, Math.ceil(missingTokens / (refillPerMs * 1000)));
    await this.ctx.storage.put<TokenBucketState>(storageKey, {
      tokens: currentTokens,
      lastRefillMs: nowMs,
      limit,
      windowSeconds,
    });
    return {
      allowed: false,
      remaining: 0,
      retryAfterSeconds,
    };
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "POST" && url.pathname.endsWith("/check")) {
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return Response.json({ error: "Invalid JSON rate-limit payload" }, { status: 400 });
      }
      if (!isRecord(body)) {
        return Response.json(
          { error: "Rate-limit payload must be a JSON object" },
          { status: 400 },
        );
      }
      const key = typeof body.key === "string" ? body.key.trim() : "";
      const limit =
        typeof body.limit === "number" && Number.isFinite(body.limit) ? Math.floor(body.limit) : 0;
      const windowSeconds =
        typeof body.windowSeconds === "number" && Number.isFinite(body.windowSeconds)
          ? Math.floor(body.windowSeconds)
          : 0;

      if (
        !key ||
        key.length > 256 ||
        limit < 1 ||
        limit > 1_000_000 ||
        windowSeconds < 1 ||
        windowSeconds > 86_400
      ) {
        return Response.json(
          {
            error: "key (1-256 chars), limit (1-1000000), and windowSeconds (1-86400) are required",
          },
          { status: 400 },
        );
      }

      const result = await this.#checkRateLimit(key, limit, windowSeconds);
      return Response.json(result);
    }

    return Response.json({
      coordinator: "DeploymentCoordinator",
      ok: true,
      timestamp: new Date().toISOString(),
    });
  }
}

/**
 * Per-meeting Durable Object coordinating Cloudflare RealtimeKit / SFU rooms and waiting rooms.
 * Mirrors UserRealtimeHub WebSocket Hibernation with fail-closed session enforcement.
 */
export class MeetingRoomHub extends DurableObject<TowerEnvBindings> {
  constructor(ctx: DurableObjectState, env: TowerEnvBindings) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  override async fetch(request: Request): Promise<Response> {
    const participants = this.ctx
      .getWebSockets()
      .filter((socket) => hasValidActiveSocketSession(socket)).length;
    return handleAuthenticatedRoomHubHttpRequest("MeetingRoomHub", this.ctx, this.env, request, {
      participants,
    });
  }

  override webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): void {
    handleAuthenticatedRoomSocketMessage("MeetingRoomHub", ws, message);
  }

  override webSocketClose(ws: WebSocket, code: number, reason: string): void {
    try {
      ws.close(code, reason);
    } catch {
      // Socket already closed
    }
    const validSockets = this.ctx
      .getWebSockets()
      .filter((socket) => hasValidActiveSocketSession(socket));
    broadcastJsonToSockets(validSockets, {
      type: "meeting.participants",
      hub: "MeetingRoomHub",
      participants: validSockets.length,
      ts: new Date().toISOString(),
    });
  }

  override webSocketError(ws: WebSocket): void {
    try {
      ws.close(1011, "WebSocket error");
    } catch {
      // Socket already closed
    }
  }
}

async function authorizeChatRoomWebSocket(
  env: TowerRuntimeEnv,
  session: RealtimeSessionIdentity,
  channelId: string,
): Promise<Response | null> {
  if (!env.TOWER_DB) {
    if (env.TOWER_DEV_DEMO === "true" && env.TOWER_STRICT_AUTH !== "true") {
      return null;
    }
    return Response.json(
      { error: "Access denied to chat channel", code: "CHANNEL_ACCESS_DENIED" },
      { status: 403 },
    );
  }

  const channel = await env.TOWER_DB.prepare(
    "SELECT id, kind, archived FROM chat_channels WHERE id = ? LIMIT 1",
  )
    .bind(channelId)
    .first<{ id: string; kind: string; archived: number }>();

  if (!channel) {
    return Response.json(
      { error: "Access denied to chat channel", code: "CHANNEL_ACCESS_DENIED" },
      { status: 403 },
    );
  }

  if (channel.kind === "public" && channel.archived === 0) {
    return null;
  }

  const membership = await env.TOWER_DB.prepare(
    "SELECT 1 AS ok FROM chat_channel_members WHERE channel_id = ? AND user_id = ? LIMIT 1",
  )
    .bind(channel.id, session.userId)
    .first<{ ok: number }>();

  if (!membership) {
    return Response.json(
      { error: "Channel membership required", code: "CHANNEL_ACCESS_DENIED" },
      { status: 403 },
    );
  }

  return null;
}

async function authorizeMeetingRoomWebSocket(
  env: TowerRuntimeEnv,
  session: RealtimeSessionIdentity,
  meetingId: string,
): Promise<Response | null> {
  if (!env.TOWER_DB) {
    if (env.TOWER_DEV_DEMO === "true" && env.TOWER_STRICT_AUTH !== "true") {
      return null;
    }
    return Response.json(
      { error: "Access denied to meeting room", code: "MEETING_ACCESS_DENIED" },
      { status: 403 },
    );
  }

  const room = await env.TOWER_DB.prepare(
    "SELECT id, host_user_id FROM meeting_rooms WHERE id = ? LIMIT 1",
  )
    .bind(meetingId)
    .first<{ id: string; host_user_id: string }>();

  if (!room) {
    return Response.json(
      { error: "Access denied to meeting room", code: "MEETING_ACCESS_DENIED" },
      { status: 403 },
    );
  }

  const isAdmin =
    session.userRole === "super_admin" ||
    session.userRole === "admin" ||
    session.userRole === "owner";
  if (room.host_user_id === session.userId || isAdmin) {
    return null;
  }

  const participant = await env.TOWER_DB.prepare(
    `SELECT admission_state
     FROM meeting_participants
     WHERE meeting_id = ? AND user_id = ? AND left_at IS NULL
     ORDER BY joined_at DESC
     LIMIT 1`,
  )
    .bind(room.id, session.userId)
    .first<{ admission_state: string }>();

  if (
    !participant ||
    (participant.admission_state !== "admitted" && participant.admission_state !== "waiting")
  ) {
    return Response.json(
      { error: "Meeting admission required", code: "MEETING_ACCESS_DENIED" },
      { status: 403 },
    );
  }

  return null;
}

async function routeAuthenticatedWebSocketUpgrade(
  request: Request,
  url: URL,
  runtimeEnv: TowerRuntimeEnv,
  hubBinding: DurableObjectNamespace | undefined,
  hubLabel: string,
  resolveRoomKey: (session: RealtimeSessionIdentity) => string,
  authorizeRoom?: (session: RealtimeSessionIdentity) => Promise<Response | null>,
): Promise<Response> {
  if (!hubBinding) {
    return Response.json({ error: `${hubLabel} is not bound` }, { status: 503 });
  }

  const origin = request.headers.get("Origin");
  if (origin) {
    try {
      if (new URL(origin).origin !== url.origin) {
        return Response.json({ error: "Cross-origin WebSocket rejected" }, { status: 403 });
      }
    } catch {
      return Response.json({ error: "Invalid Origin header" }, { status: 403 });
    }
  }

  const session = await resolveRealtimeSession(request, runtimeEnv);
  if (!session) {
    return Response.json(
      { error: "Authentication required", code: "AUTH_REQUIRED" },
      { status: 401 },
    );
  }

  // Enforce global org/admin IP allowlist BEFORE room lookup or DO stub creation.
  const ipDenied = await checkWebSocketIpAllowlists(request, runtimeEnv, session.userRole);
  if (ipDenied) {
    return ipDenied;
  }

  // Enforce room-level authorization BEFORE creating the DO stub.
  if (authorizeRoom) {
    const roomDenied = await authorizeRoom(session);
    if (roomDenied) {
      return roomDenied;
    }
  }

  const roomKey = resolveRoomKey(session);
  const stub = hubBinding.get(hubBinding.idFromName(roomKey));
  const internalHeaders = new Headers(request.headers);
  internalHeaders.set("X-Tower-User-Id", session.userId);
  internalHeaders.set("X-Tower-Session-Id", session.sessionId);
  internalHeaders.set("X-Tower-Session-Expires-At", String(session.expiresAt));
  internalHeaders.set("X-Tower-Room-Id", roomKey);
  return stub.fetch(
    new Request(request.url, {
      method: request.method,
      headers: internalHeaders,
    }),
  );
}

export default {
  async fetch(request: Request, env: TowerEnvBindings, ctx: ExecutionContext): Promise<Response> {
    const runtimeEnv = env as TowerRuntimeEnv;
    const url = new URL(request.url);

    // Intercept authenticated WebSocket upgrades (/ws/user, /ws/chat/:id, /ws/meetings/:id) BEFORE Hono/Astro.
    if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      if (url.pathname === "/ws/user") {
        return routeAuthenticatedWebSocketUpgrade(
          request,
          url,
          runtimeEnv,
          runtimeEnv.USER_REALTIME_HUB,
          "Realtime WebSocket hub",
          (session) => session.userId,
        );
      }

      const chatMatch = /^\/ws\/chat\/([^/]+)$/.exec(url.pathname);
      if (chatMatch?.[1]) {
        const channelId = decodeURIComponent(chatMatch[1]);
        return routeAuthenticatedWebSocketUpgrade(
          request,
          url,
          runtimeEnv,
          runtimeEnv.CHAT_ROOM_HUB,
          "Chat room WebSocket hub",
          () => channelId,
          (session) => authorizeChatRoomWebSocket(runtimeEnv, session, channelId),
        );
      }

      const meetingMatch = /^\/ws\/meetings\/([^/]+)$/.exec(url.pathname);
      if (meetingMatch?.[1]) {
        const meetingId = decodeURIComponent(meetingMatch[1]);
        return routeAuthenticatedWebSocketUpgrade(
          request,
          url,
          runtimeEnv,
          runtimeEnv.MEETING_ROOM_HUB,
          "Meeting room WebSocket hub",
          () => meetingId,
          (session) => authorizeMeetingRoomWebSocket(runtimeEnv, session, meetingId),
        );
      }
    }

    const methodUpper = request.method.toUpperCase();
    if (
      url.pathname === "/" &&
      (methodUpper === "PROPFIND" ||
        methodUpper === "OPTIONS" ||
        methodUpper === "REPORT" ||
        methodUpper === "MKCALENDAR" ||
        methodUpper === "MKCOL" ||
        methodUpper === "PROPPATCH")
    ) {
      const api = getSharedTowerApi(env);
      return api.fetch(request, env, ctx);
    }

    if (isReservedBackendPath(url.pathname)) {
      const api = getSharedTowerApi(env);
      return api.fetch(request, env, ctx);
    }
    return handle(request, env, ctx);
  },

  async email(message: ForwardableEmailMessage, env: TowerEnvBindings): Promise<void> {
    const runtimeEnv = env as TowerRuntimeEnv;

    if (!message.to?.includes("@")) {
      message.setReject("550 5.1.1 Missing or invalid recipient address");
      return;
    }

    if (typeof message.rawSize === "number" && message.rawSize > MAIL_LIMITS.maxRawMessageBytes) {
      message.setReject("552 5.3.4 Message exceeds maximum allowed size of 25 MiB");
      return;
    }

    if (!runtimeEnv.TOWER_DB) {
      message.setReject("451 4.3.0 Mail database temporarily unavailable");
      return;
    }

    const db = runtimeEnv.TOWER_DB;
    const mailRepo = new MailRepository(db);
    const idpOpsRepo = new IdpOpsRepository(db);

    const recipientTrimmed = message.to.trim();
    const atIdx = recipientTrimmed.lastIndexOf("@");
    const recipientLocalPart = atIdx > 0 ? recipientTrimmed.slice(0, atIdx) : "";
    const recipientDomain = atIdx > 0 ? recipientTrimmed.slice(atIdx + 1).toLowerCase() : "";
    if (!recipientLocalPart || !recipientDomain) {
      message.setReject("550 5.1.1 Missing or invalid recipient address");
      return;
    }
    const recipientCollisionKey = normalizeCollisionKey(recipientLocalPart, recipientDomain);

    // 1. Strict inbound precedence:
    //    (1) Explicit domain `reject` rules FIRST (before touching R2 or mailbox persistence)
    //    (2) Exact mailbox, exact alias, `mirror_all_domains = 1` match, and local distribution list
    //    (3) Catch-all `store` / `forward` fallback ONLY when no exact match existed.
    let forwardTarget: string | null = null;
    let forwardKeepCopy = false;
    let catchAllMailboxId: string | null = null;

    const domainRecord = await mailRepo.getDomainByHostname(recipientDomain);
    const domainIsActiveInbound = Boolean(
      domainRecord && domainRecord.status === "active" && domainRecord.inboundEnabled,
    );
    const domainRuleRows =
      domainIsActiveInbound && domainRecord ? await mailRepo.listDomainRules(domainRecord.id) : [];

    if (domainRuleRows.length > 0) {
      const rejectRules = domainRuleRows
        .filter((r) => r.action === "reject")
        .map(mapDomainRuleRecordToCore);
      if (rejectRules.length > 0) {
        const rejectMatch = evaluateDomainRules(rejectRules, {
          sender: (message.from ?? "").trim().toLowerCase(),
          recipient: recipientTrimmed.toLowerCase(),
        });
        if (rejectMatch) {
          await mailRepo.recordDomainRuleHit(rejectMatch.rule.id).catch(() => {});
          message.setReject(
            `550 5.7.1 ${rejectMatch.sanitizedRejectReason ?? "Message rejected by domain policy"}`,
          );
          return;
        }
      }
    }

    // 2. Exact matches: exact mailbox, exact alias, mirror_all_domains = 1, and local distribution list.
    const targetMailboxMap = new Map<string, InboundMailboxTarget>();
    const directMailbox = await resolveInboundMailbox(db, recipientTrimmed, domainIsActiveInbound);
    if (directMailbox) {
      targetMailboxMap.set(directMailbox.id, directMailbox);
    }

    const matchingDistributionList = await db
      .prepare("SELECT id FROM distribution_lists WHERE collision_key = ? AND disabled = 0 LIMIT 1")
      .bind(recipientCollisionKey)
      .first<{ id: string }>();

    const hasExactMatch = targetMailboxMap.size > 0 || Boolean(matchingDistributionList);

    // 3. Catch-all `store` / `forward` domain rule fallback ONLY when NO exact match existed.
    if (!hasExactMatch && domainRuleRows.length > 0) {
      const fallbackRules = domainRuleRows
        .filter((r) => r.action !== "reject")
        .map(mapDomainRuleRecordToCore);
      if (fallbackRules.length > 0) {
        const fallbackMatch = evaluateDomainRules(fallbackRules, {
          sender: (message.from ?? "").trim().toLowerCase(),
          recipient: recipientTrimmed.toLowerCase(),
        });
        if (fallbackMatch) {
          await mailRepo.recordDomainRuleHit(fallbackMatch.rule.id).catch(() => {});
          if (fallbackMatch.rule.action === "forward" && fallbackMatch.rule.forwardTarget) {
            forwardTarget = fallbackMatch.rule.forwardTarget.trim();
            forwardKeepCopy = Boolean(fallbackMatch.rule.keepCopy);
          } else if (fallbackMatch.rule.action === "store" && fallbackMatch.rule.storeMailboxId) {
            catchAllMailboxId = fallbackMatch.rule.storeMailboxId.trim();
          }
        }
      }
    }

    if (
      targetMailboxMap.size === 0 &&
      !matchingDistributionList &&
      !catchAllMailboxId &&
      !forwardTarget
    ) {
      message.setReject("550 5.1.1 Mailbox not found");
      return;
    }

    let rawBytes: Uint8Array;
    let parsed: ReturnType<typeof parseMimeMessage>;
    let sanitized: ReturnType<typeof sanitizeEmailHtml> | null;
    let auth: ReturnType<typeof parseTrustedAuthResults>;
    let topmostAuthHeader: string | null = null;

    try {
      rawBytes = await readStreamWithCap(message.raw, MAIL_LIMITS.maxRawMessageBytes);
      parsed = parseMimeMessage(rawBytes, {
        maxRawBytes: MAIL_LIMITS.maxRawMessageBytes,
      });

      sanitized = parsed.html ? sanitizeEmailHtml(parsed.html) : null;
      // NEW-SEC-02 / Pass 6: Strict fail-closed Authentication-Results provenance.
      // Extract ONLY the first/topmost `Authentication-Results:` header field directly from the
      // raw MIME header block (added by the receiving MX) instead of `message.headers.get(...)`
      // which coalesces attacker-supplied headers.
      const configuredTrustedAuthservIds = (runtimeEnv.TOWER_TRUSTED_AUTHSERV_ID ?? "")
        .split(",")
        .map((entry) => entry.trim().toLowerCase())
        .filter(Boolean);
      topmostAuthHeader = extractTopmostAuthenticationResultsHeader(rawBytes);
      auth =
        topmostAuthHeader && configuredTrustedAuthservIds.length > 0
          ? parseTrustedAuthResults(topmostAuthHeader, {
              trustedSource: true,
              trustedAuthservId: configuredTrustedAuthservIds,
              exactAuthservMatch: true,
            })
          : parseTrustedAuthResults(topmostAuthHeader, {
              trustedSource: false,
            });
    } catch (err) {
      if (err instanceof MimeError) {
        if (
          err.code === "RAW_TOO_LARGE" ||
          err.code === "ATTACHMENT_TOO_LARGE" ||
          err.code === "ATTACHMENTS_TOTAL_TOO_LARGE"
        ) {
          message.setReject(`552 5.3.4 ${err.message}`);
          return;
        }
        message.setReject(`550 5.6.0 Rejected malformed MIME message (${err.code})`);
        return;
      }
      message.setReject("550 5.6.0 Unable to process malformed inbound message");
      return;
    }

    const verifiedEnvelopeSender = (message.from || parsed.from?.address || "")
      .trim()
      .toLowerCase();
    const verifiedEnvelopeDomain = verifiedEnvelopeSender.includes("@")
      ? (verifiedEnvelopeSender.split("@")[1] ?? "")
      : "";
    const externalDlForwardTargets: string[] = [];
    if (matchingDistributionList) {
      const senderOrgDomain = verifiedEnvelopeDomain
        ? await mailRepo.getDomainByHostname(verifiedEnvelopeDomain)
        : null;
      const isOrgSender = Boolean(
        senderOrgDomain &&
          senderOrgDomain.status === "active" &&
          hasAlignedAuthPass(auth, verifiedEnvelopeDomain),
      );
      const dlExpansion = await mailRepo.expandDistributionList(recipientCollisionKey, {
        senderEmail: verifiedEnvelopeSender,
        isOrgSender,
      });
      const resolvedInternalAddresses = new Set<string>();
      for (const memberMailboxId of dlExpansion.mailboxIds) {
        if (targetMailboxMap.size >= MAX_INBOUND_FANOUT_MAILBOXES) break;
        if (targetMailboxMap.has(memberMailboxId)) continue;
        const memberMailbox = await loadInboundMailboxById(db, memberMailboxId);
        if (memberMailbox) {
          targetMailboxMap.set(memberMailbox.id, memberMailbox);
          resolvedInternalAddresses.add(
            `${memberMailbox.localPart}@${memberMailbox.domainHostname}`.toLowerCase(),
          );
        }
      }
      for (const memberEmail of dlExpansion.emails) {
        const normalizedMember = memberEmail.trim().toLowerCase();
        if (!normalizedMember.includes("@") || resolvedInternalAddresses.has(normalizedMember)) {
          continue;
        }
        const memberDomain = normalizedMember.split("@")[1] ?? "";
        const memberDomainRec = memberDomain
          ? await mailRepo.getDomainByHostname(memberDomain).catch(() => null)
          : null;
        const localMailbox = await resolveInboundMailbox(
          db,
          normalizedMember,
          Boolean(
            memberDomainRec &&
              memberDomainRec.status === "active" &&
              memberDomainRec.inboundEnabled,
          ),
        );
        if (localMailbox) {
          if (targetMailboxMap.size < MAX_INBOUND_FANOUT_MAILBOXES) {
            targetMailboxMap.set(localMailbox.id, localMailbox);
          }
          resolvedInternalAddresses.add(normalizedMember);
        } else if (
          !externalDlForwardTargets.includes(normalizedMember) &&
          externalDlForwardTargets.length < MAX_INBOUND_FANOUT_MAILBOXES
        ) {
          externalDlForwardTargets.push(normalizedMember);
        }
      }
    }

    if (targetMailboxMap.size === 0 && catchAllMailboxId) {
      const catchAllMailbox = await loadInboundMailboxById(db, catchAllMailboxId);
      if (catchAllMailbox) {
        targetMailboxMap.set(catchAllMailbox.id, catchAllMailbox);
      }
    }

    const targetMailboxes = Array.from(targetMailboxMap.values());
    const shouldForwardOnly = Boolean(forwardTarget) && !forwardKeepCopy;
    if (targetMailboxes.length === 0 && !forwardTarget && externalDlForwardTargets.length === 0) {
      message.setReject(
        matchingDistributionList
          ? "550 5.7.1 Sender is not authorized to post to this distribution list"
          : "550 5.1.1 Mailbox not found",
      );
      return;
    }

    const rfcMessageId =
      parsed.messageId?.trim() || message.headers.get("message-id")?.trim() || null;
    const rawSha256 = await sha256Hex(rawBytes);
    const dedupSeed = rfcMessageId ? `rfc:${rfcMessageId}` : `sha:${rawSha256}`;

    const fromAddress = (parsed.from?.address || message.from || "").trim().toLowerCase();
    const fromDomain = fromAddress.includes("@") ? (fromAddress.split("@")[1] ?? "") : "";
    const fromName = (parsed.from?.name || fromAddress.split("@")[0] || "Unknown Sender").trim();
    const toList =
      parsed.to.length > 0 ? parsed.to.map((addr) => addr.address) : [recipientTrimmed];
    const ccList = parsed.cc.map((addr) => addr.address);
    const subject = parsed.subject || "(No subject)";
    const textBody = parsed.text || "";
    const listUnsubscribe = parsed.listUnsubscribe[0] ?? null;
    const attachmentFilenames = parsed.attachments.map((att) => att.filename);
    const totalAttachmentBytes = parsed.attachments.reduce((sum, att) => sum + att.sizeBytes, 0);
    const inboundHasLoopHeader = hasForwardLoopHeader(parsed.headers);
    const authDkimOrDmarcPassed = hasAlignedDkimOrDmarcPass(auth, fromDomain);

    let totalForwardsSent = 0;

    const enqueueForwardCopy = async (
      destinationEmail: string,
      logEventPrefix: string,
    ): Promise<boolean> => {
      const normalizedDest = destinationEmail.trim().toLowerCase();
      if (!normalizedDest || inboundHasLoopHeader) {
        return false;
      }
      if (totalForwardsSent >= MAX_INBOUND_FORWARDS_PER_MESSAGE) {
        console.warn(
          JSON.stringify({
            event: `${logEventPrefix}_fanout_capped`,
            recipient: recipientTrimmed,
            forwardTarget: normalizedDest,
            cap: MAX_INBOUND_FORWARDS_PER_MESSAGE,
          }),
        );
        return false;
      }

      // Durable dedup claim BEFORE executing any domain/DL/mailbox forward so retries never duplicate
      const forwardDedupId = await sha256Hex(`${dedupSeed}:${normalizedDest}`);
      const claimRes = await db
        .prepare(
          `INSERT OR IGNORE INTO provider_feedback_events (provider, event_id, received_at)
           VALUES ('inbound_forward_dedup', ?, ?)`,
        )
        .bind(forwardDedupId, nowIso())
        .run();
      if ((claimRes.meta?.changes ?? 0) !== 1) {
        return false;
      }

      let forwarded = false;
      const forwardDomainAllowed = Boolean(
        domainRecord && domainRecord.status === "active" && domainRecord.outboundEnabled,
      );
      if (forwardDomainAllowed && runtimeEnv.OUTBOUND_MAIL_QUEUE) {
        try {
          const resolvedTransport = await resolveTransportSpecFromDb(db, runtimeEnv, [
            domainRecord?.defaultTransportId,
          ]);
          if (resolvedTransport.ok) {
            const forwardFrom = `no-reply@${recipientDomain}`;
            const fwdSubject = subject.toLowerCase().startsWith("fwd:")
              ? subject
              : `Fwd: ${subject}`;
            const fwdText = `Forwarded message from ${fromAddress || "unknown"} to ${recipientTrimmed}:\n\n${textBody}`;
            let sanitizedForwardHtml: string | undefined;
            if (sanitized?.html) {
              try {
                sanitizedForwardHtml = sanitizeEmailHtml(sanitized.html).html;
              } catch {
                // Fall back to plain text only; never forward raw unsanitized HTML.
                sanitizedForwardHtml = undefined;
              }
            }
            const composedForward = composeMimeMessage({
              from: { name: fromName || "Tower Mail Forwarder", address: forwardFrom },
              to: [normalizedDest],
              ...(fromAddress.includes("@") ? { replyTo: fromAddress } : {}),
              subject: fwdSubject,
              text: fwdText,
              // Sanitized HTML only: never forward raw HTML/MIME (allowlist sanitizer).
              ...(sanitizedForwardHtml ? { html: sanitizedForwardHtml } : {}),
              extraHeaders: {
                "Auto-Submitted": "auto-forwarded",
                "X-Tower-Forwarded": "1",
              },
            });
            await runtimeEnv.OUTBOUND_MAIL_QUEUE.send({
              type: "outbound_mail",
              payload: {
                from: forwardFrom,
                to: [normalizedDest],
                subject: fwdSubject,
                text: fwdText,
                // Sanitized HTML only: never forward raw HTML/MIME (allowlist sanitizer).
                ...(sanitizedForwardHtml ? { html: sanitizedForwardHtml } : {}),
                rawMime: composedForward.raw,
              },
              transport: resolvedTransport.spec,
            });
            forwarded = true;
          }
        } catch (err) {
          console.error(
            JSON.stringify({
              event: `${logEventPrefix}_enqueue_error`,
              recipient: recipientTrimmed,
              forwardTarget: normalizedDest,
              error: err instanceof Error ? err.message.slice(0, 200) : "Forward enqueue failed",
            }),
          );
        }
      }
      if (forwarded) {
        totalForwardsSent += 1;
      } else {
        // Release dedup claim if forwarding did not actually happen so a transient error can retry
        await db
          .prepare(
            "DELETE FROM provider_feedback_events WHERE provider = 'inbound_forward_dedup' AND event_id = ?",
          )
          .bind(forwardDedupId)
          .run()
          .catch(() => {});
      }
      return forwarded;
    };

    // Forward to external distribution list members (skipping if loop headers present).
    if (externalDlForwardTargets.length > 0 && !inboundHasLoopHeader) {
      for (const extEmail of externalDlForwardTargets) {
        if (totalForwardsSent >= MAX_INBOUND_FORWARDS_PER_MESSAGE) break;
        await enqueueForwardCopy(extEmail, "email.inbound.dl_external_forward");
      }
    }

    // Handle domain_rules forward action (only reached when no exact match existed).
    if (forwardTarget) {
      await enqueueForwardCopy(forwardTarget, "email.inbound.domain_forward");
      if (shouldForwardOnly || targetMailboxes.length === 0) {
        return;
      }
    }

    if (targetMailboxes.length === 0) {
      return;
    }

    // 7b. Detect and process inbound RFC 3464 DSN & RFC 5965 ARF feedback reports.
    // Auto-suppression requires BOTH verified DKIM/DMARC auth AND correlation to an actual
    // outbound `mail_send_jobs` row sent from this workspace to `feedbackReport.recipientEmail`.
    try {
      const feedbackReport = parseInboundFeedbackReport(textDecoder.decode(rawBytes));
      if (feedbackReport) {
        const fbqId = createId("fbq");
        const isActionableFeedback =
          feedbackReport.kind === "arf" ||
          feedbackReport.action.toLowerCase() === "failed" ||
          feedbackReport.statusCode.startsWith("5.");

        const correlatedJob =
          authDkimOrDmarcPassed && isActionableFeedback && feedbackReport.recipientEmail
            ? await idpOpsRepo.findCorrelatedOutboundSendJobForFeedback({
                recipientEmail: feedbackReport.recipientEmail,
                originalMessageId: feedbackReport.originalMessageId,
                windowDays: 14,
              })
            : null;
        const canAutoSuppress = Boolean(correlatedJob);

        let rawR2Key = "";
        const quarantineBucket = runtimeEnv.MAIL_BUCKET ?? runtimeEnv.ARCHIVE_BUCKET;
        if (!canAutoSuppress && quarantineBucket) {
          rawR2Key = `quarantine/feedback/${fbqId}.eml`;
          await quarantineBucket
            .put(rawR2Key, rawBytes, {
              httpMetadata: { contentType: "message/rfc822" },
              customMetadata: {
                feedbackKind: feedbackReport.kind,
                recipientEmail: feedbackReport.recipientEmail.slice(0, 256),
              },
            })
            .catch(() => {
              rawR2Key = "";
            });
        }

        let autoSuppressed = false;
        if (canAutoSuppress && correlatedJob) {
          const insertResult = await idpOpsRepo
            .insertFeedbackSuppressionIfAbsent({
              email: feedbackReport.recipientEmail,
              reason: feedbackReport.kind === "arf" ? "complaint" : "hard_bounce",
              details: {
                kind: feedbackReport.kind,
                statusCode: feedbackReport.statusCode.slice(0, 64),
                feedbackType: feedbackReport.feedbackType.slice(0, 128),
                diagnostic: feedbackReport.diagnostic.slice(0, 500),
                correlatedSendJobId: correlatedJob.sendJobId,
              },
              ...(correlatedJob.transactionalAccountId
                ? {
                    scopeType: "transactional_account",
                    scopeId: correlatedJob.transactionalAccountId,
                  }
                : { scopeType: "org", scopeId: "" }),
            })
            .catch(() => null);
          autoSuppressed = Boolean(insertResult?.inserted);
        }

        await idpOpsRepo
          .addInboundFeedbackQuarantine({
            id: fbqId,
            kind: feedbackReport.kind,
            domainHostname: recipientDomain,
            recipientEmail: feedbackReport.recipientEmail,
            reporterEmail: feedbackReport.reporterEmail || fromAddress,
            rawR2Key,
            summary: {
              action: feedbackReport.action,
              statusCode: feedbackReport.statusCode,
              diagnostic: feedbackReport.diagnostic,
              feedbackType: feedbackReport.feedbackType,
              originalMessageId: feedbackReport.originalMessageId,
              authVerified: authDkimOrDmarcPassed,
              correlatedSendJobId: correlatedJob?.sendJobId ?? null,
              correlatedTransactionalAccountId: correlatedJob?.transactionalAccountId ?? null,
              autoSuppressed,
              existingSuppressionPreserved: canAutoSuppress && !autoSuppressed,
              quarantineReason: canAutoSuppress
                ? null
                : !authDkimOrDmarcPassed
                  ? "unverified_auth"
                  : !isActionableFeedback
                    ? "non_actionable_feedback"
                    : "uncorrelated_outbound_delivery",
            },
            status: canAutoSuppress ? "applied" : "quarantined",
          })
          .catch(() => {});
      }
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "email.inbound.feedback_parse_error",
          recipient: recipientTrimmed,
          error: err instanceof Error ? err.message.slice(0, 200) : "Feedback report parse failed",
        }),
      );
    }

    // 7c. Detect inbound iTIP METHOD:REPLY calendar attachments and update calendar_rsvps ONLY
    // when DKIM/DMARC is strictly domain-aligned with the exact sender, the event belongs to a
    // calendar of the receiving mailbox, and the sender is an existing invited attendee.
    const itipSenderAligned = isSenderAuthAlignedForItip(
      topmostAuthHeader,
      auth,
      fromAddress,
      message.from || "",
    );
    if (itipSenderAligned && fromAddress) {
      const icsCandidates: string[] = [];
      const rootCt = (parsed.headers["content-type"]?.[0] ?? "").toLowerCase();
      if (rootCt.includes("text/calendar") && textBody.includes("BEGIN:VCALENDAR")) {
        icsCandidates.push(textBody);
      }
      for (const att of parsed.attachments) {
        const lowerMime = (att.contentType.split(";")[0] ?? "").trim().toLowerCase();
        if (lowerMime === "text/calendar" || att.filename.toLowerCase().endsWith(".ics")) {
          const decoded = textDecoder.decode(att.content);
          if (decoded.includes("BEGIN:VCALENDAR")) {
            icsCandidates.push(decoded);
          }
        }
      }
      if (icsCandidates.length > 0) {
        const calRepo = new CalendarMeetingRepository(db);
        for (const icsText of icsCandidates) {
          try {
            const parsedCal = parseIcalendar(icsText);
            if (parsedCal.method !== "REPLY") continue;
            for (const ev of parsedCal.events) {
              if (!ev.uid) continue;
              const replyAttendees = ev.attendees ?? [];
              // Strictly match ONLY the authenticated sender's own ATTENDEE partstat (never fall back!)
              const matchingReply = replyAttendees.find(
                (a) => a.email.trim().toLowerCase() === fromAddress && Boolean(a.partstat),
              );
              if (!matchingReply?.partstat) continue;

              const normalizedStatus: "accepted" | "tentative" | "declined" | "pending" =
                matchingReply.partstat === "ACCEPTED"
                  ? "accepted"
                  : matchingReply.partstat === "TENTATIVE"
                    ? "tentative"
                    : matchingReply.partstat === "DECLINED"
                      ? "declined"
                      : "pending";

              // Resolve event strictly within calendars belonging to each receiving mailbox
              for (const mailbox of targetMailboxes) {
                const matchedEvent = await calRepo.findEventByUidForMailbox(
                  ev.uid,
                  mailbox.id,
                  mailbox.ownerUserId,
                );
                if (!matchedEvent) continue;

                // Sender MUST already be an existing invited attendee on this event
                const isExistingAttendee = matchedEvent.attendees.some(
                  (att) => att.email.trim().toLowerCase() === fromAddress,
                );
                if (!isExistingAttendee) continue;

                const existingRsvp = await db
                  .prepare(
                    "SELECT expires_at FROM calendar_rsvps WHERE event_id = ? AND attendee_email = ? LIMIT 1",
                  )
                  .bind(matchedEvent.id, fromAddress)
                  .first<{ expires_at: string | null }>();
                await calRepo.upsertRsvp({
                  eventId: matchedEvent.id,
                  attendeeEmail: fromAddress,
                  status: normalizedStatus,
                  verifiedViaDkim: true,
                  expiresAt: existingRsvp?.expires_at ?? null,
                });

                const updatedAttendees = matchedEvent.attendees.map((att) =>
                  att.email.trim().toLowerCase() === fromAddress
                    ? { ...att, status: normalizedStatus }
                    : att,
                );
                await calRepo.updateEvent(matchedEvent.id, { attendees: updatedAttendees });
              }
            }
          } catch {
            // Ignore malformed iCalendar reply parts
          }
        }
      }
    }

    // 8. Auto-ingest DMARC aggregate report attachments (.xml, .xml.gz, .gz, .zip) and quarantine malformed ones.
    const persistDmarcQuarantineWithR2 = async (
      reason: string,
      payloadBytes: Uint8Array,
    ): Promise<void> => {
      const dmqId = createId("dmq");
      let rawR2Key = "";
      const quarantineBucket = runtimeEnv.MAIL_BUCKET ?? runtimeEnv.ARCHIVE_BUCKET;
      if (quarantineBucket) {
        rawR2Key = `quarantine/dmarc/${dmqId}.eml`;
        await quarantineBucket
          .put(rawR2Key, payloadBytes, {
            httpMetadata: { contentType: "application/octet-stream" },
            customMetadata: {
              domainHostname: recipientDomain,
              reason: reason.slice(0, 200),
            },
          })
          .catch(() => {
            rawR2Key = "";
          });
      }
      await idpOpsRepo
        .addDmarcQuarantine({
          id: dmqId,
          domainHostname: recipientDomain,
          rawR2Key,
          reason,
        })
        .catch(() => {});
    };

    const recipientLooksDmarc =
      recipientLocalPart.toLowerCase().startsWith("dmarc") ||
      recipientLocalPart.toLowerCase() === "rua";
    for (const att of parsed.attachments) {
      const lowerName = att.filename.trim().toLowerCase();
      const lowerMime = (att.contentType.split(";")[0] ?? "").trim().toLowerCase();
      const candidateExt =
        lowerName.endsWith(".xml") ||
        lowerName.endsWith(".xml.gz") ||
        lowerName.endsWith(".gz") ||
        lowerName.endsWith(".zip") ||
        lowerMime === "application/xml" ||
        lowerMime === "text/xml" ||
        lowerMime === "application/gzip" ||
        lowerMime === "application/x-gzip" ||
        lowerMime === "application/zip" ||
        lowerMime === "application/x-zip-compressed";
      if (!candidateExt) continue;

      const filenameLooksDmarc =
        lowerName.includes("dmarc") || /^[^!]+![^!]+!\d+!\d+/.test(lowerName);

      try {
        const xmlText = await extractDmarcXmlFromAttachment(
          att.filename,
          att.contentType,
          att.content,
        );
        if (!xmlText) {
          if (recipientLooksDmarc || filenameLooksDmarc) {
            await persistDmarcQuarantineWithR2(
              `Could not extract DMARC XML from attachment "${att.filename}"`,
              att.content.byteLength > 0 ? att.content : rawBytes,
            );
          }
          continue;
        }
        const looksLikeFeedback = /<feedback[\s>]/i.test(xmlText);
        if (!looksLikeFeedback && !recipientLooksDmarc && !filenameLooksDmarc) {
          continue;
        }

        const report = parseDmarcAggregateXml(xmlText);
        const reportDomain = report.domain.trim().toLowerCase();
        const configuredDomain = await mailRepo.getDomainByHostname(reportDomain).catch(() => null);
        const ruaAddresses =
          configuredDomain && configuredDomain.status === "active"
            ? configuredDmarcRuaAddresses(configuredDomain.dnsAuditJson)
            : new Set<string>();
        const recipientNormalized = recipientTrimmed.trim().toLowerCase();
        const fromDomainForDmarc = fromAddress.includes("@") ? fromAddress.split("@")[1] : "";
        if (
          !configuredDomain ||
          configuredDomain.status !== "active" ||
          !ruaAddresses.has(recipientNormalized) ||
          !hasAlignedSpfOrDkimPass(auth, fromDomainForDmarc)
        ) {
          continue;
        }
        const existingReport = await db
          .prepare("SELECT id FROM dmarc_reports WHERE org_name = ? AND report_id = ?")
          .bind(report.orgName, report.reportId)
          .first<{ id: string }>();
        if (!existingReport) {
          const beginIso = new Date(report.dateRangeBegin * 1000).toISOString();
          const endIso = new Date(report.dateRangeEnd * 1000).toISOString();
          await db
            .prepare(
              `INSERT OR IGNORE INTO dmarc_reports (
                id, domain_hostname, org_name, report_id, date_range_begin, date_range_end,
                total_messages, passed_spf, passed_dkim, summary_json, received_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            )
            .bind(
              createId("dmr"),
              report.domain,
              report.orgName,
              report.reportId,
              beginIso,
              endIso,
              report.summary.totalMessages,
              report.summary.spfPassMessages,
              report.summary.dkimPassMessages,
              JSON.stringify(report),
              nowIso(),
            )
            .run();
        }
      } catch (err) {
        if (recipientLooksDmarc || filenameLooksDmarc) {
          await persistDmarcQuarantineWithR2(
            err instanceof Error
              ? err.message.slice(0, 400)
              : "Malformed DMARC aggregate report attachment",
            att.content.byteLength > 0 ? att.content : rawBytes,
          );
        }
      }
    }

    const [workspaceSettings, kekRing, senderHash, domainHash] = await Promise.all([
      idpOpsRepo.getWorkspaceSettings().catch(() => null),
      resolveDeploymentKekRing(runtimeEnv),
      fromAddress ? sha256Hex(fromAddress) : Promise.resolve(""),
      fromDomain ? sha256Hex(fromDomain) : Promise.resolve(""),
    ]);

    const msgTokens = tokenizeForBayes(subject, textBody, fromDomain);

    const loadBoundedBayesForMailbox = async (
      mailboxId: string,
    ): Promise<NaiveBayesModel | null> => {
      if (msgTokens.length === 0) return null;
      const [rawBayes, totalsRow] = await Promise.all([
        mailRepo.loadMailboxBayesModelForTokens(mailboxId, msgTokens),
        db
          .prepare(
            `SELECT COALESCE(SUM(spam_count), 0) AS total_spam,
                    COALESCE(SUM(ham_count), 0) AS total_ham,
                    COALESCE(MAX(spam_count), 0) AS max_spam,
                    COALESCE(MAX(ham_count), 0) AS max_ham
             FROM spam_bayes_tokens
             WHERE mailbox_id = ?`,
          )
          .bind(mailboxId)
          .first<{
            total_spam: number;
            total_ham: number;
            max_spam: number;
            max_ham: number;
          }>(),
      ]);

      let totalSpamTokens = totalsRow?.total_spam ?? 0;
      let totalHamTokens = totalsRow?.total_ham ?? 0;
      let maxSpamToken = totalsRow?.max_spam ?? 0;
      let maxHamToken = totalsRow?.max_ham ?? 0;
      if (totalSpamTokens === 0 && totalHamTokens === 0) {
        for (const counts of Object.values(rawBayes.tokens)) {
          totalSpamTokens += counts.spam;
          totalHamTokens += counts.ham;
          if (counts.spam > maxSpamToken) maxSpamToken = counts.spam;
          if (counts.ham > maxHamToken) maxHamToken = counts.ham;
        }
      }

      return maxSpamToken >= 1 && maxHamToken >= 1
        ? {
            spamDocs: maxSpamToken,
            hamDocs: maxHamToken,
            totalSpamTokens,
            totalHamTokens,
            tokens: rawBayes.tokens,
          }
        : null;
    };

    /**
     * Fail-closed deterministic inbound WORM journaling keyed by `inbound/<mailboxId>/<messageId>`.
     * Throws on any failure when `wormJournalingEnabled` is true so Cloudflare Email Routing retries safely.
     */
    const ensureInboundWormJournaled = async (
      mailbox: InboundMailboxTarget,
      targetMessageId: string,
      resolvedDekB64: string | null,
    ): Promise<void> => {
      if (!workspaceSettings?.wormJournalingEnabled) return;
      if (!runtimeEnv.ARCHIVE_BUCKET || !kekRing.primary) {
        throw new Error("WORM journaling is enabled but ARCHIVE_BUCKET or KEK is unconfigured");
      }

      const wormKey = `inbound/${mailbox.id}/${targetMessageId}`;
      const alreadyJournaled = await idpOpsRepo.hasWormJournalEntryByR2Key(wormKey);
      if (alreadyJournaled) {
        return;
      }

      const wormStores = createTowerObjectStores({
        MAIL_BUCKET: runtimeEnv.MAIL_BUCKET ?? runtimeEnv.ARCHIVE_BUCKET,
        ARCHIVE_BUCKET: runtimeEnv.ARCHIVE_BUCKET,
        BACKUP_BUCKET: runtimeEnv.BACKUP_BUCKET ?? runtimeEnv.ARCHIVE_BUCKET,
      });
      const wormKeyMaterial =
        resolvedDekB64 ??
        (mailbox.wrappedDekJson && mailbox.wrappedDekJson.trim() !== "{}"
          ? await getOrClaimMailboxDek(mailRepo, mailbox, kekRing)
          : kekRing.primary);

      try {
        await wormStores.archive.putEncryptedObject(
          mailbox.id,
          wormKeyMaterial,
          "compliance_archive",
          rawBytes,
          "message/rfc822",
          {
            key: wormKey,
            customMetadata: {
              direction: "inbound",
              messageId: targetMessageId,
              contentSha256: rawSha256,
            },
          },
        );
      } catch (wormErr) {
        if (!(wormErr instanceof WormOverwriteForbiddenError)) {
          throw wormErr;
        }
      }

      await idpOpsRepo.appendWormJournalEntry({
        direction: "inbound",
        mailboxId: mailbox.id,
        messageId: targetMessageId,
        r2Key: wormKey,
        contentSha256: rawSha256,
        sizeBytes: rawBytes.byteLength,
      });
    };

    const parentRefIds = [
      ...(parsed.inReplyTo ? [parsed.inReplyTo.trim()] : []),
      ...parsed.references.map((ref) => ref.trim()),
    ]
      .filter(Boolean)
      .slice(0, 10);
    const rfcLookupIds = [...(rfcMessageId ? [rfcMessageId] : []), ...parentRefIds];

    let quotaRejectedCount = 0;

    for (const mailbox of targetMailboxes) {
      // 2b. Execute verified mailbox_forwarding rules (honoring loop headers & keep_copy).
      try {
        const fwdRow = await db
          .prepare(
            `SELECT id, forward_to_email, keep_copy
             FROM mailbox_forwarding
             WHERE mailbox_id = ? AND verified = 1
               AND (expires_at IS NULL OR expires_at > ?)
             LIMIT 1`,
          )
          .bind(mailbox.id, nowIso())
          .first<{ id: string; forward_to_email: string; keep_copy: number }>();
        if (fwdRow?.forward_to_email && !inboundHasLoopHeader) {
          const forwarded = await enqueueForwardCopy(
            fwdRow.forward_to_email.trim(),
            "email.inbound.mailbox_forward",
          );
          if (forwarded && fwdRow.keep_copy === 0) {
            continue;
          }
        }
      } catch (fwdErr) {
        console.error(
          JSON.stringify({
            event: "email.inbound.mailbox_forwarding_error",
            mailboxId: mailbox.id,
            error: fwdErr instanceof Error ? fwdErr.message.slice(0, 200) : "Forward lookup failed",
          }),
        );
      }

      // 3. Enforce mailbox storage quota.
      if (mailbox.storageQuotaBytes > 0 && mailbox.storageUsedBytes >= mailbox.storageQuotaBytes) {
        quotaRejectedCount += 1;
        if (targetMailboxes.length === 1) {
          message.setReject("552 5.2.2 Mailbox storage quota exceeded");
          return;
        }
        console.warn(
          JSON.stringify({
            event: "email.inbound.quota_exceeded_skipped",
            mailboxId: mailbox.id,
            storageUsedBytes: mailbox.storageUsedBytes,
            storageQuotaBytes: mailbox.storageQuotaBytes,
          }),
        );
        continue;
      }

      const dedupDigest = await sha256Hex(`${mailbox.id}:${dedupSeed}`);
      const messageId = `msg_in_${dedupDigest.slice(0, 24)}`;
      const deterministicRawKey = `obj/raw_${dedupDigest.slice(0, 32)}`;

      // NEW-COST-02: Single batched indexed lookup on idx_mail_messages_mailbox_rfc_id for
      // both inbound RFC Message-ID deduplication and parent thread resolution.
      const matchedByRfc =
        rfcLookupIds.length > 0
          ? await mailRepo.findThreadStubsByRfcMessageIds(mailbox.id, rfcLookupIds)
          : [];

      const duplicateByRfc = rfcMessageId
        ? matchedByRfc.find((row) => row.rfcMessageId === rfcMessageId)
        : undefined;

      const existingRow =
        duplicateByRfc !== undefined
          ? { id: duplicateByRfc.id, body_r2_key: duplicateByRfc.bodyR2Key }
          : await db
              .prepare("SELECT id, body_r2_key FROM mail_messages WHERE id = ? LIMIT 1")
              .bind(messageId)
              .first<{ id: string; body_r2_key: string | null }>();

      if (existingRow) {
        // Ensure WORM journaling completed even on deduplicated Email Routing retries (fail-closed).
        await ensureInboundWormJournaled(mailbox, existingRow.id, null);
        console.info(
          JSON.stringify({
            event: "email.inbound.duplicate_skipped",
            mailboxId: mailbox.id,
            messageId: existingRow.id,
            rfcMessageId,
            rawR2Key: existingRow.body_r2_key,
          }),
        );
        continue;
      }

      // 5. Load bounded mailbox Bayes model for matched tokens, sender/domain reputation, and personal blocklist.
      const [bayesModel, senderRepScore, domainRepScore, isBlockedSender, enabledMailboxRules] =
        await Promise.all([
          loadBoundedBayesForMailbox(mailbox.id),
          senderHash
            ? mailRepo.getSenderReputationScore(mailbox.id, [senderHash])
            : Promise.resolve(0),
          domainHash
            ? mailRepo.getSenderReputationScore(mailbox.id, [domainHash])
            : Promise.resolve(0),
          fromAddress
            ? mailRepo.isSenderBlocked(mailbox.ownerUserId, fromAddress)
            : Promise.resolve(false),
          mailRepo.listEnabledMailboxRules(mailbox.id),
        ]);

      const spam = scoreSpam({
        fromAddress,
        replyToAddress: parsed.replyTo[0]?.address ?? null,
        subject,
        text: textBody,
        html: sanitized?.html ?? null,
        attachmentFilenames,
        auth,
        isBlockedSender,
        ...(senderRepScore !== 0 || domainRepScore !== 0
          ? {
              reputation: {
                ...(senderRepScore !== 0 ? { senderScore: senderRepScore } : {}),
                ...(domainRepScore !== 0 ? { domainScore: domainRepScore } : {}),
              },
            }
          : {}),
        bayesModel,
      });

      const mailboxPrefs = parseMailboxPreferences(mailbox.mailboxPreferencesJson);
      const spamReasons = spam.signals.map(
        (sig) => `${sig.code}: ${sig.detail} (${sig.points >= 0 ? "+" : ""}${sig.points})`,
      );

      // 6. Evaluate enabled mail_rules (moving to folder, spam, or trash & recording hit count).
      let status: "received" | "spam" | "trashed" =
        isBlockedSender ||
        (spam.verdict === "spam" && mailboxPrefs.spamFilterEnabled && mailboxPrefs.autoMoveHighSpam)
          ? "spam"
          : "received";
      let folderId: string | null = null;

      if (enabledMailboxRules.length > 0 && !isBlockedSender) {
        const coreMailboxRules: MailboxRule[] = [];
        for (const r of enabledMailboxRules) {
          if (r.action !== "folder" && r.action !== "spam" && r.action !== "trash") {
            continue;
          }
          const field: MailboxRule["field"] =
            r.matchField === "email" ||
            r.matchField === "sender" ||
            r.matchField === "recipient" ||
            r.matchField === "title" ||
            r.matchField === "content"
              ? r.matchField
              : "sender";
          coreMailboxRules.push({
            id: r.id,
            enabled: r.enabled,
            priority: r.priority,
            field,
            operator: normalizeRuleOperator(r.matchOperator),
            pattern: r.matchValue,
            action: r.action,
            ...(r.actionTarget ? { folderId: r.actionTarget } : {}),
          });
        }

        const matchedRule = evaluateMailboxRules(coreMailboxRules, {
          sender: fromAddress,
          recipients: [...toList, ...ccList],
          subject,
          content: textBody,
        });
        if (matchedRule) {
          await mailRepo.updateMailRuleHit(matchedRule.id).catch(() => {});
          if (matchedRule.action === "spam") {
            status = "spam";
          } else if (matchedRule.action === "trash") {
            status = "trashed";
          } else if (matchedRule.action === "folder" && matchedRule.folderId) {
            folderId = matchedRule.folderId;
            if (status !== "spam") {
              status = "received";
            }
          }
        }
      }

      // Encrypt raw MIME & attachments into MAIL_BUCKET.
      let dekB64: string | null = null;
      let storedRaw: PutEncryptedObjectResult | null = null;
      const encryptedAttachments: Array<{
        filename: string;
        mimeType: string;
        sizeBytes: number;
        contentId: string | null;
        isInline: boolean;
        r2Key: string;
        sha256: string;
      }> = [];

      if (!runtimeEnv.MAIL_BUCKET && exceedsInlineBodyLimit(textBody, sanitized?.html ?? null)) {
        message.setReject("451 4.3.0 Mail body storage unavailable");
        return;
      }

      if (runtimeEnv.MAIL_BUCKET) {
        if (kekRing.keys.length === 0) {
          message.setReject("451 4.3.0 Mail encryption key not configured");
          return;
        }
        try {
          dekB64 = await getOrClaimMailboxDek(mailRepo, mailbox, kekRing);
        } catch (err) {
          console.error(
            JSON.stringify({
              event: "email.inbound.dek_error",
              mailboxId: mailbox.id,
              error: err instanceof Error ? err.message.slice(0, 200) : "DEK resolution failed",
            }),
          );
          message.setReject("451 4.3.0 Unable to decrypt mailbox storage key");
          return;
        }

        const stores = createTowerObjectStores({
          MAIL_BUCKET: runtimeEnv.MAIL_BUCKET,
          ARCHIVE_BUCKET: runtimeEnv.ARCHIVE_BUCKET ?? runtimeEnv.MAIL_BUCKET,
          BACKUP_BUCKET: runtimeEnv.BACKUP_BUCKET ?? runtimeEnv.MAIL_BUCKET,
        });
        storedRaw = await stores.mail.putEncryptedObject(
          mailbox.id,
          dekB64,
          "raw_mime",
          rawBytes,
          "message/rfc822",
          {
            key: deterministicRawKey,
            customMetadata: {
              spamVerdict: spam.verdict,
              ...(rfcMessageId ? { messageId: rfcMessageId.slice(0, 256) } : {}),
            },
          },
        );

        // 4. Extract & encrypt every parsed attachment into MAIL_BUCKET.
        for (const [attIndex, att] of parsed.attachments.entries()) {
          // Content hash + loop index: two same-name+same-size attachments with
          // different bytes (e.g. duplicate exports) must not collide on one
          // key/AAD (which would overwrite the first object and corrupt the
          // first row's AAD), while identical retries reuse the same keys.
          const attContentSha256 = await sha256Hex(att.content);
          const attDigest = await sha256Hex(
            mailbox.id +
              ":" +
              messageId +
              ":" +
              attIndex +
              ":" +
              att.filename +
              ":" +
              att.sizeBytes +
              ":" +
              attContentSha256,
          );
          const deterministicAttKey = "obj/att_" + attDigest.slice(0, 32);
          const storedAtt = await stores.mail.putEncryptedObject(
            mailbox.id,
            dekB64,
            "attachment",
            att.content,
            att.contentType || "application/octet-stream",
            {
              key: deterministicAttKey,
              customMetadata: {
                filename: att.filename.slice(0, 200),
                messageId,
              },
            },
          );
          encryptedAttachments.push({
            filename: att.filename,
            mimeType: att.contentType || "application/octet-stream",
            sizeBytes: att.sizeBytes,
            contentId: att.contentId,
            isInline: att.disposition === "inline",
            r2Key: storedAtt.key,
            sha256: storedAtt.sha256,
          });
        }
      }

      // Resolve thread from batched RFC parent lookup results (In-Reply-To prioritized over References).
      const rfcToThread = new Map<string, string>();
      for (const candidate of matchedByRfc) {
        if (candidate.rfcMessageId && !rfcToThread.has(candidate.rfcMessageId)) {
          rfcToThread.set(candidate.rfcMessageId, candidate.threadId);
        }
      }
      let threadId: string | undefined;
      for (const refId of parentRefIds) {
        const parentThreadId = rfcToThread.get(refId);
        if (parentThreadId) {
          threadId = parentThreadId;
          break;
        }
      }

      try {
        const cappedInboundText = truncateUtf8(textBody, MAIL_LIMITS.maxInlineBodyBytes);
        const cappedInboundHtml =
          sanitized?.html !== undefined && sanitized?.html !== null
            ? truncateUtf8(sanitized.html, MAIL_LIMITS.maxInlineBodyBytes)
            : null;
        const insertedMsg = await mailRepo.insertMessage({
          id: messageId,
          mailboxId: mailbox.id,
          threadId: threadId ?? createId("thr"),
          rfcMessageId,
          inReplyTo: parsed.inReplyTo ?? null,
          references: parsed.references,
          direction: "inbound",
          status,
          folderId,
          fromName,
          fromAddress,
          to: toList,
          cc: ccList,
          replyTo: parsed.replyTo[0]?.address ?? null,
          subject,
          textBody: cappedInboundText,
          htmlBody: cappedInboundHtml,
          hasRemoteImages: sanitized?.hasRemoteImages ?? false,
          read: false,
          spamScore: spam.score,
          spamVerdict: spam.verdict,
          spamReasons,
          listUnsubscribe,
          bodyR2Key: storedRaw?.key ?? null,
          sizeBytes: rawBytes.byteLength,
          authSpf: normalizeAuthStatus(auth.spf),
          authDkim: normalizeAuthStatus(auth.dkim),
          authDmarc: normalizeAuthStatus(auth.dmarc),
        });

        const allocatedImapUid = insertedMsg.imapUid ?? (await allocateNextImapUid(db, mailbox.id));
        await db
          .prepare(
            "UPDATE mail_messages SET body_r2_key = COALESCE(?, body_r2_key), size_bytes = ?, imap_uid = COALESCE(imap_uid, ?), updated_at = ? WHERE id = ?",
          )
          .bind(storedRaw?.key ?? null, rawBytes.byteLength, allocatedImapUid, nowIso(), messageId)
          .run();

        // Persist encrypted attachment metadata rows.
        for (const att of encryptedAttachments) {
          await mailRepo.insertInboundAttachment({
            messageId,
            filename: att.filename,
            mimeType: att.mimeType,
            sizeBytes: att.sizeBytes,
            contentId: att.contentId,
            isInline: att.isInline,
            r2Key: att.r2Key,
            sha256: att.sha256,
          });
        }

        // 3 (cont). Increment mailbox storage_used_bytes for inbound attachments
        // (rawBytes.byteLength was already charged atomically inside mailRepo.insertMessage).
        if (totalAttachmentBytes > 0) {
          await db
            .prepare(
              "UPDATE mailboxes SET storage_used_bytes = storage_used_bytes + ?, updated_at = ? WHERE id = ?",
            )
            .bind(totalAttachmentBytes, nowIso(), mailbox.id)
            .run();
        }
      } catch (err) {
        const errText = err instanceof Error ? err.message : "";
        if (errText.includes("UNIQUE")) {
          // Concurrent retry already persisted this exact deterministic message ID.
          continue;
        }
        throw err;
      }

      // 7. Auto-collect correspondents into personal_contacts (skip spam/blocked, capped to prevent D1 write amplification).
      if (status !== "spam" && !isBlockedSender) {
        const correspondents: Array<{ email: string; displayName?: string }> = [];
        if (fromAddress.includes("@")) {
          correspondents.push({ email: fromAddress, displayName: fromName });
        }
        for (const addr of [...parsed.to, ...parsed.cc]) {
          if (correspondents.length >= MAX_AUTO_COLLECT_CORRESPONDENTS) break;
          if (addr.address.includes("@")) {
            correspondents.push({ email: addr.address, displayName: addr.name });
          }
        }
        if (correspondents.length > 0) {
          await mailRepo
            .collectCorrespondentsFromMessage(mailbox.ownerUserId, correspondents)
            .catch(() => {});
        }
      }

      // 9. Rate-limited Out-Of-Office (OOO) auto-reply (honoring oooStartDate / oooEndDate window).
      const mailboxAddress = `${mailbox.localPart}@${mailbox.domainHostname}`.toLowerCase();
      const rawEnvelopeSender = (message.from || "").trim().toLowerCase();
      const envelopeSender = isValidSingleEmailAddress(rawEnvelopeSender) ? rawEnvelopeSender : "";
      const envelopeSenderDomain = envelopeSender
        ? envelopeSender.slice(envelopeSender.indexOf("@") + 1)
        : "";
      const oooSenderDomain =
        mailbox.domainHostname.trim().toLowerCase() === recipientDomain
          ? domainRecord
          : await mailRepo.getDomainByHostname(mailbox.domainHostname).catch(() => null);
      const oooDomainAllowed = Boolean(
        oooSenderDomain && oooSenderDomain.status === "active" && oooSenderDomain.outboundEnabled,
      );
      if (
        mailbox.oooEnabled &&
        oooDomainAllowed &&
        isWithinOooDateWindow(mailboxPrefs, Date.now()) &&
        status === "received" &&
        spam.verdict !== "suspicious" &&
        spam.verdict !== "spam" &&
        !isBlockedSender &&
        envelopeSender &&
        envelopeSender !== mailboxAddress &&
        !isAutomatedOrBulkInbound(envelopeSender, parsed.headers) &&
        hasAlignedSpfOrDkimPass(auth, fromDomain) &&
        hasAlignedSpfOrDkimPass(auth, envelopeSenderDomain) &&
        runtimeEnv.OUTBOUND_MAIL_QUEUE
      ) {
        try {
          const allowedOoo = await mailRepo.canSendOooReply(mailbox.id, envelopeSender);
          if (allowedOoo) {
            const resolvedTransport = await resolveTransportSpecFromDb(db, runtimeEnv, [
              domainRecord?.defaultTransportId,
            ]);
            if (resolvedTransport.ok) {
              const oooSettings = workspaceSettings ?? (await idpOpsRepo.getWorkspaceSettings());
              const rateReservation = await mailRepo.reserveSendRateAtomic({
                userId: mailbox.ownerUserId,
                mailboxId: mailbox.id,
                recipientCount: 1,
                perMinute: oooSettings.sendingLimitPerMinute,
                perHour: oooSettings.sendingLimitPerHour,
                perDay: oooSettings.sendingLimitPerDay,
              });
              if (!rateReservation.reserved) {
                console.warn(
                  JSON.stringify({
                    event: "email.inbound.ooo_rate_limited",
                    mailboxId: mailbox.id,
                    exceededWindow: rateReservation.exceededWindow,
                  }),
                );
              } else {
                const oooSubject = mailbox.oooSubject.trim() || "Out of Office";
                const oooText =
                  mailbox.oooBody.trim() ||
                  "Thank you for your email. I am currently out of the office and will respond when I return.";
                const composedOoo = composeMimeMessage({
                  from: { name: mailbox.displayName || mailbox.localPart, address: mailboxAddress },
                  to: [envelopeSender],
                  subject: oooSubject,
                  text: oooText,
                  ...(rfcMessageId ? { inReplyTo: rfcMessageId } : {}),
                  extraHeaders: {
                    "Auto-Submitted": "auto-replied",
                    "X-Auto-Response-Suppress": "All",
                    "X-Loop": mailboxAddress,
                  },
                });
                try {
                  await runtimeEnv.OUTBOUND_MAIL_QUEUE.send({
                    type: "outbound_mail",
                    payload: {
                      from: mailboxAddress,
                      to: [envelopeSender],
                      subject: oooSubject,
                      text: oooText,
                      rawMime: composedOoo.raw,
                    },
                    transport: resolvedTransport.spec,
                  });
                } catch (sendErr) {
                  await mailRepo
                    .releaseSendRateReservation(rateReservation.eventId)
                    .catch(() => {});
                  throw sendErr;
                }
                await mailRepo.recordOooReply(mailbox.id, envelopeSender);
              }
            }
          }
        } catch (err) {
          console.error(
            JSON.stringify({
              event: "email.inbound.ooo_reply_error",
              mailboxId: mailbox.id,
              error: err instanceof Error ? err.message.slice(0, 200) : "OOO reply failed",
            }),
          );
        }
      }

      // 10. WORM Journaling into ARCHIVE_BUCKET + worm_journal_entries when enabled.
      // Fail-closed: if WORM journaling is enabled and fails, throw so Cloudflare Email Routing retries safely.
      await ensureInboundWormJournaled(mailbox, messageId, dekB64);

      // 11a. Enqueue WEB_PUSH_QUEUE notifications for mailbox owner's push subscriptions.
      if (runtimeEnv.WEB_PUSH_QUEUE && status !== "spam") {
        try {
          const [pushSubs, unreadRow] = await Promise.all([
            idpOpsRepo.listPushSubscriptions(mailbox.ownerUserId),
            db
              .prepare(
                "SELECT COUNT(*) AS cnt FROM mail_messages WHERE mailbox_id = ? AND read = 0 AND status = 'received'",
              )
              .bind(mailbox.id)
              .first<{ cnt: number }>(),
          ]);
          const badgeCount = Math.max(1, Number(unreadRow?.cnt ?? 1));
          for (const sub of pushSubs) {
            await runtimeEnv.WEB_PUSH_QUEUE.send({
              type: "web_push",
              subscription: {
                endpoint: sub.endpoint,
                keys: {
                  p256dh: sub.p256dh,
                  auth: sub.auth,
                },
              },
              payload: {
                title: fromName || fromAddress || "New email",
                body: subject,
                url: "/#mail",
                tag: `mail:${messageId}`,
                badgeCount,
              },
            });
          }
        } catch (err) {
          console.error(
            JSON.stringify({
              event: "email.inbound.web_push_enqueue_error",
              mailboxId: mailbox.id,
              messageId,
              error: err instanceof Error ? err.message.slice(0, 200) : "Web push enqueue failed",
            }),
          );
        }
      }

      // 11b. Enqueue WEBHOOK_QUEUE (message.inbound) for matching enabled webhook subscriptions,
      // enforcing live mailbox read access & admin-only workspace-wide body restrictions at delivery time.
      if (runtimeEnv.WEBHOOK_QUEUE && kekRing.keys.length > 0) {
        try {
          const hooks = await idpOpsRepo.listEnabledWebhooksForEvent("message.inbound", mailbox.id);
          for (const hook of hooks) {
            if (!isSafeWebhookUrl(hook.url)) continue;

            const ownerRow = await db
              .prepare("SELECT id, role, disabled FROM users WHERE id = ? LIMIT 1")
              .bind(hook.ownerUserId)
              .first<{ id: string; role: string; disabled: number }>();
            if (!ownerRow || ownerRow.disabled === 1) continue;

            let canIncludeBody = false;
            if (hook.mailboxId === null) {
              // Workspace-wide subscriptions are strictly admin/owner-only and NEVER include bodies.
              if (
                ownerRow.role !== "super_admin" &&
                ownerRow.role !== "admin" &&
                ownerRow.role !== "owner"
              ) {
                continue;
              }
              canIncludeBody = false;
            } else {
              if (hook.mailboxId !== mailbox.id) continue;
              const ownerHasReadAccess = await userHasInboundMailboxReadAccess(
                db,
                hook.ownerUserId,
                mailbox,
              );
              if (!ownerHasReadAccess) continue;
              canIncludeBody = hook.includeBody === true;
            }

            const secretRow = await db
              .prepare(
                "SELECT secret_envelope_json FROM webhook_subscriptions WHERE id = ? LIMIT 1",
              )
              .bind(hook.id)
              .first<{ secret_envelope_json: string }>();
            if (!secretRow?.secret_envelope_json) continue;
            const signingSecret = await unwrapSealedSecretText(
              secretRow.secret_envelope_json,
              kekRing,
              [`webhook:${hook.ownerUserId}`, `webhook:${hook.id}`, ""],
            );
            if (!signingSecret) continue;

            const webhookPayload: Record<string, unknown> = {
              event: "message.inbound",
              mailboxId: mailbox.id,
              messageId,
              rfcMessageId,
              from: fromAddress,
              fromName,
              to: toList,
              cc: ccList,
              subject,
              spamScore: spam.score,
              spamVerdict: spam.verdict,
              receivedAt: nowIso(),
              // Webhook htmlBody is the sanitized copy only (never raw parsed.html).
              ...(canIncludeBody ? { textBody, htmlBody: sanitized?.html ?? null } : {}),
            };
            const delivery = await idpOpsRepo.createWebhookDelivery({
              subscriptionId: hook.id,
              eventType: "message.inbound",
              payloadJson: JSON.stringify(webhookPayload),
              status: "pending",
              attempts: 0,
            });
            await runtimeEnv.WEBHOOK_QUEUE.send({
              type: "outbound_webhook",
              url: hook.url,
              event: "message.inbound",
              deliveryId: delivery.id,
              payload: webhookPayload,
              secret: signingSecret,
            });
          }
        } catch (err) {
          console.error(
            JSON.stringify({
              event: "email.inbound.webhook_enqueue_error",
              mailboxId: mailbox.id,
              messageId,
              error: err instanceof Error ? err.message.slice(0, 200) : "Webhook enqueue failed",
            }),
          );
        }
      }

      // 12. Bump JMAP email state counter.
      await mailRepo.bumpJmapState(mailbox.id, "email").catch(() => {});

      // Best-effort realtime notification to connected tabs for the mailbox owner.
      if (runtimeEnv.USER_REALTIME_HUB) {
        try {
          const stub = runtimeEnv.USER_REALTIME_HUB.get(
            runtimeEnv.USER_REALTIME_HUB.idFromName(mailbox.ownerUserId),
          );
          await stub.fetch("https://user-hub.internal/broadcast", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              type: "mail.received",
              mailboxId: mailbox.id,
              messageId,
            }),
          });
        } catch {
          // Non-fatal: message is already durably persisted in D1/R2.
        }
      }

      console.info(
        JSON.stringify({
          event: "email.inbound.persisted",
          mailboxId: mailbox.id,
          messageId,
          rfcMessageId,
          status,
          folderId,
          verdict: spam.verdict,
          score: spam.score,
          attachments: parsed.attachments.length,
          strippedTrackingPixels: sanitized?.strippedTrackingPixels ?? 0,
          encryptedRawKey: storedRaw?.key ?? null,
          encryptedRawSha256: storedRaw?.sha256 ?? null,
        }),
      );
    }

    if (targetMailboxes.length > 0 && quotaRejectedCount === targetMailboxes.length) {
      message.setReject("552 5.2.2 Mailbox storage quota exceeded");
    }
  },

  async queue(batch: MessageBatch<unknown>, env: TowerEnvBindings): Promise<void> {
    const runtimeEnv = env as TowerRuntimeEnv;
    const batchErrors: unknown[] = [];

    // Dead-letter queue consumers record exhausted messages into `dead_letter_jobs` for admin review/redrive.
    if (batch.queue.endsWith("-dlq")) {
      const idpOpsRepo = runtimeEnv.TOWER_DB ? new IdpOpsRepository(runtimeEnv.TOWER_DB) : null;
      for (const msg of batch.messages) {
        try {
          if (idpOpsRepo) {
            let payloadJson = "null";
            try {
              payloadJson = JSON.stringify(sanitizeDlqPayloadValue(msg.body ?? null));
            } catch {
              payloadJson = JSON.stringify({ unserializable: true });
            }
            await idpOpsRepo.recordDeadLetterJob({
              queueName: batch.queue,
              payloadJson,
              errorMessage: `Dead-lettered from ${batch.queue} after max retries (attempts=${msg.attempts ?? 1})`,
            });
          }
          msg.ack();
        } catch (err) {
          batchErrors.push(err);
        }
      }
      if (batchErrors.length === 1) {
        throw batchErrors[0];
      }
      if (batchErrors.length > 1) {
        throw new AggregateError(
          batchErrors,
          `DLQ batch encountered ${batchErrors.length} durable processing errors`,
        );
      }
      return;
    }

    for (const msg of batch.messages) {
      try {
        if (isWebPushQueueJob(msg.body)) {
          await handleWebPushJob(msg, msg.body, env);
          continue;
        }

        if (isOutboundWebhookQueueJob(msg.body)) {
          await handleOutboundWebhookJob(msg, msg.body, runtimeEnv);
          continue;
        }

        if (isEmailOtpQueueJob(msg.body)) {
          await handleEmailOtpJob(msg, msg.body, runtimeEnv);
          continue;
        }

        if (isOutboundMailQueueJob(msg.body)) {
          await handleOutboundMailJob(msg, msg.body, runtimeEnv);
          continue;
        }

        // Unrecognized job payload: ack to avoid infinite poison-pill retries.
        msg.ack();
      } catch (err) {
        batchErrors.push(err);
      }
    }

    if (batchErrors.length === 1) {
      throw batchErrors[0];
    }
    if (batchErrors.length > 1) {
      throw new AggregateError(
        batchErrors,
        `Queue batch encountered ${batchErrors.length} durable processing errors`,
      );
    }
  },

  async scheduled(controller: ScheduledController, env: TowerEnvBindings): Promise<void> {
    const runtimeEnv = env as TowerRuntimeEnv;
    if (!runtimeEnv.TOWER_DB) {
      return;
    }

    const nowMs = controller.scheduledTime || Date.now();
    const cutoffIso = new Date(nowMs).toISOString();
    const prunedByTable: Record<string, number> = {};
    let totalPruned = 0;

    // NEW-COST-07: Bounded per-table pruning (LIMIT 500) across all expiring auth/idempotency tables.
    for (const table of SCHEDULED_PRUNE_TABLES) {
      try {
        const res = await runtimeEnv.TOWER_DB.prepare(
          `DELETE FROM ${table} WHERE id IN (SELECT id FROM ${table} WHERE expires_at < ? ORDER BY expires_at ASC LIMIT ?)`,
        )
          .bind(cutoffIso, MAINTENANCE_PRUNE_BATCH_LIMIT)
          .run();
        const pruned = res.meta?.changes ?? 0;
        if (pruned > 0 && table) prunedByTable[table] = pruned;
        totalPruned += pruned;
      } catch (err) {
        console.error(
          JSON.stringify({
            event: `scheduled.prune_${table}.error`,
            error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
          }),
        );
      }
    }

    const retentionCutoffIso = new Date(nowMs - 90 * 86_400_000).toISOString();
    const retentionPrunes = [
      ["provider_feedback_events", "received_at"],
      ["ooo_reply_log", "replied_at"],
      ["mail_soft_bounces", "recorded_at"],
    ];
    for (const [table, tsColumn] of retentionPrunes) {
      try {
        const res = await runtimeEnv.TOWER_DB.prepare(
          "DELETE FROM " +
            table +
            " WHERE rowid IN (SELECT rowid FROM " +
            table +
            " WHERE " +
            tsColumn +
            " " +
            String.fromCharCode(60) +
            " ? ORDER BY " +
            tsColumn +
            " ASC LIMIT ?)",
        )
          .bind(retentionCutoffIso, MAINTENANCE_PRUNE_BATCH_LIMIT)
          .run();
        const pruned = res.meta?.changes ?? 0;
        if (pruned > 0) prunedByTable[table as string] = pruned;
        totalPruned += pruned;
      } catch (err) {
        console.error(
          JSON.stringify({
            event: "scheduled.retention_prune_" + table + ".error",
            error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
          }),
        );
      }
    }

    if (totalPruned > 0) {
      console.info(
        JSON.stringify({
          event: "scheduled.maintenance.pruned",
          cron: controller.cron,
          cutoffIso,
          totalPruned,
          prunedByTable,
        }),
      );
    }

    // COST-04: 1. Transition stale 'sending' claims (5-minute cutoff, bounded LIMIT 50)
    // via OUTBOUND_MAIL_MACHINE (WORKER_INTERRUPTED -> 'unknown') on both mail_send_jobs and
    // mail_messages instead of blindly re-queuing to retry_scheduled, eliminating duplicate sends.
    const staleCutoffIso = new Date(nowMs - STALE_SENDING_CLAIM_MS).toISOString();
    let recoveredStaleClaims = 0;
    try {
      const staleClaims = await runtimeEnv.TOWER_DB.prepare(
        `SELECT id, message_id
         FROM mail_send_jobs
         WHERE status = ?
           AND provider_message_id IS NULL
           AND updated_at < ?
         ORDER BY updated_at ASC
         LIMIT ?`,
      )
        .bind(CLAIMED_OUTBOUND_STATE, staleCutoffIso, OUTBOX_SWEEP_BATCH_LIMIT)
        .all<{ id: string; message_id: string | null }>();

      if (staleClaims.results.length > 0) {
        const interruptedOutcome = resolveOutboundOutcomeTransition(
          CLAIMED_OUTBOUND_STATE,
          "WORKER_INTERRUPTED",
        );
        const statements: D1PreparedStatement[] = [];
        const jobStatementIndices: number[] = [];

        for (const row of staleClaims.results) {
          jobStatementIndices.push(statements.length);
          statements.push(
            runtimeEnv.TOWER_DB.prepare(
              `UPDATE mail_send_jobs
               SET status = ?,
                   last_error = ?,
                   next_attempt_at = NULL,
                   updated_at = ?
               WHERE id = ?
                 AND status = ?
                 AND provider_message_id IS NULL
                 AND updated_at < ?`,
            ).bind(
              interruptedOutcome.jobStatus,
              STALE_SENDING_UNKNOWN_ERROR,
              cutoffIso,
              row.id,
              CLAIMED_OUTBOUND_STATE,
              staleCutoffIso,
            ),
          );

          if (row.message_id) {
            statements.push(
              runtimeEnv.TOWER_DB.prepare(
                `UPDATE mail_messages
                 SET status = ?,
                     updated_at = ?,
                     version = version + 1
                 WHERE id = ?
                   AND status != 'deleted'
                   AND EXISTS (
                     SELECT 1
                     FROM mail_send_jobs
                     WHERE id = ?
                       AND status = ?
                       AND updated_at = ?
                   )`,
              ).bind(
                interruptedOutcome.messageStatus,
                cutoffIso,
                row.message_id,
                row.id,
                INTERRUPTED_OUTBOUND_STATE,
                cutoffIso,
              ),
            );
          }
        }

        const batchResults = await runtimeEnv.TOWER_DB.batch(statements);
        for (const idx of jobStatementIndices) {
          recoveredStaleClaims += batchResults[idx]?.meta?.changes ?? 0;
        }
      }
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "scheduled.outbox.stale_claim_recovery_error",
          error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
        }),
      );
    }

    // COST-04 / Pass 5: 2. Enqueue due retry_scheduled and queued jobs via two index-backed queries
    // against idx_mail_send_jobs_status_due (status, next_attempt_at, scheduled_at) with zero temp B-tree.
    let sweptJobs = 0;
    if (runtimeEnv.OUTBOUND_MAIL_QUEUE) {
      try {
        type DueJobRow = { id: string; message_id: string | null; mailbox_id: string };
        const [retryDue, queuedDue] = await Promise.all([
          runtimeEnv.TOWER_DB.prepare(
            `SELECT id, message_id, mailbox_id
             FROM mail_send_jobs
             WHERE status = 'retry_scheduled'
               AND next_attempt_at <= ?
             ORDER BY next_attempt_at ASC
             LIMIT ?`,
          )
            .bind(cutoffIso, OUTBOX_SWEEP_PER_STATUS_LIMIT)
            .all<DueJobRow>(),
          runtimeEnv.TOWER_DB.prepare(
            `SELECT id, message_id, mailbox_id
             FROM mail_send_jobs
             WHERE status = 'queued'
               AND next_attempt_at IS NULL
               AND (scheduled_at IS NULL OR scheduled_at <= ?)
             ORDER BY scheduled_at ASC
             LIMIT ?`,
          )
            .bind(cutoffIso, OUTBOX_SWEEP_PER_STATUS_LIMIT)
            .all<DueJobRow>(),
        ]);

        const dueJobs = [...retryDue.results, ...queuedDue.results];
        for (const row of dueJobs) {
          if (!row.message_id) continue;
          try {
            await runtimeEnv.OUTBOUND_MAIL_QUEUE.send({
              type: "outbound_mail",
              jobId: row.id,
              messageId: row.message_id,
              mailboxId: row.mailbox_id,
            });
            sweptJobs += 1;
          } catch (err) {
            console.error(
              JSON.stringify({
                event: "scheduled.outbox.enqueue_error",
                jobId: row.id,
                messageId: row.message_id,
                error: err instanceof Error ? err.message.slice(0, 200) : "Queue enqueue failed",
              }),
            );
          }
        }
      } catch (err) {
        console.error(
          JSON.stringify({
            event: "scheduled.outbox.sweep_query_error",
            error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
          }),
        );
      }
    }

    if (recoveredStaleClaims > 0 || sweptJobs > 0) {
      console.info(
        JSON.stringify({
          event: "scheduled.outbox.sweep",
          cron: controller.cron,
          cutoffIso,
          recoveredStaleClaims,
          sweptJobs,
        }),
      );
    }

    const db = runtimeEnv.TOWER_DB;
    const mailRepo = new MailRepository(db);
    const calRepo = new CalendarMeetingRepository(db);
    const idpOpsRepo = new IdpOpsRepository(db);

    // 3. Wake expired snoozes.
    try {
      const wokenCount = await mailRepo.wakeExpiredSnoozes(cutoffIso);
      if (wokenCount > 0) {
        console.info(
          JSON.stringify({
            event: "scheduled.mail.snoozes_woken",
            cron: controller.cron,
            cutoffIso,
            wokenCount,
          }),
        );
      }
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "scheduled.mail.wake_snoozes_error",
          error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
        }),
      );
    }

    // 3b. Sweep empty live meetings that have been idle for >= 15 minutes.
    try {
      const sweepResult = await calRepo.sweepIdleEmptyMeetings(15, new Date(nowMs));
      const endedIds = [...sweepResult.endedAdhocIds, ...sweepResult.endedExpiredScheduledIds];
      const pausedIds = sweepResult.pausedScheduledIds;
      const allSweptIds = [...endedIds, ...pausedIds];

      if (allSweptIds.length > 0) {
        const appId = runtimeEnv.CF_REALTIME_APP_ID?.trim();
        const apiToken = runtimeEnv.CF_REALTIME_API_TOKEN?.trim();
        const accountId = runtimeEnv.CF_ACCOUNT_ID?.trim();
        const rtkConfig: RealtimeKitProviderConfig | null =
          appId && apiToken
            ? accountId
              ? {
                  auth: { kind: "bearer", apiToken },
                  accountId,
                  appId,
                }
              : {
                  auth: { kind: "basic", organizationId: appId, apiKey: apiToken },
                }
            : null;

        const broadcastSweptMeeting = async (
          meetingId: string,
          action: "end_meeting" | "pause_meeting",
          status: "ended" | "idle",
        ): Promise<void> => {
          const hub = runtimeEnv.MEETING_ROOM_HUB;
          if (!hub || typeof hub.idFromName !== "function" || typeof hub.get !== "function") {
            return;
          }
          try {
            const stub = hub.get(hub.idFromName(meetingId));
            await stub.fetch("https://meeting-hub.internal/broadcast", {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                type: "meeting.moderated",
                meetingId,
                action,
                reason: "auto_idle_empty_sweep",
                recordingEnabled: false,
                status,
              }),
            });
          } catch {
            // Best-effort realtime broadcast; D1 state is already persisted
          }
        };

        const endedSet = new Set(endedIds);
        for (const roomId of allSweptIds) {
          const isEnded = endedSet.has(roomId);
          try {
            const recordings = await calRepo.listMeetingRecordings(roomId);
            for (const rec of recordings) {
              if (rec.status !== "recording") continue;
              if (rec.providerRecordingId && rtkConfig) {
                await stopRealtimeRecording(rtkConfig, rec.providerRecordingId).catch(() => {});
              }
              await calRepo.updateMeetingRecording(rec.id, {
                status: "processing",
                endedAt: cutoffIso,
              });
            }
          } catch (recErr) {
            console.error(
              JSON.stringify({
                event: "scheduled.meetings.stop_recording_error",
                meetingId: roomId,
                error: recErr instanceof Error ? recErr.message.slice(0, 200) : "Unknown error",
              }),
            );
          }

          if (isEnded) {
            await db
              .prepare(
                "UPDATE chat_channels SET active_huddle_id = NULL, updated_at = ? WHERE active_huddle_id = ?",
              )
              .bind(cutoffIso, roomId)
              .run()
              .catch(() => {});
          }

          await broadcastSweptMeeting(
            roomId,
            isEnded ? "end_meeting" : "pause_meeting",
            isEnded ? "ended" : "idle",
          );
        }

        console.info(
          JSON.stringify({
            event: "scheduled.meetings.idle_sweep",
            cron: controller.cron,
            cutoffIso,
            endedAdhocCount: sweepResult.endedAdhocIds.length,
            endedExpiredScheduledCount: sweepResult.endedExpiredScheduledIds.length,
            pausedScheduledCount: sweepResult.pausedScheduledIds.length,
          }),
        );
      }
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "scheduled.meetings.idle_sweep_error",
          error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
        }),
      );
    }

    // 4. Run retention purge respecting active legal holds.
    try {
      const retentionResult = await idpOpsRepo.executeRetentionPurgeRespectingHolds(cutoffIso);
      if (retentionResult.purgedCount > 0 || retentionResult.protectedByHoldCount > 0) {
        console.info(
          JSON.stringify({
            event: "scheduled.compliance.retention_purge",
            cron: controller.cron,
            cutoffIso,
            ...retentionResult,
          }),
        );
      }
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "scheduled.compliance.retention_purge_error",
          error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
        }),
      );
    }

    // 5. Recount mailbox storage usage once daily at 02:00 UTC window (never every 15 minutes).
    const nowDate = new Date(nowMs);
    if (nowDate.getUTCHours() === 2 && nowDate.getUTCMinutes() < 15) {
      try {
        await mailRepo.recountAllMailboxStorageUsed();
      } catch (err) {
        console.error(
          JSON.stringify({
            event: "scheduled.mail.recount_storage_error",
            error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
          }),
        );
      }
    }

    // 5b. Drain up to 50 rows from durable r2_cleanup_outbox (ordinary MAIL_BUCKET / BACKUP_BUCKET objects ONLY;
    // NEVER touch ARCHIVE_BUCKET / WORM compliance archives, and NEVER delete objects protected by active legal holds).
    try {
      const pendingOutbox = await idpOpsRepo.listR2CleanupOutbox(R2_CLEANUP_OUTBOX_DRAIN_LIMIT);
      if (pendingOutbox.length > 0) {
        const { results: activeHolds } = await db
          .prepare("SELECT scope_type, scope_id FROM legal_holds WHERE status = 'active'")
          .all<{ scope_type: string; scope_id: string | null }>();
        const hasOrgHold = activeHolds.some((h) => h.scope_type === "org");
        const heldMailboxIds = new Set(
          activeHolds
            .filter((h) => h.scope_type === "mailbox" && h.scope_id)
            .map((h) => h.scope_id as string),
        );
        const heldUserIds = new Set(
          activeHolds
            .filter((h) => h.scope_type === "user" && h.scope_id)
            .map((h) => h.scope_id as string),
        );

        const isR2KeyProtectedByLegalHold = async (
          bucket: "mail" | "backup",
          r2Key: string,
        ): Promise<boolean> => {
          if (bucket !== "mail") return false;
          if (hasOrgHold) return true;
          if (heldMailboxIds.size === 0 && heldUserIds.size === 0) return false;

          const msgRef = await db
            .prepare(
              `SELECT m.mailbox_id, mb.owner_user_id
               FROM mail_messages m
               INNER JOIN mailboxes mb ON mb.id = m.mailbox_id
               WHERE m.body_r2_key = ?
               LIMIT 1`,
            )
            .bind(r2Key)
            .first<{ mailbox_id: string; owner_user_id: string }>();
          if (
            msgRef &&
            (heldMailboxIds.has(msgRef.mailbox_id) || heldUserIds.has(msgRef.owner_user_id))
          ) {
            return true;
          }

          const attRef = await db
            .prepare(
              `SELECT m.mailbox_id, mb.owner_user_id
               FROM mail_attachments a
               INNER JOIN mail_messages m ON m.id = a.message_id
               INNER JOIN mailboxes mb ON mb.id = m.mailbox_id
               WHERE a.r2_key = ?
               LIMIT 1`,
            )
            .bind(r2Key)
            .first<{ mailbox_id: string; owner_user_id: string }>();
          if (
            attRef &&
            (heldMailboxIds.has(attRef.mailbox_id) || heldUserIds.has(attRef.owner_user_id))
          ) {
            return true;
          }

          return false;
        };

        const drainedIds: string[] = [];
        for (const item of pendingOutbox) {
          const targetBucket =
            item.bucket === "mail"
              ? runtimeEnv.MAIL_BUCKET
              : item.bucket === "backup"
                ? runtimeEnv.BACKUP_BUCKET
                : undefined;
          if (!targetBucket) continue;
          if (await isR2KeyProtectedByLegalHold(item.bucket, item.r2Key)) {
            continue;
          }
          try {
            await targetBucket.delete(item.r2Key);
            drainedIds.push(item.id);
          } catch (delErr) {
            console.error(
              JSON.stringify({
                event: "scheduled.r2_cleanup_outbox.delete_error",
                outboxId: item.id,
                bucket: item.bucket,
                error: delErr instanceof Error ? delErr.message.slice(0, 200) : "R2 delete failed",
              }),
            );
          }
        }
        if (drainedIds.length > 0) {
          await idpOpsRepo.deleteR2CleanupOutboxEntries(drainedIds);
          console.info(
            JSON.stringify({
              event: "scheduled.r2_cleanup_outbox.drained",
              drainedCount: drainedIds.length,
            }),
          );
        }
      }
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "scheduled.r2_cleanup_outbox.error",
          error: err instanceof Error ? err.message.slice(0, 200) : "Outbox drain failed",
        }),
      );
    }

    // 5c. Sweep up to 50 orphaned staged chat attachments (>24h) and up to 50 expired Mail Drop
    // file shares (`expires_at IS NOT NULL AND expires_at <= now AND r2_deleted_at IS NULL`).
    // NEVER delete shares with `expires_at IS NULL` ("never" expiry).
    if (runtimeEnv.MAIL_BUCKET) {
      try {
        const chatRepo = new ChatAgentRepository(db);
        const fileShareRepo = new FileShareRepository(db);
        const orphanCutoffIso = new Date(nowMs - CHAT_MEDIA_LIMITS.stagedOrphanTtlMs).toISOString();
        const orphanedAttachments = await chatRepo.listOrphanedStagedChatAttachments(
          orphanCutoffIso,
          50,
        );
        let cleanedOrphans = 0;
        for (const att of orphanedAttachments) {
          try {
            await runtimeEnv.MAIL_BUCKET.delete(att.r2Key);
          } catch {
            await idpOpsRepo.enqueueR2CleanupOutbox([
              { bucket: "mail", r2Key: att.r2Key, reason: "chat_attachment_orphan" },
            ]);
          }
          await chatRepo.deleteChatAttachmentRow(att.id);
          cleanedOrphans += 1;
        }

        const expiredShares = await fileShareRepo.listExpiredSharesForCleanup(cutoffIso, 50);
        let cleanedShares = 0;
        for (const share of expiredShares) {
          if (share.expiresAt === null) continue;
          try {
            await runtimeEnv.MAIL_BUCKET.delete(share.r2Key);
            await fileShareRepo.markShareR2Deleted(share.id);
            cleanedShares += 1;
          } catch (shareDelErr) {
            console.error(
              JSON.stringify({
                event: "scheduled.file_shares.delete_error",
                shareId: share.id,
                error:
                  shareDelErr instanceof Error
                    ? shareDelErr.message.slice(0, 200)
                    : "R2 delete failed",
              }),
            );
          }
        }

        if (cleanedOrphans > 0 || cleanedShares > 0) {
          console.info(
            JSON.stringify({
              event: "scheduled.media_and_shares.swept",
              cleanedOrphans,
              cleanedShares,
            }),
          );
        }
      } catch (err) {
        console.error(
          JSON.stringify({
            event: "scheduled.media_and_shares.error",
            error:
              err instanceof Error ? err.message.slice(0, 200) : "Media and share sweep failed",
          }),
        );
      }
    }

    const kekRing = await resolveDeploymentKekRing(runtimeEnv);
    const kekB64 = kekRing.primary;

    // 6. Check backup_schedules: if enabled and due for current UTC hour/cadence, atomically claim
    // `last_run_at` BEFORE starting backup work (preventing retry storms within the same hour on failure)
    // and prune oldest completed scheduled backups beyond `schedule.retentionCount`.
    if (runtimeEnv.BACKUP_BUCKET && kekB64) {
      try {
        const schedule = await idpOpsRepo.getBackupSchedule();
        const currentHourUtc = nowDate.getUTCHours();
        const lastRunMs = schedule.lastRunAt ? Date.parse(schedule.lastRunAt) : 0;
        const cadenceMs =
          schedule.cadence === "monthly"
            ? 27 * 86_400_000
            : schedule.cadence === "weekly"
              ? 6 * 86_400_000
              : 23 * 3_600_000;
        const hourMatches = currentHourUtc === schedule.hourUtc;
        const intervalElapsed =
          !Number.isFinite(lastRunMs) || lastRunMs === 0 || nowMs - lastRunMs >= cadenceMs;

        if (schedule.enabled && hourMatches && intervalElapsed) {
          // Atomically stamp last_run_at BEFORE starting any backup work.
          const claimed = await idpOpsRepo.claimBackupScheduleRun(cutoffIso, schedule.lastRunAt);
          if (claimed) {
            const backupId = createId("bkp");
            const createdAt = cutoffIso;
            const aesKey = await importBackupAesKey(kekB64, ["encrypt"]);
            const { results: tableRows } = await db
              .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'mail_fts_%' ORDER BY name ASC",
              )
              .all<{ name: string }>();

            const excludedTables: string[] = [];
            const chunkSummaries: BackupChunkSummary[] = [];
            const writtenChunkKeys: string[] = [];
            let chunkIndex = 0;
            let totalCiphertextBytes = 0;

            try {
              for (const { name } of tableRows) {
                if (!SAFE_SQLITE_TABLE_NAME.test(name)) continue;
                if (isExcludedBackupTable(name)) {
                  excludedTables.push(name);
                  continue;
                }

                const tablePageSize = name === "mail_messages" ? 50 : 250;
                const { results: colInfo } = await db
                  .prepare(`PRAGMA table_info("${name}")`)
                  .all<{ name: string; pk: number }>();
                const pkCols = colInfo.filter((col) => col.pk > 0).sort((a, b) => a.pk - b.pk);
                const singlePkCol = pkCols.length === 1 ? (pkCols[0]?.name ?? null) : null;

                let afterKey: string | number | null = null;
                let afterRowId: number | null = null;
                const wrapperBaseBytes = textEncoder.encode(
                  JSON.stringify({ table: name, rows: [] }),
                ).byteLength;
                let pendingRows: Array<Record<string, unknown>> = [];
                let pendingBytes = wrapperBaseBytes;
                let emittedChunksForTable = 0;

                const flushPendingChunk = async (): Promise<void> => {
                  const rowsToSeal = pendingRows;
                  pendingRows = [];
                  pendingBytes = wrapperBaseBytes;

                  const sealedChunk = await sealBackupChunk(
                    chunkIndex,
                    name,
                    rowsToSeal,
                    aesKey,
                    backupId,
                    "kek_v1",
                  );
                  const chunkKey = `backups/${backupId}/chunk-${String(chunkIndex).padStart(6, "0")}.json`;
                  const chunkBytes = textEncoder.encode(JSON.stringify(sealedChunk));
                  totalCiphertextBytes += chunkBytes.byteLength;

                  await runtimeEnv.BACKUP_BUCKET?.put(chunkKey, chunkBytes, {
                    httpMetadata: { contentType: "application/json" },
                    customMetadata: {
                      backupId,
                      chunkIndex: String(chunkIndex),
                      tableName: name,
                      sha256: sealedChunk.sha256,
                    },
                  });
                  writtenChunkKeys.push(chunkKey);
                  chunkSummaries.push({
                    chunkIndex: sealedChunk.chunkIndex,
                    tableName: sealedChunk.tableName,
                    rowCount: sealedChunk.rowCount,
                    sha256: sealedChunk.sha256,
                    ciphertextSha256: sealedChunk.ciphertextSha256,
                    plaintextBytes: sealedChunk.plaintextBytes,
                    aad: sealedChunk.aad,
                  });
                  chunkIndex += 1;
                  emittedChunksForTable += 1;
                };

                for (;;) {
                  let pageRows: Array<Record<string, unknown>>;
                  if (singlePkCol) {
                    pageRows = await idpOpsRepo.listTableRowsKeyset(
                      name,
                      singlePkCol,
                      afterKey,
                      tablePageSize,
                    );
                  } else {
                    const currentAfterRowId: number | null = afterRowId;
                    const queryResult: D1Result<Record<string, unknown>> =
                      currentAfterRowId !== null
                        ? await db
                            .prepare(
                              `SELECT rowid AS __tower_rowid, * FROM "${name}" WHERE rowid > ? ORDER BY rowid ASC LIMIT ?`,
                            )
                            .bind(currentAfterRowId, tablePageSize)
                            .all<Record<string, unknown>>()
                        : await db
                            .prepare(
                              `SELECT rowid AS __tower_rowid, * FROM "${name}" ORDER BY rowid ASC LIMIT ?`,
                            )
                            .bind(tablePageSize)
                            .all<Record<string, unknown>>();
                    const rawPage: Array<Record<string, unknown>> = queryResult.results;
                    const lastRaw = rawPage[rawPage.length - 1];
                    const nextRowId = lastRaw?.__tower_rowid;
                    afterRowId = typeof nextRowId === "number" ? nextRowId : null;
                    pageRows = rawPage.map(({ __tower_rowid: _ignored, ...rest }) => rest);
                  }

                  if (pageRows.length === 0) break;

                  for (const row of pageRows) {
                    const rowBytes = textEncoder.encode(JSON.stringify(row)).byteLength;
                    const sepBytes = pendingRows.length > 0 ? 1 : 0;
                    if (
                      pendingRows.length > 0 &&
                      (pendingRows.length >= tablePageSize ||
                        pendingBytes + sepBytes + rowBytes > MAX_BACKUP_CHUNK_PLAINTEXT_BYTES)
                    ) {
                      await flushPendingChunk();
                    }
                    pendingRows.push(row);
                    pendingBytes += (pendingRows.length > 1 ? 1 : 0) + rowBytes;
                    if (
                      pendingRows.length >= tablePageSize ||
                      pendingBytes >= MAX_BACKUP_CHUNK_PLAINTEXT_BYTES
                    ) {
                      await flushPendingChunk();
                    }
                  }

                  if (pageRows.length < tablePageSize) break;
                  if (singlePkCol) {
                    const lastRow = pageRows[pageRows.length - 1];
                    const nextKey = lastRow?.[singlePkCol];
                    if (
                      (typeof nextKey !== "string" && typeof nextKey !== "number") ||
                      nextKey === afterKey
                    ) {
                      break;
                    }
                    afterKey = nextKey;
                  } else if (afterRowId === null) {
                    break;
                  }
                }

                if (pendingRows.length > 0 || emittedChunksForTable === 0) {
                  await flushPendingChunk();
                }
              }

              const unsignedManifest = await finalizeChunkedBackupManifest(
                backupId,
                chunkSummaries,
                createdAt,
                { kid: "kek_v1", excludedTables },
              );
              const manifest = await signBackupManifest(unsignedManifest, kekB64);
              const manifestKey = `backups/${backupId}/manifest.json`;
              const manifestBytes = textEncoder.encode(JSON.stringify(manifest));
              await runtimeEnv.BACKUP_BUCKET.put(manifestKey, manifestBytes, {
                httpMetadata: { contentType: "application/json" },
                customMetadata: {
                  backupId,
                  version: "2",
                  manifestSha256: manifest.manifestSha256,
                  manifestMac: manifest.manifestMac,
                },
              });

              await idpOpsRepo.recordBackupRun({
                id: backupId,
                kind: "scheduled",
                status: "completed",
                r2Prefix: `backups/${backupId}/`,
                manifestKey,
                manifestSha256: manifest.manifestSha256,
                chunkCount: manifest.chunkCount,
                rowCount: manifest.totalRows,
                totalBytes: totalCiphertextBytes + manifestBytes.byteLength,
                createdByUserId: null,
              });

              console.info(
                JSON.stringify({
                  event: "scheduled.backup.completed",
                  backupId,
                  chunkCount: manifest.chunkCount,
                  rowCount: manifest.totalRows,
                }),
              );

              // Prune oldest completed scheduled backup runs beyond schedule.retentionCount.
              const runsToPrune = await idpOpsRepo.listScheduledBackupRunsToPrune(
                schedule.retentionCount,
              );
              for (const oldRun of runsToPrune) {
                try {
                  const keysToDelete = new Set<string>();
                  if (oldRun.manifestKey) {
                    keysToDelete.add(oldRun.manifestKey);
                  }
                  if (oldRun.r2Prefix && typeof runtimeEnv.BACKUP_BUCKET.list === "function") {
                    let cursor: string | undefined;
                    let safetyPages = 0;
                    do {
                      const listed = await runtimeEnv.BACKUP_BUCKET.list({
                        prefix: oldRun.r2Prefix,
                        limit: 500,
                        ...(cursor ? { cursor } : {}),
                      });
                      for (const obj of listed.objects) {
                        keysToDelete.add(obj.key);
                      }
                      cursor = listed.truncated ? listed.cursor : undefined;
                      safetyPages += 1;
                    } while (cursor && safetyPages < 20);
                  } else {
                    for (let idx = 0; idx < oldRun.chunkCount; idx++) {
                      keysToDelete.add(
                        `${oldRun.r2Prefix}chunk-${String(idx).padStart(6, "0")}.json`,
                      );
                    }
                  }
                  for (const key of keysToDelete) {
                    await runtimeEnv.BACKUP_BUCKET.delete(key).catch(() => {});
                  }
                  await idpOpsRepo.deleteBackupRunById(oldRun.id);
                } catch (pruneErr) {
                  console.error(
                    JSON.stringify({
                      event: "scheduled.backup.retention_prune_error",
                      backupId: oldRun.id,
                      error:
                        pruneErr instanceof Error ? pruneErr.message.slice(0, 200) : "Prune failed",
                    }),
                  );
                }
              }
            } catch (backupErr) {
              for (const key of writtenChunkKeys) {
                await runtimeEnv.BACKUP_BUCKET.delete(key).catch(() => {});
              }
              throw backupErr;
            }
          }
        }
      } catch (err) {
        console.error(
          JSON.stringify({
            event: "scheduled.backup.error",
            error: err instanceof Error ? err.message.slice(0, 200) : "Scheduled backup failed",
          }),
        );
      }
    }

    // 7. Flush pending SIEM destinations (best-effort).
    if (kekRing.keys.length > 0) {
      try {
        const destinations = await idpOpsRepo.listSiemDestinations();
        for (const dest of destinations) {
          if (!dest.enabled || !isSafeWebhookUrl(dest.url)) continue;
          const pendingEntries = await idpOpsRepo.getAuditEntriesAfterSeq(
            dest.lastSeqDelivered,
            100,
          );
          if (pendingEntries.length === 0) continue;

          const secret = await unwrapSealedSecretText(dest.secretEnvelopeJson, kekRing, [
            `siem:${dest.id}`,
            "",
          ]);
          if (!secret) continue;

          const fromSeq = pendingEntries[0]?.seq ?? dest.lastSeqDelivered + 1;
          const toSeq = pendingEntries[pendingEntries.length - 1]?.seq ?? fromSeq;
          const ndjsonBody = formatSiemNdjsonBatch(
            pendingEntries.map((entry) => ({
              seq: entry.seq,
              actorPseudonym: entry.actorPseudonym,
              agentId: entry.agentId,
              sponsorUserId: entry.sponsorUserId,
              credentialId: entry.credentialId,
              action: entry.action,
              target: entry.target,
              outcome: entry.outcome,
              metadata: entry.metadata,
              chainHash: entry.chainHash,
              createdAt: entry.createdAt,
            })),
          );
          const signed = await signSiemBatch(ndjsonBody, secret);

          try {
            const response = await fetch(dest.url, {
              method: "POST",
              headers: {
                "content-type": "application/x-ndjson; charset=utf-8",
                "x-tower-signature": signed.signatureHeader,
                "x-tower-timestamp": signed.timestamp,
              },
              body: ndjsonBody,
              redirect: "manual",
              signal: AbortSignal.timeout(OUTBOUND_WEBHOOK_TIMEOUT_MS),
            });
            await idpOpsRepo.recordSiemDelivery({
              destinationId: dest.id,
              fromSeq,
              toSeq,
              status: response.ok ? "delivered" : "failed",
              httpStatus: response.status,
              lastError: response.ok ? null : `HTTP ${response.status}`,
            });
          } catch (siemErr) {
            await idpOpsRepo.recordSiemDelivery({
              destinationId: dest.id,
              fromSeq,
              toSeq,
              status: "failed",
              httpStatus: null,
              lastError:
                siemErr instanceof Error ? siemErr.message.slice(0, 250) : "SIEM network error",
            });
          }
        }
      } catch (err) {
        console.error(
          JSON.stringify({
            event: "scheduled.siem.flush_error",
            error: err instanceof Error ? err.message.slice(0, 200) : "SIEM flush failed",
          }),
        );
      }
    }

    // 7b. Sign a periodic Ed25519 audit checkpoint over the current audit hash chain head
    // (copying the signed checkpoint JSON to ARCHIVE_BUCKET if bound).
    if (kekB64) {
      try {
        const [head, recentCheckpoints] = await Promise.all([
          idpOpsRepo.getLatestAuditLogHead(),
          idpOpsRepo.listAuditEd25519Checkpoints(1),
        ]);
        const latestCp = recentCheckpoints[0];
        if (!latestCp || latestCp.lastSeq !== head.seq || latestCp.chainHash !== head.chainHash) {
          let signingPublicKeyB64: string | null = null;
          let signingPrivateKeyB64: string | null = null;

          const keyRow = await db
            .prepare(
              `SELECT kid, public_jwk_json, private_key_envelope_json
               FROM idp_signing_keys
               WHERE use = 'audit_checkpoint' AND status = 'active'
               ORDER BY created_at DESC LIMIT 1`,
            )
            .first<{
              kid: string;
              public_jwk_json: string;
              private_key_envelope_json: string;
            }>();
          if (keyRow) {
            const unwrappedPriv = await unwrapSealedSecretText(
              keyRow.private_key_envelope_json,
              kekRing,
              [`audit_checkpoint_key:${keyRow.kid}`, ""],
            );
            const pubMeta = parseJsonObject(keyRow.public_jwk_json);
            if (unwrappedPriv && typeof pubMeta.publicKeyB64 === "string" && pubMeta.publicKeyB64) {
              signingPublicKeyB64 = pubMeta.publicKeyB64;
              signingPrivateKeyB64 = unwrappedPriv;
            }
          }

          if (!signingPublicKeyB64 || !signingPrivateKeyB64) {
            const generated = await generateAuditCheckpointKeypair();
            const kid = createId("ack");
            const sealed = await sealAesGcm(
              kekB64,
              "kek_v1",
              generated.privateKeyB64,
              `audit_checkpoint_key:${kid}`,
            );
            await db
              .prepare(
                `INSERT INTO idp_signing_keys (
                  id, kid, use, algorithm, public_jwk_json, private_key_envelope_json,
                  status, not_before, created_at
                ) VALUES (?, ?, 'audit_checkpoint', ?, ?, ?, 'active', ?, ?)`,
              )
              .bind(
                createId("isk"),
                kid,
                generated.algorithm,
                JSON.stringify({
                  publicKeyB64: generated.publicKeyB64,
                  algorithm: generated.algorithm,
                }),
                JSON.stringify(sealed),
                cutoffIso,
                cutoffIso,
              )
              .run();
            signingPublicKeyB64 = generated.publicKeyB64;
            signingPrivateKeyB64 = generated.privateKeyB64;
          }

          const checkpointPayload = {
            lastSeq: head.seq,
            chainHash: head.chainHash,
            createdAt: cutoffIso,
          };
          const signatureB64 = await signAuditCheckpoint(checkpointPayload, signingPrivateKeyB64);
          const verified = await verifyAuditCheckpoint(
            checkpointPayload,
            signatureB64,
            signingPublicKeyB64,
          );
          if (verified) {
            const checkpointId = createId("acp");
            let r2Key = "";
            if (runtimeEnv.ARCHIVE_BUCKET) {
              r2Key = `audit-checkpoints/${checkpointId}.json`;
              const docBytes = textEncoder.encode(
                JSON.stringify({
                  id: checkpointId,
                  ...checkpointPayload,
                  publicKeyB64: signingPublicKeyB64,
                  signatureB64,
                }),
              );
              await runtimeEnv.ARCHIVE_BUCKET.put(r2Key, docBytes, {
                httpMetadata: { contentType: "application/json" },
              }).catch(() => {
                r2Key = "";
              });
            }
            await idpOpsRepo.recordAuditEd25519Checkpoint({
              id: checkpointId,
              lastSeq: head.seq,
              chainHash: head.chainHash,
              publicKeyB64: signingPublicKeyB64,
              signatureB64,
              r2Key,
              createdAt: cutoffIso,
            });
          }
        }
      } catch (err) {
        console.error(
          JSON.stringify({
            event: "scheduled.audit_checkpoint.error",
            error:
              err instanceof Error ? err.message.slice(0, 200) : "Audit checkpoint signing failed",
          }),
        );
      }
    }

    // 8. Evaluate enabled security anomaly rules against recent audit/send counts,
    // open security_alerts, and dispatch notify_webhook_id when configured.
    try {
      const anomalyRules = await idpOpsRepo.listAnomalyRules();
      const currentHourUtc = nowDate.getUTCHours();
      const isOffHoursUtc = currentHourUtc < 6 || currentHourUtc >= 22;

      for (const rule of anomalyRules) {
        if (!rule.enabled) continue;
        const windowStartIso = new Date(nowMs - rule.windowMinutes * 60_000).toISOString();
        let observedCount = 0;

        switch (rule.metric) {
          case "failed_logins_ip": {
            const row = await db
              .prepare(
                `SELECT COALESCE(MAX(ip_cnt), 0) AS cnt FROM (
                   SELECT COALESCE(
                     json_extract(metadata_json, '$.ip'),
                     json_extract(metadata_json, '$.clientIp'),
                     actor_pseudonym
                   ) AS ip_key, COUNT(*) AS ip_cnt
                   FROM audit_log
                   WHERE created_at >= ?
                     AND (action LIKE 'auth.%' OR action LIKE '%login%')
                     AND outcome != 'ok'
                   GROUP BY ip_key
                 )`,
              )
              .bind(windowStartIso)
              .first<{ cnt: number }>();
            observedCount = row?.cnt ?? 0;
            break;
          }
          case "failed_logins_global": {
            const row = await db
              .prepare(
                `SELECT COUNT(*) AS cnt FROM audit_log
                 WHERE created_at >= ? AND (action LIKE 'auth.%' OR action LIKE '%login%') AND outcome != 'ok'`,
              )
              .bind(windowStartIso)
              .first<{ cnt: number }>();
            observedCount = row?.cnt ?? 0;
            break;
          }
          case "send_volume_spike": {
            const row = await db
              .prepare("SELECT COUNT(*) AS cnt FROM mail_send_jobs WHERE created_at >= ?")
              .bind(windowStartIso)
              .first<{ cnt: number }>();
            observedCount = row?.cnt ?? 0;
            break;
          }
          case "off_hours_api_key": {
            if (isOffHoursUtc) {
              const row = await db
                .prepare(
                  `SELECT COUNT(*) AS cnt FROM audit_log
                   WHERE created_at >= ? AND (action LIKE '%api_key%' OR action LIKE 'admin.%')`,
                )
                .bind(windowStartIso)
                .first<{ cnt: number }>();
              observedCount = row?.cnt ?? 0;
            }
            break;
          }
          case "bulk_export": {
            const row = await db
              .prepare(
                `SELECT COUNT(*) AS cnt FROM audit_log
                 WHERE created_at >= ? AND (action LIKE '%export%' OR action LIKE 'backups.%')`,
              )
              .bind(windowStartIso)
              .first<{ cnt: number }>();
            observedCount = row?.cnt ?? 0;
            break;
          }
        }

        const evaluation = evaluateAnomalyThreshold(observedCount, rule.threshold);
        if (!evaluation.triggered) continue;

        const recentAlert = await db
          .prepare(
            `SELECT id FROM security_alerts
             WHERE rule_id = ? AND status = 'open' AND created_at >= ?
             LIMIT 1`,
          )
          .bind(rule.id, windowStartIso)
          .first<{ id: string }>();
        if (recentAlert) continue;

        const alert = await idpOpsRepo.createSecurityAlert({
          ruleId: rule.id,
          severity: rule.severity,
          title: `Anomaly rule triggered: ${rule.name}`,
          details: {
            metric: rule.metric,
            observedCount,
            threshold: rule.threshold,
            ratio: evaluation.ratio,
            windowMinutes: rule.windowMinutes,
            evaluatedAt: cutoffIso,
          },
        });

        // Dispatch notify_webhook_id if configured on this rule.
        if (rule.notifyWebhookId && kekRing.keys.length > 0) {
          try {
            const hookRow = await db
              .prepare(
                `SELECT id, owner_user_id, url, enabled, secret_envelope_json
                 FROM webhook_subscriptions
                 WHERE id = ? AND enabled = 1 LIMIT 1`,
              )
              .bind(rule.notifyWebhookId)
              .first<{
                id: string;
                owner_user_id: string;
                url: string;
                enabled: number;
                secret_envelope_json: string;
              }>();
            if (hookRow && isSafeWebhookUrl(hookRow.url)) {
              const signingSecret = await unwrapSealedSecretText(
                hookRow.secret_envelope_json,
                kekRing,
                [`webhook:${hookRow.owner_user_id}`, `webhook:${hookRow.id}`, ""],
              );
              if (signingSecret) {
                const webhookPayload: Record<string, unknown> = {
                  event: "security.anomaly_alert",
                  alertId: alert.id,
                  ruleId: rule.id,
                  ruleName: rule.name,
                  metric: rule.metric,
                  severity: rule.severity,
                  observedCount,
                  threshold: rule.threshold,
                  windowMinutes: rule.windowMinutes,
                  triggeredAt: cutoffIso,
                };
                const delivery = await idpOpsRepo.createWebhookDelivery({
                  subscriptionId: hookRow.id,
                  eventType: "security.anomaly_alert",
                  payloadJson: JSON.stringify(webhookPayload),
                  status: "pending",
                  attempts: 0,
                });
                if (runtimeEnv.WEBHOOK_QUEUE) {
                  await runtimeEnv.WEBHOOK_QUEUE.send({
                    type: "outbound_webhook",
                    url: hookRow.url,
                    event: "security.anomaly_alert",
                    deliveryId: delivery.id,
                    payload: webhookPayload,
                    secret: signingSecret,
                  });
                } else {
                  const rawBody = JSON.stringify(webhookPayload);
                  const bodyBytes = encodeToArrayBufferBytes(rawBody);
                  const signed = await signWebhookPayload(bodyBytes, signingSecret);
                  const resp = await fetch(hookRow.url, {
                    method: "POST",
                    headers: {
                      "content-type": "application/json; charset=utf-8",
                      "x-tower-signature": signed.headerValue,
                      "x-tower-timestamp": String(signed.timestamp),
                      "x-tower-event": "security.anomaly_alert",
                      "x-tower-delivery": delivery.id,
                    },
                    body: bodyBytes,
                    redirect: "manual",
                    signal: AbortSignal.timeout(OUTBOUND_WEBHOOK_TIMEOUT_MS),
                  });
                  await idpOpsRepo.recordWebhookDeliveryAttempt({
                    deliveryId: delivery.id,
                    status: resp.ok ? "delivered" : "failed",
                    attempts: 1,
                    httpStatus: resp.status,
                    lastError: resp.ok ? null : `HTTP ${resp.status}`,
                    deliveredAt: resp.ok ? nowIso() : null,
                  });
                }
              }
            }
          } catch (notifyErr) {
            console.error(
              JSON.stringify({
                event: "scheduled.anomaly.notify_webhook_error",
                ruleId: rule.id,
                webhookId: rule.notifyWebhookId,
                error:
                  notifyErr instanceof Error
                    ? notifyErr.message.slice(0, 200)
                    : "Webhook notify failed",
              }),
            );
          }
        }
      }
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "scheduled.anomaly.evaluate_error",
          error: err instanceof Error ? err.message.slice(0, 200) : "Anomaly evaluation failed",
        }),
      );
    }
  },
} satisfies ExportedHandler<TowerEnvBindings>;
