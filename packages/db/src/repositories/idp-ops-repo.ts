import { MAIL_LIMITS } from "@tower/contracts";
import { createId, fromBool, nowIso, parseJson, sha256Hex, toBool } from "../utils.ts";
import {
  buildConditionalSendRateInsertStatement,
  isSendRateLimitConstraintError,
  type NormalizedSendRateParams,
  normalizeSendRateParams,
  querySendRateCounts,
  resolveExceededSendRateWindow,
  SendRateLimitExceededError,
} from "./send-rate-limit.ts";

export class PushEndpointOwnershipError extends Error {
  constructor(message = "Push subscription endpoint is owned by another user.") {
    super(message);
    this.name = "PushEndpointOwnershipError";
  }
}

export class DlpSelfApprovalError extends Error {
  constructor(message = "DLP submitter cannot approve or reject their own message.") {
    super(message);
    this.name = "DlpSelfApprovalError";
  }
}

export class ProtectedAccountErasureError extends Error {
  readonly code = "PROTECTED_ACCOUNT_ERASURE_FORBIDDEN";

  constructor(message = "Target account is protected and cannot be erased via DSAR.") {
    super(message);
    this.name = "ProtectedAccountErasureError";
  }
}

function getDsarRoleRank(role: string): number {
  switch (role) {
    case "super_admin":
    case "owner":
    case "admin":
      return 100;
    case "mail_admin":
      return 80;
    case "compliance_manager":
    case "hold_manager":
    case "dsar_operator":
    case "dlp_reviewer":
      return 60;
    case "helpdesk":
      return 40;
    case "user":
      return 10;
    default:
      return 0;
  }
}

const DLQ_SENSITIVE_KEY_EXACT = new Set([
  "secret",
  "signingsecret",
  "signing_secret",
  "previoussecret",
  "previous_secret",
  "apikey",
  "api_key",
  "apitoken",
  "api_token",
  "accesskeyid",
  "access_key_id",
  "secretaccesskey",
  "secret_access_key",
  "sessiontoken",
  "session_token",
  "token",
  "password",
  "authorization",
  "credentials",
  "rawmime",
  "raw_mime",
  "body",
  "text",
  "html",
  "p256dh",
  "auth",
  "privatekey",
  "private_key",
  "clientsecret",
  "client_secret",
  "cookie",
  "set-cookie",
  "x-api-key",
]);

function isSensitiveDlqKey(key: string): boolean {
  const norm = key.trim().toLowerCase();
  if (DLQ_SENSITIVE_KEY_EXACT.has(norm)) return true;
  return (
    norm.endsWith("secret") ||
    norm.endsWith("_secret") ||
    norm.endsWith("password") ||
    norm.endsWith("_password") ||
    norm.endsWith("apikey") ||
    norm.endsWith("api_key") ||
    norm.endsWith("token") ||
    norm.endsWith("_token") ||
    norm.endsWith("credentials")
  );
}

export function sanitizeDlqPayloadValue(value: unknown, depth = 0): unknown {
  if (depth > 8) return "[REDACTED]";
  if (value === null || value === undefined) return value;
  if (typeof value === "string") {
    if (/^(?:bearer|basic)\s+\S+/i.test(value.trim())) {
      return "[REDACTED]";
    }
    return value;
  }
  if (typeof value !== "object") return value;
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeDlqPayloadValue(item, depth + 1));
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (isSensitiveDlqKey(k)) {
      out[k] = "[REDACTED]";
    } else {
      out[k] = sanitizeDlqPayloadValue(v, depth + 1);
    }
  }
  return out;
}

export function sanitizeDlqPayloadJson(rawJson: string): string {
  try {
    const parsed: unknown = JSON.parse(rawJson);
    return JSON.stringify(sanitizeDlqPayloadValue(parsed));
  } catch {
    return JSON.stringify({ redacted: true });
  }
}

export interface IdpApplicationRecord {
  id: string;
  name: string;
  slug: string;
  description: string;
  protocol: "oidc" | "saml2";
  launchUrl: string;
  clientId: string | null;
  redirectUris: string[];
  allowedGrants: string[];
  allowedScopes: string[];
  samlAcsUrl: string | null;
  samlEntityId: string | null;
  mfaPolicy: "optional" | "mfa-required" | "passkey-required";
  accessPolicy?: "all_users" | "restricted";
  assignedGroups: string[];
  disabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface WorkspaceGroupRecord {
  id: string;
  displayName: string;
  description: string;
  externalId: string | null;
  etag: string;
  memberUserIds: string[];
  memberCount: number;
  linkedDistributionListId: string | null;
  linkedChatChannelId: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface IdpAuthCodeRecord {
  id: string;
  appId: string;
  userId: string;
  codeHash: string;
  redirectUri: string;
  scopes: string[];
  audience: string;
  mailboxAllowlist: string[];
  consentId: string | null;
  codeChallenge: string;
  codeChallengeMethod: string;
  nonce: string | null;
  authTime: number;
  amr: string[];
  acr: string;
  expiresAt: string;
  consumedAt: string | null;
  createdAt: string;
}

export interface IdpTokenRecord {
  id: string;
  appId: string;
  userId: string;
  sessionId: string | null;
  tokenType: "access" | "refresh";
  tokenHash: string;
  familyId: string;
  audience: string;
  scopes: string[];
  mailboxAllowlist: string[];
  expiresAt: string;
  revokedAt: string | null;
  rotatedToId: string | null;
  createdAt: string;
}

export interface CreateIdpTokenInput {
  id?: string;
  appId: string;
  userId: string;
  sessionId?: string | null;
  tokenType: "access" | "refresh";
  tokenHash: string;
  familyId?: string;
  audience: string;
  scopes: string[];
  mailboxAllowlist?: string[];
  expiresAt: string;
}

export interface IdpConsentRecord {
  id: string;
  appId: string;
  userId: string;
  scopes: string[];
  audience: string;
  mailboxAllowlist: string[];
  grantedAt: string;
  revokedAt: string | null;
}

export interface PushSubscriptionRecord {
  id: string;
  userId: string;
  endpoint: string;
  p256dh: string;
  auth: string;
  userAgent: string;
  updatedAt: string;
  createdAt: string;
}

export interface OutboundTransportRecord {
  id: string;
  name: string;
  kind: "edge_email" | "aws_ses" | "resend";
  config: Record<string, unknown>;
  secretRef: string | null;
  secretEnvelopeJson: string | null;
  isDefault: boolean;
  enabled: boolean;
  dataResidencyAccepted: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface SuppressionRecord {
  id: string;
  email: string;
  reason: "hard_bounce" | "complaint" | "soft_bounce" | "manual" | "admin";
  source: string;
  scopeType: string;
  scopeId: string;
  expiresAt: string | null;
  releasedAt: string | null;
  releasedByUserId: string | null;
  createdAt: string;
}

export interface TransactionalCredentialRecord {
  id: string;
  accountId: string;
  label: string;
  kind: "http" | "smtp";
  prefix: string;
  allowSendLogs: boolean;
  expiresAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
}

export interface TransactionalSendLogRecord {
  id: string;
  accountId: string;
  credentialId: string | null;
  fromAddress: string;
  toCount: number;
  status: string;
  transportKind: string;
  errorMessage: string | null;
  createdAt: string;
}

export interface InboundFeedbackQuarantineRecord {
  id: string;
  kind: "dsn" | "arf";
  domainHostname: string;
  recipientEmail: string;
  reporterEmail: string;
  rawR2Key: string;
  summary: Record<string, unknown>;
  status: "quarantined" | "applied" | "rejected";
  reviewedByUserId: string | null;
  createdAt: string;
}

export interface AuditEd25519CheckpointRecord {
  id: string;
  lastSeq: number;
  chainHash: string;
  publicKeyB64: string;
  signatureB64: string;
  r2Key: string;
  createdAt: string;
}

export interface BackupDownloadTicketRecord {
  id: string;
  backupId: string;
  userId: string;
  tokenHash: string;
  expiresAt: string;
  consumedAt: string | null;
  createdAt: string;
}

export interface MailSoftBounceRecord {
  id: string;
  recipientEmail: string;
  provider: string;
  recordedAt: string;
}

export interface WebhookSubscriptionRecord {
  id: string;
  ownerUserId: string;
  url: string;
  events: string[];
  includeBody: boolean;
  mailboxId: string | null;
  enabled: boolean;
  failureCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface DlpPolicyRecord {
  id: string;
  name: string;
  scopeType: "org" | "domain" | "mailbox";
  scopeId: string;
  rules: unknown[];
  verdict: "block" | "require-approval" | "warn" | "allow";
  enabled: boolean;
  priority: number;
  createdAt: string;
  updatedAt: string;
}

export interface DlpReviewRecord {
  id: string;
  policyId: string | null;
  sendJobId: string | null;
  mailboxId: string | null;
  submittedByUserId: string;
  status: "pending" | "approved" | "rejected" | "invalidated";
  matchedRules: string[];
  reviewerUserId: string | null;
  reviewerNote: string | null;
  contentHash: string;
  reviewedAt: string | null;
  createdAt: string;
}

export interface DecideDlpReviewAtomicResult {
  updated: boolean;
  conflict: boolean;
  review: DlpReviewRecord | null;
}

export interface DecideDlpReviewAndUpdateLinkedInput {
  reviewId: string;
  decision: "approved" | "rejected";
  reviewerUserId: string;
  note?: string;
  decidedAt?: string;
  nextJobStatus: string;
  nextMessageStatus: string;
  sendRateLimit?: {
    perMinute: number;
    perHour: number;
    perDay: number;
    userId?: string;
    mailboxId?: string;
    recipientCount?: number;
  };
}

export interface RecordFeedbackAndUpsertSuppressionInput {
  provider: string;
  eventId: string;
  email: string;
  reason: string;
  source: string;
  details?: string;
  expiresAt?: string | null;
  receivedAt?: string;
}

export interface RecordFeedbackAndUpsertSuppressionResult {
  duplicated: boolean;
  suppressed: boolean;
}

export interface RecordFeedbackSoftBounceAndMaybeSuppressInput {
  provider: string;
  eventId: string;
  email: string;
  sinceIso: string;
  threshold: number;
  details?: string;
  source?: string;
  expiresAt?: string | null;
  receivedAt?: string;
}

export interface RecordFeedbackSoftBounceAndMaybeSuppressResult {
  duplicated: boolean;
  recentSoftBounces: number;
  suppressed: boolean;
}

export interface AuditVerificationCheckpointRecord {
  lastVerifiedSeq: number;
  lastVerifiedHash: string;
  chainValid: boolean;
  entryCount: number;
  verifiedAt: string;
}

export interface RetentionPolicyRecord {
  id: string;
  name: string;
  scopeType: "org" | "domain" | "mailbox";
  scopeId: string;
  targetKind: "general" | "spam_trash";
  retainDays: number;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface LegalHoldRecord {
  id: string;
  name: string;
  scopeType: "org" | "mailbox" | "query" | "message";
  scopeId: string;
  queryText: string | null;
  reason: string;
  createdByUserId: string;
  status: "active" | "released";
  releasedByUserId: string | null;
  releaseDisposition: string | null;
  releasedAt: string | null;
  createdAt: string;
}

export interface AuditLogRecord {
  seq: number;
  actorPseudonym: string;
  agentId: string | null;
  sponsorUserId: string | null;
  credentialId: string | null;
  action: string;
  target: string;
  outcome: string;
  metadata: Record<string, unknown>;
  prevHash: string;
  chainHash: string;
  createdAt: string;
}

export interface WorkspaceSettingsRecord {
  id: 1;
  appName: string;
  logoR2Key: string | null;
  logoMimeType: string | null;
  primaryDomain: string;
  wormJournalingEnabled: boolean;
  sendingLimitPerMinute: number;
  sendingLimitPerHour: number;
  sendingLimitPerDay: number;
  defaultStorageQuotaBytes: number;
  gdprDsarEnabled: boolean;
  updatedAt: string;
}

export interface TransactionalAccountRecord {
  id: string;
  name: string;
  ownerUserId: string;
  approvedFrom: string[];
  transportId: string | null;
  rateLimitPerMinute: number;
  dailyQuota: number;
  sentToday: number;
  disabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface UnknownSendJobRecord {
  id: string;
  mailboxId: string;
  messageId: string | null;
  idempotencyKey: string | null;
  status: string;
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

export interface UnknownSendResolutionRecord {
  id: string;
  sendJobId: string;
  resolution: "sent" | "failed";
  evidenceNote: string;
  resolvedByUserId: string;
  createdAt: string;
}

export interface DmarcQuarantineRecord {
  id: string;
  domainHostname: string;
  rawR2Key: string;
  reason: string;
  status: "quarantined" | "rejected" | "accepted";
  reviewedByUserId: string | null;
  createdAt: string;
}

export interface WebhookDeliveryRecord {
  id: string;
  subscriptionId: string;
  eventType: string;
  payloadJson: string;
  status: string;
  attempts: number;
  httpStatus: number | null;
  lastError: string | null;
  nextAttemptAt: string | null;
  deliveredAt: string | null;
  createdAt: string;
}

export interface WormJournalEntryRecord {
  id: string;
  direction: "inbound" | "outbound";
  mailboxId: string;
  messageId: string;
  r2Key: string;
  contentSha256: string;
  prevManifestHash: string;
  manifestHash: string;
  sizeBytes: number;
  createdAt: string;
}

export interface KekVersionRecord {
  versionId: string;
  status: "active" | "decrypt_only" | "retired";
  algorithm: string;
  activatedAt: string;
  retiredAt: string | null;
  createdAt: string;
}

export interface KekRotationJobRecord {
  id: string;
  fromVersion: string;
  toVersion: string;
  status: "running" | "completed" | "failed";
  totalMailboxes: number;
  rotatedMailboxes: number;
  lastError: string | null;
  startedByUserId: string;
  createdAt: string;
  completedAt: string | null;
}

export interface RetentionImpactPreview {
  policy: RetentionPolicyRecord | null;
  matchingCount: number;
  eligibleForPurgeCount: number;
  protectedByHoldCount: number;
  cutoffIso: string;
}

export interface EdiscoveryCaseRecord {
  id: string;
  name: string;
  description: string;
  status: "open" | "sealed" | "closed";
  custodianMailboxIds: string[];
  investigatorUserIds: string[];
  createdByUserId: string;
  sealedAt: string | null;
  closedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface EdiscoverySnapshotRecord {
  id: string;
  caseId: string;
  queryText: string;
  legalHoldId: string | null;
  messageCount: number;
  messageIds: string[];
  createdByUserId: string;
  createdAt: string;
}

export interface EdiscoveryExportRecord {
  id: string;
  caseId: string;
  snapshotId: string;
  format: "ndjson" | "mbox" | "eml";
  omitContent: boolean;
  status: "pending" | "ready" | "expired" | "destroyed";
  r2Key: string;
  manifestSha256: string;
  messageCount: number;
  sizeBytes: number;
  expiresAt: string;
  createdByUserId: string;
  createdAt: string;
}

export interface DsarExemptionRecord {
  entityType: string;
  entityId: string;
  reason: string;
}

export interface DsarRequestRecord {
  id: string;
  kind: "access" | "erasure";
  subjectEmail: string;
  subjectUserId: string | null;
  status: "pending" | "completed" | "failed";
  exemptions: DsarExemptionRecord[];
  exportR2Key: string | null;
  manifestSha256: string | null;
  requestedByUserId: string;
  completedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface DeletionLedgerEntryRecord {
  id: string;
  dsarRequestId: string;
  entityType: string;
  entityId: string;
  addressHmac: string;
  reason: string;
  signatureHex: string;
  createdAt: string;
}

export interface ErasedAddressReservationRecord {
  addressHmac: string;
  dsarRequestId: string;
  releasedAt: string | null;
  releasedByUserId: string | null;
  createdAt: string;
}

export interface SiemDestinationRecord {
  id: string;
  name: string;
  url: string;
  secretEnvelopeJson: string;
  enabled: boolean;
  lastSeqDelivered: number;
  lastDeliveredAt: string | null;
  failureCount: number;
  createdByUserId: string;
  createdAt: string;
  updatedAt: string;
}

export interface SiemDeliveryRecord {
  id: string;
  destinationId: string;
  fromSeq: number;
  toSeq: number;
  status: "pending" | "delivered" | "failed" | "dead_letter";
  httpStatus: number | null;
  attempts: number;
  lastError: string | null;
  createdAt: string;
  deliveredAt: string | null;
}

export interface SecurityAnomalyRuleRecord {
  id: string;
  name: string;
  metric:
    | "failed_logins_ip"
    | "failed_logins_global"
    | "send_volume_spike"
    | "off_hours_api_key"
    | "bulk_export";
  threshold: number;
  windowMinutes: number;
  severity: "low" | "medium" | "high" | "critical";
  enabled: boolean;
  notifyWebhookId: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface SecurityAlertRecord {
  id: string;
  ruleId: string | null;
  severity: "low" | "medium" | "high" | "critical";
  title: string;
  details: Record<string, unknown>;
  status: "open" | "acknowledged" | "resolved";
  acknowledgedByUserId: string | null;
  resolvedByUserId: string | null;
  resolvedAt: string | null;
  createdAt: string;
}

export interface DeadLetterJobRecord {
  id: string;
  queueName: string;
  payloadJson: string;
  errorMessage: string;
  status: "pending" | "redriven" | "cancelled";
  resolvedByUserId: string | null;
  resolvedAt: string | null;
  createdAt: string;
}

export interface BackupRunRecord {
  id: string;
  kind: "manual" | "scheduled";
  status: "running" | "completed" | "verified" | "failed";
  r2Prefix: string;
  manifestKey: string;
  manifestSha256: string;
  chunkCount: number;
  rowCount: number;
  totalBytes: number;
  verifiedAt: string | null;
  createdByUserId: string | null;
  createdAt: string;
  completedAt: string | null;
}

export interface BackupScheduleRecord {
  id: 1;
  enabled: boolean;
  cadence: "daily" | "weekly" | "monthly";
  hourUtc: number;
  retentionCount: number;
  lastRunAt: string | null;
  updatedAt: string;
}

export interface R2CleanupOutboxRecord {
  id: string;
  bucket: "mail" | "backup";
  r2Key: string;
  reason: string;
  createdAt: string;
}

interface RawIdpAppRow {
  id: string;
  name: string;
  slug: string;
  description: string;
  protocol: "oidc" | "saml2";
  launch_url: string;
  client_id: string | null;
  redirect_uris_json: string;
  allowed_grants_json: string;
  allowed_scopes_json: string;
  saml_acs_url: string | null;
  saml_entity_id: string | null;
  mfa_policy: IdpApplicationRecord["mfaPolicy"];
  access_policy?: "all_users" | "restricted" | null;
  assigned_groups_json: string;
  disabled: number;
  created_at: string;
  updated_at: string;
}

interface RawWorkspaceGroupRow {
  id: string;
  external_id: string | null;
  display_name: string;
  description?: string | null;
  etag: string;
  linked_distribution_list_id?: string | null;
  linked_chat_channel_id?: string | null;
  created_at: string;
  updated_at: string;
}

interface RawAuthCodeRow {
  id: string;
  app_id: string;
  user_id: string;
  code_hash: string;
  redirect_uri: string;
  scopes_json: string;
  audience: string;
  mailbox_allowlist_json: string;
  consent_id: string | null;
  code_challenge: string;
  code_challenge_method: string;
  nonce: string | null;
  auth_time: number;
  amr_json: string;
  acr: string;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

interface RawTokenRow {
  id: string;
  app_id: string;
  user_id: string;
  session_id: string | null;
  token_type: "access" | "refresh";
  token_hash: string;
  family_id: string;
  audience: string;
  scopes_json: string;
  mailbox_allowlist_json: string;
  expires_at: string;
  revoked_at: string | null;
  rotated_to_id: string | null;
  created_at: string;
}

interface RawIdpConsentRow {
  id: string;
  app_id: string;
  user_id: string;
  scopes_json: string;
  audience: string;
  mailbox_allowlist_json: string;
  granted_at: string;
  revoked_at: string | null;
}

interface RawPushRow {
  id: string;
  user_id: string;
  endpoint: string;
  p256dh: string;
  auth: string;
  user_agent: string;
  updated_at: string;
  created_at: string;
}

interface RawTransportRow {
  id: string;
  name: string;
  kind: OutboundTransportRecord["kind"];
  config_json: string;
  secret_ref: string | null;
  secret_envelope_json: string | null;
  is_default: number;
  enabled: number;
  data_residency_accepted: number;
  created_at: string;
  updated_at: string;
}

interface RawSuppressionRow {
  id: string;
  email: string;
  reason: SuppressionRecord["reason"];
  source: string;
  scope_type?: string;
  scope_id?: string;
  expires_at: string | null;
  released_at: string | null;
  released_by_user_id: string | null;
  created_at: string;
}

interface RawTransactionalCredentialRow {
  id: string;
  account_id: string;
  label: string;
  kind: "http" | "smtp";
  prefix: string;
  secret_hash: string;
  allow_send_logs: number;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
  created_at: string;
}

interface RawTransactionalSendLogRow {
  id: string;
  account_id: string;
  credential_id: string | null;
  from_address: string;
  to_count: number;
  status: string;
  transport_kind: string;
  error_message: string | null;
  created_at: string;
}

interface RawInboundFeedbackQuarantineRow {
  id: string;
  kind: "dsn" | "arf";
  domain_hostname: string;
  recipient_email: string;
  reporter_email: string;
  raw_r2_key: string;
  summary_json: string;
  status: "quarantined" | "applied" | "rejected";
  reviewed_by_user_id: string | null;
  created_at: string;
}

interface RawAuditEd25519CheckpointRow {
  id: string;
  last_seq: number;
  chain_hash: string;
  public_key_b64: string;
  signature_b64: string;
  r2_key: string;
  created_at: string;
}

interface RawBackupDownloadTicketRow {
  id: string;
  backup_id: string;
  user_id: string;
  token_hash: string;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

interface RawMailSoftBounceRow {
  id: string;
  recipient_email: string;
  provider: string;
  recorded_at: string;
}

interface RawWebhookRow {
  id: string;
  owner_user_id: string;
  url: string;
  events_json: string;
  include_body: number;
  mailbox_id: string | null;
  enabled: number;
  failure_count: number;
  created_at: string;
  updated_at: string;
}

interface RawDlpPolicyRow {
  id: string;
  name: string;
  scope_type: DlpPolicyRecord["scopeType"];
  scope_id: string;
  rules_json: string;
  verdict: DlpPolicyRecord["verdict"];
  enabled: number;
  priority: number;
  created_at: string;
  updated_at: string;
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

interface RawRetentionRow {
  id: string;
  name: string;
  scope_type: RetentionPolicyRecord["scopeType"];
  scope_id: string;
  target_kind: RetentionPolicyRecord["targetKind"];
  retain_days: number;
  enabled: number;
  created_at: string;
  updated_at: string;
}

interface RawLegalHoldRow {
  id: string;
  name: string;
  scope_type: LegalHoldRecord["scopeType"];
  scope_id: string;
  query_text: string | null;
  reason: string;
  created_by_user_id: string;
  status: "active" | "released";
  released_by_user_id: string | null;
  release_disposition: string | null;
  released_at: string | null;
  created_at: string;
}

interface RawAuditRow {
  seq: number;
  actor_pseudonym: string;
  agent_id: string | null;
  sponsor_user_id: string | null;
  credential_id: string | null;
  action: string;
  target: string;
  outcome: string;
  metadata_json: string;
  prev_hash: string;
  chain_hash: string;
  created_at: string;
}

interface RawAuditCheckpointRow {
  id: number;
  last_verified_seq: number;
  last_verified_hash: string;
  chain_valid: number;
  entry_count: number;
  verified_at: string;
}

interface RawWorkspaceSettingsRow {
  id: number;
  app_name: string;
  logo_r2_key: string | null;
  logo_mime_type: string | null;
  primary_domain: string;
  worm_journaling_enabled: number;
  sending_limit_per_minute: number;
  sending_limit_per_hour: number;
  sending_limit_per_day: number;
  default_storage_quota_bytes: number;
  gdpr_dsar_enabled: number;
  updated_at: string;
}

interface RawTransactionalAccountRow {
  id: string;
  name: string;
  owner_user_id: string;
  approved_from_json: string;
  transport_id: string | null;
  rate_limit_per_minute: number;
  daily_quota: number;
  sent_today: number;
  disabled: number;
  created_at: string;
  updated_at: string;
}

interface RawSendJobRow {
  id: string;
  mailbox_id: string;
  message_id: string | null;
  idempotency_key: string | null;
  status: string;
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

interface RawUnknownSendResolutionRow {
  id: string;
  send_job_id: string;
  resolution: "sent" | "failed";
  evidence_note: string;
  resolved_by_user_id: string;
  created_at: string;
}

interface RawDmarcQuarantineRow {
  id: string;
  domain_hostname: string;
  raw_r2_key: string;
  reason: string;
  status: "quarantined" | "rejected" | "accepted";
  reviewed_by_user_id: string | null;
  created_at: string;
}

interface RawWebhookDeliveryRow {
  id: string;
  subscription_id: string;
  event_type: string;
  payload_json: string;
  status: string;
  attempts: number;
  http_status: number | null;
  last_error: string | null;
  next_attempt_at: string | null;
  delivered_at: string | null;
  created_at: string;
}

interface RawWormJournalEntryRow {
  id: string;
  direction: "inbound" | "outbound";
  mailbox_id: string;
  message_id: string;
  r2_key: string;
  content_sha256: string;
  prev_manifest_hash: string;
  manifest_hash: string;
  size_bytes: number;
  created_at: string;
}

interface RawKekVersionRow {
  version_id: string;
  status: "active" | "decrypt_only" | "retired";
  algorithm: string;
  activated_at: string;
  retired_at: string | null;
  created_at: string;
}

interface RawKekRotationJobRow {
  id: string;
  from_version: string;
  to_version: string;
  status: "running" | "completed" | "failed";
  total_mailboxes: number;
  rotated_mailboxes: number;
  last_error: string | null;
  started_by_user_id: string;
  created_at: string;
  completed_at: string | null;
}

interface RawRetentionMessageRow {
  id: string;
  mailbox_id: string;
  subject: string;
  text_body: string;
  from_address: string;
  to_json: string;
  status: string;
  received_at: string;
}

interface RawRetentionCandidateMetaRow {
  id: string;
  mailbox_id: string;
  body_r2_key: string | null;
  status: string;
  received_at: string;
}

interface RawR2CleanupOutboxRow {
  id: string;
  bucket: "mail" | "backup";
  r2_key: string;
  reason: string;
  created_at: string;
}

const RETENTION_PURGE_BATCH_LIMIT = 200;

/**
 * Atomic SQL predicate fencing `mail_messages` deletions and R2 cleanup outbox recording
 * against active legal holds (`org`, `mailbox`, `message`, `query`) and eDiscovery snapshots.
 */
const SQL_NOT_PROTECTED_BY_LEGAL_HOLD = `
  NOT EXISTS (
    SELECT 1 FROM legal_holds lh
    WHERE lh.status = 'active'
      AND (
        lh.scope_type = 'org'
        OR (
          lh.scope_type = 'mailbox'
          AND (
            lh.scope_id = mail_messages.mailbox_id
            OR ',' || replace(lh.scope_id, ' ', '') || ',' LIKE '%,' || mail_messages.mailbox_id || ',%'
          )
        )
        OR (
          lh.scope_type = 'message'
          AND (
            lh.scope_id = mail_messages.id
            OR ',' || replace(lh.scope_id, ' ', '') || ',' LIKE '%,' || mail_messages.id || ',%'
          )
        )
        OR (
          lh.scope_type = 'query'
          AND (
            lh.scope_id = ''
            OR lh.scope_id = mail_messages.mailbox_id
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

interface RawEdiscoveryCaseRow {
  id: string;
  name: string;
  description: string;
  status: "open" | "sealed" | "closed";
  custodian_mailbox_ids_json: string;
  investigator_user_ids_json: string;
  created_by_user_id: string;
  sealed_at: string | null;
  closed_at: string | null;
  created_at: string;
  updated_at: string;
}

interface RawEdiscoverySnapshotRow {
  id: string;
  case_id: string;
  query_text: string;
  legal_hold_id: string | null;
  message_count: number;
  message_ids_json: string;
  created_by_user_id: string;
  created_at: string;
}

interface RawEdiscoveryExportRow {
  id: string;
  case_id: string;
  snapshot_id: string;
  format: "ndjson" | "mbox" | "eml";
  omit_content: number;
  status: "pending" | "ready" | "expired" | "destroyed";
  r2_key: string;
  manifest_sha256: string;
  message_count: number;
  size_bytes: number;
  expires_at: string;
  created_by_user_id: string;
  created_at: string;
}

interface RawDsarRequestRow {
  id: string;
  kind: "access" | "erasure";
  subject_email: string;
  subject_user_id: string | null;
  status: "pending" | "completed" | "failed";
  exemptions_json: string;
  export_r2_key: string | null;
  manifest_sha256: string | null;
  requested_by_user_id: string;
  completed_at: string | null;
  created_at: string;
  updated_at: string;
}

interface RawDeletionLedgerEntryRow {
  id: string;
  dsar_request_id: string;
  entity_type: string;
  entity_id: string;
  address_hmac: string;
  reason: string;
  signature_hex: string;
  created_at: string;
}

interface RawErasedAddressReservationRow {
  address_hmac: string;
  dsar_request_id: string;
  released_at: string | null;
  released_by_user_id: string | null;
  created_at: string;
}

interface RawSiemDestinationRow {
  id: string;
  name: string;
  url: string;
  secret_envelope_json: string;
  enabled: number;
  last_seq_delivered: number;
  last_delivered_at: string | null;
  failure_count: number;
  created_by_user_id: string;
  created_at: string;
  updated_at: string;
}

interface RawSiemDeliveryRow {
  id: string;
  destination_id: string;
  from_seq: number;
  to_seq: number;
  status: "pending" | "delivered" | "failed" | "dead_letter";
  http_status: number | null;
  attempts: number;
  last_error: string | null;
  created_at: string;
  delivered_at: string | null;
}

interface RawSecurityAnomalyRuleRow {
  id: string;
  name: string;
  metric: SecurityAnomalyRuleRecord["metric"];
  threshold: number;
  window_minutes: number;
  severity: SecurityAnomalyRuleRecord["severity"];
  enabled: number;
  notify_webhook_id: string | null;
  created_at: string;
  updated_at: string;
}

interface RawSecurityAlertRow {
  id: string;
  rule_id: string | null;
  severity: SecurityAlertRecord["severity"];
  title: string;
  details_json: string;
  status: SecurityAlertRecord["status"];
  acknowledged_by_user_id: string | null;
  resolved_by_user_id: string | null;
  resolved_at: string | null;
  created_at: string;
}

interface RawDeadLetterJobRow {
  id: string;
  queue_name: string;
  payload_json: string;
  error_message: string;
  status: DeadLetterJobRecord["status"];
  resolved_by_user_id: string | null;
  resolved_at: string | null;
  created_at: string;
}

interface RawBackupRunRow {
  id: string;
  kind: "manual" | "scheduled";
  status: BackupRunRecord["status"];
  r2_prefix: string;
  manifest_key: string;
  manifest_sha256: string;
  chunk_count: number;
  row_count: number;
  total_bytes: number;
  verified_at: string | null;
  created_by_user_id: string | null;
  created_at: string;
  completed_at: string | null;
}

interface RawBackupScheduleRow {
  id: number;
  enabled: number;
  cadence: BackupScheduleRecord["cadence"];
  hour_utc: number;
  retention_count: number;
  last_run_at: string | null;
  updated_at: string;
}

function mapIdpApp(row: RawIdpAppRow): IdpApplicationRecord {
  return {
    id: row.id,
    name: row.name,
    slug: row.slug,
    description: row.description,
    protocol: row.protocol,
    launchUrl: row.launch_url,
    clientId: row.client_id,
    redirectUris: parseJson<string[]>(row.redirect_uris_json, []),
    allowedGrants: parseJson<string[]>(row.allowed_grants_json, []),
    allowedScopes: parseJson<string[]>(row.allowed_scopes_json, []),
    samlAcsUrl: row.saml_acs_url,
    samlEntityId: row.saml_entity_id,
    mfaPolicy: row.mfa_policy,
    accessPolicy: row.access_policy === "restricted" ? "restricted" : "all_users",
    assignedGroups: parseJson<string[]>(row.assigned_groups_json, []),
    disabled: toBool(row.disabled),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapWorkspaceGroup(
  row: RawWorkspaceGroupRow,
  memberUserIds: string[],
): WorkspaceGroupRecord {
  return {
    id: row.id,
    displayName: row.display_name,
    description: row.description ?? "",
    externalId: row.external_id ?? null,
    etag: row.etag,
    memberUserIds,
    memberCount: memberUserIds.length,
    linkedDistributionListId: row.linked_distribution_list_id ?? null,
    linkedChatChannelId: row.linked_chat_channel_id ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapAuthCode(row: RawAuthCodeRow): IdpAuthCodeRecord {
  return {
    id: row.id,
    appId: row.app_id,
    userId: row.user_id,
    codeHash: row.code_hash,
    redirectUri: row.redirect_uri,
    scopes: parseJson<string[]>(row.scopes_json, []),
    audience: row.audience ?? "",
    mailboxAllowlist: parseJson<string[]>(row.mailbox_allowlist_json, []),
    consentId: row.consent_id ?? null,
    codeChallenge: row.code_challenge,
    codeChallengeMethod: row.code_challenge_method,
    nonce: row.nonce,
    authTime: row.auth_time,
    amr: parseJson<string[]>(row.amr_json, []),
    acr: row.acr,
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
    createdAt: row.created_at,
  };
}

function mapToken(row: RawTokenRow): IdpTokenRecord {
  return {
    id: row.id,
    appId: row.app_id,
    userId: row.user_id,
    sessionId: row.session_id,
    tokenType: row.token_type,
    tokenHash: row.token_hash,
    familyId: row.family_id,
    audience: row.audience,
    scopes: parseJson<string[]>(row.scopes_json, []),
    mailboxAllowlist: parseJson<string[]>(row.mailbox_allowlist_json, []),
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    rotatedToId: row.rotated_to_id,
    createdAt: row.created_at,
  };
}

function mapIdpConsent(row: RawIdpConsentRow): IdpConsentRecord {
  return {
    id: row.id,
    appId: row.app_id,
    userId: row.user_id,
    scopes: parseJson<string[]>(row.scopes_json, []),
    audience: row.audience ?? "",
    mailboxAllowlist: parseJson<string[]>(row.mailbox_allowlist_json, []),
    grantedAt: row.granted_at,
    revokedAt: row.revoked_at,
  };
}

function mapPush(row: RawPushRow): PushSubscriptionRecord {
  return {
    id: row.id,
    userId: row.user_id,
    endpoint: row.endpoint,
    p256dh: row.p256dh,
    auth: row.auth,
    userAgent: row.user_agent,
    updatedAt: row.updated_at,
    createdAt: row.created_at,
  };
}

function mapTransport(row: RawTransportRow): OutboundTransportRecord {
  return {
    id: row.id,
    name: row.name,
    kind: row.kind,
    config: parseJson<Record<string, unknown>>(row.config_json, {}),
    secretRef: row.secret_ref,
    secretEnvelopeJson: row.secret_envelope_json ?? null,
    isDefault: toBool(row.is_default),
    enabled: toBool(row.enabled),
    dataResidencyAccepted: toBool(row.data_residency_accepted),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapSuppression(row: RawSuppressionRow): SuppressionRecord {
  return {
    id: row.id,
    email: row.email,
    reason: row.reason,
    source: row.source,
    scopeType: row.scope_type ?? "org",
    scopeId: row.scope_id ?? "",
    expiresAt: row.expires_at,
    releasedAt: row.released_at,
    releasedByUserId: row.released_by_user_id,
    createdAt: row.created_at,
  };
}

function mapTransactionalCredential(
  row: RawTransactionalCredentialRow,
): TransactionalCredentialRecord {
  return {
    id: row.id,
    accountId: row.account_id,
    label: row.label,
    kind: row.kind,
    prefix: row.prefix,
    allowSendLogs: toBool(row.allow_send_logs),
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    lastUsedAt: row.last_used_at,
    createdAt: row.created_at,
  };
}

function mapTransactionalSendLog(row: RawTransactionalSendLogRow): TransactionalSendLogRecord {
  return {
    id: row.id,
    accountId: row.account_id,
    credentialId: row.credential_id,
    fromAddress: row.from_address,
    toCount: Number(row.to_count ?? 1),
    status: row.status,
    transportKind: row.transport_kind,
    errorMessage: row.error_message,
    createdAt: row.created_at,
  };
}

function mapInboundFeedbackQuarantine(
  row: RawInboundFeedbackQuarantineRow,
): InboundFeedbackQuarantineRecord {
  return {
    id: row.id,
    kind: row.kind,
    domainHostname: row.domain_hostname,
    recipientEmail: row.recipient_email,
    reporterEmail: row.reporter_email,
    rawR2Key: row.raw_r2_key,
    summary: parseJson<Record<string, unknown>>(row.summary_json, {}),
    status: row.status,
    reviewedByUserId: row.reviewed_by_user_id,
    createdAt: row.created_at,
  };
}

function mapAuditEd25519Checkpoint(
  row: RawAuditEd25519CheckpointRow,
): AuditEd25519CheckpointRecord {
  return {
    id: row.id,
    lastSeq: Number(row.last_seq ?? 0),
    chainHash: row.chain_hash,
    publicKeyB64: row.public_key_b64,
    signatureB64: row.signature_b64,
    r2Key: row.r2_key,
    createdAt: row.created_at,
  };
}

function mapBackupDownloadTicket(row: RawBackupDownloadTicketRow): BackupDownloadTicketRecord {
  return {
    id: row.id,
    backupId: row.backup_id,
    userId: row.user_id,
    tokenHash: row.token_hash,
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
    createdAt: row.created_at,
  };
}

function mapSoftBounce(row: RawMailSoftBounceRow): MailSoftBounceRecord {
  return {
    id: row.id,
    recipientEmail: row.recipient_email,
    provider: row.provider,
    recordedAt: row.recorded_at,
  };
}

function mapWebhook(row: RawWebhookRow): WebhookSubscriptionRecord {
  return {
    id: row.id,
    ownerUserId: row.owner_user_id,
    url: row.url,
    events: parseJson<string[]>(row.events_json, []),
    includeBody: toBool(row.include_body),
    mailboxId: row.mailbox_id,
    enabled: toBool(row.enabled),
    failureCount: row.failure_count,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapDlpPolicy(row: RawDlpPolicyRow): DlpPolicyRecord {
  return {
    id: row.id,
    name: row.name,
    scopeType: row.scope_type,
    scopeId: row.scope_id,
    rules: parseJson<unknown[]>(row.rules_json, []),
    verdict: row.verdict,
    enabled: toBool(row.enabled),
    priority: row.priority,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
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

function mapRetention(row: RawRetentionRow): RetentionPolicyRecord {
  return {
    id: row.id,
    name: row.name,
    scopeType: row.scope_type,
    scopeId: row.scope_id,
    targetKind: row.target_kind,
    retainDays: row.retain_days,
    enabled: toBool(row.enabled),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapLegalHold(row: RawLegalHoldRow): LegalHoldRecord {
  return {
    id: row.id,
    name: row.name,
    scopeType: row.scope_type,
    scopeId: row.scope_id,
    queryText: row.query_text,
    reason: row.reason,
    createdByUserId: row.created_by_user_id,
    status: row.status,
    releasedByUserId: row.released_by_user_id,
    releaseDisposition: row.release_disposition,
    releasedAt: row.released_at,
    createdAt: row.created_at,
  };
}

function mapAudit(row: RawAuditRow): AuditLogRecord {
  return {
    seq: row.seq,
    actorPseudonym: row.actor_pseudonym,
    agentId: row.agent_id,
    sponsorUserId: row.sponsor_user_id,
    credentialId: row.credential_id,
    action: row.action,
    target: row.target,
    outcome: row.outcome,
    metadata: parseJson<Record<string, unknown>>(row.metadata_json, {}),
    prevHash: row.prev_hash,
    chainHash: row.chain_hash,
    createdAt: row.created_at,
  };
}

function mapAuditCheckpoint(row: RawAuditCheckpointRow): AuditVerificationCheckpointRecord {
  return {
    lastVerifiedSeq: row.last_verified_seq,
    lastVerifiedHash: row.last_verified_hash,
    chainValid: toBool(row.chain_valid),
    entryCount: row.entry_count,
    verifiedAt: row.verified_at,
  };
}

function mapWorkspaceSettings(row: RawWorkspaceSettingsRow): WorkspaceSettingsRecord {
  return {
    id: 1,
    appName: row.app_name,
    logoR2Key: row.logo_r2_key,
    logoMimeType: row.logo_mime_type,
    primaryDomain: row.primary_domain,
    wormJournalingEnabled: toBool(row.worm_journaling_enabled),
    sendingLimitPerMinute: row.sending_limit_per_minute,
    sendingLimitPerHour: row.sending_limit_per_hour,
    sendingLimitPerDay: row.sending_limit_per_day,
    defaultStorageQuotaBytes: row.default_storage_quota_bytes,
    gdprDsarEnabled: toBool(row.gdpr_dsar_enabled),
    updatedAt: row.updated_at,
  };
}

function mapTransactionalAccount(row: RawTransactionalAccountRow): TransactionalAccountRecord {
  return {
    id: row.id,
    name: row.name,
    ownerUserId: row.owner_user_id,
    approvedFrom: parseJson<string[]>(row.approved_from_json, []),
    transportId: row.transport_id,
    rateLimitPerMinute: row.rate_limit_per_minute,
    dailyQuota: row.daily_quota,
    sentToday: row.sent_today,
    disabled: toBool(row.disabled),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapUnknownSendJob(row: RawSendJobRow): UnknownSendJobRecord {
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

function mapUnknownSendResolution(row: RawUnknownSendResolutionRow): UnknownSendResolutionRecord {
  return {
    id: row.id,
    sendJobId: row.send_job_id,
    resolution: row.resolution,
    evidenceNote: row.evidence_note,
    resolvedByUserId: row.resolved_by_user_id,
    createdAt: row.created_at,
  };
}

function mapDmarcQuarantine(row: RawDmarcQuarantineRow): DmarcQuarantineRecord {
  return {
    id: row.id,
    domainHostname: row.domain_hostname,
    rawR2Key: row.raw_r2_key,
    reason: row.reason,
    status: row.status,
    reviewedByUserId: row.reviewed_by_user_id,
    createdAt: row.created_at,
  };
}

function mapWebhookDelivery(row: RawWebhookDeliveryRow): WebhookDeliveryRecord {
  return {
    id: row.id,
    subscriptionId: row.subscription_id,
    eventType: row.event_type,
    payloadJson: row.payload_json,
    status: row.status,
    attempts: row.attempts,
    httpStatus: row.http_status,
    lastError: row.last_error,
    nextAttemptAt: row.next_attempt_at,
    deliveredAt: row.delivered_at,
    createdAt: row.created_at,
  };
}

function mapWormJournalEntry(row: RawWormJournalEntryRow): WormJournalEntryRecord {
  return {
    id: row.id,
    direction: row.direction,
    mailboxId: row.mailbox_id,
    messageId: row.message_id,
    r2Key: row.r2_key,
    contentSha256: row.content_sha256,
    prevManifestHash: row.prev_manifest_hash,
    manifestHash: row.manifest_hash,
    sizeBytes: row.size_bytes,
    createdAt: row.created_at,
  };
}

function mapKekVersion(row: RawKekVersionRow): KekVersionRecord {
  return {
    versionId: row.version_id,
    status: row.status,
    algorithm: row.algorithm,
    activatedAt: row.activated_at,
    retiredAt: row.retired_at,
    createdAt: row.created_at,
  };
}

function mapKekRotationJob(row: RawKekRotationJobRow): KekRotationJobRecord {
  return {
    id: row.id,
    fromVersion: row.from_version,
    toVersion: row.to_version,
    status: row.status,
    totalMailboxes: row.total_mailboxes,
    rotatedMailboxes: row.rotated_mailboxes,
    lastError: row.last_error,
    startedByUserId: row.started_by_user_id,
    createdAt: row.created_at,
    completedAt: row.completed_at,
  };
}

function mapEdiscoveryCase(row: RawEdiscoveryCaseRow): EdiscoveryCaseRecord {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    status: row.status,
    custodianMailboxIds: parseJson<string[]>(row.custodian_mailbox_ids_json, []),
    investigatorUserIds: parseJson<string[]>(row.investigator_user_ids_json, []),
    createdByUserId: row.created_by_user_id,
    sealedAt: row.sealed_at,
    closedAt: row.closed_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapEdiscoverySnapshot(row: RawEdiscoverySnapshotRow): EdiscoverySnapshotRecord {
  return {
    id: row.id,
    caseId: row.case_id,
    queryText: row.query_text,
    legalHoldId: row.legal_hold_id,
    messageCount: row.message_count,
    messageIds: parseJson<string[]>(row.message_ids_json, []),
    createdByUserId: row.created_by_user_id,
    createdAt: row.created_at,
  };
}

function mapEdiscoveryExport(row: RawEdiscoveryExportRow): EdiscoveryExportRecord {
  return {
    id: row.id,
    caseId: row.case_id,
    snapshotId: row.snapshot_id,
    format: row.format,
    omitContent: toBool(row.omit_content),
    status: row.status,
    r2Key: row.r2_key,
    manifestSha256: row.manifest_sha256,
    messageCount: row.message_count,
    sizeBytes: row.size_bytes,
    expiresAt: row.expires_at,
    createdByUserId: row.created_by_user_id,
    createdAt: row.created_at,
  };
}

function mapDsarRequest(row: RawDsarRequestRow): DsarRequestRecord {
  return {
    id: row.id,
    kind: row.kind,
    subjectEmail: row.subject_email,
    subjectUserId: row.subject_user_id,
    status: row.status,
    exemptions: parseJson<DsarExemptionRecord[]>(row.exemptions_json, []),
    exportR2Key: row.export_r2_key,
    manifestSha256: row.manifest_sha256,
    requestedByUserId: row.requested_by_user_id,
    completedAt: row.completed_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapDeletionLedgerEntry(row: RawDeletionLedgerEntryRow): DeletionLedgerEntryRecord {
  return {
    id: row.id,
    dsarRequestId: row.dsar_request_id,
    entityType: row.entity_type,
    entityId: row.entity_id,
    addressHmac: row.address_hmac,
    reason: row.reason,
    signatureHex: row.signature_hex,
    createdAt: row.created_at,
  };
}

function mapErasedAddressReservation(
  row: RawErasedAddressReservationRow,
): ErasedAddressReservationRecord {
  return {
    addressHmac: row.address_hmac,
    dsarRequestId: row.dsar_request_id,
    releasedAt: row.released_at,
    releasedByUserId: row.released_by_user_id,
    createdAt: row.created_at,
  };
}

function mapSiemDestination(row: RawSiemDestinationRow): SiemDestinationRecord {
  return {
    id: row.id,
    name: row.name,
    url: row.url,
    secretEnvelopeJson: row.secret_envelope_json,
    enabled: toBool(row.enabled),
    lastSeqDelivered: row.last_seq_delivered,
    lastDeliveredAt: row.last_delivered_at,
    failureCount: row.failure_count,
    createdByUserId: row.created_by_user_id,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapSiemDelivery(row: RawSiemDeliveryRow): SiemDeliveryRecord {
  return {
    id: row.id,
    destinationId: row.destination_id,
    fromSeq: row.from_seq,
    toSeq: row.to_seq,
    status: row.status,
    httpStatus: row.http_status,
    attempts: row.attempts,
    lastError: row.last_error,
    createdAt: row.created_at,
    deliveredAt: row.delivered_at,
  };
}

function mapAnomalyRule(row: RawSecurityAnomalyRuleRow): SecurityAnomalyRuleRecord {
  return {
    id: row.id,
    name: row.name,
    metric: row.metric,
    threshold: row.threshold,
    windowMinutes: row.window_minutes,
    severity: row.severity,
    enabled: toBool(row.enabled),
    notifyWebhookId: row.notify_webhook_id,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapSecurityAlert(row: RawSecurityAlertRow): SecurityAlertRecord {
  return {
    id: row.id,
    ruleId: row.rule_id,
    severity: row.severity,
    title: row.title,
    details: parseJson<Record<string, unknown>>(row.details_json, {}),
    status: row.status,
    acknowledgedByUserId: row.acknowledged_by_user_id,
    resolvedByUserId: row.resolved_by_user_id,
    resolvedAt: row.resolved_at,
    createdAt: row.created_at,
  };
}

function mapDeadLetterJob(row: RawDeadLetterJobRow): DeadLetterJobRecord {
  return {
    id: row.id,
    queueName: row.queue_name,
    payloadJson: row.payload_json,
    errorMessage: row.error_message,
    status: row.status,
    resolvedByUserId: row.resolved_by_user_id,
    resolvedAt: row.resolved_at,
    createdAt: row.created_at,
  };
}

function mapBackupRun(row: RawBackupRunRow): BackupRunRecord {
  return {
    id: row.id,
    kind: row.kind,
    status: row.status,
    r2Prefix: row.r2_prefix,
    manifestKey: row.manifest_key,
    manifestSha256: row.manifest_sha256,
    chunkCount: row.chunk_count,
    rowCount: row.row_count,
    totalBytes: row.total_bytes,
    verifiedAt: row.verified_at,
    createdByUserId: row.created_by_user_id,
    createdAt: row.created_at,
    completedAt: row.completed_at,
  };
}

function mapBackupSchedule(row: RawBackupScheduleRow): BackupScheduleRecord {
  return {
    id: 1,
    enabled: toBool(row.enabled),
    cadence: row.cadence,
    hourUtc: row.hour_utc,
    retentionCount: row.retention_count,
    lastRunAt: row.last_run_at,
    updatedAt: row.updated_at,
  };
}

function messageMatchesQueryText(msg: RawRetentionMessageRow, queryText: string): boolean {
  const needle = queryText.trim().toLowerCase();
  if (!needle) return true;
  const haystack =
    `${msg.subject}\n${msg.text_body}\n${msg.from_address}\n${msg.to_json}`.toLowerCase();
  return haystack.includes(needle);
}

function isMessageProtectedByHolds(
  msg: RawRetentionMessageRow,
  activeHolds: LegalHoldRecord[],
  snapshotProtectedMessageIds: Set<string>,
): boolean {
  if (snapshotProtectedMessageIds.has(msg.id)) {
    return true;
  }
  for (const hold of activeHolds) {
    if (hold.status !== "active") continue;
    if (hold.scopeType === "org") {
      return true;
    }
    if (hold.scopeType === "mailbox") {
      const targets = hold.scopeId
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      if (targets.includes(msg.mailbox_id)) {
        return true;
      }
    } else if (hold.scopeType === "message") {
      const targets = hold.scopeId
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      if (targets.includes(msg.id)) {
        return true;
      }
    } else if (hold.scopeType === "query") {
      const targets = hold.scopeId
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      if (targets.length > 0 && !targets.includes(msg.mailbox_id)) {
        continue;
      }
      if (!hold.queryText || messageMatchesQueryText(msg, hold.queryText)) {
        return true;
      }
    }
  }
  return false;
}

function isAuditPrevHashUniqueError(err: unknown): boolean {
  const message = err instanceof Error ? err.message : String(err);
  return /UNIQUE constraint failed|idx_audit_log_prev_hash_unique|SQLITE_CONSTRAINT_UNIQUE/i.test(
    message,
  );
}

function normalizeDetailsJson(details?: string): string {
  if (!details || details.trim().length === 0) return "{}";
  try {
    JSON.parse(details);
    return details;
  } catch {
    return JSON.stringify({ details });
  }
}

function normalizeUtcIso(value: string | null | undefined): string | null {
  if (!value) return null;
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) return value;
  return new Date(parsed).toISOString();
}

async function computeChainHash(input: {
  prevHash: string;
  actorPseudonym: string;
  agentId: string | null;
  sponsorUserId: string | null;
  credentialId: string | null;
  action: string;
  target: string;
  outcome: string;
  metadataJson: string;
  createdAt: string;
}): Promise<string> {
  return sha256Hex(
    [
      input.prevHash,
      input.actorPseudonym,
      input.agentId ?? "",
      input.sponsorUserId ?? "",
      input.credentialId ?? "",
      input.action,
      input.target,
      input.outcome,
      input.metadataJson,
      input.createdAt,
    ].join("|"),
  );
}

export class IdpOpsRepository {
  readonly #db: D1Database;

  constructor(db: D1Database) {
    this.#db = db;
  }

  // ---- OIDC / SAML IdP ----

  async createIdpApp(input: {
    id?: string;
    name: string;
    slug: string;
    description?: string;
    protocol: "oidc" | "saml2";
    clientType?: "confidential" | "public";
    launchUrl?: string;
    clientId?: string | null;
    clientSecretEnvelopeJson?: string | null;
    redirectUris?: string[];
    allowedGrants?: string[];
    allowedScopes?: string[];
    samlAcsUrl?: string | null;
    samlEntityId?: string | null;
    mfaPolicy?: IdpApplicationRecord["mfaPolicy"];
    accessPolicy?: "all_users" | "restricted";
    assignedGroups?: string[];
  }): Promise<IdpApplicationRecord> {
    const id = input.id ?? createId("app");
    const now = nowIso();
    const resolvedClientType =
      input.clientType ?? (input.clientSecretEnvelopeJson ? "confidential" : "public");
    const resolvedAccessPolicy = input.accessPolicy ?? "all_users";
    await this.#db
      .prepare(
        `INSERT INTO idp_applications (
          id, name, slug, description, protocol, client_type, launch_url, client_id, client_secret_envelope_json,
          redirect_uris_json, allowed_grants_json, allowed_scopes_json, saml_acs_url, saml_entity_id,
          mfa_policy, access_policy, assigned_groups_json, disabled, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
      )
      .bind(
        id,
        input.name.trim(),
        input.slug.trim().toLowerCase(),
        input.description ?? "",
        input.protocol,
        resolvedClientType,
        input.launchUrl ?? "",
        input.clientId ?? null,
        input.clientSecretEnvelopeJson ?? null,
        JSON.stringify(input.redirectUris ?? []),
        JSON.stringify(input.allowedGrants ?? ["authorization_code", "refresh_token"]),
        JSON.stringify(input.allowedScopes ?? ["openid", "profile", "email"]),
        input.samlAcsUrl ?? null,
        input.samlEntityId ?? null,
        input.mfaPolicy ?? "mfa-required",
        resolvedAccessPolicy,
        JSON.stringify(input.assignedGroups ?? []),
        now,
        now,
      )
      .run();
    const app = await this.getIdpAppById(id);
    if (!app) throw new Error("Failed to load created IdP application.");
    return app;
  }

  async getIdpAppById(id: string): Promise<IdpApplicationRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM idp_applications WHERE id = ?")
      .bind(id)
      .first<RawIdpAppRow>();
    return row ? mapIdpApp(row) : null;
  }

  async getIdpAppByClientId(clientId: string): Promise<IdpApplicationRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM idp_applications WHERE client_id = ?")
      .bind(clientId)
      .first<RawIdpAppRow>();
    return row ? mapIdpApp(row) : null;
  }

  async listIdpApps(): Promise<IdpApplicationRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM idp_applications ORDER BY name ASC")
      .all<RawIdpAppRow>();
    return results.map(mapIdpApp);
  }

  async updateIdpApp(
    id: string,
    patch: {
      name?: string;
      description?: string;
      clientType?: "confidential" | "public";
      clientSecretEnvelopeJson?: string | null;
      launchUrl?: string;
      redirectUris?: string[];
      allowedGrants?: string[];
      allowedScopes?: string[];
      samlAcsUrl?: string | null;
      samlEntityId?: string | null;
      mfaPolicy?: IdpApplicationRecord["mfaPolicy"];
      accessPolicy?: "all_users" | "restricted";
      assignedGroups?: string[];
      disabled?: boolean;
    },
  ): Promise<IdpApplicationRecord | null> {
    const existing = await this.getIdpAppById(id);
    if (!existing) return null;

    const sets: string[] = [];
    const params: unknown[] = [];

    if (patch.name !== undefined) {
      sets.push("name = ?");
      params.push(patch.name.trim());
    }
    if (patch.description !== undefined) {
      sets.push("description = ?");
      params.push(patch.description);
    }
    if (patch.clientType !== undefined) {
      sets.push("client_type = ?");
      params.push(patch.clientType);
    }
    if (patch.clientSecretEnvelopeJson !== undefined) {
      sets.push("client_secret_envelope_json = ?");
      params.push(patch.clientSecretEnvelopeJson);
    }
    if (patch.launchUrl !== undefined) {
      sets.push("launch_url = ?");
      params.push(patch.launchUrl);
    }
    if (patch.redirectUris !== undefined) {
      sets.push("redirect_uris_json = ?");
      params.push(JSON.stringify(patch.redirectUris));
    }
    if (patch.allowedGrants !== undefined) {
      sets.push("allowed_grants_json = ?");
      params.push(JSON.stringify(patch.allowedGrants));
    }
    if (patch.allowedScopes !== undefined) {
      sets.push("allowed_scopes_json = ?");
      params.push(JSON.stringify(patch.allowedScopes));
    }
    if (patch.samlAcsUrl !== undefined) {
      sets.push("saml_acs_url = ?");
      params.push(patch.samlAcsUrl);
    }
    if (patch.samlEntityId !== undefined) {
      sets.push("saml_entity_id = ?");
      params.push(patch.samlEntityId);
    }
    if (patch.mfaPolicy !== undefined) {
      sets.push("mfa_policy = ?");
      params.push(patch.mfaPolicy);
    }
    if (patch.accessPolicy !== undefined) {
      sets.push("access_policy = ?");
      params.push(patch.accessPolicy);
    }
    if (patch.assignedGroups !== undefined) {
      sets.push("assigned_groups_json = ?");
      params.push(JSON.stringify(patch.assignedGroups));
    }
    if (patch.disabled !== undefined) {
      sets.push("disabled = ?");
      params.push(fromBool(patch.disabled));
    }

    sets.push("updated_at = ?");
    params.push(nowIso());
    params.push(id);

    await this.#db
      .prepare(`UPDATE idp_applications SET ${sets.join(", ")} WHERE id = ?`)
      .bind(...params)
      .run();

    return this.getIdpAppById(id);
  }

  // ---- First-Class Workspace Groups / Teams (backed by scim_groups) ----

  async #resolveValidActiveUserIds(userIds: string[]): Promise<string[]> {
    const unique = Array.from(new Set(userIds.map((u) => u.trim()).filter((u) => u.length > 0)));
    if (unique.length === 0) return [];
    const validSet = new Set<string>();
    const chunkSize = 50;
    for (let i = 0; i < unique.length; i += chunkSize) {
      const chunk = unique.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(",");
      const { results } = await this.#db
        .prepare(`SELECT id FROM users WHERE disabled = 0 AND id IN (${placeholders})`)
        .bind(...chunk)
        .all<{ id: string }>();
      for (const row of results) {
        validSet.add(row.id);
      }
    }
    return unique.filter((id) => validSet.has(id)).sort();
  }

  async syncWorkspaceGroupLinks(groupId: string): Promise<void> {
    const group = await this.#db
      .prepare(
        `SELECT id, linked_distribution_list_id, linked_chat_channel_id
         FROM scim_groups
         WHERE id = ?`,
      )
      .bind(groupId)
      .first<{
        id: string;
        linked_distribution_list_id: string | null;
        linked_chat_channel_id: string | null;
      }>();
    if (!group) return;
    if (!group.linked_distribution_list_id && !group.linked_chat_channel_id) return;

    const { results: members } = await this.#db
      .prepare(
        `SELECT u.id, u.email
         FROM scim_group_members gm
         INNER JOIN users u ON u.id = gm.user_id
         WHERE gm.group_id = ? AND u.disabled = 0
         ORDER BY u.id ASC`,
      )
      .bind(groupId)
      .all<{ id: string; email: string }>();
    if (members.length === 0) return;

    const now = nowIso();
    const statements: D1PreparedStatement[] = [];

    if (group.linked_distribution_list_id) {
      for (const member of members) {
        const email = member.email.trim().toLowerCase();
        if (!email) continue;
        statements.push(
          this.#db
            .prepare(
              `INSERT OR IGNORE INTO distribution_list_members (
                list_id, member_type, member_value, can_send, added_at
              ) VALUES (?, 'email', ?, 1, ?)`,
            )
            .bind(group.linked_distribution_list_id, email, now),
        );
      }
    }

    if (group.linked_chat_channel_id) {
      for (const member of members) {
        statements.push(
          this.#db
            .prepare(
              `INSERT OR IGNORE INTO chat_channel_members (
                channel_id, user_id, role, muted, joined_at
              ) VALUES (?, ?, 'member', 0, ?)`,
            )
            .bind(group.linked_chat_channel_id, member.id, now),
        );
      }
    }

    const chunkSize = 50;
    for (let i = 0; i < statements.length; i += chunkSize) {
      await this.#db.batch(statements.slice(i, i + chunkSize));
    }
  }

  async listWorkspaceGroups(): Promise<WorkspaceGroupRecord[]> {
    const { results: rows } = await this.#db
      .prepare("SELECT * FROM scim_groups ORDER BY display_name ASC")
      .all<RawWorkspaceGroupRow>();
    if (rows.length === 0) return [];

    const { results: memberRows } = await this.#db
      .prepare("SELECT group_id, user_id FROM scim_group_members ORDER BY user_id ASC")
      .all<{ group_id: string; user_id: string }>();

    const membersByGroup = new Map<string, string[]>();
    for (const m of memberRows) {
      const list = membersByGroup.get(m.group_id);
      if (list) {
        list.push(m.user_id);
      } else {
        membersByGroup.set(m.group_id, [m.user_id]);
      }
    }

    return rows.map((row) => mapWorkspaceGroup(row, membersByGroup.get(row.id) ?? []));
  }

  async getWorkspaceGroupById(id: string): Promise<WorkspaceGroupRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM scim_groups WHERE id = ?")
      .bind(id)
      .first<RawWorkspaceGroupRow>();
    if (!row) return null;

    const { results: memberRows } = await this.#db
      .prepare("SELECT user_id FROM scim_group_members WHERE group_id = ? ORDER BY user_id ASC")
      .bind(id)
      .all<{ user_id: string }>();

    return mapWorkspaceGroup(
      row,
      memberRows.map((m) => m.user_id),
    );
  }

  async createWorkspaceGroup(input: {
    displayName: string;
    description?: string;
    memberUserIds?: string[];
    linkedDistributionListId?: string | null;
    linkedChatChannelId?: string | null;
  }): Promise<WorkspaceGroupRecord> {
    const id = createId("grp");
    const now = nowIso();
    const etag = `W/"${createId("etag")}"`;
    const validMemberIds = await this.#resolveValidActiveUserIds(input.memberUserIds ?? []);
    const linkedDistributionListId = input.linkedDistributionListId?.trim() || null;
    const linkedChatChannelId = input.linkedChatChannelId?.trim() || null;

    const statements: D1PreparedStatement[] = [
      this.#db
        .prepare(
          `INSERT INTO scim_groups (
            id, external_id, display_name, description, etag,
            linked_distribution_list_id, linked_chat_channel_id,
            created_at, updated_at
          ) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          id,
          input.displayName.trim(),
          (input.description ?? "").trim(),
          etag,
          linkedDistributionListId,
          linkedChatChannelId,
          now,
          now,
        ),
    ];

    for (const userId of validMemberIds) {
      statements.push(
        this.#db
          .prepare(
            "INSERT OR IGNORE INTO scim_group_members (group_id, user_id, added_at) VALUES (?, ?, ?)",
          )
          .bind(id, userId, now),
      );
    }

    const chunkSize = 50;
    for (let i = 0; i < statements.length; i += chunkSize) {
      await this.#db.batch(statements.slice(i, i + chunkSize));
    }

    await this.syncWorkspaceGroupLinks(id);

    const created = await this.getWorkspaceGroupById(id);
    if (!created) throw new Error("Failed to load created workspace group.");
    return created;
  }

  async updateWorkspaceGroup(
    id: string,
    patch: {
      displayName?: string;
      description?: string;
      linkedDistributionListId?: string | null;
      linkedChatChannelId?: string | null;
    },
  ): Promise<WorkspaceGroupRecord | null> {
    const existing = await this.getWorkspaceGroupById(id);
    if (!existing) return null;

    const now = nowIso();
    const etag = `W/"${createId("etag")}"`;
    const nextDisplayName =
      patch.displayName !== undefined ? patch.displayName.trim() : existing.displayName;
    const nextDescription =
      patch.description !== undefined ? patch.description.trim() : existing.description;
    const nextLinkedDlId =
      patch.linkedDistributionListId !== undefined
        ? patch.linkedDistributionListId?.trim() || null
        : existing.linkedDistributionListId;
    const nextLinkedChannelId =
      patch.linkedChatChannelId !== undefined
        ? patch.linkedChatChannelId?.trim() || null
        : existing.linkedChatChannelId;

    await this.#db
      .prepare(
        `UPDATE scim_groups
         SET display_name = ?,
             description = ?,
             linked_distribution_list_id = ?,
             linked_chat_channel_id = ?,
             etag = ?,
             updated_at = ?
         WHERE id = ?`,
      )
      .bind(nextDisplayName, nextDescription, nextLinkedDlId, nextLinkedChannelId, etag, now, id)
      .run();

    await this.syncWorkspaceGroupLinks(id);

    return this.getWorkspaceGroupById(id);
  }

  async setWorkspaceGroupMembers(
    id: string,
    memberUserIds: string[],
  ): Promise<WorkspaceGroupRecord | null> {
    const existing = await this.getWorkspaceGroupById(id);
    if (!existing) return null;

    const validMemberIds = await this.#resolveValidActiveUserIds(memberUserIds);
    const now = nowIso();
    const etag = `W/"${createId("etag")}"`;

    const statements: D1PreparedStatement[] = [
      this.#db.prepare("DELETE FROM scim_group_members WHERE group_id = ?").bind(id),
      this.#db
        .prepare("UPDATE scim_groups SET etag = ?, updated_at = ? WHERE id = ?")
        .bind(etag, now, id),
    ];

    for (const userId of validMemberIds) {
      statements.push(
        this.#db
          .prepare(
            "INSERT OR IGNORE INTO scim_group_members (group_id, user_id, added_at) VALUES (?, ?, ?)",
          )
          .bind(id, userId, now),
      );
    }

    const chunkSize = 50;
    for (let i = 0; i < statements.length; i += chunkSize) {
      await this.#db.batch(statements.slice(i, i + chunkSize));
    }

    await this.syncWorkspaceGroupLinks(id);

    return this.getWorkspaceGroupById(id);
  }

  async deleteWorkspaceGroup(id: string): Promise<boolean> {
    const existing = await this.#db
      .prepare("SELECT id FROM scim_groups WHERE id = ?")
      .bind(id)
      .first<{ id: string }>();
    if (!existing) return false;

    const batchResults = await this.#db.batch([
      this.#db
        .prepare("DELETE FROM mailbox_grants WHERE grantee_type = 'group' AND grantee_id = ?")
        .bind(id),
      this.#db
        .prepare("DELETE FROM calendar_grants WHERE grantee_type = 'group' AND grantee_id = ?")
        .bind(id),
      this.#db
        .prepare("DELETE FROM address_book_grants WHERE grantee_type = 'group' AND grantee_id = ?")
        .bind(id),
      this.#db.prepare("DELETE FROM scim_groups WHERE id = ?").bind(id),
    ]);
    const deleteRes = batchResults[batchResults.length - 1];
    return (deleteRes?.meta.changes ?? 0) > 0;
  }

  async recordIdpConsent(input: {
    id?: string;
    appId: string;
    userId: string;
    scopes: string[];
    audience?: string;
    mailboxAllowlist?: string[];
    grantedAt?: string;
  }): Promise<IdpConsentRecord> {
    const id = input.id ?? createId("cns");
    const grantedAt = input.grantedAt ?? nowIso();
    await this.#db
      .prepare(
        `INSERT INTO idp_consents (
          id, app_id, user_id, scopes_json, audience, mailbox_allowlist_json, granted_at, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .bind(
        id,
        input.appId,
        input.userId,
        JSON.stringify(input.scopes),
        input.audience ?? "",
        JSON.stringify(input.mailboxAllowlist ?? []),
        grantedAt,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM idp_consents WHERE id = ?")
      .bind(id)
      .first<RawIdpConsentRow>();
    if (!row) throw new Error("Failed to load recorded IdP consent.");
    return mapIdpConsent(row);
  }

  async getLatestIdpConsent(appId: string, userId: string): Promise<IdpConsentRecord | null> {
    const row = await this.#db
      .prepare(
        `SELECT * FROM idp_consents
         WHERE app_id = ? AND user_id = ? AND revoked_at IS NULL
         ORDER BY granted_at DESC, rowid DESC
         LIMIT 1`,
      )
      .bind(appId, userId)
      .first<RawIdpConsentRow>();
    return row ? mapIdpConsent(row) : null;
  }

  async createAuthCode(input: {
    id?: string;
    appId: string;
    userId: string;
    codeHash: string;
    redirectUri: string;
    scopes: string[];
    audience?: string;
    mailboxAllowlist?: string[];
    consentId?: string | null;
    codeChallenge: string;
    codeChallengeMethod?: string;
    nonce?: string | null;
    authTime: number;
    amr?: string[];
    acr?: string;
    expiresAt: string;
  }): Promise<IdpAuthCodeRecord> {
    const id = input.id ?? createId("acd");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO idp_auth_codes (
          id, app_id, user_id, code_hash, redirect_uri, scopes_json, audience,
          mailbox_allowlist_json, consent_id, code_challenge,
          code_challenge_method, nonce, auth_time, amr_json, acr, expires_at, consumed_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      )
      .bind(
        id,
        input.appId,
        input.userId,
        input.codeHash,
        input.redirectUri,
        JSON.stringify(input.scopes),
        input.audience ?? "",
        JSON.stringify(input.mailboxAllowlist ?? []),
        input.consentId ?? null,
        input.codeChallenge,
        input.codeChallengeMethod ?? "S256",
        input.nonce ?? null,
        input.authTime,
        JSON.stringify(input.amr ?? []),
        input.acr ?? "urn:tower:acr:basic",
        input.expiresAt,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM idp_auth_codes WHERE id = ?")
      .bind(id)
      .first<RawAuthCodeRow>();
    if (!row) throw new Error("Failed to load created auth code.");
    return mapAuthCode(row);
  }

  /** Alias for `createAuthCode`. */
  async createIdpAuthCode(
    input: Parameters<IdpOpsRepository["createAuthCode"]>[0],
  ): Promise<IdpAuthCodeRecord> {
    return this.createAuthCode(input);
  }

  /**
   * Non-consuming auth code lookup so callers can validate `client_id`, `redirect_uri`,
   * and PKCE S256 BEFORE consuming via `consumeIdpAuthCodeByIdAtomic` (SEC-02).
   */
  async getIdpAuthCodeByHash(codeHash: string): Promise<IdpAuthCodeRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM idp_auth_codes WHERE code_hash = ?")
      .bind(codeHash)
      .first<RawAuthCodeRow>();
    return row ? mapAuthCode(row) : null;
  }

  /**
   * Atomically consumes an authorization code by ID (`changes === 1`) (SEC-02).
   */
  async consumeIdpAuthCodeByIdAtomic(id: string, now: string = nowIso()): Promise<boolean> {
    const res = await this.#db
      .prepare(
        "UPDATE idp_auth_codes SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL AND expires_at > ?",
      )
      .bind(now, id, now)
      .run();
    return (res.meta.changes ?? 0) === 1;
  }

  async consumeAuthCode(
    codeHash: string,
    now: string = nowIso(),
  ): Promise<IdpAuthCodeRecord | null> {
    const row = await this.#db
      .prepare(
        "SELECT * FROM idp_auth_codes WHERE code_hash = ? AND consumed_at IS NULL AND expires_at > ?",
      )
      .bind(codeHash, now)
      .first<RawAuthCodeRow>();
    if (!row) return null;
    const res = await this.#db
      .prepare("UPDATE idp_auth_codes SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL")
      .bind(now, row.id)
      .run();
    if ((res.meta.changes ?? 0) === 0) return null;
    return mapAuthCode({ ...row, consumed_at: now });
  }

  async createToken(input: CreateIdpTokenInput): Promise<IdpTokenRecord> {
    const id = input.id ?? createId("tok");
    const familyId = input.familyId ?? createId("fam");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO idp_tokens (
          id, app_id, user_id, session_id, token_type, token_hash, family_id, audience,
          scopes_json, mailbox_allowlist_json, expires_at, revoked_at, rotated_to_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)`,
      )
      .bind(
        id,
        input.appId,
        input.userId,
        input.sessionId ?? null,
        input.tokenType,
        input.tokenHash,
        familyId,
        input.audience,
        JSON.stringify(input.scopes),
        JSON.stringify(input.mailboxAllowlist ?? []),
        input.expiresAt,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM idp_tokens WHERE id = ?")
      .bind(id)
      .first<RawTokenRow>();
    if (!row) throw new Error("Failed to load created IdP token.");
    return mapToken(row);
  }

  /** Alias for `createToken`. */
  async createIdpToken(input: CreateIdpTokenInput): Promise<IdpTokenRecord> {
    return this.createToken(input);
  }

  /**
   * Atomically revokes and rotates a refresh token (`changes === 1`) so concurrent refreshes cannot double-mint (SEC-02).
   */
  async rotateIdpRefreshTokenAtomic(
    oldTokenId: string,
    newTokenId: string,
    now: string = nowIso(),
  ): Promise<boolean> {
    const res = await this.#db
      .prepare(
        "UPDATE idp_tokens SET revoked_at = ?, rotated_to_id = ? WHERE id = ? AND revoked_at IS NULL",
      )
      .bind(now, newTokenId, oldTokenId)
      .run();
    return (res.meta.changes ?? 0) === 1;
  }

  /**
   * Atomically revokes/rotates `oldRefreshTokenId` AND inserts the replacement access token
   * (plus optional rotated refresh token) inside ONE D1 `batch()` transaction (SEC-02).
   * If a concurrent replay already revoked or rotated `oldRefreshTokenId`, the conditional
   * `INSERT ... SELECT ... WHERE EXISTS` inserts 0 rows so no orphaned replacement tokens survive.
   */
  async rotateAndInsertIdpTokensAtomic(
    oldRefreshTokenId: string,
    newAccessToken: CreateIdpTokenInput,
    newRefreshToken?: CreateIdpTokenInput | null,
    now: string = nowIso(),
  ): Promise<{ rotated: boolean; accessTokenId: string; refreshTokenId: string | null }> {
    const accessTokenId = newAccessToken.id ?? createId("tok");
    const refreshTokenId = newRefreshToken ? (newRefreshToken.id ?? createId("tok")) : null;
    const rotatedToId = refreshTokenId ?? accessTokenId;

    const buildConditionalInsert = (
      tokenId: string,
      input: CreateIdpTokenInput,
    ): D1PreparedStatement =>
      this.#db
        .prepare(
          `INSERT INTO idp_tokens (
            id, app_id, user_id, session_id, token_type, token_hash, family_id, audience,
            scopes_json, mailbox_allowlist_json, expires_at, revoked_at, rotated_to_id, created_at
          )
          SELECT ?, ?, ?, ?, ?, ?, COALESCE(?, family_id), ?, ?, ?, ?, NULL, NULL, ?
          FROM idp_tokens
          WHERE id = ? AND rotated_to_id = ? AND revoked_at IS NOT NULL`,
        )
        .bind(
          tokenId,
          input.appId,
          input.userId,
          input.sessionId ?? null,
          input.tokenType,
          input.tokenHash,
          input.familyId ?? null,
          input.audience,
          JSON.stringify(input.scopes),
          JSON.stringify(input.mailboxAllowlist ?? []),
          input.expiresAt,
          now,
          oldRefreshTokenId,
          rotatedToId,
        );

    const statements: D1PreparedStatement[] = [
      this.#db
        .prepare(
          `UPDATE idp_tokens
           SET revoked_at = ?, rotated_to_id = ?
           WHERE id = ? AND token_type = 'refresh' AND revoked_at IS NULL AND expires_at > ?`,
        )
        .bind(now, rotatedToId, oldRefreshTokenId, now),
      buildConditionalInsert(accessTokenId, newAccessToken),
    ];

    if (newRefreshToken && refreshTokenId) {
      statements.push(buildConditionalInsert(refreshTokenId, newRefreshToken));
    }

    const results = await this.#db.batch(statements);
    const rotated = (results[0]?.meta.changes ?? 0) === 1;
    return {
      rotated,
      accessTokenId,
      refreshTokenId,
    };
  }

  async getTokenByHash(tokenHash: string): Promise<IdpTokenRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM idp_tokens WHERE token_hash = ?")
      .bind(tokenHash)
      .first<RawTokenRow>();
    return row ? mapToken(row) : null;
  }

  async revokeTokenFamily(familyId: string): Promise<number> {
    const res = await this.#db
      .prepare("UPDATE idp_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL")
      .bind(nowIso(), familyId)
      .run();
    return res.meta.changes ?? 0;
  }

  // ---- Push Subscriptions (20-device per-user LRU cap & cross-user ownership guard) ----

  async upsertPushSubscription(
    userId: string,
    input: { endpoint: string; p256dh: string; auth: string; userAgent?: string; now?: string },
  ): Promise<{ subscription: PushSubscriptionRecord; evictedCount: number }> {
    const now = input.now ?? nowIso();
    const existing = await this.#db
      .prepare("SELECT * FROM push_subscriptions WHERE endpoint = ?")
      .bind(input.endpoint)
      .first<RawPushRow>();

    if (existing && existing.user_id !== userId) {
      throw new PushEndpointOwnershipError();
    }

    if (existing) {
      await this.#db
        .prepare(
          `UPDATE push_subscriptions
           SET p256dh = ?, auth = ?, user_agent = ?, updated_at = ?
           WHERE id = ? AND user_id = ?`,
        )
        .bind(
          input.p256dh,
          input.auth,
          input.userAgent ?? existing.user_agent,
          now,
          existing.id,
          userId,
        )
        .run();
      const updated = await this.#db
        .prepare("SELECT * FROM push_subscriptions WHERE id = ?")
        .bind(existing.id)
        .first<RawPushRow>();
      if (!updated) throw new Error("Failed to load updated push subscription.");
      return { subscription: mapPush(updated), evictedCount: 0 };
    }

    const id = createId("psh");
    await this.#db
      .prepare(
        `INSERT INTO push_subscriptions (id, user_id, endpoint, p256dh, auth, user_agent, updated_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(id, userId, input.endpoint, input.p256dh, input.auth, input.userAgent ?? "", now, now)
      .run();

    // Enforce strict 20-device per-user LRU cap (evict oldest by updated_at, then rowid)
    const { results: overflow } = await this.#db
      .prepare(
        `SELECT id FROM push_subscriptions
         WHERE user_id = ?
         ORDER BY updated_at DESC, rowid DESC
         LIMIT -1 OFFSET ?`,
      )
      .bind(userId, MAIL_LIMITS.maxPushSubscriptionsPerUser)
      .all<{ id: string }>();

    let evictedCount = 0;
    if (overflow.length > 0) {
      const placeholders = overflow.map(() => "?").join(",");
      const del = await this.#db
        .prepare(`DELETE FROM push_subscriptions WHERE id IN (${placeholders})`)
        .bind(...overflow.map((o) => o.id))
        .run();
      evictedCount = del.meta.changes ?? 0;
    }

    const created = await this.#db
      .prepare("SELECT * FROM push_subscriptions WHERE id = ?")
      .bind(id)
      .first<RawPushRow>();
    if (!created) throw new Error("Failed to load created push subscription.");
    return { subscription: mapPush(created), evictedCount };
  }

  async listPushSubscriptions(userId: string): Promise<PushSubscriptionRecord[]> {
    const { results } = await this.#db
      .prepare(
        "SELECT * FROM push_subscriptions WHERE user_id = ? ORDER BY updated_at DESC, rowid DESC",
      )
      .bind(userId)
      .all<RawPushRow>();
    return results.map(mapPush);
  }

  async deletePushSubscription(userId: string, endpoint: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM push_subscriptions WHERE user_id = ? AND endpoint = ?")
      .bind(userId, endpoint)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async prunePushSubscriptionByEndpoint(endpoint: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM push_subscriptions WHERE endpoint = ?")
      .bind(endpoint)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  // ---- Outbound Transports, Suppressions & Webhooks ----

  async createOutboundTransport(input: {
    id?: string;
    name: string;
    kind: OutboundTransportRecord["kind"];
    config?: Record<string, unknown>;
    secretRef?: string | null;
    secretEnvelopeJson?: string | null;
    isDefault?: boolean;
    dataResidencyAccepted?: boolean;
  }): Promise<OutboundTransportRecord> {
    const id = input.id ?? createId("trn");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO outbound_transports (
          id, name, kind, config_json, secret_ref, secret_envelope_json, is_default, enabled, data_residency_accepted, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`,
      )
      .bind(
        id,
        input.name.trim(),
        input.kind,
        JSON.stringify(input.config ?? {}),
        input.secretRef ?? null,
        input.secretEnvelopeJson ?? null,
        fromBool(Boolean(input.isDefault)),
        fromBool(Boolean(input.dataResidencyAccepted)),
        now,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM outbound_transports WHERE id = ?")
      .bind(id)
      .first<RawTransportRow>();
    if (!row) throw new Error("Failed to load outbound transport.");
    return mapTransport(row);
  }

  async listOutboundTransports(): Promise<OutboundTransportRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM outbound_transports ORDER BY is_default DESC, name ASC")
      .all<RawTransportRow>();
    return results.map(mapTransport);
  }

  async updateOutboundTransport(
    id: string,
    patch: {
      name?: string;
      config?: Record<string, unknown>;
      secretRef?: string | null;
      secretEnvelopeJson?: string | null;
      isDefault?: boolean;
      enabled?: boolean;
      dataResidencyAccepted?: boolean;
    },
  ): Promise<OutboundTransportRecord | null> {
    const existing = await this.#db
      .prepare("SELECT * FROM outbound_transports WHERE id = ?")
      .bind(id)
      .first<RawTransportRow>();
    if (!existing) return null;
    const now = nowIso();
    const nextConfigJson =
      patch.config !== undefined ? JSON.stringify(patch.config) : existing.config_json;
    await this.#db
      .prepare(
        `UPDATE outbound_transports SET
          name = ?,
          config_json = ?,
          secret_ref = ?,
          secret_envelope_json = ?,
          is_default = ?,
          enabled = ?,
          data_residency_accepted = ?,
          updated_at = ?
        WHERE id = ?`,
      )
      .bind(
        patch.name !== undefined ? patch.name.trim() : existing.name,
        nextConfigJson,
        patch.secretRef !== undefined ? patch.secretRef : existing.secret_ref,
        patch.secretEnvelopeJson !== undefined
          ? patch.secretEnvelopeJson
          : existing.secret_envelope_json,
        fromBool(patch.isDefault ?? toBool(existing.is_default)),
        fromBool(patch.enabled ?? toBool(existing.enabled)),
        fromBool(patch.dataResidencyAccepted ?? toBool(existing.data_residency_accepted)),
        now,
        id,
      )
      .run();
    const updated = await this.#db
      .prepare("SELECT * FROM outbound_transports WHERE id = ?")
      .bind(id)
      .first<RawTransportRow>();
    return updated ? mapTransport(updated) : null;
  }

  /**
   * Upserts a suppression entry while atomically preserving active stronger `manual`/`admin`
   * suppressions (and permanent `hard_bounce`/`complaint` against `soft_bounce` downgrades)
   * unless the caller explicitly supplies a `manual`/`admin` source or reason (SEC-07).
   */
  async upsertSuppression(input: {
    email: string;
    reason: SuppressionRecord["reason"];
    source?: string;
    scopeType?: string;
    scopeId?: string;
    expiresAt?: string | null;
  }): Promise<SuppressionRecord> {
    const id = createId("sup");
    const email = input.email.trim().toLowerCase();
    const source = input.source ?? "manual";
    const scopeType = input.scopeType?.trim() || "org";
    const scopeId = input.scopeId?.trim() || "";
    const now = nowIso();
    const isManualOverride =
      source === "manual" ||
      source === "admin" ||
      input.reason === "manual" ||
      input.reason === "admin";

    if (isManualOverride) {
      await this.#db
        .prepare(
          `INSERT INTO suppression_list (id, email, reason, source, scope_type, scope_id, expires_at, released_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)
           ON CONFLICT(email) DO UPDATE SET
             reason = excluded.reason,
             source = excluded.source,
             scope_type = excluded.scope_type,
             scope_id = excluded.scope_id,
             expires_at = excluded.expires_at,
             released_at = NULL,
             released_by_user_id = NULL`,
        )
        .bind(id, email, input.reason, source, scopeType, scopeId, input.expiresAt ?? null, now)
        .run();
    } else {
      await this.#db
        .prepare(
          `INSERT INTO suppression_list (id, email, reason, source, scope_type, scope_id, expires_at, released_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)
           ON CONFLICT(email) DO UPDATE SET
             reason = excluded.reason,
             source = excluded.source,
             scope_type = CASE
               WHEN suppression_list.released_at IS NULL AND suppression_list.scope_type = 'org'
                 THEN 'org'
               ELSE excluded.scope_type
             END,
             scope_id = CASE
               WHEN suppression_list.released_at IS NULL AND suppression_list.scope_type = 'org'
                 THEN ''
               ELSE excluded.scope_id
             END,
             expires_at = excluded.expires_at,
             released_at = NULL,
             released_by_user_id = NULL
           WHERE suppression_list.released_at IS NOT NULL
              OR (
                suppression_list.reason NOT IN ('manual', 'admin')
                AND suppression_list.source NOT IN ('manual', 'admin')
                AND NOT (
                  excluded.reason = 'soft_bounce'
                  AND suppression_list.reason IN ('hard_bounce', 'complaint')
                )
              )`,
        )
        .bind(id, email, input.reason, source, scopeType, scopeId, input.expiresAt ?? null, now)
        .run();
    }

    const row = await this.#db
      .prepare("SELECT * FROM suppression_list WHERE email = ?")
      .bind(email)
      .first<RawSuppressionRow>();
    if (!row) throw new Error("Failed to load suppression entry.");
    return mapSuppression(row);
  }

  /** Alias for `upsertSuppression`. */
  async addSuppression(input: {
    email: string;
    reason: SuppressionRecord["reason"];
    source?: string;
    scopeType?: string;
    scopeId?: string;
    expiresAt?: string | null;
  }): Promise<SuppressionRecord> {
    return this.upsertSuppression(input);
  }

  /**
   * Atomically inserts an automatic feedback suppression entry ONLY when no row exists
   * for `email` (`INSERT OR IGNORE`). Existing rows—whether active, manual/admin, or
   * manually released—are never overwritten or reactivated, and `source` is always
   * stamped with the fixed non-privileged internal constant `'auto_feedback'`.
   */
  async insertFeedbackSuppressionIfAbsent(input: {
    email: string;
    reason: "hard_bounce" | "complaint";
    scopeType?: string;
    scopeId?: string;
    expiresAt?: string | null;
    details?: Record<string, unknown> | string;
  }): Promise<{ inserted: boolean; record: SuppressionRecord | null }> {
    const id = createId("sup");
    const email = input.email.trim().toLowerCase();
    const scopeType = input.scopeType?.trim() || "org";
    const scopeId = input.scopeId?.trim() || "";
    const detailsJson =
      typeof input.details === "string"
        ? normalizeDetailsJson(input.details)
        : normalizeDetailsJson(JSON.stringify(input.details ?? {}));
    const now = nowIso();

    const res = await this.#db
      .prepare(
        `INSERT OR IGNORE INTO suppression_list (
           id, email, reason, source, details_json, scope_type, scope_id, expires_at, released_at, created_at
         ) VALUES (?, ?, ?, 'auto_feedback', ?, ?, ?, ?, NULL, ?)`,
      )
      .bind(id, email, input.reason, detailsJson, scopeType, scopeId, input.expiresAt ?? null, now)
      .run();

    const inserted = (res.meta.changes ?? 0) === 1;
    const row = await this.#db
      .prepare("SELECT * FROM suppression_list WHERE email = ?")
      .bind(email)
      .first<RawSuppressionRow>();
    return {
      inserted,
      record: row ? mapSuppression(row) : null,
    };
  }

  /**
   * Records a soft-bounce event in the indexed `mail_soft_bounces` table (NEW-COST-05).
   */
  async recordSoftBounce(
    recipientEmail: string,
    provider: string,
    recordedAt: string = nowIso(),
  ): Promise<MailSoftBounceRecord> {
    const id = createId("sbn");
    const email = recipientEmail.trim().toLowerCase();
    const normProvider = provider.trim().toLowerCase();
    await this.#db
      .prepare(
        `INSERT INTO mail_soft_bounces (id, recipient_email, provider, recorded_at)
         VALUES (?, ?, ?, ?)`,
      )
      .bind(id, email, normProvider, recordedAt)
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM mail_soft_bounces WHERE id = ?")
      .bind(id)
      .first<RawMailSoftBounceRow>();
    if (!row) throw new Error("Failed to load soft-bounce record.");
    return mapSoftBounce(row);
  }

  /**
   * Counts soft-bounce events for a recipient since `sinceIso` using `idx_mail_soft_bounces_recipient_time` (NEW-COST-05).
   */
  async countRecentSoftBounces(recipientEmail: string, sinceIso: string): Promise<number> {
    const row = await this.#db
      .prepare(
        `SELECT COUNT(*) AS count
         FROM mail_soft_bounces
         WHERE recipient_email = ? AND recorded_at >= ?`,
      )
      .bind(recipientEmail.trim().toLowerCase(), sinceIso)
      .first<{ count: number }>();
    return Number(row?.count ?? 0);
  }

  /**
   * Keyset-paginated table row export replacing O(N^2) OFFSET scans (COST-07).
   * Strictly validates `tableName` and `pkColumn` SQL identifiers.
   */
  async listTableRowsKeyset(
    tableName: string,
    pkColumn: string,
    afterKey: string | number | null,
    limit: number,
  ): Promise<Array<Record<string, unknown>>> {
    const identRe = /^[a-zA-Z_][a-zA-Z0-9_]*$/;
    if (!identRe.test(tableName) || !identRe.test(pkColumn)) {
      throw new Error("Invalid SQL identifier for keyset table export.");
    }
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 1000);
    if (afterKey !== null && afterKey !== undefined) {
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM "${tableName}" WHERE "${pkColumn}" > ? ORDER BY "${pkColumn}" ASC LIMIT ?`,
        )
        .bind(afterKey, safeLimit)
        .all<Record<string, unknown>>();
      return results;
    }
    const { results } = await this.#db
      .prepare(`SELECT * FROM "${tableName}" ORDER BY "${pkColumn}" ASC LIMIT ?`)
      .bind(safeLimit)
      .all<Record<string, unknown>>();
    return results;
  }

  async isEmailSuppressed(email: string, now: string = nowIso()): Promise<boolean> {
    const row = await this.#db
      .prepare(
        `SELECT id FROM suppression_list
         WHERE email = ? AND released_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`,
      )
      .bind(email.trim().toLowerCase(), now)
      .first<{ id: string }>();
    return Boolean(row);
  }

  /**
   * Batched dispatch-time suppression check (SEC-07):
   * queries active (unreleased, unexpired) entries in `<= 50`-parameter SQL chunks
   * (49 recipient bindings + 1 timestamp binding) and returns a normalized lowercase Set.
   */
  async listActiveSuppressedEmails(
    emails: string[],
    now: string = nowIso(),
    scope?: { scopeType?: string; scopeId?: string },
  ): Promise<Set<string>> {
    const normalized = Array.from(
      new Set(emails.map((email) => email.trim().toLowerCase()).filter(Boolean)),
    );
    const suppressed = new Set<string>();
    if (normalized.length === 0) return suppressed;

    const hasScopedFilter = Boolean(scope?.scopeType && scope?.scopeId);
    const chunkSize = hasScopedFilter ? 47 : 49;
    for (let i = 0; i < normalized.length; i += chunkSize) {
      const chunk = normalized.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(", ");
      const sql = hasScopedFilter
        ? `SELECT lower(email) AS email
           FROM suppression_list
           WHERE lower(email) IN (${placeholders})
             AND released_at IS NULL
             AND (expires_at IS NULL OR expires_at > ?)
             AND (
               scope_type = 'org'
               OR scope_type = ''
               OR (scope_type = ? AND scope_id = ?)
             )`
        : `SELECT lower(email) AS email
           FROM suppression_list
           WHERE lower(email) IN (${placeholders})
             AND released_at IS NULL
             AND (expires_at IS NULL OR expires_at > ?)
             AND (scope_type = 'org' OR scope_type = '')`;
      const bindings = hasScopedFilter
        ? [...chunk, now, scope?.scopeType ?? "", scope?.scopeId ?? ""]
        : [...chunk, now];
      const { results } = await this.#db
        .prepare(sql)
        .bind(...bindings)
        .all<{ email: string }>();
      for (const row of results) {
        if (row.email) suppressed.add(row.email.toLowerCase());
      }
    }
    return suppressed;
  }

  async releaseSuppression(idOrEmail: string, releasedByUserId: string): Promise<boolean> {
    const trimmed = idOrEmail.trim();
    const res = await this.#db
      .prepare(
        `UPDATE suppression_list
         SET released_at = ?, released_by_user_id = ?
         WHERE (id = ? OR email = ?) AND released_at IS NULL`,
      )
      .bind(nowIso(), releasedByUserId, trimmed, trimmed.toLowerCase())
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  /**
   * Atomically inserts a provider feedback dedup event only if new (`meta.changes === 1`),
   * preventing overlapping webhook deliveries from double-processing (SEC-07).
   */
  async recordFeedbackEventIfNewAtomic(
    provider: string,
    eventId: string,
    receivedAt: string = nowIso(),
  ): Promise<{ inserted: boolean }> {
    const res = await this.#db
      .prepare(
        `INSERT OR IGNORE INTO provider_feedback_events (provider, event_id, received_at)
         VALUES (?, ?, ?)`,
      )
      .bind(provider.trim().toLowerCase(), eventId.trim(), receivedAt)
      .run();
    return { inserted: (res.meta.changes ?? 0) === 1 };
  }

  /**
   * Atomically claims `(provider, eventId)` in `provider_feedback_events` AND conditionally
   * inserts into `mail_soft_bounces` (`WHERE changes() > 0`) plus counts recent soft bounces
   * in a single D1 `batch()` transaction so overlapping webhooks cannot double-count (SEC-07).
   */
  async recordFeedbackAndSoftBounceAtomic(input: {
    provider: string;
    eventId: string;
    recipientEmail: string;
    occurredAt?: string;
    sinceIso: string;
  }): Promise<{ inserted: boolean; recentSoftBounces: number }> {
    const normProvider = input.provider.trim().toLowerCase();
    const normEventId = input.eventId.trim();
    const normEmail = input.recipientEmail.trim().toLowerCase();
    const recordedAt = input.occurredAt ?? nowIso();
    const softBounceId = createId("sbn");

    const results = await this.#db.batch([
      this.#db
        .prepare(
          `INSERT OR IGNORE INTO provider_feedback_events (provider, event_id, received_at)
           VALUES (?, ?, ?)`,
        )
        .bind(normProvider, normEventId, recordedAt),
      this.#db
        .prepare(
          `INSERT INTO mail_soft_bounces (id, recipient_email, provider, recorded_at)
           SELECT ?, ?, ?, ?
           WHERE changes() > 0`,
        )
        .bind(softBounceId, normEmail, normProvider, recordedAt),
      this.#db
        .prepare(
          `SELECT COUNT(*) AS count
           FROM mail_soft_bounces
           WHERE recipient_email = ? AND recorded_at >= ?`,
        )
        .bind(normEmail, input.sinceIso),
    ]);

    const inserted = (results[0]?.meta.changes ?? 0) === 1;
    const countRow = results[2]?.results?.[0] as { count?: number } | undefined;
    return {
      inserted,
      recentSoftBounces: Number(countRow?.count ?? 0),
    };
  }

  /**
   * Atomically claims `(provider, eventId)` in `provider_feedback_events` AND conditionally
   * upserts `suppression_list` (`WHERE changes() > 0`) in ONE D1 `batch()` transaction (SEC-07).
   * Preserves active `manual`/`admin` suppressions (and permanent bounces/complaints against
   * `soft_bounce` downgrades), and guarantees a failed suppression write rolls back dedup.
   */
  async recordFeedbackAndUpsertSuppressionAtomic(
    input: RecordFeedbackAndUpsertSuppressionInput,
  ): Promise<RecordFeedbackAndUpsertSuppressionResult> {
    const normProvider = input.provider.trim().toLowerCase();
    const normEventId = input.eventId.trim();
    const normEmail = input.email.trim().toLowerCase();
    const receivedAt = normalizeUtcIso(input.receivedAt) ?? nowIso();
    const expiresAt = normalizeUtcIso(input.expiresAt);
    const detailsJson = normalizeDetailsJson(input.details);
    const suppressionId = createId("sup");

    const results = await this.#db.batch([
      this.#db
        .prepare(
          `INSERT OR IGNORE INTO provider_feedback_events (provider, event_id, received_at)
           VALUES (?, ?, ?)`,
        )
        .bind(normProvider, normEventId, receivedAt),
      this.#db
        .prepare(
          `INSERT INTO suppression_list (
             id, email, reason, source, details_json, expires_at, released_at, created_at
           )
           SELECT ?, ?, ?, ?, ?, ?, NULL, ?
           WHERE changes() > 0
           ON CONFLICT(email) DO UPDATE SET
             reason = excluded.reason,
             source = excluded.source,
             details_json = excluded.details_json,
             expires_at = excluded.expires_at,
             released_at = NULL,
             released_by_user_id = NULL
           WHERE suppression_list.released_at IS NOT NULL
              OR (
                suppression_list.reason NOT IN ('manual', 'admin')
                AND suppression_list.source NOT IN ('manual', 'admin')
                AND NOT (
                  excluded.reason = 'soft_bounce'
                  AND suppression_list.reason IN ('hard_bounce', 'complaint')
                )
              )`,
        )
        .bind(
          suppressionId,
          normEmail,
          input.reason,
          input.source,
          detailsJson,
          expiresAt,
          receivedAt,
        ),
    ]);

    const dedupChanges = results[0]?.meta.changes ?? 0;
    const suppressionChanges = results[1]?.meta.changes ?? 0;
    return {
      duplicated: dedupChanges === 0,
      suppressed: dedupChanges > 0 && suppressionChanges > 0,
    };
  }

  /**
   * Atomically claims `(provider, eventId)` in `provider_feedback_events`, inserts into
   * `mail_soft_bounces` (`WHERE changes() > 0`), conditionally upserts `suppression_list`
   * when recent soft bounces reach `threshold` (only when this event was newly inserted),
   * and returns the updated soft-bounce count — all inside ONE D1 `batch()` (SEC-07).
   */
  async recordFeedbackSoftBounceAndMaybeSuppressAtomic(
    input: RecordFeedbackSoftBounceAndMaybeSuppressInput,
  ): Promise<RecordFeedbackSoftBounceAndMaybeSuppressResult> {
    const normProvider = input.provider.trim().toLowerCase();
    const normEventId = input.eventId.trim();
    const normEmail = input.email.trim().toLowerCase();
    const receivedAt = normalizeUtcIso(input.receivedAt) ?? nowIso();
    const sinceIso = normalizeUtcIso(input.sinceIso) ?? input.sinceIso;
    const expiresAt = normalizeUtcIso(input.expiresAt);
    const source = input.source ?? `webhook:${normProvider}`;
    const detailsJson = normalizeDetailsJson(input.details);
    const safeThreshold = Math.max(1, Math.trunc(input.threshold));
    const softBounceId = createId("sbn");
    const suppressionId = createId("sup");

    const results = await this.#db.batch([
      this.#db
        .prepare(
          `INSERT OR IGNORE INTO provider_feedback_events (provider, event_id, received_at)
           VALUES (?, ?, ?)`,
        )
        .bind(normProvider, normEventId, receivedAt),
      this.#db
        .prepare(
          `INSERT INTO mail_soft_bounces (id, recipient_email, provider, recorded_at)
           SELECT ?, ?, ?, ?
           WHERE changes() > 0`,
        )
        .bind(softBounceId, normEmail, normProvider, receivedAt),
      this.#db
        .prepare(
          `INSERT INTO suppression_list (
             id, email, reason, source, details_json, expires_at, released_at, created_at
           )
           SELECT ?, ?, 'soft_bounce', ?, ?, ?, NULL, ?
           WHERE changes() > 0
             AND (
               SELECT COUNT(*)
               FROM mail_soft_bounces
               WHERE recipient_email = ? AND recorded_at >= ?
             ) >= ?
           ON CONFLICT(email) DO UPDATE SET
             reason = excluded.reason,
             source = excluded.source,
             details_json = excluded.details_json,
             expires_at = excluded.expires_at,
             released_at = NULL,
             released_by_user_id = NULL
           WHERE suppression_list.released_at IS NOT NULL
              OR (
                suppression_list.reason NOT IN ('manual', 'admin')
                AND suppression_list.source NOT IN ('manual', 'admin')
                AND suppression_list.reason NOT IN ('hard_bounce', 'complaint')
              )`,
        )
        .bind(
          suppressionId,
          normEmail,
          source,
          detailsJson,
          expiresAt,
          receivedAt,
          normEmail,
          sinceIso,
          safeThreshold,
        ),
      this.#db
        .prepare(
          `SELECT COUNT(*) AS count
           FROM mail_soft_bounces
           WHERE recipient_email = ? AND recorded_at >= ?`,
        )
        .bind(normEmail, sinceIso),
    ]);

    const dedupChanges = results[0]?.meta.changes ?? 0;
    const suppressionChanges = results[2]?.meta.changes ?? 0;
    const countRow = results[3]?.results?.[0] as { count?: number } | undefined;
    return {
      duplicated: dedupChanges === 0,
      recentSoftBounces: Number(countRow?.count ?? 0),
      suppressed: dedupChanges > 0 && suppressionChanges > 0,
    };
  }

  /**
   * Durably records a provider bounce/complaint feedback event ID for deduplication.
   * Returns `true` if newly recorded, or `false` if this `(provider, eventId)` was already processed.
   */
  async recordProviderFeedbackEvent(
    provider: string,
    eventId: string,
    receivedAt: string = nowIso(),
  ): Promise<boolean> {
    const { inserted } = await this.recordFeedbackEventIfNewAtomic(provider, eventId, receivedAt);
    return inserted;
  }

  async hasProviderFeedbackEvent(provider: string, eventId: string): Promise<boolean> {
    const row = await this.#db
      .prepare("SELECT event_id FROM provider_feedback_events WHERE provider = ? AND event_id = ?")
      .bind(provider.trim().toLowerCase(), eventId.trim())
      .first<{ event_id: string }>();
    return Boolean(row);
  }

  async createWebhookSubscription(input: {
    id?: string;
    ownerUserId: string;
    url: string;
    events: string[];
    secretEnvelopeJson: string;
    includeBody?: boolean;
    mailboxId?: string | null;
  }): Promise<WebhookSubscriptionRecord> {
    const id = input.id ?? createId("whk");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO webhook_subscriptions (
          id, owner_user_id, url, events_json, secret_envelope_json,
          include_body, mailbox_id, enabled, failure_count, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)`,
      )
      .bind(
        id,
        input.ownerUserId,
        input.url,
        JSON.stringify(input.events),
        input.secretEnvelopeJson,
        fromBool(Boolean(input.includeBody)),
        input.mailboxId ?? null,
        now,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM webhook_subscriptions WHERE id = ?")
      .bind(id)
      .first<RawWebhookRow>();
    if (!row) throw new Error("Failed to load webhook subscription.");
    return mapWebhook(row);
  }

  async listWebhookSubscriptions(ownerUserId?: string): Promise<WebhookSubscriptionRecord[]> {
    const { results } = ownerUserId
      ? await this.#db
          .prepare(
            "SELECT * FROM webhook_subscriptions WHERE owner_user_id = ? ORDER BY created_at DESC",
          )
          .bind(ownerUserId)
          .all<RawWebhookRow>()
      : await this.#db
          .prepare("SELECT * FROM webhook_subscriptions ORDER BY created_at DESC")
          .all<RawWebhookRow>();
    return results.map(mapWebhook);
  }

  // ---- Compliance: DLP, Retention & Legal Holds ----

  async createDlpPolicy(input: {
    id?: string;
    name: string;
    scopeType?: DlpPolicyRecord["scopeType"];
    scopeId?: string;
    rules: unknown[];
    verdict: DlpPolicyRecord["verdict"];
    priority?: number;
  }): Promise<DlpPolicyRecord> {
    const id = input.id ?? createId("dlp");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO dlp_policies (
          id, name, scope_type, scope_id, rules_json, verdict, enabled, priority, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`,
      )
      .bind(
        id,
        input.name.trim(),
        input.scopeType ?? "org",
        input.scopeId ?? "",
        JSON.stringify(input.rules),
        input.verdict,
        input.priority ?? 100,
        now,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM dlp_policies WHERE id = ?")
      .bind(id)
      .first<RawDlpPolicyRow>();
    if (!row) throw new Error("Failed to load DLP policy.");
    return mapDlpPolicy(row);
  }

  async listDlpPolicies(): Promise<DlpPolicyRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM dlp_policies ORDER BY priority DESC, created_at ASC")
      .all<RawDlpPolicyRow>();
    return results.map(mapDlpPolicy);
  }

  async createDlpReview(input: {
    id?: string;
    policyId?: string | null;
    sendJobId?: string | null;
    mailboxId?: string | null;
    submittedByUserId: string;
    matchedRules: string[];
    contentHash: string;
  }): Promise<DlpReviewRecord> {
    const id = input.id ?? createId("dlr");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO dlp_reviews (
          id, policy_id, send_job_id, mailbox_id, submitted_by_user_id, status,
          matched_rules_json, redacted_evidence_json, content_hash, created_at
        ) VALUES (?, ?, ?, ?, ?, 'pending', ?, '{}', ?, ?)`,
      )
      .bind(
        id,
        input.policyId ?? null,
        input.sendJobId ?? null,
        input.mailboxId ?? null,
        input.submittedByUserId,
        JSON.stringify(input.matchedRules),
        input.contentHash,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM dlp_reviews WHERE id = ?")
      .bind(id)
      .first<RawDlpReviewRow>();
    if (!row) throw new Error("Failed to load DLP review.");
    return mapDlpReview(row);
  }

  /**
   * Atomically transitions a `pending` DLP review to `approved` or `rejected`.
   * Rejects self-approval via `DlpSelfApprovalError` and returns `{ updated: false, conflict: true }`
   * without mutating the row when the review is already in a terminal state.
   */
  async decideDlpReviewAtomic(
    reviewId: string,
    reviewerUserId: string,
    decision: "approved" | "rejected",
    note?: string,
  ): Promise<DecideDlpReviewAtomicResult> {
    const existing = await this.#db
      .prepare("SELECT * FROM dlp_reviews WHERE id = ?")
      .bind(reviewId)
      .first<RawDlpReviewRow>();
    if (!existing) {
      return { updated: false, conflict: false, review: null };
    }
    if (existing.submitted_by_user_id === reviewerUserId) {
      throw new DlpSelfApprovalError();
    }
    if (existing.status !== "pending") {
      return { updated: false, conflict: true, review: mapDlpReview(existing) };
    }

    const now = nowIso();
    const res = await this.#db
      .prepare(
        `UPDATE dlp_reviews
         SET status = ?, reviewer_user_id = ?, reviewer_note = ?, reviewed_at = ?
         WHERE id = ? AND status = 'pending'`,
      )
      .bind(decision, reviewerUserId, note ?? null, now, reviewId)
      .run();

    const updated = await this.#db
      .prepare("SELECT * FROM dlp_reviews WHERE id = ?")
      .bind(reviewId)
      .first<RawDlpReviewRow>();
    const review = updated ? mapDlpReview(updated) : null;
    if ((res.meta.changes ?? 0) === 0) {
      return { updated: false, conflict: true, review };
    }
    return { updated: true, conflict: false, review };
  }

  /**
   * Atomically transitions a `pending` DLP review AND its linked `mail_send_jobs` and
   * `mail_messages` rows inside ONE D1 `batch()` transaction (SEC-11).
   * Enforces no self-approval via `DlpSelfApprovalError`, and guarantees repeat/concurrent
   * decisions return `{ updated: false, conflict: true }` without mutating any table.
   */
  async decideDlpReviewAndUpdateLinkedAtomic(
    input: DecideDlpReviewAndUpdateLinkedInput,
  ): Promise<DecideDlpReviewAtomicResult> {
    const existing = await this.#db
      .prepare("SELECT * FROM dlp_reviews WHERE id = ?")
      .bind(input.reviewId)
      .first<RawDlpReviewRow>();
    if (!existing) {
      return { updated: false, conflict: false, review: null };
    }
    if (existing.submitted_by_user_id === input.reviewerUserId) {
      throw new DlpSelfApprovalError();
    }
    if (existing.status !== "pending") {
      return { updated: false, conflict: true, review: mapDlpReview(existing) };
    }

    const decidedAt = normalizeUtcIso(input.decidedAt) ?? nowIso();

    let rateParams: NormalizedSendRateParams | null = null;
    if (
      input.decision === "approved" &&
      input.nextJobStatus === "queued" &&
      input.sendRateLimit &&
      existing.send_job_id
    ) {
      const linkedRow = await this.#db
        .prepare(
          `SELECT j.mailbox_id, m.to_json, m.cc_json, m.bcc_json
           FROM mail_send_jobs j
           LEFT JOIN mail_messages m ON m.id = j.message_id
           WHERE j.id = ?`,
        )
        .bind(existing.send_job_id)
        .first<{
          mailbox_id: string;
          to_json: string | null;
          cc_json: string | null;
          bcc_json: string | null;
        }>();
      const rateMailboxId =
        input.sendRateLimit.mailboxId ?? linkedRow?.mailbox_id ?? existing.mailbox_id;
      const rateUserId = input.sendRateLimit.userId ?? existing.submitted_by_user_id;
      if (rateMailboxId && rateUserId) {
        const toList = parseJson<string[]>(linkedRow?.to_json, []);
        const ccList = parseJson<string[]>(linkedRow?.cc_json, []);
        const bccList = parseJson<string[]>(linkedRow?.bcc_json, []);
        const recipientCount =
          input.sendRateLimit.recipientCount !== undefined
            ? Math.max(1, Math.trunc(input.sendRateLimit.recipientCount))
            : Math.max(1, toList.length + ccList.length + bccList.length);
        rateParams = normalizeSendRateParams({
          userId: rateUserId,
          mailboxId: rateMailboxId,
          recipientCount,
          perMinute: input.sendRateLimit.perMinute,
          perHour: input.sendRateLimit.perHour,
          perDay: input.sendRateLimit.perDay,
          now: decidedAt,
        });
      }
    }

    const statements: D1PreparedStatement[] = [
      this.#db
        .prepare(
          `UPDATE dlp_reviews
           SET status = ?, reviewer_user_id = ?, reviewer_note = ?, reviewed_at = ?
           WHERE id = ? AND status = 'pending' AND submitted_by_user_id != ?`,
        )
        .bind(
          input.decision,
          input.reviewerUserId,
          input.note ?? null,
          decidedAt,
          input.reviewId,
          input.reviewerUserId,
        ),
      this.#db
        .prepare(
          `UPDATE mail_send_jobs
           SET status = ?, updated_at = ?
           WHERE changes() > 0
             AND id = (
               SELECT send_job_id
               FROM dlp_reviews
               WHERE id = ? AND status = ? AND reviewer_user_id = ? AND reviewed_at = ?
             )
             AND status = 'awaiting_dlp'`,
        )
        .bind(
          input.nextJobStatus,
          decidedAt,
          input.reviewId,
          input.decision,
          input.reviewerUserId,
          decidedAt,
        ),
    ];

    if (rateParams) {
      statements.push(
        buildConditionalSendRateInsertStatement(this.#db, rateParams, {
          requirePriorChanges: true,
        }),
      );
    }

    statements.push(
      this.#db
        .prepare(
          `UPDATE mail_messages
           SET status = ?, updated_at = ?, version = version + 1
           WHERE changes() > 0
             AND status != 'deleted'
             AND id = (
               SELECT j.message_id
               FROM dlp_reviews r
               INNER JOIN mail_send_jobs j ON j.id = r.send_job_id
               WHERE r.id = ? AND r.status = ? AND r.reviewer_user_id = ? AND r.reviewed_at = ?
             )`,
        )
        .bind(
          input.nextMessageStatus,
          decidedAt,
          input.reviewId,
          input.decision,
          input.reviewerUserId,
          decidedAt,
        ),
    );

    let results: D1Result<unknown>[];
    try {
      results = await this.#db.batch(statements);
    } catch (err) {
      if (rateParams && isSendRateLimitConstraintError(err)) {
        const counts = await querySendRateCounts(
          this.#db,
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

    const step1Changes = results[0]?.meta.changes ?? 0;
    const latest = await this.#db
      .prepare("SELECT * FROM dlp_reviews WHERE id = ?")
      .bind(input.reviewId)
      .first<RawDlpReviewRow>();
    const review = latest ? mapDlpReview(latest) : null;
    return {
      updated: step1Changes === 1,
      conflict: step1Changes === 0 && latest !== null,
      review,
    };
  }

  async decideDlpReview(
    reviewId: string,
    reviewerUserId: string,
    decision: "approved" | "rejected",
    note?: string,
  ): Promise<DlpReviewRecord> {
    const result = await this.decideDlpReviewAtomic(reviewId, reviewerUserId, decision, note);
    if (!result.review) throw new Error("DLP review not found.");
    return result.review;
  }

  async createRetentionPolicy(input: {
    id?: string;
    name: string;
    scopeType?: RetentionPolicyRecord["scopeType"];
    scopeId?: string;
    targetKind?: RetentionPolicyRecord["targetKind"];
    retainDays: number;
    enabled?: boolean;
  }): Promise<RetentionPolicyRecord> {
    const id = input.id ?? createId("ret");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO retention_policies (
          id, name, scope_type, scope_id, target_kind, retain_days, enabled, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.name.trim(),
        input.scopeType ?? "org",
        input.scopeId ?? "",
        input.targetKind ?? "general",
        input.retainDays,
        fromBool(Boolean(input.enabled)),
        now,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM retention_policies WHERE id = ?")
      .bind(id)
      .first<RawRetentionRow>();
    if (!row) throw new Error("Failed to load retention policy.");
    return mapRetention(row);
  }

  async listRetentionPolicies(): Promise<RetentionPolicyRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM retention_policies ORDER BY created_at ASC")
      .all<RawRetentionRow>();
    return results.map(mapRetention);
  }

  async createLegalHold(input: {
    id?: string;
    name: string;
    scopeType?: LegalHoldRecord["scopeType"];
    scopeId?: string;
    queryText?: string | null;
    reason?: string;
    createdByUserId: string;
  }): Promise<LegalHoldRecord> {
    const id = input.id ?? createId("hld");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO legal_holds (
          id, name, scope_type, scope_id, query_text, reason, created_by_user_id, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?)`,
      )
      .bind(
        id,
        input.name.trim(),
        input.scopeType ?? "mailbox",
        input.scopeId ?? "",
        input.queryText ?? null,
        input.reason ?? "",
        input.createdByUserId,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM legal_holds WHERE id = ?")
      .bind(id)
      .first<RawLegalHoldRow>();
    if (!row) throw new Error("Failed to load legal hold.");
    return mapLegalHold(row);
  }

  async listActiveLegalHolds(): Promise<LegalHoldRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM legal_holds WHERE status = 'active' ORDER BY created_at DESC")
      .all<RawLegalHoldRow>();
    return results.map(mapLegalHold);
  }

  async releaseLegalHold(
    holdId: string,
    releasedByUserId: string,
    disposition: string,
  ): Promise<boolean> {
    const res = await this.#db
      .prepare(
        `UPDATE legal_holds
         SET status = 'released', released_by_user_id = ?, release_disposition = ?, released_at = ?
         WHERE id = ? AND status = 'active'`,
      )
      .bind(releasedByUserId, disposition, nowIso(), holdId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  // ---- Append-Only Hash-Chained Audit Log ----

  async appendAuditLog(input: {
    actorPseudonym: string;
    agentId?: string | null;
    sponsorUserId?: string | null;
    credentialId?: string | null;
    action: string;
    target: string;
    outcome: string;
    metadata?: Record<string, unknown>;
    createdAt?: string;
  }): Promise<AuditLogRecord> {
    const createdAt = input.createdAt ?? nowIso();
    const metadataJson = JSON.stringify(input.metadata ?? {});
    const maxAttempts = 5;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const latest = await this.#db
        .prepare("SELECT chain_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        .first<{ chain_hash: string }>();
      const prevHash = latest?.chain_hash ?? "GENESIS";
      const chainHash = await computeChainHash({
        prevHash,
        actorPseudonym: input.actorPseudonym,
        agentId: input.agentId ?? null,
        sponsorUserId: input.sponsorUserId ?? null,
        credentialId: input.credentialId ?? null,
        action: input.action,
        target: input.target,
        outcome: input.outcome,
        metadataJson,
        createdAt,
      });

      try {
        const res = await this.#db
          .prepare(
            `INSERT INTO audit_log (
              actor_pseudonym, agent_id, sponsor_user_id, credential_id,
              action, target, outcome, metadata_json, prev_hash, chain_hash, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .bind(
            input.actorPseudonym,
            input.agentId ?? null,
            input.sponsorUserId ?? null,
            input.credentialId ?? null,
            input.action,
            input.target,
            input.outcome,
            metadataJson,
            prevHash,
            chainHash,
            createdAt,
          )
          .run();

        const seq = res.meta.last_row_id;
        const row = await this.#db
          .prepare("SELECT * FROM audit_log WHERE seq = ?")
          .bind(seq)
          .first<RawAuditRow>();
        if (!row) throw new Error("Failed to load appended audit log record.");
        return mapAudit(row);
      } catch (err) {
        if (attempt < maxAttempts && isAuditPrevHashUniqueError(err)) {
          continue;
        }
        throw err;
      }
    }

    throw new Error("Failed to append audit log record after concurrent collision retries.");
  }

  async getAuditCheckpoint(): Promise<AuditVerificationCheckpointRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM audit_verification_checkpoints WHERE id = 1")
      .first<RawAuditCheckpointRow>();
    return row ? mapAuditCheckpoint(row) : null;
  }

  async saveAuditCheckpoint(input: {
    lastVerifiedSeq: number;
    lastVerifiedHash: string;
    chainValid: boolean;
    entryCount: number;
    verifiedAt?: string;
  }): Promise<AuditVerificationCheckpointRecord> {
    const verifiedAt = input.verifiedAt ?? nowIso();
    await this.#db
      .prepare(
        `INSERT INTO audit_verification_checkpoints (
          id, last_verified_seq, last_verified_hash, chain_valid, entry_count, verified_at
        ) VALUES (1, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          last_verified_seq = excluded.last_verified_seq,
          last_verified_hash = excluded.last_verified_hash,
          chain_valid = excluded.chain_valid,
          entry_count = excluded.entry_count,
          verified_at = excluded.verified_at`,
      )
      .bind(
        input.lastVerifiedSeq,
        input.lastVerifiedHash,
        fromBool(input.chainValid),
        input.entryCount,
        verifiedAt,
      )
      .run();
    const saved = await this.getAuditCheckpoint();
    if (!saved) throw new Error("Failed to load saved audit verification checkpoint.");
    return saved;
  }

  async listAuditLogs(
    options: { limit?: number; afterSeq?: number } = {},
  ): Promise<AuditLogRecord[]> {
    const limit = Math.min(Math.max(options.limit ?? 100, 1), 500);
    const { results } =
      options.afterSeq !== undefined
        ? await this.#db
            .prepare("SELECT * FROM audit_log WHERE seq > ? ORDER BY seq ASC LIMIT ?")
            .bind(options.afterSeq, limit)
            .all<RawAuditRow>()
        : await this.#db
            .prepare("SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?")
            .bind(limit)
            .all<RawAuditRow>();
    return results.map(mapAudit);
  }

  async verifyAuditChain(): Promise<{ valid: boolean; count: number; brokenAtSeq?: number }> {
    const { results } = await this.#db
      .prepare("SELECT * FROM audit_log ORDER BY seq ASC")
      .all<RawAuditRow>();
    let expectedPrev = "GENESIS";
    let lastValidSeq = 0;
    let lastValidHash = "";
    for (const row of results) {
      if (row.prev_hash !== expectedPrev) {
        await this.saveAuditCheckpoint({
          lastVerifiedSeq: lastValidSeq,
          lastVerifiedHash: lastValidHash,
          chainValid: false,
          entryCount: results.length,
        });
        return { valid: false, count: results.length, brokenAtSeq: row.seq };
      }
      const recomputed = await computeChainHash({
        prevHash: row.prev_hash,
        actorPseudonym: row.actor_pseudonym,
        agentId: row.agent_id,
        sponsorUserId: row.sponsor_user_id,
        credentialId: row.credential_id,
        action: row.action,
        target: row.target,
        outcome: row.outcome,
        metadataJson: row.metadata_json,
        createdAt: row.created_at,
      });
      if (recomputed !== row.chain_hash) {
        await this.saveAuditCheckpoint({
          lastVerifiedSeq: lastValidSeq,
          lastVerifiedHash: lastValidHash,
          chainValid: false,
          entryCount: results.length,
        });
        return { valid: false, count: results.length, brokenAtSeq: row.seq };
      }
      expectedPrev = row.chain_hash;
      lastValidSeq = row.seq;
      lastValidHash = row.chain_hash;
    }
    await this.saveAuditCheckpoint({
      lastVerifiedSeq: lastValidSeq,
      lastVerifiedHash: lastValidHash,
      chainValid: true,
      entryCount: results.length,
    });
    return { valid: true, count: results.length };
  }

  // ---- Workspace Settings & Runtime Branding ----

  async getWorkspaceSettings(): Promise<WorkspaceSettingsRecord> {
    let row = await this.#db
      .prepare("SELECT * FROM workspace_settings WHERE id = 1")
      .first<RawWorkspaceSettingsRow>();
    if (!row) {
      await this.#db
        .prepare("INSERT OR IGNORE INTO workspace_settings (id, updated_at) VALUES (1, ?)")
        .bind(nowIso())
        .run();
      row = await this.#db
        .prepare("SELECT * FROM workspace_settings WHERE id = 1")
        .first<RawWorkspaceSettingsRow>();
    }
    if (!row) throw new Error("Failed to load workspace settings.");
    return mapWorkspaceSettings(row);
  }

  async updateWorkspaceSettings(patch: {
    appName?: string;
    logoR2Key?: string | null;
    logoMimeType?: string | null;
    primaryDomain?: string;
    wormJournalingEnabled?: boolean;
    sendingLimitPerMinute?: number;
    sendingLimitPerHour?: number;
    sendingLimitPerDay?: number;
    defaultStorageQuotaBytes?: number;
    gdprDsarEnabled?: boolean;
  }): Promise<WorkspaceSettingsRecord> {
    const existing = await this.getWorkspaceSettings();
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE workspace_settings SET
          app_name = ?,
          logo_r2_key = ?,
          logo_mime_type = ?,
          primary_domain = ?,
          worm_journaling_enabled = ?,
          sending_limit_per_minute = ?,
          sending_limit_per_hour = ?,
          sending_limit_per_day = ?,
          default_storage_quota_bytes = ?,
          gdpr_dsar_enabled = ?,
          updated_at = ?
        WHERE id = 1`,
      )
      .bind(
        patch.appName !== undefined ? patch.appName.trim() : existing.appName,
        patch.logoR2Key !== undefined ? patch.logoR2Key : existing.logoR2Key,
        patch.logoMimeType !== undefined ? patch.logoMimeType : existing.logoMimeType,
        patch.primaryDomain !== undefined
          ? patch.primaryDomain.trim().toLowerCase()
          : existing.primaryDomain,
        fromBool(patch.wormJournalingEnabled ?? existing.wormJournalingEnabled),
        patch.sendingLimitPerMinute ?? existing.sendingLimitPerMinute,
        patch.sendingLimitPerHour ?? existing.sendingLimitPerHour,
        patch.sendingLimitPerDay ?? existing.sendingLimitPerDay,
        patch.defaultStorageQuotaBytes ?? existing.defaultStorageQuotaBytes,
        fromBool(patch.gdprDsarEnabled ?? existing.gdprDsarEnabled),
        now,
      )
      .run();
    return this.getWorkspaceSettings();
  }

  // ---- Transactional Accounts ----

  async listTransactionalAccounts(): Promise<TransactionalAccountRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM transactional_accounts ORDER BY name ASC")
      .all<RawTransactionalAccountRow>();
    return results.map(mapTransactionalAccount);
  }

  async getTransactionalAccount(id: string): Promise<TransactionalAccountRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM transactional_accounts WHERE id = ?")
      .bind(id)
      .first<RawTransactionalAccountRow>();
    return row ? mapTransactionalAccount(row) : null;
  }

  async createTransactionalAccount(input: {
    id?: string;
    name: string;
    ownerUserId: string;
    approvedFrom?: string[];
    transportId?: string | null;
    rateLimitPerMinute?: number;
    dailyQuota?: number;
    disabled?: boolean;
  }): Promise<TransactionalAccountRecord> {
    const id = input.id ?? createId("txa");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO transactional_accounts (
          id, name, owner_user_id, approved_from_json, transport_id,
          rate_limit_per_minute, daily_quota, sent_today, disabled, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
      )
      .bind(
        id,
        input.name.trim(),
        input.ownerUserId,
        JSON.stringify((input.approvedFrom ?? []).map((a) => a.trim().toLowerCase())),
        input.transportId ?? null,
        input.rateLimitPerMinute ?? 60,
        input.dailyQuota ?? 10000,
        fromBool(Boolean(input.disabled)),
        now,
        now,
      )
      .run();
    const created = await this.getTransactionalAccount(id);
    if (!created) throw new Error("Failed to load created transactional account.");
    return created;
  }

  async updateTransactionalAccount(
    id: string,
    patch: {
      name?: string;
      approvedFrom?: string[];
      transportId?: string | null;
      rateLimitPerMinute?: number;
      dailyQuota?: number;
      sentToday?: number;
      disabled?: boolean;
    },
  ): Promise<TransactionalAccountRecord | null> {
    const existing = await this.getTransactionalAccount(id);
    if (!existing) return null;
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE transactional_accounts SET
          name = ?,
          approved_from_json = ?,
          transport_id = ?,
          rate_limit_per_minute = ?,
          daily_quota = ?,
          sent_today = ?,
          disabled = ?,
          updated_at = ?
        WHERE id = ?`,
      )
      .bind(
        patch.name !== undefined ? patch.name.trim() : existing.name,
        JSON.stringify(
          patch.approvedFrom !== undefined
            ? patch.approvedFrom.map((a) => a.trim().toLowerCase())
            : existing.approvedFrom,
        ),
        patch.transportId !== undefined ? patch.transportId : existing.transportId,
        patch.rateLimitPerMinute ?? existing.rateLimitPerMinute,
        patch.dailyQuota ?? existing.dailyQuota,
        patch.sentToday ?? existing.sentToday,
        fromBool(patch.disabled ?? existing.disabled),
        now,
        id,
      )
      .run();
    return this.getTransactionalAccount(id);
  }

  async deleteTransactionalAccount(id: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM transactional_accounts WHERE id = ?")
      .bind(id)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async listTransactionalCredentials(accountId: string): Promise<TransactionalCredentialRecord[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM transactional_credentials
         WHERE account_id = ?
         ORDER BY created_at DESC`,
      )
      .bind(accountId)
      .all<RawTransactionalCredentialRow>();
    return results.map(mapTransactionalCredential);
  }

  async createTransactionalCredential(input: {
    id?: string;
    accountId: string;
    label: string;
    kind: "http" | "smtp";
    prefix: string;
    secretHash: string;
    allowSendLogs?: boolean;
    expiresAt?: string | null;
  }): Promise<TransactionalCredentialRecord> {
    const id = input.id ?? createId("txc");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO transactional_credentials (
          id, account_id, label, kind, prefix, secret_hash, allow_send_logs,
          expires_at, revoked_at, last_used_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)`,
      )
      .bind(
        id,
        input.accountId,
        input.label.trim(),
        input.kind,
        input.prefix,
        input.secretHash,
        fromBool(Boolean(input.allowSendLogs)),
        input.expiresAt ?? null,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM transactional_credentials WHERE id = ?")
      .bind(id)
      .first<RawTransactionalCredentialRow>();
    if (!row) throw new Error("Failed to load created transactional credential.");
    return mapTransactionalCredential(row);
  }

  async revokeTransactionalCredential(accountId: string, credId: string): Promise<boolean> {
    const res = await this.#db
      .prepare(
        `UPDATE transactional_credentials
         SET revoked_at = ?
         WHERE account_id = ? AND id = ? AND revoked_at IS NULL`,
      )
      .bind(nowIso(), accountId, credId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async findActiveTransactionalCredentialByHash(
    secretHash: string,
    now: string = nowIso(),
  ): Promise<TransactionalCredentialRecord | null> {
    const row = await this.#db
      .prepare(
        `SELECT * FROM transactional_credentials
         WHERE secret_hash = ?
           AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > ?)
         LIMIT 1`,
      )
      .bind(secretHash, now)
      .first<RawTransactionalCredentialRow>();
    if (!row) return null;
    await this.#db
      .prepare("UPDATE transactional_credentials SET last_used_at = ? WHERE id = ?")
      .bind(now, row.id)
      .run()
      .catch(() => {});
    return mapTransactionalCredential({ ...row, last_used_at: now });
  }

  async recordTransactionalSendLog(input: {
    id?: string;
    accountId: string;
    credentialId?: string | null;
    fromAddress: string;
    toCount: number;
    status: string;
    transportKind: string;
    errorMessage?: string | null;
  }): Promise<TransactionalSendLogRecord> {
    const id = input.id ?? createId("txl");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO transactional_send_logs (
          id, account_id, credential_id, from_address, to_count, status,
          transport_kind, error_message, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.accountId,
        input.credentialId ?? null,
        input.fromAddress.trim().toLowerCase(),
        Math.max(1, Math.trunc(input.toCount)),
        input.status,
        input.transportKind,
        input.errorMessage ?? null,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM transactional_send_logs WHERE id = ?")
      .bind(id)
      .first<RawTransactionalSendLogRow>();
    if (!row) throw new Error("Failed to load transactional send log.");
    return mapTransactionalSendLog(row);
  }

  async listTransactionalSendLogs(
    accountId: string,
    limit = 100,
  ): Promise<TransactionalSendLogRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 500);
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM transactional_send_logs
         WHERE account_id = ?
         ORDER BY created_at DESC, rowid DESC
         LIMIT ?`,
      )
      .bind(accountId, safeLimit)
      .all<RawTransactionalSendLogRow>();
    return results.map(mapTransactionalSendLog);
  }

  async countTransactionalSendsInWindow(accountId: string, sinceIso: string): Promise<number> {
    const row = await this.#db
      .prepare(
        `SELECT COALESCE(SUM(to_count), 0) AS total
         FROM transactional_send_logs
         WHERE account_id = ?
           AND created_at >= ?
           AND status IN ('queued', 'sent')`,
      )
      .bind(accountId, sinceIso)
      .first<{ total: number }>();
    return Number(row?.total ?? 0);
  }

  async incrementTransactionalSentToday(accountId: string, count: number): Promise<void> {
    const delta = Math.max(0, Math.trunc(count));
    if (delta === 0) return;
    await this.#db
      .prepare(
        `UPDATE transactional_accounts
         SET sent_today = sent_today + ?, updated_at = ?
         WHERE id = ?`,
      )
      .bind(delta, nowIso(), accountId)
      .run();
  }

  /**
   * Atomically checks per-minute, hourly, and daily transactional quotas and reserves
   * a `'queued'` send log entry + `sent_today` increment inside ONE D1 `batch()`,
   * preventing concurrent requests from racing past quotas.
   */
  async reserveTransactionalQuotaAtomic(input: {
    accountId: string;
    credentialId?: string | null;
    fromAddress: string;
    recipientCount: number;
    transportKind: string;
    hourlyQuota: number;
    now?: string;
  }): Promise<{ reserved: true; log: TransactionalSendLogRecord } | { reserved: false }> {
    const now = input.now ?? nowIso();
    const nowMs = Number.isNaN(Date.parse(now)) ? Date.now() : Date.parse(now);
    const minuteSince = new Date(nowMs - 60_000).toISOString();
    const hourSince = new Date(nowMs - 3_600_000).toISOString();
    const daySince = new Date(nowMs - 86_400_000).toISOString();
    const count = Math.max(1, Math.trunc(input.recipientCount));
    const logId = createId("txl");
    const normalizedFrom = input.fromAddress.trim().toLowerCase();
    const hourlyQuota = Math.max(0, Math.trunc(input.hourlyQuota));

    const results = await this.#db.batch([
      this.#db
        .prepare(
          `INSERT INTO transactional_send_logs (
            id, account_id, credential_id, from_address, to_count, status,
            transport_kind, error_message, created_at
          )
          SELECT ?, a.id, ?, ?, ?, 'queued', ?, NULL, ?
          FROM transactional_accounts a
          WHERE a.id = ?
            AND a.disabled = 0
            AND (
              a.rate_limit_per_minute <= 0
              OR (
                SELECT COALESCE(SUM(l.to_count), 0)
                FROM transactional_send_logs l
                WHERE l.account_id = a.id
                  AND l.created_at >= ?
                  AND l.status IN ('queued', 'sent')
              ) + ? <= a.rate_limit_per_minute
            )
            AND (
              ? <= 0
              OR (
                SELECT COALESCE(SUM(l.to_count), 0)
                FROM transactional_send_logs l
                WHERE l.account_id = a.id
                  AND l.created_at >= ?
                  AND l.status IN ('queued', 'sent')
              ) + ? <= ?
            )
            AND (
              a.daily_quota <= 0
              OR MAX(
                a.sent_today,
                (
                  SELECT COALESCE(SUM(l.to_count), 0)
                  FROM transactional_send_logs l
                  WHERE l.account_id = a.id
                    AND l.created_at >= ?
                    AND l.status IN ('queued', 'sent')
                )
              ) + ? <= a.daily_quota
            )
          RETURNING id`,
        )
        .bind(
          logId,
          input.credentialId ?? null,
          normalizedFrom,
          count,
          input.transportKind,
          now,
          input.accountId,
          minuteSince,
          count,
          hourlyQuota,
          hourSince,
          count,
          hourlyQuota,
          daySince,
          count,
        ),
      this.#db
        .prepare(
          `UPDATE transactional_accounts
           SET sent_today = sent_today + ?, updated_at = ?
           WHERE id = ?
             AND EXISTS (SELECT 1 FROM transactional_send_logs WHERE id = ?)`,
        )
        .bind(count, now, input.accountId, logId),
    ]);

    const insertedRows = (results[0]?.results ?? []) as Array<{ id: string }>;
    if (insertedRows.length !== 1) {
      return { reserved: false };
    }
    const row = await this.#db
      .prepare("SELECT * FROM transactional_send_logs WHERE id = ?")
      .bind(logId)
      .first<RawTransactionalSendLogRow>();
    if (!row) {
      return { reserved: false };
    }
    return { reserved: true, log: mapTransactionalSendLog(row) };
  }

  async releaseTransactionalQuotaReservation(
    accountId: string,
    logId: string,
    recipientCount: number,
  ): Promise<void> {
    const count = Math.max(1, Math.trunc(recipientCount));
    const now = nowIso();
    await this.#db.batch([
      this.#db
        .prepare("DELETE FROM transactional_send_logs WHERE id = ? AND account_id = ?")
        .bind(logId, accountId),
      this.#db
        .prepare(
          `UPDATE transactional_accounts
           SET sent_today = MAX(0, sent_today - ?), updated_at = ?
           WHERE id = ?`,
        )
        .bind(count, now, accountId),
    ]);
  }

  /**
   * Correlates an inbound DSN/ARF feedback report to an actual outbound `mail_send_jobs` row
   * sent from this workspace to `recipientEmail` within the correlation window (default 14 days).
   */
  async findCorrelatedOutboundSendJobForFeedback(input: {
    recipientEmail: string;
    originalMessageId?: string | null;
    windowDays?: number;
    now?: string;
  }): Promise<{
    sendJobId: string;
    messageId: string;
    mailboxId: string;
    transactionalAccountId: string | null;
  } | null> {
    const recipient = input.recipientEmail.trim().toLowerCase();
    if (!recipient?.includes("@")) return null;

    const nowStr = input.now ?? nowIso();
    const nowMs = Number.isNaN(Date.parse(nowStr)) ? Date.now() : Date.parse(nowStr);
    const windowDays = Math.min(Math.max(Math.trunc(input.windowDays ?? 14), 1), 90);
    const cutoffIso = new Date(nowMs - windowDays * 86_400_000).toISOString();

    const normalizeMsgId = (raw: string | null | undefined): string =>
      (raw ?? "")
        .trim()
        .replace(/^<+|>+$/g, "")
        .toLowerCase();
    const requestedOrigMsgId = normalizeMsgId(input.originalMessageId);
    if (!requestedOrigMsgId) return null;

    const pageSize = 50;
    let cursorCreatedAt: string | null = null;
    let cursorId: string | null = null;

    type CandidateRow = {
      send_job_id: string;
      message_id: string;
      mailbox_id: string;
      transactional_account_id: string | null;
      job_created_at: string;
      rfc_message_id: string | null;
      to_json: string;
      cc_json: string;
      bcc_json: string;
    };

    while (true) {
      const page: { results: CandidateRow[] } =
        cursorCreatedAt === null || cursorId === null
          ? await this.#db
              .prepare(
                `SELECT j.id AS send_job_id,
                        j.message_id,
                        j.mailbox_id,
                        j.transactional_account_id,
                        j.created_at AS job_created_at,
                        m.rfc_message_id,
                        m.to_json,
                        m.cc_json,
                        m.bcc_json
                 FROM mail_send_jobs j
                 INNER JOIN mail_messages m ON m.id = j.message_id
                 WHERE j.created_at >= ?
                   AND j.status IN ('sent', 'queued', 'sending', 'unknown')
                   AND (LOWER(TRIM(m.rfc_message_id)) = ? OR LOWER(TRIM(m.rfc_message_id)) = ?)
                 ORDER BY j.created_at DESC, j.id DESC
                 LIMIT ?`,
              )
              .bind(cutoffIso, requestedOrigMsgId, `<${requestedOrigMsgId}>`, pageSize)
              .all<CandidateRow>()
          : await this.#db
              .prepare(
                `SELECT j.id AS send_job_id,
                        j.message_id,
                        j.mailbox_id,
                        j.transactional_account_id,
                        j.created_at AS job_created_at,
                        m.rfc_message_id,
                        m.to_json,
                        m.cc_json,
                        m.bcc_json
                 FROM mail_send_jobs j
                 INNER JOIN mail_messages m ON m.id = j.message_id
                 WHERE j.created_at >= ?
                   AND j.status IN ('sent', 'queued', 'sending', 'unknown')
                   AND (LOWER(TRIM(m.rfc_message_id)) = ? OR LOWER(TRIM(m.rfc_message_id)) = ?)
                   AND (j.created_at < ? OR (j.created_at = ? AND j.id < ?))
                 ORDER BY j.created_at DESC, j.id DESC
                 LIMIT ?`,
              )
              .bind(
                cutoffIso,
                requestedOrigMsgId,
                `<${requestedOrigMsgId}>`,
                cursorCreatedAt,
                cursorCreatedAt,
                cursorId,
                pageSize,
              )
              .all<CandidateRow>();

      const rows: CandidateRow[] = page.results;
      for (const row of rows) {
        const recipients = [
          ...parseJson<unknown[]>(row.to_json, []),
          ...parseJson<unknown[]>(row.cc_json, []),
          ...parseJson<unknown[]>(row.bcc_json, []),
        ].map((addr) => (typeof addr === "string" ? addr.trim().toLowerCase() : ""));
        if (!recipients.includes(recipient)) {
          continue;
        }
        if (normalizeMsgId(row.rfc_message_id) !== requestedOrigMsgId) {
          continue;
        }
        return {
          sendJobId: row.send_job_id,
          messageId: row.message_id,
          mailboxId: row.mailbox_id,
          transactionalAccountId: row.transactional_account_id ?? null,
        };
      }

      if (rows.length < pageSize) {
        break;
      }
      const last: CandidateRow | undefined = rows[rows.length - 1];
      if (!last) {
        break;
      }
      cursorCreatedAt = last.job_created_at;
      cursorId = last.send_job_id;
    }

    return null;
  }

  // ---- Unknown Sends & DMARC Quarantine ----

  async listUnknownSendJobs(): Promise<UnknownSendJobRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM mail_send_jobs WHERE status = 'unknown' ORDER BY updated_at DESC")
      .all<RawSendJobRow>();
    return results.map(mapUnknownSendJob);
  }

  /**
   * Atomically resolves an `'unknown'` send job to `'sent'` or `'failed'`, updates the
   * linked `mail_messages.status`, and records the audit evidence row in
   * `mail_unknown_send_resolutions` inside ONE D1 `batch()`.
   */
  async resolveUnknownSendJobAtomic(
    sendJobId: string,
    resolution: "sent" | "failed",
    evidenceNote: string,
    resolvedByUserId: string,
    now: string = nowIso(),
  ): Promise<{ resolved: boolean; resolutionRecord: UnknownSendResolutionRecord | null }> {
    const resolutionId = createId("usr_res");
    const results = await this.#db.batch([
      this.#db
        .prepare(
          `UPDATE mail_send_jobs
           SET status = ?, updated_at = ?
           WHERE id = ? AND status = 'unknown'`,
        )
        .bind(resolution, now, sendJobId),
      this.#db
        .prepare(
          `INSERT INTO mail_unknown_send_resolutions (
            id, send_job_id, resolution, evidence_note, resolved_by_user_id, created_at
          )
          SELECT ?, ?, ?, ?, ?, ?
          WHERE changes() > 0`,
        )
        .bind(resolutionId, sendJobId, resolution, evidenceNote.trim(), resolvedByUserId, now),
      this.#db
        .prepare(
          `UPDATE mail_messages
           SET status = ?, updated_at = ?, version = version + 1
           WHERE id = (SELECT message_id FROM mail_send_jobs WHERE id = ?)
             AND status != 'deleted'
             AND changes() > 0`,
        )
        .bind(resolution, now, sendJobId),
    ]);

    if ((results[0]?.meta.changes ?? 0) !== 1) {
      return { resolved: false, resolutionRecord: null };
    }
    const row = await this.#db
      .prepare("SELECT * FROM mail_unknown_send_resolutions WHERE id = ?")
      .bind(resolutionId)
      .first<RawUnknownSendResolutionRow>();
    return {
      resolved: true,
      resolutionRecord: row ? mapUnknownSendResolution(row) : null,
    };
  }

  async listDmarcQuarantine(
    status?: DmarcQuarantineRecord["status"],
  ): Promise<DmarcQuarantineRecord[]> {
    const { results } = status
      ? await this.#db
          .prepare("SELECT * FROM dmarc_quarantine WHERE status = ? ORDER BY created_at DESC")
          .bind(status)
          .all<RawDmarcQuarantineRow>()
      : await this.#db
          .prepare("SELECT * FROM dmarc_quarantine ORDER BY created_at DESC")
          .all<RawDmarcQuarantineRow>();
    return results.map(mapDmarcQuarantine);
  }

  async addDmarcQuarantine(input: {
    id?: string;
    domainHostname?: string;
    rawR2Key?: string;
    reason: string;
  }): Promise<DmarcQuarantineRecord> {
    const id = input.id ?? createId("dmq");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO dmarc_quarantine (
          id, domain_hostname, raw_r2_key, reason, status, reviewed_by_user_id, created_at
        ) VALUES (?, ?, ?, ?, 'quarantined', NULL, ?)`,
      )
      .bind(
        id,
        (input.domainHostname ?? "").trim().toLowerCase(),
        input.rawR2Key ?? "",
        input.reason.trim(),
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM dmarc_quarantine WHERE id = ?")
      .bind(id)
      .first<RawDmarcQuarantineRow>();
    if (!row) throw new Error("Failed to load DMARC quarantine entry.");
    return mapDmarcQuarantine(row);
  }

  async reviewDmarcQuarantine(
    id: string,
    status: "rejected" | "accepted",
    reviewedByUserId: string,
  ): Promise<DmarcQuarantineRecord | null> {
    const res = await this.#db
      .prepare(
        `UPDATE dmarc_quarantine
         SET status = ?, reviewed_by_user_id = ?
         WHERE id = ? AND status = 'quarantined'`,
      )
      .bind(status, reviewedByUserId, id)
      .run();
    if ((res.meta.changes ?? 0) !== 1) return null;
    const row = await this.#db
      .prepare("SELECT * FROM dmarc_quarantine WHERE id = ?")
      .bind(id)
      .first<RawDmarcQuarantineRow>();
    return row ? mapDmarcQuarantine(row) : null;
  }

  // ---- Webhooks Management & Deliveries ----

  async updateWebhookSubscription(
    id: string,
    patch: {
      url?: string;
      events?: string[];
      includeBody?: boolean;
      mailboxId?: string | null;
      enabled?: boolean;
      failureCount?: number;
      secretEnvelopeJson?: string;
      previousSecretEnvelopeJson?: string | null;
      overlapExpiresAt?: string | null;
    },
  ): Promise<WebhookSubscriptionRecord | null> {
    const existing = await this.#db
      .prepare("SELECT * FROM webhook_subscriptions WHERE id = ?")
      .bind(id)
      .first<
        RawWebhookRow & {
          secret_envelope_json: string;
          previous_secret_envelope_json: string | null;
          overlap_expires_at: string | null;
        }
      >();
    if (!existing) return null;
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE webhook_subscriptions SET
          url = ?,
          events_json = ?,
          secret_envelope_json = ?,
          previous_secret_envelope_json = ?,
          overlap_expires_at = ?,
          include_body = ?,
          mailbox_id = ?,
          enabled = ?,
          failure_count = ?,
          updated_at = ?
        WHERE id = ?`,
      )
      .bind(
        patch.url ?? existing.url,
        patch.events !== undefined ? JSON.stringify(patch.events) : existing.events_json,
        patch.secretEnvelopeJson ?? existing.secret_envelope_json,
        patch.previousSecretEnvelopeJson !== undefined
          ? patch.previousSecretEnvelopeJson
          : existing.previous_secret_envelope_json,
        patch.overlapExpiresAt !== undefined ? patch.overlapExpiresAt : existing.overlap_expires_at,
        fromBool(patch.includeBody ?? toBool(existing.include_body)),
        patch.mailboxId !== undefined ? patch.mailboxId : existing.mailbox_id,
        fromBool(patch.enabled ?? toBool(existing.enabled)),
        patch.failureCount ?? existing.failure_count,
        now,
        id,
      )
      .run();
    const updated = await this.#db
      .prepare("SELECT * FROM webhook_subscriptions WHERE id = ?")
      .bind(id)
      .first<RawWebhookRow>();
    return updated ? mapWebhook(updated) : null;
  }

  async deleteWebhookSubscription(id: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM webhook_subscriptions WHERE id = ?")
      .bind(id)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async listEnabledWebhooksForEvent(
    eventType: string,
    mailboxId?: string | null,
  ): Promise<WebhookSubscriptionRecord[]> {
    const { results } =
      mailboxId !== undefined && mailboxId !== null
        ? await this.#db
            .prepare(
              `SELECT * FROM webhook_subscriptions
               WHERE enabled = 1 AND (mailbox_id IS NULL OR mailbox_id = ?)
               ORDER BY created_at ASC`,
            )
            .bind(mailboxId)
            .all<RawWebhookRow>()
        : mailboxId === null
          ? await this.#db
              .prepare(
                `SELECT * FROM webhook_subscriptions
                 WHERE enabled = 1 AND mailbox_id IS NULL
                 ORDER BY created_at ASC`,
              )
              .all<RawWebhookRow>()
          : await this.#db
              .prepare(
                `SELECT * FROM webhook_subscriptions
                 WHERE enabled = 1
                 ORDER BY created_at ASC`,
              )
              .all<RawWebhookRow>();
    return results.map(mapWebhook).filter((sub) => sub.events.includes(eventType));
  }

  async createWebhookDelivery(input: {
    id?: string;
    subscriptionId: string;
    eventType: string;
    payloadJson: string;
    status?: string;
    attempts?: number;
    httpStatus?: number | null;
    lastError?: string | null;
    nextAttemptAt?: string | null;
    deliveredAt?: string | null;
  }): Promise<WebhookDeliveryRecord> {
    const id = input.id ?? createId("whd");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO webhook_deliveries (
          id, subscription_id, event_type, payload_json, status, attempts,
          http_status, last_error, next_attempt_at, delivered_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.subscriptionId,
        input.eventType,
        input.payloadJson,
        input.status ?? "pending",
        input.attempts ?? 0,
        input.httpStatus ?? null,
        input.lastError ?? null,
        input.nextAttemptAt ?? null,
        input.deliveredAt ?? null,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM webhook_deliveries WHERE id = ?")
      .bind(id)
      .first<RawWebhookDeliveryRow>();
    if (!row) throw new Error("Failed to load created webhook delivery.");
    return mapWebhookDelivery(row);
  }

  async updateWebhookDelivery(
    id: string,
    patch: {
      status?: string;
      attempts?: number;
      httpStatus?: number | null;
      lastError?: string | null;
      nextAttemptAt?: string | null;
      deliveredAt?: string | null;
    },
  ): Promise<WebhookDeliveryRecord | null> {
    const existing = await this.#db
      .prepare("SELECT * FROM webhook_deliveries WHERE id = ?")
      .bind(id)
      .first<RawWebhookDeliveryRow>();
    if (!existing) return null;
    await this.#db
      .prepare(
        `UPDATE webhook_deliveries SET
          status = ?,
          attempts = ?,
          http_status = ?,
          last_error = ?,
          next_attempt_at = ?,
          delivered_at = ?
        WHERE id = ?`,
      )
      .bind(
        patch.status ?? existing.status,
        patch.attempts ?? existing.attempts,
        patch.httpStatus !== undefined ? patch.httpStatus : existing.http_status,
        patch.lastError !== undefined ? patch.lastError : existing.last_error,
        patch.nextAttemptAt !== undefined ? patch.nextAttemptAt : existing.next_attempt_at,
        patch.deliveredAt !== undefined ? patch.deliveredAt : existing.delivered_at,
        id,
      )
      .run();
    const updated = await this.#db
      .prepare("SELECT * FROM webhook_deliveries WHERE id = ?")
      .bind(id)
      .first<RawWebhookDeliveryRow>();
    return updated ? mapWebhookDelivery(updated) : null;
  }

  async listWebhookDeliveries(
    subscriptionId?: string,
    limit = 100,
  ): Promise<WebhookDeliveryRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 500);
    const { results } = subscriptionId
      ? await this.#db
          .prepare(
            `SELECT * FROM webhook_deliveries
             WHERE subscription_id = ?
             ORDER BY created_at DESC LIMIT ?`,
          )
          .bind(subscriptionId, safeLimit)
          .all<RawWebhookDeliveryRow>()
      : await this.#db
          .prepare("SELECT * FROM webhook_deliveries ORDER BY created_at DESC LIMIT ?")
          .bind(safeLimit)
          .all<RawWebhookDeliveryRow>();
    return results.map(mapWebhookDelivery);
  }

  async getWebhookDeliveryById(id: string): Promise<WebhookDeliveryRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM webhook_deliveries WHERE id = ?")
      .bind(id)
      .first<RawWebhookDeliveryRow>();
    return row ? mapWebhookDelivery(row) : null;
  }

  async recordWebhookDeliveryAttempt(input: {
    deliveryId: string;
    status: string;
    attempts: number;
    httpStatus?: number | null;
    lastError?: string | null;
    nextAttemptAt?: string | null;
    deliveredAt?: string | null;
  }): Promise<WebhookDeliveryRecord | null> {
    const existing = await this.#db
      .prepare("SELECT * FROM webhook_deliveries WHERE id = ?")
      .bind(input.deliveryId)
      .first<RawWebhookDeliveryRow>();
    if (!existing) return null;

    const now = nowIso();
    const isDelivered = input.status === "delivered";
    const isFailure = input.status === "failed" || input.status === "retrying";

    const statements: D1PreparedStatement[] = [
      this.#db
        .prepare(
          `UPDATE webhook_deliveries SET
            status = ?,
            attempts = ?,
            http_status = ?,
            last_error = ?,
            next_attempt_at = ?,
            delivered_at = ?
          WHERE id = ?`,
        )
        .bind(
          input.status,
          Math.max(1, Math.trunc(input.attempts)),
          input.httpStatus !== undefined ? input.httpStatus : existing.http_status,
          input.lastError !== undefined
            ? input.lastError
              ? input.lastError.slice(0, 500)
              : null
            : existing.last_error,
          input.nextAttemptAt !== undefined ? input.nextAttemptAt : existing.next_attempt_at,
          input.deliveredAt !== undefined
            ? input.deliveredAt
            : isDelivered
              ? now
              : existing.delivered_at,
          input.deliveryId,
        ),
    ];

    if (isDelivered) {
      statements.push(
        this.#db
          .prepare(
            "UPDATE webhook_subscriptions SET failure_count = 0, updated_at = ? WHERE id = ?",
          )
          .bind(now, existing.subscription_id),
      );
    } else if (isFailure) {
      statements.push(
        this.#db
          .prepare(
            "UPDATE webhook_subscriptions SET failure_count = failure_count + 1, updated_at = ? WHERE id = ?",
          )
          .bind(now, existing.subscription_id),
      );
    }

    await this.#db.batch(statements);
    return this.getWebhookDeliveryById(input.deliveryId);
  }

  // ---- WORM Journaling & Local KEK Rotation ----

  async appendWormJournalEntry(input: {
    id?: string;
    direction: "inbound" | "outbound";
    mailboxId: string;
    messageId: string;
    r2Key: string;
    contentSha256: string;
    sizeBytes?: number;
    manifestHash?: string;
    createdAt?: string;
  }): Promise<WormJournalEntryRecord> {
    const id = input.id ?? createId("wrm");
    const createdAt = input.createdAt ?? nowIso();
    const sizeBytes = input.sizeBytes ?? 0;

    const latest = await this.#db
      .prepare("SELECT manifest_hash FROM worm_journal_entries ORDER BY rowid DESC LIMIT 1")
      .first<{ manifest_hash: string }>();
    const prevManifestHash = latest?.manifest_hash ?? "GENESIS";
    const manifestHash =
      input.manifestHash ??
      (await sha256Hex(
        [
          prevManifestHash,
          input.direction,
          input.mailboxId,
          input.messageId,
          input.r2Key,
          input.contentSha256,
          String(sizeBytes),
          createdAt,
        ].join("|"),
      ));

    await this.#db
      .prepare(
        `INSERT INTO worm_journal_entries (
          id, direction, mailbox_id, message_id, r2_key, content_sha256,
          prev_manifest_hash, manifest_hash, size_bytes, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.direction,
        input.mailboxId,
        input.messageId,
        input.r2Key,
        input.contentSha256,
        prevManifestHash,
        manifestHash,
        sizeBytes,
        createdAt,
      )
      .run();

    const row = await this.#db
      .prepare("SELECT * FROM worm_journal_entries WHERE id = ?")
      .bind(id)
      .first<RawWormJournalEntryRow>();
    if (!row) throw new Error("Failed to load WORM journal entry.");
    return mapWormJournalEntry(row);
  }

  async listWormJournalEntries(limit = 100): Promise<WormJournalEntryRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 500);
    const { results } = await this.#db
      .prepare("SELECT * FROM worm_journal_entries ORDER BY created_at DESC, rowid DESC LIMIT ?")
      .bind(safeLimit)
      .all<RawWormJournalEntryRow>();
    return results.map(mapWormJournalEntry);
  }

  async hasWormJournalEntryByR2Key(r2Key: string): Promise<boolean> {
    const row = await this.#db
      .prepare("SELECT id FROM worm_journal_entries WHERE r2_key = ? LIMIT 1")
      .bind(r2Key)
      .first<{ id: string }>();
    return Boolean(row);
  }

  async listKekVersions(): Promise<KekVersionRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM kek_versions ORDER BY created_at DESC")
      .all<RawKekVersionRow>();
    return results.map(mapKekVersion);
  }

  async upsertKekVersion(input: {
    versionId: string;
    status: KekVersionRecord["status"];
    algorithm?: string;
    activatedAt?: string;
    retiredAt?: string | null;
  }): Promise<KekVersionRecord> {
    const now = nowIso();
    const activatedAt = input.activatedAt ?? now;
    const retiredAt =
      input.retiredAt !== undefined ? input.retiredAt : input.status === "retired" ? now : null;
    await this.#db
      .prepare(
        `INSERT INTO kek_versions (
          version_id, status, algorithm, activated_at, retired_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(version_id) DO UPDATE SET
          status = excluded.status,
          algorithm = excluded.algorithm,
          activated_at = excluded.activated_at,
          retired_at = excluded.retired_at`,
      )
      .bind(
        input.versionId.trim(),
        input.status,
        input.algorithm ?? "AES-256-GCM",
        activatedAt,
        retiredAt,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM kek_versions WHERE version_id = ?")
      .bind(input.versionId.trim())
      .first<RawKekVersionRow>();
    if (!row) throw new Error("Failed to load KEK version.");
    return mapKekVersion(row);
  }

  async startKekRotationJob(input: {
    id?: string;
    fromVersion: string;
    toVersion: string;
    totalMailboxes?: number;
    startedByUserId: string;
  }): Promise<KekRotationJobRecord> {
    const id = input.id ?? createId("krj");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO kek_rotation_jobs (
          id, from_version, to_version, status, total_mailboxes, rotated_mailboxes,
          last_error, started_by_user_id, created_at, completed_at
        ) VALUES (?, ?, ?, 'running', ?, 0, NULL, ?, ?, NULL)`,
      )
      .bind(
        id,
        input.fromVersion.trim(),
        input.toVersion.trim(),
        input.totalMailboxes ?? 0,
        input.startedByUserId,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM kek_rotation_jobs WHERE id = ?")
      .bind(id)
      .first<RawKekRotationJobRow>();
    if (!row) throw new Error("Failed to load KEK rotation job.");
    return mapKekRotationJob(row);
  }

  async updateKekRotationJob(
    id: string,
    patch: {
      status?: KekRotationJobRecord["status"];
      totalMailboxes?: number;
      rotatedMailboxes?: number;
      lastError?: string | null;
      completedAt?: string | null;
    },
  ): Promise<KekRotationJobRecord | null> {
    const existing = await this.#db
      .prepare("SELECT * FROM kek_rotation_jobs WHERE id = ?")
      .bind(id)
      .first<RawKekRotationJobRow>();
    if (!existing) return null;
    const nextStatus = patch.status ?? existing.status;
    const nextCompletedAt =
      patch.completedAt !== undefined
        ? patch.completedAt
        : nextStatus === "completed" || nextStatus === "failed"
          ? (existing.completed_at ?? nowIso())
          : existing.completed_at;
    await this.#db
      .prepare(
        `UPDATE kek_rotation_jobs SET
          status = ?,
          total_mailboxes = ?,
          rotated_mailboxes = ?,
          last_error = ?,
          completed_at = ?
        WHERE id = ?`,
      )
      .bind(
        nextStatus,
        patch.totalMailboxes ?? existing.total_mailboxes,
        patch.rotatedMailboxes ?? existing.rotated_mailboxes,
        patch.lastError !== undefined ? patch.lastError : existing.last_error,
        nextCompletedAt,
        id,
      )
      .run();
    const updated = await this.#db
      .prepare("SELECT * FROM kek_rotation_jobs WHERE id = ?")
      .bind(id)
      .first<RawKekRotationJobRow>();
    return updated ? mapKekRotationJob(updated) : null;
  }

  async listKekRotationJobs(): Promise<KekRotationJobRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM kek_rotation_jobs ORDER BY created_at DESC")
      .all<RawKekRotationJobRow>();
    return results.map(mapKekRotationJob);
  }

  // ---- Retention Dry-Run & Enforcement Respecting Legal Holds ----

  async #loadActiveSnapshotProtectedMessageIds(
    activeHolds: LegalHoldRecord[],
  ): Promise<Set<string>> {
    const protectedIds = new Set<string>();
    const holdIds = activeHolds.map((h) => h.id);
    if (holdIds.length === 0) return protectedIds;

    const chunkSize = 49;
    for (let i = 0; i < holdIds.length; i += chunkSize) {
      const chunk = holdIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(", ");
      const { results } = await this.#db
        .prepare(
          `SELECT message_ids_json FROM ediscovery_snapshots
           WHERE legal_hold_id IN (${placeholders})`,
        )
        .bind(...chunk)
        .all<{ message_ids_json: string }>();
      for (const row of results) {
        const ids = parseJson<string[]>(row.message_ids_json, []);
        for (const msgId of ids) protectedIds.add(msgId);
      }
    }
    return protectedIds;
  }

  async #queryRetentionCandidateMessages(
    policy: RetentionPolicyRecord,
    cutoffIso: string,
  ): Promise<RawRetentionMessageRow[]> {
    const clauses: string[] = ["m.received_at < ?", "m.status != 'deleted'"];
    const params: unknown[] = [cutoffIso];

    if (policy.targetKind === "spam_trash") {
      clauses.push("m.status IN ('spam', 'trashed')");
    }

    if (policy.scopeType === "mailbox") {
      clauses.push("m.mailbox_id = ?");
      params.push(policy.scopeId);
    } else if (policy.scopeType === "domain") {
      clauses.push("m.mailbox_id IN (SELECT id FROM mailboxes WHERE domain_id = ?)");
      params.push(policy.scopeId);
    }

    const { results } = await this.#db
      .prepare(
        `SELECT m.id, m.mailbox_id, m.subject, m.text_body, m.from_address, m.to_json, m.status, m.received_at
         FROM mail_messages m
         WHERE ${clauses.join(" AND ")}`,
      )
      .bind(...params)
      .all<RawRetentionMessageRow>();
    return results;
  }

  async previewRetentionImpact(
    policyId: string,
    now: string = nowIso(),
  ): Promise<RetentionImpactPreview> {
    const rawPolicy = await this.#db
      .prepare("SELECT * FROM retention_policies WHERE id = ?")
      .bind(policyId)
      .first<RawRetentionRow>();
    if (!rawPolicy) {
      return {
        policy: null,
        matchingCount: 0,
        eligibleForPurgeCount: 0,
        protectedByHoldCount: 0,
        cutoffIso: now,
      };
    }

    const policy = mapRetention(rawPolicy);
    const parsedNowMs = Date.parse(now);
    const baseMs = Number.isNaN(parsedNowMs) ? Date.now() : parsedNowMs;
    const cutoffIso = new Date(baseMs - policy.retainDays * 86_400_000).toISOString();

    const candidates = await this.#queryRetentionCandidateMessages(policy, cutoffIso);
    const activeHolds = await this.listActiveLegalHolds();
    const snapshotProtected = await this.#loadActiveSnapshotProtectedMessageIds(activeHolds);

    let protectedByHoldCount = 0;
    let eligibleForPurgeCount = 0;
    for (const msg of candidates) {
      if (isMessageProtectedByHolds(msg, activeHolds, snapshotProtected)) {
        protectedByHoldCount++;
      } else {
        eligibleForPurgeCount++;
      }
    }

    return {
      policy,
      matchingCount: candidates.length,
      eligibleForPurgeCount,
      protectedByHoldCount,
      cutoffIso,
    };
  }

  async #queryRetentionCandidateMetadata(
    policy: RetentionPolicyRecord,
    cutoffIso: string,
    limit: number,
    options?: {
      excludeHeld?: boolean;
      onlyHeld?: boolean;
      afterReceivedAt?: string;
      afterId?: string;
    },
  ): Promise<RawRetentionCandidateMetaRow[]> {
    const clauses: string[] = [
      "mail_messages.received_at < ?",
      "mail_messages.status != 'deleted'",
    ];
    const params: unknown[] = [cutoffIso];

    if (policy.targetKind === "spam_trash") {
      clauses.push("mail_messages.status IN ('spam', 'trashed')");
    }

    if (policy.scopeType === "mailbox") {
      clauses.push("mail_messages.mailbox_id = ?");
      params.push(policy.scopeId);
    } else if (policy.scopeType === "domain") {
      clauses.push("mail_messages.mailbox_id IN (SELECT id FROM mailboxes WHERE domain_id = ?)");
      params.push(policy.scopeId);
    }

    if (options?.afterReceivedAt !== undefined && options?.afterId !== undefined) {
      clauses.push(
        "(mail_messages.received_at > ? OR (mail_messages.received_at = ? AND mail_messages.id > ?))",
      );
      params.push(options.afterReceivedAt, options.afterReceivedAt, options.afterId);
    }

    if (options?.excludeHeld) {
      clauses.push(`(${SQL_NOT_PROTECTED_BY_LEGAL_HOLD})`);
    } else if (options?.onlyHeld) {
      clauses.push(`NOT (${SQL_NOT_PROTECTED_BY_LEGAL_HOLD})`);
    }

    params.push(Math.max(1, Math.trunc(limit)));
    const { results } = await this.#db
      .prepare(
        `SELECT mail_messages.id, mail_messages.mailbox_id, mail_messages.body_r2_key, mail_messages.status, mail_messages.received_at
         FROM mail_messages
         WHERE ${clauses.join(" AND ")}
         ORDER BY mail_messages.received_at ASC, mail_messages.id ASC
         LIMIT ?`,
      )
      .bind(...params)
      .all<RawRetentionCandidateMetaRow>();
    return results;
  }

  async executeRetentionPurgeRespectingHolds(
    now: string = nowIso(),
  ): Promise<{ purgedCount: number; protectedByHoldCount: number }> {
    const { results: rawPolicies } = await this.#db
      .prepare("SELECT * FROM retention_policies WHERE enabled = 1 ORDER BY created_at ASC")
      .all<RawRetentionRow>();
    const policies = rawPolicies.map(mapRetention);
    if (policies.length === 0) {
      return { purgedCount: 0, protectedByHoldCount: 0 };
    }

    const parsedNowMs = Date.parse(now);
    const baseMs = Number.isNaN(parsedNowMs) ? Date.now() : parsedNowMs;
    const activeHolds = await this.listActiveLegalHolds();
    const snapshotProtected = await this.#loadActiveSnapshotProtectedMessageIds(activeHolds);

    // Exclude held messages directly in SQL AND paginate with a bounded keyset cursor so
    // an oldest page full of held messages NEVER stalls retention of later unheld messages.
    const candidateMap = new Map<string, RawRetentionCandidateMetaRow>();
    const protectedHeldIds = new Set<string>();
    const maxCursorPages = 10;

    for (const policy of policies) {
      const cutoffIso = new Date(baseMs - policy.retainDays * 86_400_000).toISOString();

      if (activeHolds.length > 0 && protectedHeldIds.size < RETENTION_PURGE_BATCH_LIMIT) {
        const heldRows = await this.#queryRetentionCandidateMetadata(
          policy,
          cutoffIso,
          RETENTION_PURGE_BATCH_LIMIT - protectedHeldIds.size,
          { onlyHeld: true },
        );
        for (const heldRow of heldRows) {
          protectedHeldIds.add(heldRow.id);
        }
      }

      if (candidateMap.size >= RETENTION_PURGE_BATCH_LIMIT) continue;

      let cursorReceivedAt: string | undefined;
      let cursorId: string | undefined;
      for (let page = 0; page < maxCursorPages; page++) {
        const remaining = RETENTION_PURGE_BATCH_LIMIT - candidateMap.size;
        if (remaining <= 0) break;
        const rows = await this.#queryRetentionCandidateMetadata(policy, cutoffIso, remaining, {
          excludeHeld: true,
          ...(cursorReceivedAt !== undefined && cursorId !== undefined
            ? { afterReceivedAt: cursorReceivedAt, afterId: cursorId }
            : {}),
        });
        if (rows.length === 0) break;

        for (const row of rows) {
          if (candidateMap.size >= RETENTION_PURGE_BATCH_LIMIT) break;
          if (snapshotProtected.has(row.id)) {
            protectedHeldIds.add(row.id);
            continue;
          }
          candidateMap.set(row.id, row);
        }

        const last = rows[rows.length - 1];
        if (!last || rows.length < remaining) break;
        cursorReceivedAt = last.received_at;
        cursorId = last.id;
      }
    }

    const toPurgeIds = Array.from(candidateMap.keys());
    let protectedByHoldCount = protectedHeldIds.size;
    let purgedCount = 0;
    const chunkSize = 49;
    const batchNow = nowIso();
    for (let i = 0; i < toPurgeIds.length; i += chunkSize) {
      const chunk = toPurgeIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(", ");
      // Atomically record ordinary R2 object keys into r2_cleanup_outbox (never ARCHIVE_BUCKET),
      // remove FTS5 index rows from BOTH slots via mail_fts_map, and delete mail_messages inside
      // ONE D1 batch(), fenced by SQL_NOT_PROTECTED_BY_LEGAL_HOLD.
      const batchResults = await this.#db.batch([
        this.#db
          .prepare(
            `INSERT OR IGNORE INTO r2_cleanup_outbox (id, bucket, r2_key, reason, created_at)
             SELECT 'r2c_' || lower(hex(randomblob(8))), 'mail', mail_messages.body_r2_key, 'retention', ?
             FROM mail_messages
             WHERE mail_messages.id IN (${placeholders})
               AND mail_messages.body_r2_key IS NOT NULL
               AND mail_messages.body_r2_key != ''
               AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}`,
          )
          .bind(batchNow, ...chunk),
        this.#db
          .prepare(
            `INSERT OR IGNORE INTO r2_cleanup_outbox (id, bucket, r2_key, reason, created_at)
             SELECT 'r2c_' || lower(hex(randomblob(8))), 'mail', a.r2_key, 'retention', ?
             FROM mail_attachments a
             INNER JOIN mail_messages ON mail_messages.id = a.message_id
             WHERE a.message_id IN (${placeholders})
               AND a.r2_key IS NOT NULL
               AND a.r2_key != ''
               AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}`,
          )
          .bind(batchNow, ...chunk),
        this.#db
          .prepare(
            `DELETE FROM mail_fts_a
             WHERE rowid IN (
               SELECT fm.fts_rowid FROM mail_fts_map fm
               INNER JOIN mail_messages ON mail_messages.id = fm.message_id
               WHERE fm.slot = 'a'
                 AND fm.message_id IN (${placeholders})
                 AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}
             ) OR message_id IN (
               SELECT mail_messages.id FROM mail_messages
               WHERE mail_messages.id IN (${placeholders})
                 AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}
             )`,
          )
          .bind(...chunk, ...chunk),
        this.#db
          .prepare(
            `DELETE FROM mail_fts_b
             WHERE rowid IN (
               SELECT fm.fts_rowid FROM mail_fts_map fm
               INNER JOIN mail_messages ON mail_messages.id = fm.message_id
               WHERE fm.slot = 'b'
                 AND fm.message_id IN (${placeholders})
                 AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}
             ) OR message_id IN (
               SELECT mail_messages.id FROM mail_messages
               WHERE mail_messages.id IN (${placeholders})
                 AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}
             )`,
          )
          .bind(...chunk, ...chunk),
        this.#db
          .prepare(
            `DELETE FROM mail_fts_map
             WHERE message_id IN (
               SELECT mail_messages.id FROM mail_messages
               WHERE mail_messages.id IN (${placeholders})
                 AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}
             )`,
          )
          .bind(...chunk),
        this.#db
          .prepare(
            `DELETE FROM mail_messages
             WHERE id IN (${placeholders})
               AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}`,
          )
          .bind(...chunk),
      ]);
      const deletedInChunk = batchResults[5]?.meta?.changes ?? 0;
      purgedCount += deletedInChunk;
      if (deletedInChunk < chunk.length) {
        protectedByHoldCount += chunk.length - deletedInChunk;
      }
    }

    return { purgedCount, protectedByHoldCount };
  }

  // ---- eDiscovery Cases, Snapshots & Exports ----

  async listEdiscoveryCases(): Promise<EdiscoveryCaseRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM ediscovery_cases ORDER BY created_at DESC")
      .all<RawEdiscoveryCaseRow>();
    return results.map(mapEdiscoveryCase);
  }

  async getEdiscoveryCase(id: string): Promise<EdiscoveryCaseRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM ediscovery_cases WHERE id = ?")
      .bind(id)
      .first<RawEdiscoveryCaseRow>();
    return row ? mapEdiscoveryCase(row) : null;
  }

  async createEdiscoveryCase(input: {
    id?: string;
    name: string;
    description?: string;
    custodianMailboxIds: string[];
    investigatorUserIds?: string[];
    createdByUserId: string;
  }): Promise<EdiscoveryCaseRecord> {
    const id = input.id ?? createId("edc");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO ediscovery_cases (
          id, name, description, status, custodian_mailbox_ids_json, investigator_user_ids_json,
          created_by_user_id, sealed_at, closed_at, created_at, updated_at
        ) VALUES (?, ?, ?, 'open', ?, ?, ?, NULL, NULL, ?, ?)`,
      )
      .bind(
        id,
        input.name.trim(),
        input.description ?? "",
        JSON.stringify(Array.from(new Set(input.custodianMailboxIds))),
        JSON.stringify(Array.from(new Set(input.investigatorUserIds ?? []))),
        input.createdByUserId,
        now,
        now,
      )
      .run();
    const created = await this.getEdiscoveryCase(id);
    if (!created) throw new Error("Failed to load created eDiscovery case.");
    return created;
  }

  async updateEdiscoveryCaseStatus(
    id: string,
    status: EdiscoveryCaseRecord["status"],
  ): Promise<EdiscoveryCaseRecord | null> {
    const existing = await this.getEdiscoveryCase(id);
    if (!existing) return null;
    const now = nowIso();
    const sealedAt = status === "sealed" ? (existing.sealedAt ?? now) : existing.sealedAt;
    const closedAt = status === "closed" ? (existing.closedAt ?? now) : existing.closedAt;
    await this.#db
      .prepare(
        `UPDATE ediscovery_cases
         SET status = ?, sealed_at = ?, closed_at = ?, updated_at = ?
         WHERE id = ?`,
      )
      .bind(status, sealedAt, closedAt, now, id)
      .run();
    return this.getEdiscoveryCase(id);
  }

  async createEdiscoverySnapshot(input: {
    id?: string;
    caseId: string;
    queryText?: string;
    createHold?: boolean;
    holdReason?: string;
    createdByUserId: string;
  }): Promise<EdiscoverySnapshotRecord> {
    const edCase = await this.getEdiscoveryCase(input.caseId);
    if (!edCase) {
      throw new Error(`eDiscovery case not found: ${input.caseId}`);
    }

    const queryText = (input.queryText ?? "").trim();
    const matchedIds: string[] = [];

    const chunkSize = 49;
    for (let i = 0; i < edCase.custodianMailboxIds.length; i += chunkSize) {
      const chunk = edCase.custodianMailboxIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(", ");
      const { results } = await this.#db
        .prepare(
          `SELECT id, mailbox_id, subject, text_body, from_address, to_json, status, received_at
           FROM mail_messages
           WHERE mailbox_id IN (${placeholders}) AND status != 'deleted'
           ORDER BY received_at DESC`,
        )
        .bind(...chunk)
        .all<RawRetentionMessageRow>();
      for (const msg of results) {
        if (!queryText || messageMatchesQueryText(msg, queryText)) {
          matchedIds.push(msg.id);
        }
      }
    }

    let legalHoldId: string | null = null;
    if (input.createHold) {
      const hold = await this.createLegalHold({
        name: `eDiscovery: ${edCase.name}`,
        scopeType: "query",
        scopeId: edCase.custodianMailboxIds.join(","),
        queryText: queryText || null,
        reason: input.holdReason ?? `Linked hold for eDiscovery case ${edCase.id}`,
        createdByUserId: input.createdByUserId,
      });
      legalHoldId = hold.id;
    }

    const id = input.id ?? createId("eds");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO ediscovery_snapshots (
          id, case_id, query_text, legal_hold_id, message_count, message_ids_json, created_by_user_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.caseId,
        queryText,
        legalHoldId,
        matchedIds.length,
        JSON.stringify(matchedIds),
        input.createdByUserId,
        now,
      )
      .run();

    const row = await this.#db
      .prepare("SELECT * FROM ediscovery_snapshots WHERE id = ?")
      .bind(id)
      .first<RawEdiscoverySnapshotRow>();
    if (!row) throw new Error("Failed to load created eDiscovery snapshot.");
    return mapEdiscoverySnapshot(row);
  }

  async listEdiscoverySnapshots(caseId: string): Promise<EdiscoverySnapshotRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM ediscovery_snapshots WHERE case_id = ? ORDER BY created_at DESC")
      .bind(caseId)
      .all<RawEdiscoverySnapshotRow>();
    return results.map(mapEdiscoverySnapshot);
  }

  async createEdiscoveryExport(input: {
    id?: string;
    caseId: string;
    snapshotId: string;
    format?: EdiscoveryExportRecord["format"];
    omitContent?: boolean;
    status?: EdiscoveryExportRecord["status"];
    r2Key: string;
    manifestSha256: string;
    messageCount?: number;
    sizeBytes?: number;
    expiresAt: string;
    createdByUserId: string;
  }): Promise<EdiscoveryExportRecord> {
    const id = input.id ?? createId("edx");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO ediscovery_exports (
          id, case_id, snapshot_id, format, omit_content, status, r2_key, manifest_sha256,
          message_count, size_bytes, expires_at, created_by_user_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.caseId,
        input.snapshotId,
        input.format ?? "ndjson",
        fromBool(Boolean(input.omitContent)),
        input.status ?? "ready",
        input.r2Key,
        input.manifestSha256,
        input.messageCount ?? 0,
        input.sizeBytes ?? 0,
        input.expiresAt,
        input.createdByUserId,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM ediscovery_exports WHERE id = ?")
      .bind(id)
      .first<RawEdiscoveryExportRow>();
    if (!row) throw new Error("Failed to load created eDiscovery export.");
    return mapEdiscoveryExport(row);
  }

  async listEdiscoveryExports(caseId: string): Promise<EdiscoveryExportRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM ediscovery_exports WHERE case_id = ? ORDER BY created_at DESC")
      .bind(caseId)
      .all<RawEdiscoveryExportRow>();
    return results.map(mapEdiscoveryExport);
  }

  async getEdiscoveryExportById(exportId: string): Promise<EdiscoveryExportRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM ediscovery_exports WHERE id = ?")
      .bind(exportId)
      .first<RawEdiscoveryExportRow>();
    return row ? mapEdiscoveryExport(row) : null;
  }

  async destroyEdiscoveryExport(exportId: string): Promise<boolean> {
    const res = await this.#db
      .prepare(
        `UPDATE ediscovery_exports
         SET status = 'destroyed'
         WHERE id = ? AND status != 'destroyed'`,
      )
      .bind(exportId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  // ---- GDPR / DSAR & Deletion Ledger ----

  async listDsarRequests(): Promise<DsarRequestRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM dsar_requests ORDER BY created_at DESC")
      .all<RawDsarRequestRow>();
    return results.map(mapDsarRequest);
  }

  async getDsarRequest(id: string): Promise<DsarRequestRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM dsar_requests WHERE id = ?")
      .bind(id)
      .first<RawDsarRequestRow>();
    return row ? mapDsarRequest(row) : null;
  }

  async createDsarRequest(input: {
    id?: string;
    kind: "access" | "erasure";
    subjectEmail: string;
    subjectUserId?: string | null;
    requestedByUserId: string;
  }): Promise<DsarRequestRecord> {
    const id = input.id ?? createId("dsr");
    const now = nowIso();
    const email = input.subjectEmail.trim().toLowerCase();
    let subjectUserId = input.subjectUserId ?? null;
    if (subjectUserId === null) {
      const userRow = await this.#db
        .prepare("SELECT id FROM users WHERE lower(email) = ?")
        .bind(email)
        .first<{ id: string }>();
      subjectUserId = userRow?.id ?? null;
    }

    await this.#db
      .prepare(
        `INSERT INTO dsar_requests (
          id, kind, subject_email, subject_user_id, status, exemptions_json,
          export_r2_key, manifest_sha256, requested_by_user_id, completed_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 'pending', '[]', NULL, NULL, ?, NULL, ?, ?)`,
      )
      .bind(id, input.kind, email, subjectUserId, input.requestedByUserId, now, now)
      .run();

    const created = await this.getDsarRequest(id);
    if (!created) throw new Error("Failed to load created DSAR request.");
    return created;
  }

  async completeDsarAccess(
    id: string,
    exportR2Key: string,
    manifestSha256: string,
    now: string = nowIso(),
  ): Promise<DsarRequestRecord | null> {
    const res = await this.#db
      .prepare(
        `UPDATE dsar_requests
         SET status = 'completed', export_r2_key = ?, manifest_sha256 = ?, completed_at = ?, updated_at = ?
         WHERE id = ? AND kind = 'access' AND status = 'pending'`,
      )
      .bind(exportR2Key, manifestSha256, now, now, id)
      .run();
    if ((res.meta.changes ?? 0) !== 1) return null;
    return this.getDsarRequest(id);
  }

  /**
   * Atomically executes a GDPR/DSAR erasure request:
   * - disables the subject user, bumps `auth_generation`, scrubs PII, and revokes sessions/keys/tokens
   * - scrubs personal mailbox messages NOT protected by active legal holds
   * - records legal-hold exemptions on the DSAR request
   * - writes immutable `deletion_ledger_entries` + `erased_address_reservations`
   * - marks the DSAR request `completed`
   */
  async executeDsarErasureAtomic(input: {
    dsarRequestId: string;
    subjectUserId?: string | null;
    actorRole?: string;
    addressHmac: string;
    signatureHex?: string;
    signLedgerEntry?: (entry: {
      id: string;
      dsarRequestId: string;
      entityType: string;
      entityId: string;
      addressHmac: string;
      reason: string;
      createdAt: string;
    }) => Promise<string> | string;
    reason?: string;
    now?: string;
  }): Promise<{
    dsar: DsarRequestRecord;
    scrubbedMessageCount: number;
    exemptMessageCount: number;
    ledgerEntries: DeletionLedgerEntryRecord[];
  }> {
    const dsar = await this.getDsarRequest(input.dsarRequestId);
    if (!dsar) {
      throw new Error(`DSAR request not found: ${input.dsarRequestId}`);
    }
    if (dsar.kind !== "erasure") {
      throw new Error(`DSAR request ${input.dsarRequestId} is not an erasure request.`);
    }
    if (dsar.status !== "pending") {
      throw new Error(`DSAR request ${input.dsarRequestId} is already ${dsar.status}.`);
    }

    const now = input.now ?? nowIso();
    const reason = input.reason ?? "gdpr_dsar_erasure";
    let targetUserId = input.subjectUserId ?? dsar.subjectUserId;
    if (!targetUserId) {
      const userRow = await this.#db
        .prepare("SELECT id FROM users WHERE lower(email) = ?")
        .bind(dsar.subjectEmail.toLowerCase())
        .first<{ id: string }>();
      targetUserId = userRow?.id ?? null;
    }

    if (targetUserId) {
      const targetUser = await this.#db
        .prepare("SELECT id, role, disabled, is_bootstrap_admin FROM users WHERE id = ?")
        .bind(targetUserId)
        .first<{
          id: string;
          role: string;
          disabled: number;
          is_bootstrap_admin: number;
        }>();
      if (targetUser) {
        if (targetUser.is_bootstrap_admin === 1) {
          throw new ProtectedAccountErasureError(
            "Bootstrap administrator account cannot be erased via DSAR.",
          );
        }
        if (
          (targetUser.role === "super_admin" || targetUser.role === "owner") &&
          targetUser.disabled === 0
        ) {
          const activeSuperAdmins = await this.#db
            .prepare(
              "SELECT COUNT(*) AS cnt FROM users WHERE role IN ('super_admin', 'owner') AND disabled = 0",
            )
            .first<{ cnt: number }>();
          if (Number(activeSuperAdmins?.cnt ?? 0) <= 1) {
            throw new ProtectedAccountErasureError(
              "Cannot erase the last active super_admin account via DSAR.",
            );
          }
        }
        if (input.actorRole !== undefined) {
          const callerRank = getDsarRoleRank(input.actorRole);
          const targetRank = getDsarRoleRank(targetUser.role);
          if (callerRank < targetRank) {
            throw new ProtectedAccountErasureError(
              "Caller role rank is strictly lower than target user role rank.",
            );
          }
        }
      }
    }

    const activeHolds = await this.listActiveLegalHolds();
    const snapshotProtected = await this.#loadActiveSnapshotProtectedMessageIds(activeHolds);

    const scrubMessageIds: string[] = [];
    const exemptions: DsarExemptionRecord[] = [];

    if (targetUserId) {
      const { results: personalMailboxes } = await this.#db
        .prepare("SELECT id FROM mailboxes WHERE owner_user_id = ? AND kind = 'personal'")
        .bind(targetUserId)
        .all<{ id: string }>();

      const mailboxIds = personalMailboxes.map((m) => m.id);
      const chunkSize = 49;
      for (let i = 0; i < mailboxIds.length; i += chunkSize) {
        const chunk = mailboxIds.slice(i, i + chunkSize);
        const placeholders = chunk.map(() => "?").join(", ");
        const { results: msgs } = await this.#db
          .prepare(
            `SELECT id, mailbox_id, subject, text_body, from_address, to_json, status, received_at
             FROM mail_messages
             WHERE mailbox_id IN (${placeholders})`,
          )
          .bind(...chunk)
          .all<RawRetentionMessageRow>();
        for (const msg of msgs) {
          if (isMessageProtectedByHolds(msg, activeHolds, snapshotProtected)) {
            exemptions.push({
              entityType: "mail_message",
              entityId: msg.id,
              reason: "active_legal_hold",
            });
          } else {
            scrubMessageIds.push(msg.id);
          }
        }
      }
    }

    const statements: D1PreparedStatement[] = [];
    const ledgerDrafts: Array<{
      id: string;
      entityType: string;
      entityId: string;
      signatureHex: string;
    }> = [];

    if (targetUserId) {
      statements.push(
        this.#db
          .prepare(
            `UPDATE users
             SET disabled = 1,
                 auth_generation = auth_generation + 1,
                 display_name = 'Erased User',
                 password_hash = NULL,
                 avatar_url = NULL,
                 recovery_email = NULL,
                 recovery_email_verified = 0,
                 directory_opt_in = 0,
                 directory_fields_json = '{}',
                 custom_metadata_json = '{}',
                 updated_at = ?
             WHERE id = ?`,
          )
          .bind(now, targetUserId),
        this.#db
          .prepare("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
          .bind(now, targetUserId),
        this.#db
          .prepare("UPDATE api_keys SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
          .bind(now, targetUserId),
        this.#db
          .prepare("UPDATE idp_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
          .bind(now, targetUserId),
        this.#db
          .prepare(
            "UPDATE idp_consents SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
          )
          .bind(now, targetUserId),
        this.#db
          .prepare(
            "UPDATE idp_auth_codes SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL",
          )
          .bind(now, targetUserId),
        this.#db
          .prepare(
            "UPDATE login_tickets SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL",
          )
          .bind(now, targetUserId),
        this.#db
          .prepare(
            "UPDATE scim_tokens SET revoked_at = ? WHERE created_by_user_id = ? AND revoked_at IS NULL",
          )
          .bind(now, targetUserId),
        this.#db
          .prepare(
            `UPDATE agent_credentials
             SET revoked_at = ?
             WHERE agent_id IN (SELECT id FROM agent_identities WHERE sponsor_user_id = ?)
               AND revoked_at IS NULL`,
          )
          .bind(now, targetUserId),
        this.#db.prepare("DELETE FROM push_subscriptions WHERE user_id = ?").bind(targetUserId),
        this.#db.prepare("DELETE FROM user_totp WHERE user_id = ?").bind(targetUserId),
        this.#db.prepare("DELETE FROM user_passkeys WHERE user_id = ?").bind(targetUserId),
        this.#db
          .prepare("DELETE FROM personal_contacts WHERE owner_user_id = ?")
          .bind(targetUserId),
        this.#db.prepare("DELETE FROM step_up_challenges WHERE user_id = ?").bind(targetUserId),
        this.#db.prepare("DELETE FROM password_reset_tokens WHERE user_id = ?").bind(targetUserId),
        this.#db.prepare("DELETE FROM email_otp_challenges WHERE user_id = ?").bind(targetUserId),
      );

      const chunkSize = 49;
      const deleteStatementIndices: number[] = [];
      for (let i = 0; i < scrubMessageIds.length; i += chunkSize) {
        const chunk = scrubMessageIds.slice(i, i + chunkSize);
        const placeholders = chunk.map(() => "?").join(", ");
        // Record ordinary R2 object keys (raw MIME + attachments; never ARCHIVE_BUCKET) into
        // r2_cleanup_outbox, remove matching rows from BOTH FTS5 slots (mail_fts_a + mail_fts_b)
        // via mail_fts_map, and delete mail_messages RETURNING id inside ONE atomic D1 batch,
        // all fenced by SQL_NOT_PROTECTED_BY_LEGAL_HOLD.
        statements.push(
          this.#db
            .prepare(
              `INSERT OR IGNORE INTO r2_cleanup_outbox (id, bucket, r2_key, reason, created_at)
               SELECT 'r2c_' || lower(hex(randomblob(8))), 'mail', mail_messages.body_r2_key, 'dsar_erasure', ?
               FROM mail_messages
               WHERE mail_messages.id IN (${placeholders})
                 AND mail_messages.body_r2_key IS NOT NULL
                 AND mail_messages.body_r2_key != ''
                 AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}`,
            )
            .bind(now, ...chunk),
          this.#db
            .prepare(
              `INSERT OR IGNORE INTO r2_cleanup_outbox (id, bucket, r2_key, reason, created_at)
               SELECT 'r2c_' || lower(hex(randomblob(8))), 'mail', a.r2_key, 'dsar_erasure', ?
               FROM mail_attachments a
               INNER JOIN mail_messages ON mail_messages.id = a.message_id
               WHERE a.message_id IN (${placeholders})
                 AND a.r2_key IS NOT NULL
                 AND a.r2_key != ''
                 AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}`,
            )
            .bind(now, ...chunk),
          this.#db
            .prepare(
              `DELETE FROM mail_fts_a
               WHERE rowid IN (
                 SELECT fm.fts_rowid FROM mail_fts_map fm
                 INNER JOIN mail_messages ON mail_messages.id = fm.message_id
                 WHERE fm.slot = 'a'
                   AND fm.message_id IN (${placeholders})
                   AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}
               ) OR message_id IN (
                 SELECT mail_messages.id FROM mail_messages
                 WHERE mail_messages.id IN (${placeholders})
                   AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}
               )`,
            )
            .bind(...chunk, ...chunk),
          this.#db
            .prepare(
              `DELETE FROM mail_fts_b
               WHERE rowid IN (
                 SELECT fm.fts_rowid FROM mail_fts_map fm
                 INNER JOIN mail_messages ON mail_messages.id = fm.message_id
                 WHERE fm.slot = 'b'
                   AND fm.message_id IN (${placeholders})
                   AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}
               ) OR message_id IN (
                 SELECT mail_messages.id FROM mail_messages
                 WHERE mail_messages.id IN (${placeholders})
                   AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}
               )`,
            )
            .bind(...chunk, ...chunk),
          this.#db
            .prepare(
              `DELETE FROM mail_fts_map
               WHERE message_id IN (
                 SELECT mail_messages.id FROM mail_messages
                 WHERE mail_messages.id IN (${placeholders})
                   AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}
               )`,
            )
            .bind(...chunk),
        );
        deleteStatementIndices.push(statements.length);
        statements.push(
          this.#db
            .prepare(
              `DELETE FROM mail_messages
               WHERE id IN (${placeholders})
                 AND ${SQL_NOT_PROTECTED_BY_LEGAL_HOLD}
               RETURNING id`,
            )
            .bind(...chunk),
        );
      }

      const scrubBatchResults = statements.length > 0 ? await this.#db.batch(statements) : [];
      const actuallyDeletedSet = new Set<string>();
      for (const idx of deleteStatementIndices) {
        const rows = (scrubBatchResults[idx]?.results ?? []) as Array<{ id?: string }>;
        for (const r of rows) {
          if (typeof r.id === "string" && r.id.length > 0) {
            actuallyDeletedSet.add(r.id);
          }
        }
      }
      for (const candidateId of scrubMessageIds) {
        if (!actuallyDeletedSet.has(candidateId)) {
          exemptions.push({
            entityType: "mail_message",
            entityId: candidateId,
            reason: "active_legal_hold",
          });
        }
      }

      const actuallyDeletedMessageIds = Array.from(actuallyDeletedSet);

      const signRow = async (
        entryId: string,
        entityType: string,
        entityId: string,
      ): Promise<string> => {
        if (input.signLedgerEntry) {
          return input.signLedgerEntry({
            id: entryId,
            dsarRequestId: dsar.id,
            entityType,
            entityId,
            addressHmac: input.addressHmac,
            reason,
            createdAt: now,
          });
        }
        const prefix = input.signatureHex ? `${input.signatureHex}|` : "";
        return sha256Hex(
          `${prefix}${entryId}|${dsar.id}|${entityType}|${entityId}|${input.addressHmac}|${reason}|${now}`,
        );
      };

      const userEntityId = targetUserId ?? dsar.subjectEmail;
      const userLedgerId = createId("dle");
      const userLedgerSig = await signRow(userLedgerId, "user", userEntityId);
      ledgerDrafts.push({
        id: userLedgerId,
        entityType: "user",
        entityId: userEntityId,
        signatureHex: userLedgerSig,
      });

      for (const msgId of actuallyDeletedMessageIds) {
        const msgLedgerId = createId("dle");
        const sig = await signRow(msgLedgerId, "mail_message", msgId);
        ledgerDrafts.push({
          id: msgLedgerId,
          entityType: "mail_message",
          entityId: msgId,
          signatureHex: sig,
        });
      }

      const finalizeStatements: D1PreparedStatement[] = [];
      for (const entry of ledgerDrafts) {
        finalizeStatements.push(
          this.#db
            .prepare(
              `INSERT INTO deletion_ledger_entries (
                id, dsar_request_id, entity_type, entity_id, address_hmac, reason, signature_hex, created_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            )
            .bind(
              entry.id,
              dsar.id,
              entry.entityType,
              entry.entityId,
              input.addressHmac,
              reason,
              entry.signatureHex,
              now,
            ),
        );
      }

      finalizeStatements.push(
        this.#db
          .prepare(
            `INSERT INTO erased_address_reservations (
              address_hmac, dsar_request_id, released_at, released_by_user_id, created_at
            ) VALUES (?, ?, NULL, NULL, ?)
            ON CONFLICT(address_hmac) DO UPDATE SET
              dsar_request_id = excluded.dsar_request_id,
              released_at = NULL,
              released_by_user_id = NULL`,
          )
          .bind(input.addressHmac, dsar.id, now),
        this.#db
          .prepare(
            `UPDATE dsar_requests
             SET status = 'completed',
                 subject_user_id = COALESCE(subject_user_id, ?),
                 exemptions_json = ?,
                 completed_at = ?,
                 updated_at = ?
             WHERE id = ? AND status = 'pending'`,
          )
          .bind(targetUserId ?? null, JSON.stringify(exemptions), now, now, dsar.id),
      );

      await this.#db.batch(finalizeStatements);

      const updatedDsar = await this.getDsarRequest(dsar.id);
      if (!updatedDsar) throw new Error("Failed to load completed DSAR request.");
      const { results: ledgerRows } = await this.#db
        .prepare(
          "SELECT * FROM deletion_ledger_entries WHERE dsar_request_id = ? ORDER BY rowid ASC",
        )
        .bind(dsar.id)
        .all<RawDeletionLedgerEntryRow>();

      return {
        dsar: updatedDsar,
        scrubbedMessageCount: actuallyDeletedMessageIds.length,
        exemptMessageCount: exemptions.length,
        ledgerEntries: ledgerRows.map(mapDeletionLedgerEntry),
      };
    }

    const signRow = async (
      entryId: string,
      entityType: string,
      entityId: string,
    ): Promise<string> => {
      if (input.signLedgerEntry) {
        return input.signLedgerEntry({
          id: entryId,
          dsarRequestId: dsar.id,
          entityType,
          entityId,
          addressHmac: input.addressHmac,
          reason,
          createdAt: now,
        });
      }
      // Never copy a single signature across multiple rows; derive a distinct per-row digest
      // bound to the row's final ID and entity fields.
      const prefix = input.signatureHex ? `${input.signatureHex}|` : "";
      return sha256Hex(
        `${prefix}${entryId}|${dsar.id}|${entityType}|${entityId}|${input.addressHmac}|${reason}|${now}`,
      );
    };

    const userEntityId = dsar.subjectEmail;
    const userLedgerId = createId("dle");
    const userLedgerSig = await signRow(userLedgerId, "user", userEntityId);
    ledgerDrafts.push({
      id: userLedgerId,
      entityType: "user",
      entityId: userEntityId,
      signatureHex: userLedgerSig,
    });

    for (const entry of ledgerDrafts) {
      statements.push(
        this.#db
          .prepare(
            `INSERT INTO deletion_ledger_entries (
              id, dsar_request_id, entity_type, entity_id, address_hmac, reason, signature_hex, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .bind(
            entry.id,
            dsar.id,
            entry.entityType,
            entry.entityId,
            input.addressHmac,
            reason,
            entry.signatureHex,
            now,
          ),
      );
    }

    statements.push(
      this.#db
        .prepare(
          `INSERT INTO erased_address_reservations (
            address_hmac, dsar_request_id, released_at, released_by_user_id, created_at
          ) VALUES (?, ?, NULL, NULL, ?)
          ON CONFLICT(address_hmac) DO UPDATE SET
            dsar_request_id = excluded.dsar_request_id,
            released_at = NULL,
            released_by_user_id = NULL`,
        )
        .bind(input.addressHmac, dsar.id, now),
      this.#db
        .prepare(
          `UPDATE dsar_requests
           SET status = 'completed',
               subject_user_id = COALESCE(subject_user_id, ?),
               exemptions_json = ?,
               completed_at = ?,
               updated_at = ?
           WHERE id = ? AND status = 'pending'`,
        )
        .bind(null, JSON.stringify(exemptions), now, now, dsar.id),
    );

    await this.#db.batch(statements);

    const updatedDsar = await this.getDsarRequest(dsar.id);
    if (!updatedDsar) throw new Error("Failed to load completed DSAR request.");
    const { results: ledgerRows } = await this.#db
      .prepare("SELECT * FROM deletion_ledger_entries WHERE dsar_request_id = ? ORDER BY rowid ASC")
      .bind(dsar.id)
      .all<RawDeletionLedgerEntryRow>();

    return {
      dsar: updatedDsar,
      scrubbedMessageCount: 0,
      exemptMessageCount: exemptions.length,
      ledgerEntries: ledgerRows.map(mapDeletionLedgerEntry),
    };
  }

  async listDeletionLedger(limit = 100): Promise<DeletionLedgerEntryRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 500);
    const { results } = await this.#db
      .prepare("SELECT * FROM deletion_ledger_entries ORDER BY created_at DESC, rowid DESC LIMIT ?")
      .bind(safeLimit)
      .all<RawDeletionLedgerEntryRow>();
    return results.map(mapDeletionLedgerEntry);
  }

  async listErasedReservations(): Promise<ErasedAddressReservationRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM erased_address_reservations ORDER BY created_at DESC")
      .all<RawErasedAddressReservationRow>();
    return results.map(mapErasedAddressReservation);
  }

  async releaseErasedReservation(addressHmac: string, releasedByUserId: string): Promise<boolean> {
    const res = await this.#db
      .prepare(
        `UPDATE erased_address_reservations
         SET released_at = ?, released_by_user_id = ?
         WHERE address_hmac = ? AND released_at IS NULL`,
      )
      .bind(nowIso(), releasedByUserId, addressHmac)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async isAddressErasedReserved(addressHmac: string): Promise<boolean> {
    const row = await this.#db
      .prepare(
        `SELECT address_hmac FROM erased_address_reservations
         WHERE address_hmac = ? AND released_at IS NULL`,
      )
      .bind(addressHmac)
      .first<{ address_hmac: string }>();
    return Boolean(row);
  }

  // ---- SIEM Streaming ----

  async listSiemDestinations(): Promise<SiemDestinationRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM siem_destinations ORDER BY created_at DESC")
      .all<RawSiemDestinationRow>();
    return results.map(mapSiemDestination);
  }

  async createSiemDestination(input: {
    id?: string;
    name: string;
    url: string;
    secretEnvelopeJson: string;
    enabled?: boolean;
    createdByUserId: string;
  }): Promise<SiemDestinationRecord> {
    const id = input.id ?? createId("sim");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO siem_destinations (
          id, name, url, secret_envelope_json, enabled, last_seq_delivered,
          last_delivered_at, failure_count, created_by_user_id, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 0, NULL, 0, ?, ?, ?)`,
      )
      .bind(
        id,
        input.name.trim(),
        input.url.trim(),
        input.secretEnvelopeJson,
        fromBool(input.enabled ?? true),
        input.createdByUserId,
        now,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM siem_destinations WHERE id = ?")
      .bind(id)
      .first<RawSiemDestinationRow>();
    if (!row) throw new Error("Failed to load created SIEM destination.");
    return mapSiemDestination(row);
  }

  async deleteSiemDestination(id: string): Promise<boolean> {
    const res = await this.#db.prepare("DELETE FROM siem_destinations WHERE id = ?").bind(id).run();
    return (res.meta.changes ?? 0) > 0;
  }

  async recordSiemDelivery(input: {
    id?: string;
    destinationId: string;
    fromSeq: number;
    toSeq: number;
    status: SiemDeliveryRecord["status"];
    httpStatus?: number | null;
    attempts?: number;
    lastError?: string | null;
    deliveredAt?: string | null;
  }): Promise<SiemDeliveryRecord> {
    const id = input.id ?? createId("smd");
    const now = nowIso();
    const deliveredAt =
      input.deliveredAt !== undefined
        ? input.deliveredAt
        : input.status === "delivered"
          ? now
          : null;

    const statements: D1PreparedStatement[] = [
      this.#db
        .prepare(
          `INSERT INTO siem_deliveries (
            id, destination_id, from_seq, to_seq, status, http_status,
            attempts, last_error, created_at, delivered_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          id,
          input.destinationId,
          input.fromSeq,
          input.toSeq,
          input.status,
          input.httpStatus ?? null,
          input.attempts ?? 1,
          input.lastError ?? null,
          now,
          deliveredAt,
        ),
    ];

    if (input.status === "delivered") {
      statements.push(
        this.#db
          .prepare(
            `UPDATE siem_destinations
             SET last_seq_delivered = CASE WHEN ? > last_seq_delivered THEN ? ELSE last_seq_delivered END,
                 last_delivered_at = ?,
                 failure_count = 0,
                 updated_at = ?
             WHERE id = ?`,
          )
          .bind(input.toSeq, input.toSeq, deliveredAt ?? now, now, input.destinationId),
      );
    } else if (input.status === "failed" || input.status === "dead_letter") {
      statements.push(
        this.#db
          .prepare(
            `UPDATE siem_destinations
             SET failure_count = failure_count + 1, updated_at = ?
             WHERE id = ?`,
          )
          .bind(now, input.destinationId),
      );
    }

    await this.#db.batch(statements);

    const row = await this.#db
      .prepare("SELECT * FROM siem_deliveries WHERE id = ?")
      .bind(id)
      .first<RawSiemDeliveryRow>();
    if (!row) throw new Error("Failed to load recorded SIEM delivery.");
    return mapSiemDelivery(row);
  }

  async listSiemDeliveries(destinationId?: string, limit = 100): Promise<SiemDeliveryRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 500);
    const { results } = destinationId
      ? await this.#db
          .prepare(
            `SELECT * FROM siem_deliveries
             WHERE destination_id = ?
             ORDER BY created_at DESC LIMIT ?`,
          )
          .bind(destinationId, safeLimit)
          .all<RawSiemDeliveryRow>()
      : await this.#db
          .prepare("SELECT * FROM siem_deliveries ORDER BY created_at DESC LIMIT ?")
          .bind(safeLimit)
          .all<RawSiemDeliveryRow>();
    return results.map(mapSiemDelivery);
  }

  async getAuditEntriesAfterSeq(afterSeq: number, limit = 100): Promise<AuditLogRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 500);
    const { results } = await this.#db
      .prepare("SELECT * FROM audit_log WHERE seq > ? ORDER BY seq ASC LIMIT ?")
      .bind(afterSeq, safeLimit)
      .all<RawAuditRow>();
    return results.map(mapAudit);
  }

  // ---- Security Anomaly Rules & Alerts ----

  async listAnomalyRules(): Promise<SecurityAnomalyRuleRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM security_anomaly_rules ORDER BY created_at DESC")
      .all<RawSecurityAnomalyRuleRow>();
    return results.map(mapAnomalyRule);
  }

  async createAnomalyRule(input: {
    id?: string;
    name: string;
    metric: SecurityAnomalyRuleRecord["metric"];
    threshold: number;
    windowMinutes?: number;
    severity?: SecurityAnomalyRuleRecord["severity"];
    enabled?: boolean;
    notifyWebhookId?: string | null;
  }): Promise<SecurityAnomalyRuleRecord> {
    const id = input.id ?? createId("anr");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO security_anomaly_rules (
          id, name, metric, threshold, window_minutes, severity, enabled,
          notify_webhook_id, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.name.trim(),
        input.metric,
        input.threshold,
        input.windowMinutes ?? 15,
        input.severity ?? "high",
        fromBool(input.enabled ?? true),
        input.notifyWebhookId ?? null,
        now,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM security_anomaly_rules WHERE id = ?")
      .bind(id)
      .first<RawSecurityAnomalyRuleRow>();
    if (!row) throw new Error("Failed to load created anomaly rule.");
    return mapAnomalyRule(row);
  }

  async deleteAnomalyRule(id: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM security_anomaly_rules WHERE id = ?")
      .bind(id)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async listSecurityAlerts(status?: SecurityAlertRecord["status"]): Promise<SecurityAlertRecord[]> {
    const { results } = status
      ? await this.#db
          .prepare("SELECT * FROM security_alerts WHERE status = ? ORDER BY created_at DESC")
          .bind(status)
          .all<RawSecurityAlertRow>()
      : await this.#db
          .prepare("SELECT * FROM security_alerts ORDER BY created_at DESC")
          .all<RawSecurityAlertRow>();
    return results.map(mapSecurityAlert);
  }

  async createSecurityAlert(input: {
    id?: string;
    ruleId?: string | null;
    severity?: SecurityAlertRecord["severity"];
    title: string;
    details?: Record<string, unknown>;
    detailsJson?: string;
  }): Promise<SecurityAlertRecord> {
    const id = input.id ?? createId("alt");
    const now = nowIso();
    const detailsJson =
      input.detailsJson !== undefined ? input.detailsJson : JSON.stringify(input.details ?? {});
    await this.#db
      .prepare(
        `INSERT INTO security_alerts (
          id, rule_id, severity, title, details_json, status,
          acknowledged_by_user_id, resolved_by_user_id, resolved_at, created_at
        ) VALUES (?, ?, ?, ?, ?, 'open', NULL, NULL, NULL, ?)`,
      )
      .bind(
        id,
        input.ruleId ?? null,
        input.severity ?? "high",
        input.title.trim(),
        detailsJson,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM security_alerts WHERE id = ?")
      .bind(id)
      .first<RawSecurityAlertRow>();
    if (!row) throw new Error("Failed to load created security alert.");
    return mapSecurityAlert(row);
  }

  async updateSecurityAlertStatus(
    id: string,
    status: SecurityAlertRecord["status"],
    actorUserId: string,
    now: string = nowIso(),
  ): Promise<SecurityAlertRecord | null> {
    const existing = await this.#db
      .prepare("SELECT * FROM security_alerts WHERE id = ?")
      .bind(id)
      .first<RawSecurityAlertRow>();
    if (!existing) return null;

    const acknowledgedBy =
      status === "acknowledged" ? actorUserId : existing.acknowledged_by_user_id;
    const resolvedBy = status === "resolved" ? actorUserId : existing.resolved_by_user_id;
    const resolvedAt =
      status === "resolved" ? now : status === "open" ? null : existing.resolved_at;

    await this.#db
      .prepare(
        `UPDATE security_alerts
         SET status = ?, acknowledged_by_user_id = ?, resolved_by_user_id = ?, resolved_at = ?
         WHERE id = ?`,
      )
      .bind(status, acknowledgedBy, resolvedBy, resolvedAt, id)
      .run();
    const updated = await this.#db
      .prepare("SELECT * FROM security_alerts WHERE id = ?")
      .bind(id)
      .first<RawSecurityAlertRow>();
    return updated ? mapSecurityAlert(updated) : null;
  }

  // ---- Dead-Letter Queue (DLQ) ----

  async listDeadLetterJobs(status?: DeadLetterJobRecord["status"]): Promise<DeadLetterJobRecord[]> {
    const { results } = status
      ? await this.#db
          .prepare("SELECT * FROM dead_letter_jobs WHERE status = ? ORDER BY created_at DESC")
          .bind(status)
          .all<RawDeadLetterJobRow>()
      : await this.#db
          .prepare("SELECT * FROM dead_letter_jobs ORDER BY created_at DESC")
          .all<RawDeadLetterJobRow>();
    return results.map(mapDeadLetterJob);
  }

  async recordDeadLetterJob(input: {
    id?: string;
    queueName: string;
    payloadJson: string;
    errorMessage?: string;
  }): Promise<DeadLetterJobRecord> {
    const id = input.id ?? createId("dlq");
    const now = nowIso();
    const sanitizedPayloadJson = sanitizeDlqPayloadJson(input.payloadJson);
    await this.#db
      .prepare(
        `INSERT INTO dead_letter_jobs (
          id, queue_name, payload_json, error_message, status,
          resolved_by_user_id, resolved_at, created_at
        ) VALUES (?, ?, ?, ?, 'pending', NULL, NULL, ?)`,
      )
      .bind(id, input.queueName.trim(), sanitizedPayloadJson, input.errorMessage ?? "", now)
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM dead_letter_jobs WHERE id = ?")
      .bind(id)
      .first<RawDeadLetterJobRow>();
    if (!row) throw new Error("Failed to load recorded dead-letter job.");
    return mapDeadLetterJob(row);
  }

  async resolveDeadLetterJob(
    id: string,
    status: "redriven" | "cancelled",
    resolvedByUserId: string,
    now: string = nowIso(),
  ): Promise<DeadLetterJobRecord | null> {
    const res = await this.#db
      .prepare(
        `UPDATE dead_letter_jobs
         SET status = ?, resolved_by_user_id = ?, resolved_at = ?
         WHERE id = ? AND status = 'pending'`,
      )
      .bind(status, resolvedByUserId, now, id)
      .run();
    if ((res.meta.changes ?? 0) !== 1) return null;
    const row = await this.#db
      .prepare("SELECT * FROM dead_letter_jobs WHERE id = ?")
      .bind(id)
      .first<RawDeadLetterJobRow>();
    return row ? mapDeadLetterJob(row) : null;
  }

  // ---- Backups & Backup Schedule ----

  async listBackupRuns(limit = 50): Promise<BackupRunRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 500);
    const { results } = await this.#db
      .prepare("SELECT * FROM backup_runs ORDER BY created_at DESC LIMIT ?")
      .bind(safeLimit)
      .all<RawBackupRunRow>();
    return results.map(mapBackupRun);
  }

  async recordBackupRun(input: {
    id?: string;
    kind?: "manual" | "scheduled";
    status?: BackupRunRecord["status"];
    r2Prefix: string;
    manifestKey: string;
    manifestSha256?: string;
    chunkCount?: number;
    rowCount?: number;
    totalBytes?: number;
    createdByUserId?: string | null;
    completedAt?: string | null;
  }): Promise<BackupRunRecord> {
    const id = input.id ?? createId("bkp");
    const now = nowIso();
    const status = input.status ?? "completed";
    const completedAt =
      input.completedAt !== undefined
        ? input.completedAt
        : status === "completed" || status === "verified" || status === "failed"
          ? now
          : null;
    const verifiedAt = status === "verified" ? now : null;
    await this.#db
      .prepare(
        `INSERT INTO backup_runs (
          id, kind, status, r2_prefix, manifest_key, manifest_sha256,
          chunk_count, row_count, total_bytes, verified_at, created_by_user_id, created_at, completed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.kind ?? "manual",
        status,
        input.r2Prefix,
        input.manifestKey,
        input.manifestSha256 ?? "",
        input.chunkCount ?? 0,
        input.rowCount ?? 0,
        input.totalBytes ?? 0,
        verifiedAt,
        input.createdByUserId ?? null,
        now,
        completedAt,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM backup_runs WHERE id = ?")
      .bind(id)
      .first<RawBackupRunRow>();
    if (!row) throw new Error("Failed to load recorded backup run.");
    return mapBackupRun(row);
  }

  async markBackupRunVerified(id: string, now: string = nowIso()): Promise<BackupRunRecord | null> {
    const res = await this.#db
      .prepare(
        `UPDATE backup_runs
         SET status = 'verified', verified_at = ?, completed_at = COALESCE(completed_at, ?)
         WHERE id = ? AND status IN ('completed', 'verified')`,
      )
      .bind(now, now, id)
      .run();
    if ((res.meta.changes ?? 0) !== 1) return null;
    const row = await this.#db
      .prepare("SELECT * FROM backup_runs WHERE id = ?")
      .bind(id)
      .first<RawBackupRunRow>();
    return row ? mapBackupRun(row) : null;
  }

  async getBackupSchedule(): Promise<BackupScheduleRecord> {
    let row = await this.#db
      .prepare("SELECT * FROM backup_schedules WHERE id = 1")
      .first<RawBackupScheduleRow>();
    if (!row) {
      await this.#db
        .prepare(
          `INSERT OR IGNORE INTO backup_schedules (id, enabled, cadence, hour_utc, retention_count, updated_at)
           VALUES (1, 0, 'daily', 3, 14, ?)`,
        )
        .bind(nowIso())
        .run();
      row = await this.#db
        .prepare("SELECT * FROM backup_schedules WHERE id = 1")
        .first<RawBackupScheduleRow>();
    }
    if (!row) throw new Error("Failed to load backup schedule.");
    return mapBackupSchedule(row);
  }

  async updateBackupSchedule(patch: {
    enabled?: boolean;
    cadence?: BackupScheduleRecord["cadence"];
    hourUtc?: number;
    retentionCount?: number;
    lastRunAt?: string | null;
  }): Promise<BackupScheduleRecord> {
    const existing = await this.getBackupSchedule();
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE backup_schedules SET
          enabled = ?,
          cadence = ?,
          hour_utc = ?,
          retention_count = ?,
          last_run_at = ?,
          updated_at = ?
        WHERE id = 1`,
      )
      .bind(
        fromBool(patch.enabled ?? existing.enabled),
        patch.cadence ?? existing.cadence,
        patch.hourUtc ?? existing.hourUtc,
        patch.retentionCount ?? existing.retentionCount,
        patch.lastRunAt !== undefined ? patch.lastRunAt : existing.lastRunAt,
        now,
      )
      .run();
    return this.getBackupSchedule();
  }

  /**
   * Atomically stamps `backup_schedules.last_run_at` BEFORE starting a scheduled backup run
   * so failures or concurrent cron ticks never trigger retry storms within the same window.
   */
  async claimBackupScheduleRun(
    claimedAt: string,
    expectedLastRunAt: string | null,
  ): Promise<boolean> {
    await this.getBackupSchedule();
    const res =
      expectedLastRunAt === null
        ? await this.#db
            .prepare(
              `UPDATE backup_schedules
               SET last_run_at = ?, updated_at = ?
               WHERE id = 1 AND enabled = 1 AND last_run_at IS NULL`,
            )
            .bind(claimedAt, claimedAt)
            .run()
        : await this.#db
            .prepare(
              `UPDATE backup_schedules
               SET last_run_at = ?, updated_at = ?
               WHERE id = 1 AND enabled = 1 AND last_run_at = ?`,
            )
            .bind(claimedAt, claimedAt, expectedLastRunAt)
            .run();
    return (res.meta?.changes ?? 0) === 1;
  }

  /**
   * Lists oldest completed/verified scheduled backup runs beyond `retentionCount` (newest kept).
   */
  async listScheduledBackupRunsToPrune(
    retentionCount: number,
    limit = 20,
  ): Promise<BackupRunRecord[]> {
    const keepCount = Math.max(1, Math.trunc(retentionCount));
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 100);
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM backup_runs
         WHERE kind = 'scheduled' AND status IN ('completed', 'verified')
         ORDER BY created_at DESC, rowid DESC
         LIMIT ? OFFSET ?`,
      )
      .bind(safeLimit, keepCount)
      .all<RawBackupRunRow>();
    return results.map(mapBackupRun);
  }

  async deleteBackupRunById(id: string): Promise<boolean> {
    const res = await this.#db.prepare("DELETE FROM backup_runs WHERE id = ?").bind(id).run();
    return (res.meta?.changes ?? 0) > 0;
  }

  // ---- Durable R2 Cleanup Outbox (Ordinary Mail / Backup Objects Only; Never WORM Archive) ----

  async enqueueR2CleanupOutbox(
    entries: Array<{ bucket: "mail" | "backup"; r2Key: string; reason?: string }>,
  ): Promise<number> {
    const valid = entries.filter(
      (e) => (e.bucket === "mail" || e.bucket === "backup") && e.r2Key.trim().length > 0,
    );
    if (valid.length === 0) return 0;
    const now = nowIso();
    const statements = valid.map((entry) =>
      this.#db
        .prepare(
          `INSERT OR IGNORE INTO r2_cleanup_outbox (id, bucket, r2_key, reason, created_at)
           VALUES (?, ?, ?, ?, ?)`,
        )
        .bind(createId("r2c"), entry.bucket, entry.r2Key.trim(), entry.reason ?? "retention", now),
    );
    const results = await this.#db.batch(statements);
    return results.reduce((sum, res) => sum + (res.meta?.changes ?? 0), 0);
  }

  async listR2CleanupOutbox(limit = 50): Promise<R2CleanupOutboxRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const { results } = await this.#db
      .prepare(
        `SELECT id, bucket, r2_key, reason, created_at
         FROM r2_cleanup_outbox
         ORDER BY created_at ASC, rowid ASC
         LIMIT ?`,
      )
      .bind(safeLimit)
      .all<RawR2CleanupOutboxRow>();
    return results.map((row) => ({
      id: row.id,
      bucket: row.bucket,
      r2Key: row.r2_key,
      reason: row.reason,
      createdAt: row.created_at,
    }));
  }

  async deleteR2CleanupOutboxEntries(ids: string[]): Promise<number> {
    if (ids.length === 0) return 0;
    let deleted = 0;
    const chunkSize = 49;
    for (let i = 0; i < ids.length; i += chunkSize) {
      const chunk = ids.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(", ");
      const res = await this.#db
        .prepare(`DELETE FROM r2_cleanup_outbox WHERE id IN (${placeholders})`)
        .bind(...chunk)
        .run();
      deleted += res.meta?.changes ?? 0;
    }
    return deleted;
  }

  // ---- Inbound DSN/ARF Feedback Quarantine ----

  async addInboundFeedbackQuarantine(input: {
    id?: string;
    kind: "dsn" | "arf";
    domainHostname?: string;
    recipientEmail?: string;
    reporterEmail?: string;
    rawR2Key?: string;
    summary?: Record<string, unknown>;
    status?: "quarantined" | "applied" | "rejected";
  }): Promise<InboundFeedbackQuarantineRecord> {
    const id = input.id ?? createId("fbq");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO inbound_feedback_quarantine (
          id, kind, domain_hostname, recipient_email, reporter_email, raw_r2_key,
          summary_json, status, reviewed_by_user_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      )
      .bind(
        id,
        input.kind,
        (input.domainHostname ?? "").trim().toLowerCase(),
        (input.recipientEmail ?? "").trim().toLowerCase(),
        (input.reporterEmail ?? "").trim().toLowerCase(),
        input.rawR2Key ?? "",
        JSON.stringify(input.summary ?? {}),
        input.status ?? "quarantined",
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM inbound_feedback_quarantine WHERE id = ?")
      .bind(id)
      .first<RawInboundFeedbackQuarantineRow>();
    if (!row) throw new Error("Failed to load inbound feedback quarantine entry.");
    return mapInboundFeedbackQuarantine(row);
  }

  async listInboundFeedbackQuarantine(
    status?: "quarantined" | "applied" | "rejected",
    limit = 100,
  ): Promise<InboundFeedbackQuarantineRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 500);
    const { results } = status
      ? await this.#db
          .prepare(
            `SELECT * FROM inbound_feedback_quarantine
             WHERE status = ?
             ORDER BY created_at DESC LIMIT ?`,
          )
          .bind(status, safeLimit)
          .all<RawInboundFeedbackQuarantineRow>()
      : await this.#db
          .prepare("SELECT * FROM inbound_feedback_quarantine ORDER BY created_at DESC LIMIT ?")
          .bind(safeLimit)
          .all<RawInboundFeedbackQuarantineRow>();
    return results.map(mapInboundFeedbackQuarantine);
  }

  async getInboundFeedbackQuarantineById(
    id: string,
  ): Promise<InboundFeedbackQuarantineRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM inbound_feedback_quarantine WHERE id = ?")
      .bind(id)
      .first<RawInboundFeedbackQuarantineRow>();
    return row ? mapInboundFeedbackQuarantine(row) : null;
  }

  async resolveInboundFeedbackQuarantine(
    id: string,
    status: "applied" | "rejected",
    reviewedByUserId: string,
  ): Promise<InboundFeedbackQuarantineRecord | null> {
    const res = await this.#db
      .prepare(
        `UPDATE inbound_feedback_quarantine
         SET status = ?, reviewed_by_user_id = ?
         WHERE id = ? AND status = 'quarantined'`,
      )
      .bind(status, reviewedByUserId, id)
      .run();
    if ((res.meta.changes ?? 0) !== 1) return null;
    return this.getInboundFeedbackQuarantineById(id);
  }

  // ---- Ed25519 Signed Audit Checkpoints ----

  async getLatestAuditLogHead(): Promise<{ seq: number; chainHash: string }> {
    const row = await this.#db
      .prepare("SELECT seq, chain_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
      .first<{ seq: number; chain_hash: string }>();
    return row
      ? { seq: Number(row.seq), chainHash: row.chain_hash }
      : { seq: 0, chainHash: "GENESIS" };
  }

  async recordAuditEd25519Checkpoint(input: {
    id?: string;
    lastSeq: number;
    chainHash: string;
    publicKeyB64: string;
    signatureB64: string;
    r2Key?: string;
    createdAt?: string;
  }): Promise<AuditEd25519CheckpointRecord> {
    const id = input.id ?? createId("acp");
    const createdAt = input.createdAt ?? nowIso();
    await this.#db
      .prepare(
        `INSERT INTO audit_ed25519_checkpoints (
          id, last_seq, chain_hash, public_key_b64, signature_b64, r2_key, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.lastSeq,
        input.chainHash,
        input.publicKeyB64,
        input.signatureB64,
        input.r2Key ?? "",
        createdAt,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM audit_ed25519_checkpoints WHERE id = ?")
      .bind(id)
      .first<RawAuditEd25519CheckpointRow>();
    if (!row) throw new Error("Failed to load audit Ed25519 checkpoint.");
    return mapAuditEd25519Checkpoint(row);
  }

  async listAuditEd25519Checkpoints(limit = 50): Promise<AuditEd25519CheckpointRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM audit_ed25519_checkpoints
         ORDER BY created_at DESC, rowid DESC
         LIMIT ?`,
      )
      .bind(safeLimit)
      .all<RawAuditEd25519CheckpointRow>();
    return results.map(mapAuditEd25519Checkpoint);
  }

  // ---- Backup Download Tickets ----

  async getBackupRunById(id: string): Promise<BackupRunRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM backup_runs WHERE id = ?")
      .bind(id)
      .first<RawBackupRunRow>();
    return row ? mapBackupRun(row) : null;
  }

  async createBackupDownloadTicket(input: {
    id?: string;
    backupId: string;
    userId: string;
    tokenHash: string;
    expiresAt: string;
  }): Promise<BackupDownloadTicketRecord> {
    const id = input.id ?? createId("bdt");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO backup_download_tickets (
          id, backup_id, user_id, token_hash, expires_at, consumed_at, created_at
        ) VALUES (?, ?, ?, ?, ?, NULL, ?)`,
      )
      .bind(id, input.backupId, input.userId, input.tokenHash, input.expiresAt, now)
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM backup_download_tickets WHERE id = ?")
      .bind(id)
      .first<RawBackupDownloadTicketRow>();
    if (!row) throw new Error("Failed to load backup download ticket.");
    return mapBackupDownloadTicket(row);
  }

  async getBackupDownloadTicketByHash(
    tokenHash: string,
  ): Promise<BackupDownloadTicketRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM backup_download_tickets WHERE token_hash = ? LIMIT 1")
      .bind(tokenHash)
      .first<RawBackupDownloadTicketRow>();
    return row ? mapBackupDownloadTicket(row) : null;
  }

  async consumeBackupDownloadTicket(id: string, now: string = nowIso()): Promise<boolean> {
    const res = await this.#db
      .prepare(
        `UPDATE backup_download_tickets
         SET consumed_at = ?
         WHERE id = ? AND consumed_at IS NULL AND expires_at > ?
         RETURNING id`,
      )
      .bind(now, id, now)
      .run();
    return (res.results?.length ?? 0) === 1 || (res.meta.changes ?? 0) === 1;
  }
}
