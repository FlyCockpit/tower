import { MAIL_LIMITS } from "@tower/contracts";
import { createId, fromBool, nowIso, parseJson, sha256Hex, toBool } from "../utils.ts";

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
  assignedGroups: string[];
  disabled: boolean;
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
  expiresAt: string | null;
  releasedAt: string | null;
  releasedByUserId: string | null;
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
  assigned_groups_json: string;
  disabled: number;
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
  expires_at: string | null;
  released_at: string | null;
  released_by_user_id: string | null;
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
    assignedGroups: parseJson<string[]>(row.assigned_groups_json, []),
    disabled: toBool(row.disabled),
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
    expiresAt: row.expires_at,
    releasedAt: row.released_at,
    releasedByUserId: row.released_by_user_id,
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
    launchUrl?: string;
    clientId?: string | null;
    clientSecretEnvelopeJson?: string | null;
    redirectUris?: string[];
    allowedGrants?: string[];
    allowedScopes?: string[];
    samlAcsUrl?: string | null;
    samlEntityId?: string | null;
    mfaPolicy?: IdpApplicationRecord["mfaPolicy"];
    assignedGroups?: string[];
  }): Promise<IdpApplicationRecord> {
    const id = input.id ?? createId("app");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO idp_applications (
          id, name, slug, description, protocol, launch_url, client_id, client_secret_envelope_json,
          redirect_uris_json, allowed_grants_json, allowed_scopes_json, saml_acs_url, saml_entity_id,
          mfa_policy, assigned_groups_json, disabled, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
      )
      .bind(
        id,
        input.name.trim(),
        input.slug.trim().toLowerCase(),
        input.description ?? "",
        input.protocol,
        input.launchUrl ?? "",
        input.clientId ?? null,
        input.clientSecretEnvelopeJson ?? null,
        JSON.stringify(input.redirectUris ?? []),
        JSON.stringify(input.allowedGrants ?? ["authorization_code", "refresh_token"]),
        JSON.stringify(input.allowedScopes ?? ["openid", "profile", "email"]),
        input.samlAcsUrl ?? null,
        input.samlEntityId ?? null,
        input.mfaPolicy ?? "mfa-required",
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

  /**
   * Upserts a suppression entry while atomically preserving active stronger `manual`/`admin`
   * suppressions (and permanent `hard_bounce`/`complaint` against `soft_bounce` downgrades)
   * unless the caller explicitly supplies a `manual`/`admin` source or reason (SEC-07).
   */
  async upsertSuppression(input: {
    email: string;
    reason: SuppressionRecord["reason"];
    source?: string;
    expiresAt?: string | null;
  }): Promise<SuppressionRecord> {
    const id = createId("sup");
    const email = input.email.trim().toLowerCase();
    const source = input.source ?? "manual";
    const now = nowIso();
    const isManualOverride =
      source === "manual" ||
      source === "admin" ||
      input.reason === "manual" ||
      input.reason === "admin";

    if (isManualOverride) {
      await this.#db
        .prepare(
          `INSERT INTO suppression_list (id, email, reason, source, expires_at, released_at, created_at)
           VALUES (?, ?, ?, ?, ?, NULL, ?)
           ON CONFLICT(email) DO UPDATE SET
             reason = excluded.reason,
             source = excluded.source,
             expires_at = excluded.expires_at,
             released_at = NULL,
             released_by_user_id = NULL`,
        )
        .bind(id, email, input.reason, source, input.expiresAt ?? null, now)
        .run();
    } else {
      await this.#db
        .prepare(
          `INSERT INTO suppression_list (id, email, reason, source, expires_at, released_at, created_at)
           VALUES (?, ?, ?, ?, ?, NULL, ?)
           ON CONFLICT(email) DO UPDATE SET
             reason = excluded.reason,
             source = excluded.source,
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
        .bind(id, email, input.reason, source, input.expiresAt ?? null, now)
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
    expiresAt?: string | null;
  }): Promise<SuppressionRecord> {
    return this.upsertSuppression(input);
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
  async listActiveSuppressedEmails(emails: string[], now: string = nowIso()): Promise<Set<string>> {
    const normalized = Array.from(
      new Set(emails.map((email) => email.trim().toLowerCase()).filter(Boolean)),
    );
    const suppressed = new Set<string>();
    if (normalized.length === 0) return suppressed;

    const chunkSize = 49;
    for (let i = 0; i < normalized.length; i += chunkSize) {
      const chunk = normalized.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(", ");
      const { results } = await this.#db
        .prepare(
          `SELECT lower(email) AS email
           FROM suppression_list
           WHERE lower(email) IN (${placeholders})
             AND released_at IS NULL
             AND (expires_at IS NULL OR expires_at > ?)`,
        )
        .bind(...chunk, now)
        .all<{ email: string }>();
      for (const row of results) {
        if (row.email) suppressed.add(row.email.toLowerCase());
      }
    }
    return suppressed;
  }

  async releaseSuppression(email: string, releasedByUserId: string): Promise<boolean> {
    const res = await this.#db
      .prepare(
        `UPDATE suppression_list
         SET released_at = ?, released_by_user_id = ?
         WHERE email = ? AND released_at IS NULL`,
      )
      .bind(nowIso(), releasedByUserId, email.trim().toLowerCase())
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
    const results = await this.#db.batch([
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
    ]);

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
}
