import { PRESET_ROLES, type PresetRole, type TowerScope } from "@tower/contracts";
import { createId, fromBool, nowIso, parseJson, toBool } from "../utils.ts";
import {
  type CreateIdpTokenInput,
  type IdpAuthCodeRecord,
  type IdpConsentRecord,
  IdpOpsRepository,
  type IdpTokenRecord,
} from "./idp-ops-repo.ts";

export interface UserRecord {
  id: string;
  email: string;
  displayName: string;
  passwordHash: string | null;
  avatarUrl: string | null;
  recoveryEmail: string | null;
  recoveryEmailVerified: boolean;
  role: PresetRole;
  disabled: boolean;
  idpManaged: boolean;
  isBootstrapAdmin: boolean;
  mfaRequired: boolean;
  authGeneration: number;
  directoryOptIn: boolean;
  directoryFields: Record<string, string>;
  createdAt: string;
  updatedAt: string;
}

export type CollectionGrantsMap = Record<string, "read" | "write">;

export interface IdpConsentWithGrantsRecord extends IdpConsentRecord {
  collectionGrants: CollectionGrantsMap;
}

export interface IdpAuthCodeWithGrantsRecord extends IdpAuthCodeRecord {
  collectionGrants: CollectionGrantsMap;
}

export interface UpstreamSsoGroupBindingRecord {
  id: string;
  providerId: string;
  externalGroup: string;
  targetType: "role" | "mailbox" | "calendar" | "address_book";
  targetId: string;
  accessLevel: string;
  createdAt: string;
}

export interface EmergencyRevokeAllResult {
  usersUpdated: number;
  sessionsRevoked: number;
  apiKeysRevoked: number;
  idpTokensRevoked: number;
  idpAuthCodesRevoked: number;
  scimTokensRevoked: number;
  agentCredentialsRevoked: number;
  transactionalCredentialsRevoked: number;
  backupDownloadTicketsRevoked: number;
}

export interface SessionRecord {
  id: string;
  userId: string;
  tokenHash: string;
  authGeneration: number;
  mfaMethods: string[];
  userAgent: string;
  ipAddress: string;
  expiresAt: string;
  revokedAt: string | null;
  createdAt: string;
  lastSeenAt: string;
}

export interface PasskeyRecord {
  id: string;
  userId: string;
  credentialId: string;
  publicKeyCose: string;
  signCount: number;
  transports: string[];
  label: string;
  lastUsedAt: string | null;
  createdAt: string;
}

export const DEFAULT_TELEMETRY_TOUCH_INTERVAL_MS = 5 * 60 * 1000;

export interface TouchOptions {
  /** Existing timestamp already loaded by the caller; skips the D1 write if still fresh. */
  currentTimestamp?: string | null;
  /** Minimum interval in milliseconds between telemetry writes (default: 5 minutes). */
  minIntervalMs?: number;
  /** Optional explicit ISO timestamp for deterministic testing. */
  now?: string;
}

export interface VerifyEmailOtpOptions {
  now?: string;
  userId?: string;
  purpose?: string;
  loginTicketId?: string | null;
}

export interface TotpRecord {
  userId: string;
  secretEnvelopeJson: string;
  pendingSecretEnvelopeJson: string | null;
  pendingRecoveryCodes: string[];
  enabled: boolean;
  lastUsedStep: number;
  recoveryCodes: string[];
  updatedAt: string;
}

export interface ActivatePendingTotpResult {
  activated: boolean;
  totp: TotpRecord | null;
}

export interface LoginTicketRecord {
  id: string;
  userId: string;
  authGeneration: number;
  availableMethods: string[];
  expiresAt: string;
  consumedAt: string | null;
  createdAt: string;
}

export interface PasskeyChallengeRecord {
  id: string;
  mode: "register" | "authenticate";
  userId: string | null;
  challenge: string;
  rpId: string;
  origin: string;
  expiresAt: string;
  consumedAt: string | null;
  createdAt: string;
}

export interface SamlPendingRequestRecord {
  id: string;
  spEntityId: string;
  acsUrl: string;
  requestId: string;
  relayState: string;
  forceAuthn: boolean;
  expiresAt: string;
  consumedAt: string | null;
  createdAt: string;
}

export interface EmailOtpChallengeRecord {
  id: string;
  userId: string;
  targetEmail: string;
  purpose: string;
  loginTicketId: string | null;
  codeHash: string;
  attempts: number;
  maxAttempts: number;
  expiresAt: string;
  consumedAt: string | null;
  createdAt: string;
}

export interface AccountInviteRecord {
  id: string;
  email: string;
  displayName: string;
  role: PresetRole;
  mfaRequired: boolean;
  tokenHash: string;
  invitedByUserId: string;
  expiresAt: string;
  acceptedAt: string | null;
  acceptedUserId: string | null;
  createdAt: string;
}

export interface ApiKeyRecord {
  id: string;
  userId: string;
  kind: "agent_api_key" | "device_password" | "transactional_http" | "transactional_smtp";
  name: string;
  prefix: string;
  secretHash: string;
  previousSecretHash: string | null;
  overlapExpiresAt: string | null;
  scopes: TowerScope[];
  mailboxAllowlist: string[];
  collectionGrants: Record<string, "read" | "write">;
  ipAllowlist: string[];
  expiresAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
}

export interface PasswordResetTokenRecord {
  id: string;
  userId: string;
  tokenHash: string;
  issuingAuthGeneration: number;
  expiresAt: string;
  consumedAt: string | null;
  createdAt: string;
}

export interface StepUpChallengeRecord {
  id: string;
  userId: string;
  sessionId: string;
  action: string;
  allowedMethods: string[] | null;
  verifiedMethod: string | null;
  verifiedAt: string | null;
  expiresAt: string;
  consumedAt: string | null;
  createdAt: string;
}

export interface ConsumeStepUpProofOptions {
  sessionId?: string;
  allowedMethods?: readonly string[];
  now?: string;
}

export interface UpstreamSsoProviderRecord {
  id: string;
  name: string;
  protocol: "oidc" | "saml2";
  issuerUrl: string;
  clientId: string | null;
  clientSecretEnvelopeJson: string | null;
  jwksUri: string | null;
  samlMetadataXml: string | null;
  samlCerts: string[];
  enabled: boolean;
  autoProvision: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface UpstreamSsoStateRecord {
  id: string;
  providerId: string;
  protocol: "oidc" | "saml2";
  stateHash: string;
  nonce: string;
  codeVerifier: string;
  redirectAfter: string;
  expiresAt: string;
  consumedAt: string | null;
  createdAt: string;
}

export interface UpstreamSsoBindingRecord {
  id: string;
  providerId: string;
  userId: string;
  externalSubject: string;
  externalEmail: string;
  linkedAt: string;
  lastLoginAt: string | null;
}

export interface IpAllowlistRecord {
  id: string;
  scopeType: string;
  scopeId: string;
  cidr: string;
  description: string;
  enabled: boolean;
  createdByUserId: string | null;
  createdAt: string;
}

export interface UserConsentWithAppRecord extends IdpConsentWithGrantsRecord {
  appName: string;
  clientId: string | null;
}

export interface ScimTokenRecord {
  id: string;
  name: string;
  tokenHash: string;
  createdByUserId: string;
  expiresAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
}

export interface ScimGroupRecord {
  id: string;
  externalId: string | null;
  displayName: string;
  etag: string;
  members: string[];
  createdAt: string;
  updatedAt: string;
}

export interface ScimGroupMappingRecord {
  id: string;
  scimGroupId: string;
  targetType: string;
  targetId: string;
  permission: string;
  createdAt: string;
}

interface RawUserRow {
  id: string;
  email: string;
  display_name: string;
  password_hash: string | null;
  avatar_url: string | null;
  recovery_email: string | null;
  recovery_email_verified: number;
  role: string;
  disabled: number;
  idp_managed: number;
  is_bootstrap_admin?: number;
  mfa_required?: number;
  auth_generation: number;
  directory_opt_in: number;
  directory_fields_json: string;
  created_at: string;
  updated_at: string;
}

interface RawSessionRow {
  id: string;
  user_id: string;
  token_hash: string;
  auth_generation: number;
  mfa_methods_json: string;
  user_agent: string;
  ip_address: string;
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
  last_seen_at: string;
}

interface RawPasskeyRow {
  id: string;
  user_id: string;
  credential_id: string;
  public_key_cose: string;
  sign_count: number;
  transports_json: string;
  label: string;
  last_used_at: string | null;
  created_at: string;
}

interface RawTotpRow {
  user_id: string;
  secret_envelope_json: string;
  pending_secret_envelope_json: string | null;
  pending_recovery_codes_json: string | null;
  enabled: number;
  last_used_step: number;
  recovery_codes_json: string;
  updated_at: string;
}

interface RawEmailOtpRow {
  id: string;
  user_id: string;
  target_email: string;
  purpose: string;
  login_ticket_id: string | null;
  code_hash: string;
  attempts: number;
  max_attempts: number;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

interface RawLoginTicketRow {
  id: string;
  user_id: string;
  auth_generation: number;
  available_methods_json: string;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

interface RawPasskeyChallengeRow {
  id: string;
  mode: "register" | "authenticate";
  user_id: string | null;
  challenge: string;
  rp_id: string;
  origin: string;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

interface RawSamlPendingRequestRow {
  id: string;
  sp_entity_id: string;
  acs_url: string;
  request_id: string;
  relay_state: string;
  force_authn: number;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

interface RawInviteRow {
  id: string;
  email: string;
  display_name: string;
  role: string;
  mfa_required?: number;
  token_hash: string;
  invited_by_user_id: string;
  expires_at: string;
  accepted_at: string | null;
  accepted_user_id: string | null;
  created_at: string;
}

interface RawApiKeyRow {
  id: string;
  user_id: string;
  kind: ApiKeyRecord["kind"];
  name: string;
  prefix: string;
  secret_hash: string;
  previous_secret_hash: string | null;
  overlap_expires_at: string | null;
  scopes_json: string;
  mailbox_allowlist_json: string;
  collection_grants_json: string;
  ip_allowlist_json: string;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
  created_at: string;
}

interface RawPasswordResetTokenRow {
  id: string;
  user_id: string;
  token_hash: string;
  issuing_auth_generation?: number;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

interface RawStepUpChallengeRow {
  id: string;
  user_id: string;
  session_id: string;
  action: string;
  allowed_methods_json?: string | null;
  verified_method: string | null;
  verified_at: string | null;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

interface RawUpstreamSsoProviderRow {
  id: string;
  name: string;
  protocol: "oidc" | "saml2";
  issuer_url: string;
  client_id: string | null;
  client_secret_envelope_json: string | null;
  jwks_uri: string | null;
  saml_metadata_xml: string | null;
  saml_certs_json: string;
  enabled: number;
  auto_provision: number;
  created_at: string;
  updated_at: string;
}

interface RawUpstreamSsoStateRow {
  id: string;
  provider_id: string;
  protocol: "oidc" | "saml2";
  state_hash: string;
  nonce: string;
  code_verifier: string;
  redirect_after: string;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

interface RawUpstreamSsoBindingRow {
  id: string;
  provider_id: string;
  user_id: string;
  external_subject: string;
  external_email: string;
  linked_at: string;
  last_login_at: string | null;
}

interface RawIpAllowlistRow {
  id: string;
  scope_type: string;
  scope_id: string;
  cidr: string;
  description: string;
  enabled: number;
  created_by_user_id: string | null;
  created_at: string;
}

interface RawConsentWithAppRow {
  id: string;
  app_id: string;
  user_id: string;
  scopes_json: string;
  audience: string;
  mailbox_allowlist_json: string;
  collection_grants_json?: string;
  granted_at: string;
  revoked_at: string | null;
  app_name: string;
  app_client_id: string | null;
}

interface RawIdpConsentRow {
  id: string;
  app_id: string;
  user_id: string;
  scopes_json: string;
  audience: string;
  mailbox_allowlist_json: string;
  collection_grants_json?: string;
  granted_at: string;
  revoked_at: string | null;
}

interface RawUpstreamSsoGroupBindingRow {
  id: string;
  provider_id: string;
  external_group: string;
  target_type: "role" | "mailbox" | "calendar" | "address_book";
  target_id: string;
  access_level: string;
  created_at: string;
}

interface RawScimTokenRow {
  id: string;
  name: string;
  token_hash: string;
  created_by_user_id: string;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
  created_at: string;
}

interface RawScimGroupRow {
  id: string;
  external_id: string | null;
  display_name: string;
  etag: string;
  created_at: string;
  updated_at: string;
}

interface RawScimGroupMappingRow {
  id: string;
  scim_group_id: string;
  target_type: string;
  target_id: string;
  permission: string;
  created_at: string;
}

function mapUser(row: RawUserRow): UserRecord {
  return {
    id: row.id,
    email: row.email,
    displayName: row.display_name,
    passwordHash: row.password_hash,
    avatarUrl: row.avatar_url,
    recoveryEmail: row.recovery_email,
    recoveryEmailVerified: toBool(row.recovery_email_verified),
    role: row.role as PresetRole,
    disabled: toBool(row.disabled),
    idpManaged: toBool(row.idp_managed),
    isBootstrapAdmin: toBool(row.is_bootstrap_admin ?? 0),
    mfaRequired: toBool(row.mfa_required ?? 0),
    authGeneration: row.auth_generation,
    directoryOptIn: toBool(row.directory_opt_in),
    directoryFields: parseJson<Record<string, string>>(row.directory_fields_json, {}),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapSession(row: RawSessionRow): SessionRecord {
  return {
    id: row.id,
    userId: row.user_id,
    tokenHash: row.token_hash,
    authGeneration: row.auth_generation,
    mfaMethods: parseJson<string[]>(row.mfa_methods_json, []),
    userAgent: row.user_agent,
    ipAddress: row.ip_address,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    createdAt: row.created_at,
    lastSeenAt: row.last_seen_at,
  };
}

function mapPasskey(row: RawPasskeyRow): PasskeyRecord {
  return {
    id: row.id,
    userId: row.user_id,
    credentialId: row.credential_id,
    publicKeyCose: row.public_key_cose,
    signCount: row.sign_count,
    transports: parseJson<string[]>(row.transports_json, []),
    label: row.label,
    lastUsedAt: row.last_used_at,
    createdAt: row.created_at,
  };
}

function mapTotp(row: RawTotpRow): TotpRecord {
  return {
    userId: row.user_id,
    secretEnvelopeJson: row.secret_envelope_json,
    pendingSecretEnvelopeJson: row.pending_secret_envelope_json ?? null,
    pendingRecoveryCodes: row.pending_recovery_codes_json
      ? parseJson<string[]>(row.pending_recovery_codes_json, [])
      : [],
    enabled: toBool(row.enabled),
    lastUsedStep: row.last_used_step,
    recoveryCodes: parseJson<string[]>(row.recovery_codes_json, []),
    updatedAt: row.updated_at,
  };
}

function mapEmailOtp(row: RawEmailOtpRow): EmailOtpChallengeRecord {
  return {
    id: row.id,
    userId: row.user_id,
    targetEmail: row.target_email,
    purpose: row.purpose,
    loginTicketId: row.login_ticket_id ?? null,
    codeHash: row.code_hash,
    attempts: row.attempts,
    maxAttempts: row.max_attempts,
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
    createdAt: row.created_at,
  };
}

function mapLoginTicket(row: RawLoginTicketRow): LoginTicketRecord {
  return {
    id: row.id,
    userId: row.user_id,
    authGeneration: row.auth_generation,
    availableMethods: parseJson<string[]>(row.available_methods_json, []),
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
    createdAt: row.created_at,
  };
}

function mapPasskeyChallenge(row: RawPasskeyChallengeRow): PasskeyChallengeRecord {
  return {
    id: row.id,
    mode: row.mode,
    userId: row.user_id,
    challenge: row.challenge,
    rpId: row.rp_id,
    origin: row.origin,
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
    createdAt: row.created_at,
  };
}

function mapSamlPendingRequest(row: RawSamlPendingRequestRow): SamlPendingRequestRecord {
  return {
    id: row.id,
    spEntityId: row.sp_entity_id,
    acsUrl: row.acs_url,
    requestId: row.request_id,
    relayState: row.relay_state,
    forceAuthn: toBool(row.force_authn),
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
    createdAt: row.created_at,
  };
}

function resolveTouchWindow(options?: number | TouchOptions): {
  now: string;
  cutoffIso: string | null;
  skipWrite: boolean;
} {
  const minIntervalMs =
    typeof options === "number"
      ? options
      : (options?.minIntervalMs ?? DEFAULT_TELEMETRY_TOUCH_INTERVAL_MS);
  const now = typeof options === "object" && options?.now ? options.now : nowIso();
  if (minIntervalMs <= 0) {
    return { now, cutoffIso: null, skipWrite: false };
  }
  const nowMs = Date.parse(now);
  const cutoffIso = new Date(
    (Number.isNaN(nowMs) ? Date.now() : nowMs) - minIntervalMs,
  ).toISOString();
  const currentTimestamp = typeof options === "object" ? (options.currentTimestamp ?? null) : null;
  if (currentTimestamp && currentTimestamp >= cutoffIso) {
    return { now, cutoffIso, skipWrite: true };
  }
  return { now, cutoffIso, skipWrite: false };
}

function mapInvite(row: RawInviteRow): AccountInviteRecord {
  return {
    id: row.id,
    email: row.email,
    displayName: row.display_name,
    role: row.role as PresetRole,
    mfaRequired: row.mfa_required === undefined ? true : toBool(row.mfa_required),
    tokenHash: row.token_hash,
    invitedByUserId: row.invited_by_user_id,
    expiresAt: row.expires_at,
    acceptedAt: row.accepted_at,
    acceptedUserId: row.accepted_user_id,
    createdAt: row.created_at,
  };
}

function mapApiKey(row: RawApiKeyRow): ApiKeyRecord {
  return {
    id: row.id,
    userId: row.user_id,
    kind: row.kind,
    name: row.name,
    prefix: row.prefix,
    secretHash: row.secret_hash,
    previousSecretHash: row.previous_secret_hash,
    overlapExpiresAt: row.overlap_expires_at,
    scopes: parseJson<TowerScope[]>(row.scopes_json, []),
    mailboxAllowlist: parseJson<string[]>(row.mailbox_allowlist_json, []),
    collectionGrants: parseJson<Record<string, "read" | "write">>(row.collection_grants_json, {}),
    ipAllowlist: parseJson<string[]>(row.ip_allowlist_json, []),
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    lastUsedAt: row.last_used_at,
    createdAt: row.created_at,
  };
}

function mapPasswordResetToken(row: RawPasswordResetTokenRow): PasswordResetTokenRecord {
  return {
    id: row.id,
    userId: row.user_id,
    tokenHash: row.token_hash,
    issuingAuthGeneration: row.issuing_auth_generation ?? 1,
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
    createdAt: row.created_at,
  };
}

function mapStepUpChallenge(row: RawStepUpChallengeRow): StepUpChallengeRecord {
  return {
    id: row.id,
    userId: row.user_id,
    sessionId: row.session_id,
    action: row.action,
    allowedMethods:
      row.allowed_methods_json !== undefined && row.allowed_methods_json !== null
        ? parseJson<string[]>(row.allowed_methods_json, [])
        : null,
    verifiedMethod: row.verified_method,
    verifiedAt: row.verified_at,
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
    createdAt: row.created_at,
  };
}

function mapUpstreamProvider(row: RawUpstreamSsoProviderRow): UpstreamSsoProviderRecord {
  return {
    id: row.id,
    name: row.name,
    protocol: row.protocol,
    issuerUrl: row.issuer_url,
    clientId: row.client_id,
    clientSecretEnvelopeJson: row.client_secret_envelope_json,
    jwksUri: row.jwks_uri,
    samlMetadataXml: row.saml_metadata_xml,
    samlCerts: parseJson<string[]>(row.saml_certs_json, []),
    enabled: toBool(row.enabled),
    autoProvision: toBool(row.auto_provision),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapUpstreamSsoState(row: RawUpstreamSsoStateRow): UpstreamSsoStateRecord {
  return {
    id: row.id,
    providerId: row.provider_id,
    protocol: row.protocol,
    stateHash: row.state_hash,
    nonce: row.nonce,
    codeVerifier: row.code_verifier,
    redirectAfter: row.redirect_after,
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
    createdAt: row.created_at,
  };
}

function mapUpstreamBinding(row: RawUpstreamSsoBindingRow): UpstreamSsoBindingRecord {
  return {
    id: row.id,
    providerId: row.provider_id,
    userId: row.user_id,
    externalSubject: row.external_subject,
    externalEmail: row.external_email,
    linkedAt: row.linked_at,
    lastLoginAt: row.last_login_at,
  };
}

function mapIpAllowlist(row: RawIpAllowlistRow): IpAllowlistRecord {
  return {
    id: row.id,
    scopeType: row.scope_type,
    scopeId: row.scope_id,
    cidr: row.cidr,
    description: row.description,
    enabled: toBool(row.enabled),
    createdByUserId: row.created_by_user_id,
    createdAt: row.created_at,
  };
}

function parseCollectionGrantsJson(raw: string | undefined | null): CollectionGrantsMap {
  if (!raw) return {};
  const parsed = parseJson<Record<string, unknown>>(raw, {});
  const out: CollectionGrantsMap = {};
  for (const [key, val] of Object.entries(parsed)) {
    if ((val === "read" || val === "write") && key.trim().length > 0) {
      out[key.trim()] = val;
    }
  }
  return out;
}

function mapConsentWithApp(row: RawConsentWithAppRow): UserConsentWithAppRecord {
  return {
    id: row.id,
    appId: row.app_id,
    userId: row.user_id,
    scopes: parseJson<string[]>(row.scopes_json, []),
    audience: row.audience ?? "",
    mailboxAllowlist: parseJson<string[]>(row.mailbox_allowlist_json, []),
    collectionGrants: parseCollectionGrantsJson(row.collection_grants_json),
    grantedAt: row.granted_at,
    revokedAt: row.revoked_at,
    appName: row.app_name,
    clientId: row.app_client_id,
  };
}

function mapConsent(row: RawIdpConsentRow): IdpConsentWithGrantsRecord {
  return {
    id: row.id,
    appId: row.app_id,
    userId: row.user_id,
    scopes: parseJson<string[]>(row.scopes_json, []),
    audience: row.audience ?? "",
    mailboxAllowlist: parseJson<string[]>(row.mailbox_allowlist_json, []),
    collectionGrants: parseCollectionGrantsJson(row.collection_grants_json),
    grantedAt: row.granted_at,
    revokedAt: row.revoked_at,
  };
}

function mapUpstreamGroupBinding(
  row: RawUpstreamSsoGroupBindingRow,
): UpstreamSsoGroupBindingRecord {
  return {
    id: row.id,
    providerId: row.provider_id,
    externalGroup: row.external_group,
    targetType: row.target_type,
    targetId: row.target_id,
    accessLevel: row.access_level,
    createdAt: row.created_at,
  };
}

const VALID_PRESET_ROLE_SET = new Set<string>(PRESET_ROLES);
const SCIM_PROTECTED_ROLES = new Set<string>(["super_admin", "mail_admin", "owner", "admin"]);

function getScimRoleRank(role: string): number {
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

function mapScimToken(row: RawScimTokenRow): ScimTokenRecord {
  return {
    id: row.id,
    name: row.name,
    tokenHash: row.token_hash,
    createdByUserId: row.created_by_user_id,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    lastUsedAt: row.last_used_at,
    createdAt: row.created_at,
  };
}

function mapScimGroup(row: RawScimGroupRow, members: string[]): ScimGroupRecord {
  return {
    id: row.id,
    externalId: row.external_id,
    displayName: row.display_name,
    etag: row.etag,
    members,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapScimGroupMapping(row: RawScimGroupMappingRow): ScimGroupMappingRecord {
  return {
    id: row.id,
    scimGroupId: row.scim_group_id,
    targetType: row.target_type,
    targetId: row.target_id,
    permission: row.permission,
    createdAt: row.created_at,
  };
}

function escapeLikePattern(input: string): string {
  return input.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

export class AuthRepository {
  readonly #db: D1Database;
  readonly #idpOps: IdpOpsRepository;
  #stepUpAllowedMethodsReady = false;
  #authRateLimitTableReady = false;

  constructor(db: D1Database) {
    this.#db = db;
    this.#idpOps = new IdpOpsRepository(db);
  }

  async #ensureStepUpAllowedMethodsColumn(): Promise<void> {
    if (this.#stepUpAllowedMethodsReady) return;
    const { results } = await this.#db
      .prepare("PRAGMA table_info(step_up_challenges)")
      .all<{ name: string }>();
    if (!results.some((col) => col.name === "allowed_methods_json")) {
      try {
        await this.#db
          .prepare("ALTER TABLE step_up_challenges ADD COLUMN allowed_methods_json TEXT")
          .run();
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (!/duplicate column name/i.test(msg)) {
          throw err;
        }
      }
    }
    this.#stepUpAllowedMethodsReady = true;
  }

  async #ensureAuthRateLimitTable(): Promise<void> {
    if (this.#authRateLimitTableReady) return;
    await this.#db
      .prepare(
        `CREATE TABLE IF NOT EXISTS auth_rate_limit_events (
          id TEXT PRIMARY KEY,
          scope_key TEXT NOT NULL,
          created_at TEXT NOT NULL
        )`,
      )
      .run();
    await this.#db
      .prepare(
        `CREATE INDEX IF NOT EXISTS idx_auth_rate_limit_events_key_time
         ON auth_rate_limit_events(scope_key, created_at)`,
      )
      .run();
    this.#authRateLimitTableReady = true;
  }

  async consumeAuthRateLimit(
    scopeKey: string,
    maxAttempts: number,
    windowMs: number,
    nowMs = Date.now(),
  ): Promise<{ allowed: boolean; count: number; retryAfterSeconds: number }> {
    await this.#ensureAuthRateLimitTable();
    const safeMax = Math.max(1, Math.trunc(maxAttempts));
    const safeWindowMs = Math.max(1_000, Math.trunc(windowMs));
    const now = new Date(nowMs).toISOString();
    const cutoff = new Date(nowMs - safeWindowMs).toISOString();

    await this.#db
      .prepare("DELETE FROM auth_rate_limit_events WHERE scope_key = ? AND created_at <= ?")
      .bind(scopeKey, cutoff)
      .run();

    const row = await this.#db
      .prepare(
        `SELECT COUNT(*) AS count, MIN(created_at) AS oldest
         FROM auth_rate_limit_events
         WHERE scope_key = ? AND created_at > ?`,
      )
      .bind(scopeKey, cutoff)
      .first<{ count: number; oldest: string | null }>();

    const currentCount = Number(row?.count ?? 0);
    if (currentCount >= safeMax) {
      const oldestMs = row?.oldest ? Date.parse(row.oldest) : nowMs;
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil(((Number.isNaN(oldestMs) ? nowMs : oldestMs) + safeWindowMs - nowMs) / 1000),
      );
      return { allowed: false, count: currentCount, retryAfterSeconds };
    }

    await this.#db
      .prepare("INSERT INTO auth_rate_limit_events (id, scope_key, created_at) VALUES (?, ?, ?)")
      .bind(createId("arl"), scopeKey, now)
      .run();
    return { allowed: true, count: currentCount + 1, retryAfterSeconds: 0 };
  }

  async countUsers(): Promise<number> {
    const row = await this.#db
      .prepare("SELECT COUNT(*) AS count FROM users")
      .first<{ count: number }>();
    return row?.count ?? 0;
  }

  async bootstrapAdmin(input: {
    id?: string;
    email: string;
    displayName: string;
    passwordHash: string;
    recoveryEmail?: string | null;
  }): Promise<UserRecord> {
    const existingCount = await this.countUsers();
    if (existingCount > 0) {
      throw new Error("Workspace is already bootstrapped.");
    }
    return this.createUser({
      id: input.id,
      email: input.email,
      displayName: input.displayName,
      passwordHash: input.passwordHash,
      recoveryEmail: input.recoveryEmail ?? null,
      recoveryEmailVerified: Boolean(input.recoveryEmail),
      role: "super_admin",
      isBootstrapAdmin: true,
    });
  }

  async createUser(input: {
    id?: string;
    email: string;
    displayName: string;
    passwordHash?: string | null;
    avatarUrl?: string | null;
    recoveryEmail?: string | null;
    recoveryEmailVerified?: boolean;
    role?: PresetRole;
    idpManaged?: boolean;
    isBootstrapAdmin?: boolean;
    mfaRequired?: boolean;
  }): Promise<UserRecord> {
    const id = input.id ?? createId("usr");
    const now = nowIso();
    const email = input.email.trim().toLowerCase();
    await this.#db
      .prepare(
        `INSERT INTO users (
          id, email, display_name, password_hash, avatar_url,
          recovery_email, recovery_email_verified, role, disabled, idp_managed,
          is_bootstrap_admin, mfa_required,
          auth_generation, directory_opt_in, directory_fields_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, 1, 0, '{}', ?, ?)`,
      )
      .bind(
        id,
        email,
        input.displayName.trim(),
        input.passwordHash ?? null,
        input.avatarUrl ?? null,
        input.recoveryEmail?.trim().toLowerCase() ?? null,
        fromBool(Boolean(input.recoveryEmailVerified)),
        input.role ?? "user",
        fromBool(Boolean(input.idpManaged)),
        fromBool(Boolean(input.isBootstrapAdmin)),
        fromBool(Boolean(input.mfaRequired)),
        now,
        now,
      )
      .run();
    const created = await this.getUserById(id);
    if (!created) throw new Error("Failed to load created user.");
    return created;
  }

  async countActiveSuperAdmins(): Promise<number> {
    const row = await this.#db
      .prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'super_admin' AND disabled = 0")
      .first<{ count: number }>();
    return row?.count ?? 0;
  }

  async getUserById(id: string): Promise<UserRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM users WHERE id = ?")
      .bind(id)
      .first<RawUserRow>();
    return row ? mapUser(row) : null;
  }

  async getUserByEmail(email: string): Promise<UserRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM users WHERE email = ?")
      .bind(email.trim().toLowerCase())
      .first<RawUserRow>();
    return row ? mapUser(row) : null;
  }

  async listUsers(limit?: number): Promise<UserRecord[]> {
    if (limit !== undefined) {
      const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 1000);
      const { results } = await this.#db
        .prepare("SELECT * FROM users ORDER BY created_at ASC LIMIT ?")
        .bind(safeLimit)
        .all<RawUserRow>();
      return results.map(mapUser);
    }
    const { results } = await this.#db
      .prepare("SELECT * FROM users ORDER BY created_at ASC")
      .all<RawUserRow>();
    return results.map(mapUser);
  }

  async updateUserAdmin(
    userId: string,
    patch: {
      email?: string;
      displayName?: string;
      role?: PresetRole;
      disabled?: boolean;
      mfaRequired?: boolean;
      directoryOptIn?: boolean;
      directoryFieldsJson?: string;
      directoryFields?: Record<string, string>;
    },
  ): Promise<UserRecord | null> {
    const existing = await this.getUserById(userId);
    if (!existing) return null;
    const now = nowIso();
    const nextDisabled = patch.disabled ?? existing.disabled;
    const nextDirectoryFieldsJson =
      patch.directoryFieldsJson !== undefined
        ? patch.directoryFieldsJson
        : patch.directoryFields !== undefined
          ? JSON.stringify(patch.directoryFields)
          : JSON.stringify(existing.directoryFields);
    await this.#db
      .prepare(
        `UPDATE users SET
          email = ?,
          display_name = ?,
          role = ?,
          disabled = ?,
          mfa_required = ?,
          auth_generation = CASE WHEN ? = 1 AND disabled = 0 THEN auth_generation + 1 ELSE auth_generation END,
          directory_opt_in = ?,
          directory_fields_json = ?,
          updated_at = ?
        WHERE id = ?`,
      )
      .bind(
        patch.email !== undefined ? patch.email.trim().toLowerCase() : existing.email,
        patch.displayName !== undefined ? patch.displayName.trim() : existing.displayName,
        patch.role ?? existing.role,
        fromBool(nextDisabled),
        fromBool(patch.mfaRequired ?? existing.mfaRequired),
        fromBool(nextDisabled),
        fromBool(patch.directoryOptIn ?? existing.directoryOptIn),
        nextDirectoryFieldsJson,
        now,
        userId,
      )
      .run();
    return this.getUserById(userId);
  }

  async listDirectoryUsers(q?: string): Promise<UserRecord[]> {
    const query = q?.trim() ?? "";
    if (!query) {
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM users
           WHERE disabled = 0 AND directory_opt_in = 1
           ORDER BY display_name ASC, email ASC`,
        )
        .all<RawUserRow>();
      return results.map(mapUser);
    }
    const pattern = `%${escapeLikePattern(query.toLowerCase())}%`;
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM users
         WHERE disabled = 0
           AND directory_opt_in = 1
           AND (
             lower(display_name) LIKE ? ESCAPE '\\'
             OR lower(email) LIKE ? ESCAPE '\\'
             OR lower(directory_fields_json) LIKE ? ESCAPE '\\'
           )
         ORDER BY display_name ASC, email ASC`,
      )
      .bind(pattern, pattern, pattern)
      .all<RawUserRow>();
    return results.map(mapUser);
  }

  async updateUser(
    id: string,
    patch: {
      displayName?: string;
      passwordHash?: string | null;
      recoveryEmail?: string | null;
      recoveryEmailVerified?: boolean;
      role?: PresetRole;
      disabled?: boolean;
      directoryOptIn?: boolean;
      directoryFields?: Record<string, string>;
    },
  ): Promise<UserRecord | null> {
    const existing = await this.getUserById(id);
    if (!existing) return null;
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE users SET
          display_name = ?,
          password_hash = ?,
          recovery_email = ?,
          recovery_email_verified = ?,
          role = ?,
          disabled = ?,
          directory_opt_in = ?,
          directory_fields_json = ?,
          updated_at = ?
        WHERE id = ?`,
      )
      .bind(
        patch.displayName ?? existing.displayName,
        patch.passwordHash !== undefined ? patch.passwordHash : existing.passwordHash,
        patch.recoveryEmail !== undefined
          ? (patch.recoveryEmail?.trim().toLowerCase() ?? null)
          : existing.recoveryEmail,
        fromBool(patch.recoveryEmailVerified ?? existing.recoveryEmailVerified),
        patch.role ?? existing.role,
        fromBool(patch.disabled ?? existing.disabled),
        fromBool(patch.directoryOptIn ?? existing.directoryOptIn),
        JSON.stringify(patch.directoryFields ?? existing.directoryFields),
        now,
        id,
      )
      .run();
    return this.getUserById(id);
  }

  /**
   * Marks a user's recovery email as verified only when `users.recovery_email` still matches
   * `expectedEmail` case-insensitively (`changes === 1`) (SEC-09).
   */
  async markRecoveryEmailVerified(userId: string, expectedEmail: string): Promise<boolean> {
    const normalizedEmail = expectedEmail.trim().toLowerCase();
    if (!normalizedEmail) return false;
    const res = await this.#db
      .prepare(
        `UPDATE users
         SET recovery_email_verified = 1, updated_at = ?
         WHERE id = ? AND recovery_email IS NOT NULL AND lower(recovery_email) = lower(?)`,
      )
      .bind(nowIso(), userId, normalizedEmail)
      .run();
    return (res.meta.changes ?? 0) === 1;
  }

  /**
   * Atomically reactivates a previously soft-deactivated user for SCIM reprovisioning
   * (`WHERE id = ? AND disabled = 1`), bumping `auth_generation` so any pre-deactivation
   * tokens remain permanently invalid.
   */
  async reactivateUserForScim(
    userId: string,
    updates: { displayName?: string; role?: string } = {},
  ): Promise<UserRecord | null> {
    const now = nowIso();
    const nextDisplayName =
      updates.displayName !== undefined && updates.displayName.trim().length > 0
        ? updates.displayName.trim()
        : null;
    const nextRole =
      updates.role !== undefined && updates.role.trim().length > 0 ? updates.role.trim() : null;
    const res = await this.#db
      .prepare(
        `UPDATE users
         SET disabled = 0,
             idp_managed = 1,
             display_name = COALESCE(?, display_name),
             role = COALESCE(?, role),
             auth_generation = auth_generation + 1,
             updated_at = ?
         WHERE id = ? AND disabled = 1`,
      )
      .bind(nextDisplayName, nextRole, now, userId)
      .run();
    if ((res.meta.changes ?? 0) !== 1) return null;
    return this.getUserById(userId);
  }

  async bumpAuthGeneration(userId: string): Promise<number> {
    const now = nowIso();
    await this.#db
      .prepare(
        "UPDATE users SET auth_generation = auth_generation + 1, updated_at = ? WHERE id = ?",
      )
      .bind(now, userId)
      .run();
    const row = await this.#db
      .prepare("SELECT auth_generation FROM users WHERE id = ?")
      .bind(userId)
      .first<{ auth_generation: number }>();
    return row?.auth_generation ?? 0;
  }

  #buildRevokeCredentialStatements(userId: string, now: string): D1PreparedStatement[] {
    return [
      this.#db
        .prepare("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(now, userId),
      this.#db
        .prepare("UPDATE api_keys SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(now, userId),
      this.#db
        .prepare("UPDATE idp_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(now, userId),
      this.#db
        .prepare(
          "UPDATE idp_auth_codes SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL",
        )
        .bind(now, userId),
      this.#db
        .prepare(
          "UPDATE login_tickets SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL",
        )
        .bind(now, userId),
      this.#db
        .prepare(
          "UPDATE scim_tokens SET revoked_at = ? WHERE created_by_user_id = ? AND revoked_at IS NULL",
        )
        .bind(now, userId),
      this.#db
        .prepare(
          `UPDATE agent_credentials
           SET revoked_at = ?
           WHERE agent_id IN (SELECT id FROM agent_identities WHERE sponsor_user_id = ?)
             AND revoked_at IS NULL`,
        )
        .bind(now, userId),
    ];
  }

  /**
   * Atomically revokes all active credentials for a user in a single D1 batch:
   * sessions, API keys, OAuth/IdP tokens, pending OAuth auth codes, pending login tickets,
   * SCIM tokens created by the user, agent credentials sponsored by the user, and
   * `users.auth_generation` bump (SEC-03).
   */
  async revokeAllUserCredentials(userId: string): Promise<void> {
    const now = nowIso();
    await this.#db.batch([
      ...this.#buildRevokeCredentialStatements(userId, now),
      this.#db
        .prepare(
          "UPDATE users SET auth_generation = auth_generation + 1, updated_at = ? WHERE id = ?",
        )
        .bind(now, userId),
    ]);
  }

  /**
   * Atomically disables a user (`disabled = 1`, `auth_generation + 1`) AND revokes all
   * 7 credential classes inside ONE D1 `batch()` transaction (SEC-03).
   */
  async disableUserAndRevokeAllCredentials(userId: string): Promise<void> {
    const now = nowIso();
    await this.#db.batch([
      this.#db
        .prepare(
          "UPDATE users SET disabled = 1, auth_generation = auth_generation + 1, updated_at = ? WHERE id = ?",
        )
        .bind(now, userId),
      ...this.#buildRevokeCredentialStatements(userId, now),
    ]);
  }

  /**
   * Emergency workspace-wide kill switch: atomically increments `auth_generation` for ALL users
   * and revokes ALL sessions (optionally keeping `keepSessionId` synced to the caller's new generation),
   * API keys, OAuth/IdP tokens, pending auth codes, login tickets, SCIM tokens, agent credentials,
   * and transactional credentials inside ONE D1 `batch()`.
   */
  async emergencyRevokeAll(
    options: { keepSessionId?: string | null; callerUserId?: string | null; now?: string } = {},
  ): Promise<EmergencyRevokeAllResult> {
    const now = options.now ?? nowIso();
    const keepSessionId = options.keepSessionId?.trim() || null;
    const callerUserId = options.callerUserId?.trim() || null;

    const statements: D1PreparedStatement[] = [
      this.#db
        .prepare("UPDATE users SET auth_generation = auth_generation + 1, updated_at = ?")
        .bind(now),
      keepSessionId && callerUserId
        ? this.#db
            .prepare("UPDATE sessions SET revoked_at = ? WHERE revoked_at IS NULL AND id != ?")
            .bind(now, keepSessionId)
        : this.#db.prepare("UPDATE sessions SET revoked_at = ? WHERE revoked_at IS NULL").bind(now),
      this.#db.prepare("UPDATE api_keys SET revoked_at = ? WHERE revoked_at IS NULL").bind(now),
      this.#db.prepare("UPDATE idp_tokens SET revoked_at = ? WHERE revoked_at IS NULL").bind(now),
      this.#db
        .prepare("UPDATE idp_auth_codes SET consumed_at = ? WHERE consumed_at IS NULL")
        .bind(now),
      this.#db
        .prepare("UPDATE login_tickets SET consumed_at = ? WHERE consumed_at IS NULL")
        .bind(now),
      this.#db.prepare("UPDATE scim_tokens SET revoked_at = ? WHERE revoked_at IS NULL").bind(now),
      this.#db
        .prepare("UPDATE agent_credentials SET revoked_at = ? WHERE revoked_at IS NULL")
        .bind(now),
      this.#db
        .prepare("UPDATE transactional_credentials SET revoked_at = ? WHERE revoked_at IS NULL")
        .bind(now),
      this.#db
        .prepare("UPDATE backup_download_tickets SET consumed_at = ? WHERE consumed_at IS NULL")
        .bind(now),
    ];

    if (keepSessionId && callerUserId) {
      statements.push(
        this.#db
          .prepare(
            `UPDATE sessions
             SET auth_generation = (SELECT auth_generation FROM users WHERE id = ?)
             WHERE id = ? AND user_id = ? AND revoked_at IS NULL`,
          )
          .bind(callerUserId, keepSessionId, callerUserId),
      );
    }

    const res = await this.#db.batch(statements);
    return {
      usersUpdated: res[0]?.meta.changes ?? 0,
      sessionsRevoked: res[1]?.meta.changes ?? 0,
      apiKeysRevoked: res[2]?.meta.changes ?? 0,
      idpTokensRevoked: res[3]?.meta.changes ?? 0,
      idpAuthCodesRevoked: res[4]?.meta.changes ?? 0,
      scimTokensRevoked: res[6]?.meta.changes ?? 0,
      agentCredentialsRevoked: res[7]?.meta.changes ?? 0,
      transactionalCredentialsRevoked: res[8]?.meta.changes ?? 0,
      backupDownloadTicketsRevoked: res[9]?.meta.changes ?? 0,
    };
  }

  // ---- Sessions ----

  async createSession(input: {
    id?: string;
    userId: string;
    tokenHash: string;
    authGeneration: number;
    mfaMethods?: string[];
    userAgent?: string;
    ipAddress?: string;
    expiresAt: string;
  }): Promise<SessionRecord> {
    const id = input.id ?? createId("ses");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO sessions (
          id, user_id, token_hash, auth_generation, mfa_methods_json,
          user_agent, ip_address, expires_at, revoked_at, created_at, last_seen_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
      )
      .bind(
        id,
        input.userId,
        input.tokenHash,
        input.authGeneration,
        JSON.stringify(input.mfaMethods ?? []),
        input.userAgent ?? "",
        input.ipAddress ?? "",
        input.expiresAt,
        now,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM sessions WHERE id = ?")
      .bind(id)
      .first<RawSessionRow>();
    if (!row) throw new Error("Failed to load created session.");
    return mapSession(row);
  }

  async getActiveSessionByTokenHash(
    tokenHash: string,
    now: string = nowIso(),
  ): Promise<{ session: SessionRecord; user: UserRecord } | null> {
    const sRow = await this.#db
      .prepare(
        `SELECT * FROM sessions
         WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?`,
      )
      .bind(tokenHash, now)
      .first<RawSessionRow>();
    if (!sRow) return null;
    const user = await this.getUserById(sRow.user_id);
    if (!user || user.disabled || user.authGeneration !== sRow.auth_generation) {
      return null;
    }
    return { session: mapSession(sRow), user };
  }

  async touchSession(sessionId: string, options?: number | TouchOptions): Promise<boolean> {
    const { now, cutoffIso, skipWrite } = resolveTouchWindow(options);
    if (skipWrite) return false;
    const res =
      cutoffIso !== null
        ? await this.#db
            .prepare(
              "UPDATE sessions SET last_seen_at = ? WHERE id = ? AND (last_seen_at IS NULL OR last_seen_at < ?)",
            )
            .bind(now, sessionId, cutoffIso)
            .run()
        : await this.#db
            .prepare("UPDATE sessions SET last_seen_at = ? WHERE id = ?")
            .bind(now, sessionId)
            .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async listActiveSessions(userId: string, now: string = nowIso()): Promise<SessionRecord[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM sessions
         WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
         ORDER BY last_seen_at DESC`,
      )
      .bind(userId, now)
      .all<RawSessionRow>();
    return results.map(mapSession);
  }

  async revokeSession(sessionId: string, userId?: string): Promise<boolean> {
    const now = nowIso();
    const result = userId
      ? await this.#db
          .prepare(
            "UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
          )
          .bind(now, sessionId, userId)
          .run()
      : await this.#db
          .prepare("UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
          .bind(now, sessionId)
          .run();
    return (result.meta.changes ?? 0) > 0;
  }

  async revokeAllUserSessions(userId: string): Promise<number> {
    const now = nowIso();
    const result = await this.#db
      .prepare("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
      .bind(now, userId)
      .run();
    return result.meta.changes ?? 0;
  }

  // ---- Passkeys (WebAuthn) ----

  async createPasskey(input: {
    id?: string;
    userId: string;
    credentialId: string;
    publicKeyCose: string;
    signCount?: number;
    transports?: string[];
    label: string;
  }): Promise<PasskeyRecord> {
    const id = input.id ?? createId("pk");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO user_passkeys (
          id, user_id, credential_id, public_key_cose, sign_count, transports_json, label, last_used_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      )
      .bind(
        id,
        input.userId,
        input.credentialId,
        input.publicKeyCose,
        input.signCount ?? 0,
        JSON.stringify(input.transports ?? []),
        input.label,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM user_passkeys WHERE id = ?")
      .bind(id)
      .first<RawPasskeyRow>();
    if (!row) throw new Error("Failed to load created passkey.");
    return mapPasskey(row);
  }

  async listPasskeys(userId: string): Promise<PasskeyRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM user_passkeys WHERE user_id = ? ORDER BY created_at DESC")
      .bind(userId)
      .all<RawPasskeyRow>();
    return results.map(mapPasskey);
  }

  async getPasskeyByCredentialId(credentialId: string): Promise<PasskeyRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM user_passkeys WHERE credential_id = ?")
      .bind(credentialId)
      .first<RawPasskeyRow>();
    return row ? mapPasskey(row) : null;
  }

  async updatePasskeyUsage(id: string, signCount: number): Promise<void> {
    await this.#db
      .prepare("UPDATE user_passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?")
      .bind(signCount, nowIso(), id)
      .run();
  }

  async deletePasskey(id: string, userId: string): Promise<boolean> {
    const result = await this.#db
      .prepare("DELETE FROM user_passkeys WHERE id = ? AND user_id = ?")
      .bind(id, userId)
      .run();
    return (result.meta.changes ?? 0) > 0;
  }

  // ---- TOTP ----

  async upsertTotp(input: {
    userId: string;
    secretEnvelopeJson: string;
    enabled?: boolean;
    recoveryCodes?: string[];
  }): Promise<TotpRecord> {
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO user_totp (
          user_id, secret_envelope_json, pending_secret_envelope_json, pending_recovery_codes_json,
          enabled, last_used_step, recovery_codes_json, updated_at
        ) VALUES (?, ?, NULL, NULL, ?, 0, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
          secret_envelope_json = excluded.secret_envelope_json,
          pending_secret_envelope_json = NULL,
          pending_recovery_codes_json = NULL,
          enabled = excluded.enabled,
          last_used_step = 0,
          recovery_codes_json = excluded.recovery_codes_json,
          updated_at = excluded.updated_at`,
      )
      .bind(
        input.userId,
        input.secretEnvelopeJson,
        fromBool(Boolean(input.enabled)),
        JSON.stringify(input.recoveryCodes ?? []),
        now,
      )
      .run();
    const record = await this.getTotp(input.userId);
    if (!record) throw new Error("Failed to load TOTP record.");
    return record;
  }

  /**
   * Stages a new TOTP secret envelope without overwriting or disabling an already active TOTP factor.
   */
  async savePendingTotpEnrollment(
    userId: string,
    envelopeJson: string,
    pendingRecoveryCodes?: string[],
  ): Promise<TotpRecord> {
    const now = nowIso();
    const pendingCodesJson = pendingRecoveryCodes ? JSON.stringify(pendingRecoveryCodes) : null;
    await this.#db
      .prepare(
        `INSERT INTO user_totp (
          user_id, secret_envelope_json, pending_secret_envelope_json, pending_recovery_codes_json,
          enabled, last_used_step, recovery_codes_json, updated_at
        ) VALUES (?, '', ?, ?, 0, 0, '[]', ?)
        ON CONFLICT(user_id) DO UPDATE SET
          pending_secret_envelope_json = excluded.pending_secret_envelope_json,
          pending_recovery_codes_json = excluded.pending_recovery_codes_json,
          updated_at = excluded.updated_at`,
      )
      .bind(userId, envelopeJson, pendingCodesJson, now)
      .run();
    const record = await this.getTotp(userId);
    if (!record) throw new Error("Failed to load pending TOTP enrollment.");
    return record;
  }

  /**
   * Atomically promotes a pending TOTP enrollment to active and clears the pending secret (SEC-09).
   * When `expectedPendingEnvelopeJson` is provided, verifies the exact staged envelope in SQL
   * (`AND pending_secret_envelope_json = ?`) so concurrent re-enrollments cannot promote the wrong secret.
   */
  async activatePendingTotp(
    userId: string,
    backupCodesJson?: string | string[],
    lastUsedStep = 0,
    expectedPendingEnvelopeJson?: string,
  ): Promise<ActivatePendingTotpResult> {
    const explicitCodesJson =
      backupCodesJson !== undefined
        ? typeof backupCodesJson === "string"
          ? backupCodesJson
          : JSON.stringify(backupCodesJson)
        : null;

    const now = nowIso();
    const res =
      expectedPendingEnvelopeJson !== undefined
        ? await this.#db
            .prepare(
              `UPDATE user_totp
               SET secret_envelope_json = pending_secret_envelope_json,
                   pending_secret_envelope_json = NULL,
                   pending_recovery_codes_json = NULL,
                   enabled = 1,
                   last_used_step = ?,
                   recovery_codes_json = COALESCE(?, pending_recovery_codes_json, recovery_codes_json),
                   updated_at = ?
               WHERE user_id = ? AND pending_secret_envelope_json = ?`,
            )
            .bind(lastUsedStep, explicitCodesJson, now, userId, expectedPendingEnvelopeJson)
            .run()
        : await this.#db
            .prepare(
              `UPDATE user_totp
               SET secret_envelope_json = pending_secret_envelope_json,
                   pending_secret_envelope_json = NULL,
                   pending_recovery_codes_json = NULL,
                   enabled = 1,
                   last_used_step = ?,
                   recovery_codes_json = COALESCE(?, pending_recovery_codes_json, recovery_codes_json),
                   updated_at = ?
               WHERE user_id = ? AND pending_secret_envelope_json IS NOT NULL`,
            )
            .bind(lastUsedStep, explicitCodesJson, now, userId)
            .run();

    const activated = (res.meta.changes ?? 0) === 1;
    return {
      activated,
      totp: activated ? await this.getTotp(userId) : null,
    };
  }

  async getTotp(userId: string): Promise<TotpRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM user_totp WHERE user_id = ?")
      .bind(userId)
      .first<RawTotpRow>();
    return row ? mapTotp(row) : null;
  }

  async enableTotp(userId: string, lastUsedStep: number): Promise<boolean> {
    const result = await this.#db
      .prepare(
        "UPDATE user_totp SET enabled = 1, last_used_step = ?, updated_at = ? WHERE user_id = ?",
      )
      .bind(lastUsedStep, nowIso(), userId)
      .run();
    return (result.meta.changes ?? 0) > 0;
  }

  /**
   * Single-use TOTP step replay protection (SEC-09):
   * atomically advances `last_used_step` only when enabled and strictly greater than prior step (`changes === 1`).
   */
  async consumeTotpStepAtomic(userId: string, matchedStep: number): Promise<boolean> {
    const result = await this.#db
      .prepare(
        `UPDATE user_totp
         SET last_used_step = ?, updated_at = ?
         WHERE user_id = ? AND enabled = 1 AND (last_used_step IS NULL OR last_used_step < ?)`,
      )
      .bind(matchedStep, nowIso(), userId, matchedStep)
      .run();
    return (result.meta.changes ?? 0) === 1;
  }

  /**
   * Single-use step replay protection: only advances if `step > last_used_step`.
   */
  async recordTotpStep(userId: string, step: number): Promise<boolean> {
    return this.consumeTotpStepAtomic(userId, step);
  }

  /**
   * Atomic compare-and-swap recovery code consumption (`changes === 1`) preventing concurrent reuse (SEC-09).
   */
  async consumeRecoveryCodeAtomic(
    userId: string,
    currentCodesJson: string,
    nextCodesJson: string,
  ): Promise<boolean> {
    const result = await this.#db
      .prepare(
        `UPDATE user_totp
         SET recovery_codes_json = ?, updated_at = ?
         WHERE user_id = ? AND enabled = 1 AND recovery_codes_json = ?`,
      )
      .bind(nextCodesJson, nowIso(), userId, currentCodesJson)
      .run();
    return (result.meta.changes ?? 0) === 1;
  }

  async consumeRecoveryCode(userId: string, codeHash: string): Promise<boolean> {
    const raw = await this.#db
      .prepare("SELECT enabled, recovery_codes_json FROM user_totp WHERE user_id = ?")
      .bind(userId)
      .first<{ enabled: number; recovery_codes_json: string }>();
    if (!raw || !toBool(raw.enabled)) return false;
    const codes = parseJson<string[]>(raw.recovery_codes_json, []);
    const idx = codes.indexOf(codeHash);
    if (idx < 0) return false;
    const remaining = [...codes.slice(0, idx), ...codes.slice(idx + 1)];
    return this.consumeRecoveryCodeAtomic(
      userId,
      raw.recovery_codes_json,
      JSON.stringify(remaining),
    );
  }

  async disableTotp(userId: string): Promise<boolean> {
    const result = await this.#db
      .prepare("DELETE FROM user_totp WHERE user_id = ?")
      .bind(userId)
      .run();
    return (result.meta.changes ?? 0) > 0;
  }

  async replaceTotpRecoveryCodes(userId: string, hashedCodes: string[]): Promise<boolean> {
    const result = await this.#db
      .prepare(
        `UPDATE user_totp
         SET recovery_codes_json = ?, updated_at = ?
         WHERE user_id = ? AND enabled = 1`,
      )
      .bind(JSON.stringify(hashedCodes), nowIso(), userId)
      .run();
    return (result.meta.changes ?? 0) === 1;
  }

  // ---- Email OTP Challenges ----

  async createEmailOtpChallenge(input: {
    id?: string;
    userId: string;
    targetEmail: string;
    purpose?: string;
    loginTicketId?: string | null;
    codeHash: string;
    maxAttempts?: number;
    expiresAt: string;
  }): Promise<EmailOtpChallengeRecord> {
    const id = input.id ?? createId("otp");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO email_otp_challenges (
          id, user_id, target_email, purpose, login_ticket_id, code_hash, attempts, max_attempts, expires_at, consumed_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, NULL, ?)`,
      )
      .bind(
        id,
        input.userId,
        input.targetEmail.trim().toLowerCase(),
        input.purpose ?? "mfa",
        input.loginTicketId ?? null,
        input.codeHash,
        input.maxAttempts ?? 5,
        input.expiresAt,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM email_otp_challenges WHERE id = ?")
      .bind(id)
      .first<RawEmailOtpRow>();
    if (!row) throw new Error("Failed to load created email OTP challenge.");
    return mapEmailOtp(row);
  }

  async verifyAndConsumeEmailOtp(
    challengeId: string,
    codeHash: string,
    nowOrOptions: string | VerifyEmailOtpOptions = nowIso(),
  ): Promise<{
    ok: boolean;
    reason?:
      | "not_found"
      | "expired"
      | "consumed"
      | "too_many_attempts"
      | "mismatch"
      | "context_mismatch";
  }> {
    const opts: VerifyEmailOtpOptions =
      typeof nowOrOptions === "string" ? { now: nowOrOptions } : nowOrOptions;
    const now = opts.now ?? nowIso();

    const row = await this.#db
      .prepare("SELECT * FROM email_otp_challenges WHERE id = ?")
      .bind(challengeId)
      .first<RawEmailOtpRow>();
    if (!row) return { ok: false, reason: "not_found" };

    if (opts.userId !== undefined && row.user_id !== opts.userId) {
      return { ok: false, reason: "context_mismatch" };
    }
    if (opts.purpose !== undefined && row.purpose !== opts.purpose) {
      return { ok: false, reason: "context_mismatch" };
    }
    if (row.login_ticket_id !== null || opts.loginTicketId !== undefined) {
      if ((row.login_ticket_id ?? null) !== (opts.loginTicketId ?? null)) {
        return { ok: false, reason: "context_mismatch" };
      }
    }

    if (row.consumed_at) return { ok: false, reason: "consumed" };
    if (row.expires_at <= now) return { ok: false, reason: "expired" };
    if (row.attempts >= row.max_attempts) return { ok: false, reason: "too_many_attempts" };

    // SEC-09: Atomically reserve and increment the attempt budget BEFORE comparing code_hash
    // so concurrent requests cannot exceed max_attempts.
    const attemptRes = await this.#db
      .prepare(
        `UPDATE email_otp_challenges
         SET attempts = attempts + 1
         WHERE id = ? AND consumed_at IS NULL AND expires_at > ? AND attempts < max_attempts`,
      )
      .bind(challengeId, now)
      .run();
    if ((attemptRes.meta.changes ?? 0) !== 1) {
      const latest = await this.#db
        .prepare(
          "SELECT consumed_at, expires_at, attempts, max_attempts FROM email_otp_challenges WHERE id = ?",
        )
        .bind(challengeId)
        .first<{
          consumed_at: string | null;
          expires_at: string;
          attempts: number;
          max_attempts: number;
        }>();
      if (latest?.consumed_at) return { ok: false, reason: "consumed" };
      if (latest && latest.expires_at <= now) return { ok: false, reason: "expired" };
      return { ok: false, reason: "too_many_attempts" };
    }

    if (row.code_hash !== codeHash) {
      return { ok: false, reason: "mismatch" };
    }

    const res = await this.#db
      .prepare(
        "UPDATE email_otp_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL AND expires_at > ?",
      )
      .bind(now, challengeId, now)
      .run();
    if ((res.meta.changes ?? 0) !== 1) {
      return { ok: false, reason: "consumed" };
    }
    return { ok: true };
  }

  // ---- Persisted MFA Login Tickets & Passkey Challenges (SEC-09, NEW-COST-07) ----

  async createLoginTicket(input: {
    id?: string;
    userId: string;
    authGeneration: number;
    availableMethods: string[];
    expiresAt: string;
  }): Promise<LoginTicketRecord> {
    const id = input.id ?? createId("tkt");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO login_tickets (
          id, user_id, auth_generation, available_methods_json, expires_at, consumed_at, created_at
        ) VALUES (?, ?, ?, ?, ?, NULL, ?)`,
      )
      .bind(
        id,
        input.userId,
        input.authGeneration,
        JSON.stringify(input.availableMethods),
        input.expiresAt,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM login_tickets WHERE id = ?")
      .bind(id)
      .first<RawLoginTicketRow>();
    if (!row) throw new Error("Failed to load created login ticket.");
    return mapLoginTicket(row);
  }

  async getActiveLoginTicket(
    id: string,
    now: string = nowIso(),
  ): Promise<LoginTicketRecord | null> {
    const row = await this.#db
      .prepare(
        `SELECT t.*
         FROM login_tickets t
         INNER JOIN users u ON u.id = t.user_id
         WHERE t.id = ?
           AND t.consumed_at IS NULL
           AND t.expires_at > ?
           AND u.disabled = 0
           AND u.auth_generation = t.auth_generation`,
      )
      .bind(id, now)
      .first<RawLoginTicketRow>();
    return row ? mapLoginTicket(row) : null;
  }

  /**
   * Atomically consumes an active login ticket while verifying `auth_generation` against
   * both the user's current `users.auth_generation` (and optional `expectedAuthGeneration`).
   */
  async consumeLoginTicketAtomic(
    id: string,
    expectedAuthGeneration?: number,
    now: string = nowIso(),
  ): Promise<LoginTicketRecord | null> {
    const res =
      expectedAuthGeneration !== undefined
        ? await this.#db
            .prepare(
              `UPDATE login_tickets
               SET consumed_at = ?
               WHERE id = ?
                 AND consumed_at IS NULL
                 AND expires_at > ?
                 AND auth_generation = ?
                 AND EXISTS (
                   SELECT 1 FROM users u
                   WHERE u.id = login_tickets.user_id
                     AND u.disabled = 0
                     AND u.auth_generation = login_tickets.auth_generation
                 )`,
            )
            .bind(now, id, now, expectedAuthGeneration)
            .run()
        : await this.#db
            .prepare(
              `UPDATE login_tickets
               SET consumed_at = ?
               WHERE id = ?
                 AND consumed_at IS NULL
                 AND expires_at > ?
                 AND EXISTS (
                   SELECT 1 FROM users u
                   WHERE u.id = login_tickets.user_id
                     AND u.disabled = 0
                     AND u.auth_generation = login_tickets.auth_generation
                 )`,
            )
            .bind(now, id, now)
            .run();

    if ((res.meta.changes ?? 0) !== 1) return null;
    const row = await this.#db
      .prepare("SELECT * FROM login_tickets WHERE id = ?")
      .bind(id)
      .first<RawLoginTicketRow>();
    return row ? mapLoginTicket(row) : null;
  }

  async createPasskeyChallenge(input: {
    id?: string;
    mode: "register" | "authenticate";
    userId?: string | null;
    challenge: string;
    rpId: string;
    origin: string;
    expiresAt: string;
  }): Promise<PasskeyChallengeRecord> {
    const id = input.id ?? createId("pkc");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO passkey_challenges (
          id, mode, user_id, challenge, rp_id, origin, expires_at, consumed_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      )
      .bind(
        id,
        input.mode,
        input.userId ?? null,
        input.challenge,
        input.rpId,
        input.origin,
        input.expiresAt,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM passkey_challenges WHERE id = ?")
      .bind(id)
      .first<RawPasskeyChallengeRow>();
    if (!row) throw new Error("Failed to load created passkey challenge.");
    return mapPasskeyChallenge(row);
  }

  async getActivePasskeyChallenge(
    id: string,
    now: string = nowIso(),
  ): Promise<PasskeyChallengeRecord | null> {
    const row = await this.#db
      .prepare(
        "SELECT * FROM passkey_challenges WHERE id = ? AND consumed_at IS NULL AND expires_at > ?",
      )
      .bind(id, now)
      .first<RawPasskeyChallengeRow>();
    return row ? mapPasskeyChallenge(row) : null;
  }

  async consumePasskeyChallengeAtomic(
    id: string,
    options: { mode?: "register" | "authenticate"; userId?: string | null; now?: string } = {},
  ): Promise<PasskeyChallengeRecord | null> {
    const now = options.now ?? nowIso();
    const clauses = ["id = ?", "consumed_at IS NULL", "expires_at > ?"];
    const params: unknown[] = [now, id, now];

    if (options.mode !== undefined) {
      clauses.push("mode = ?");
      params.push(options.mode);
    }
    if (options.userId !== undefined) {
      if (options.userId === null) {
        clauses.push("user_id IS NULL");
      } else {
        clauses.push("user_id = ?");
        params.push(options.userId);
      }
    }

    const res = await this.#db
      .prepare(`UPDATE passkey_challenges SET consumed_at = ? WHERE ${clauses.join(" AND ")}`)
      .bind(...params)
      .run();
    if ((res.meta.changes ?? 0) !== 1) return null;
    const row = await this.#db
      .prepare("SELECT * FROM passkey_challenges WHERE id = ?")
      .bind(id)
      .first<RawPasskeyChallengeRow>();
    return row ? mapPasskeyChallenge(row) : null;
  }

  // ---- Persisted SAML Pending Requests (SEC-15) ----

  async createSamlPendingRequest(input: {
    id?: string;
    spEntityId: string;
    acsUrl: string;
    requestId?: string;
    relayState?: string;
    forceAuthn?: boolean;
    ttlSeconds?: number;
    now?: string;
  }): Promise<SamlPendingRequestRecord> {
    const id = input.id ?? createId("saml");
    const ttlSeconds = Math.max(1, Math.trunc(input.ttlSeconds ?? 600));
    const parsedNowMs = input.now ? Date.parse(input.now) : Date.now();
    const baseMs = Number.isNaN(parsedNowMs) ? Date.now() : parsedNowMs;
    const createdAt = new Date(baseMs).toISOString();
    const expiresAt = new Date(baseMs + ttlSeconds * 1000).toISOString();
    await this.#db
      .prepare(
        `INSERT INTO saml_pending_requests (
          id, sp_entity_id, acs_url, request_id, relay_state, force_authn, expires_at, consumed_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      )
      .bind(
        id,
        input.spEntityId.trim(),
        input.acsUrl.trim(),
        input.requestId ?? "",
        input.relayState ?? "",
        fromBool(Boolean(input.forceAuthn)),
        expiresAt,
        createdAt,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM saml_pending_requests WHERE id = ?")
      .bind(id)
      .first<RawSamlPendingRequestRow>();
    if (!row) throw new Error("Failed to load created SAML pending request.");
    return mapSamlPendingRequest(row);
  }

  async getActiveSamlPendingRequest(
    id: string,
    now: string = nowIso(),
  ): Promise<SamlPendingRequestRecord | null> {
    const row = await this.#db
      .prepare(
        `SELECT * FROM saml_pending_requests
         WHERE id = ? AND consumed_at IS NULL AND expires_at > ?`,
      )
      .bind(id, now)
      .first<RawSamlPendingRequestRow>();
    return row ? mapSamlPendingRequest(row) : null;
  }

  async consumeSamlPendingRequestAtomic(id: string, now: string = nowIso()): Promise<boolean> {
    const res = await this.#db
      .prepare(
        `UPDATE saml_pending_requests
         SET consumed_at = ?
         WHERE id = ? AND consumed_at IS NULL AND expires_at > ?`,
      )
      .bind(now, id, now)
      .run();
    return (res.meta.changes ?? 0) === 1;
  }

  // ---- Atomic OAuth Consent, Auth Code & Refresh Rotation (SEC-02) ----

  async recordIdpConsent(
    input: Parameters<IdpOpsRepository["recordIdpConsent"]>[0] & {
      collectionGrants?: CollectionGrantsMap;
    },
  ): Promise<IdpConsentWithGrantsRecord> {
    const id = input.id ?? createId("cns");
    const grantedAt = input.grantedAt ?? nowIso();
    const collectionGrants = input.collectionGrants ?? {};
    await this.#db
      .prepare(
        `INSERT INTO idp_consents (
          id, app_id, user_id, scopes_json, audience, mailbox_allowlist_json, collection_grants_json, granted_at, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .bind(
        id,
        input.appId,
        input.userId,
        JSON.stringify(input.scopes),
        input.audience ?? "",
        JSON.stringify(input.mailboxAllowlist ?? []),
        JSON.stringify(collectionGrants),
        grantedAt,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM idp_consents WHERE id = ?")
      .bind(id)
      .first<RawIdpConsentRow>();
    if (!row) throw new Error("Failed to load recorded IdP consent.");
    return mapConsent(row);
  }

  async getLatestIdpConsent(
    appId: string,
    userId: string,
  ): Promise<IdpConsentWithGrantsRecord | null> {
    const row = await this.#db
      .prepare(
        `SELECT * FROM idp_consents
         WHERE app_id = ? AND user_id = ? AND revoked_at IS NULL
         ORDER BY granted_at DESC, rowid DESC
         LIMIT 1`,
      )
      .bind(appId, userId)
      .first<RawIdpConsentRow>();
    return row ? mapConsent(row) : null;
  }

  async createIdpAuthCode(
    input: Parameters<IdpOpsRepository["createAuthCode"]>[0] & {
      collectionGrants?: CollectionGrantsMap;
    },
  ): Promise<IdpAuthCodeWithGrantsRecord> {
    const created = await this.#idpOps.createAuthCode(input);
    const collectionGrants = input.collectionGrants ?? {};
    if (Object.keys(collectionGrants).length > 0) {
      await this.#db
        .prepare("UPDATE idp_auth_codes SET collection_grants_json = ? WHERE id = ?")
        .bind(JSON.stringify(collectionGrants), created.id)
        .run();
    }
    return {
      ...created,
      collectionGrants,
    };
  }

  async getIdpAuthCodeByHash(codeHash: string): Promise<IdpAuthCodeWithGrantsRecord | null> {
    const base = await this.#idpOps.getIdpAuthCodeByHash(codeHash);
    if (!base) return null;
    const row = await this.#db
      .prepare("SELECT collection_grants_json FROM idp_auth_codes WHERE id = ?")
      .bind(base.id)
      .first<{ collection_grants_json?: string }>();
    return {
      ...base,
      collectionGrants: parseCollectionGrantsJson(row?.collection_grants_json),
    };
  }

  async consumeIdpAuthCodeByIdAtomic(id: string, now?: string): Promise<boolean> {
    return this.#idpOps.consumeIdpAuthCodeByIdAtomic(id, now);
  }

  async createIdpToken(
    input: CreateIdpTokenInput & { collectionGrants?: CollectionGrantsMap },
  ): Promise<IdpTokenRecord> {
    const created = await this.#idpOps.createToken(input);
    const collectionGrants = input.collectionGrants ?? {};
    if (Object.keys(collectionGrants).length > 0) {
      await this.#db
        .prepare("UPDATE idp_tokens SET collection_grants_json = ? WHERE id = ?")
        .bind(JSON.stringify(collectionGrants), created.id)
        .run();
    }
    return created;
  }

  async getIdpTokenCollectionGrants(tokenId: string): Promise<CollectionGrantsMap> {
    const row = await this.#db
      .prepare("SELECT collection_grants_json FROM idp_tokens WHERE id = ?")
      .bind(tokenId)
      .first<{ collection_grants_json?: string }>();
    return parseCollectionGrantsJson(row?.collection_grants_json);
  }

  async setIdpTokenCollectionGrants(
    tokenId: string,
    collectionGrants: CollectionGrantsMap,
  ): Promise<void> {
    await this.#db
      .prepare("UPDATE idp_tokens SET collection_grants_json = ? WHERE id = ?")
      .bind(JSON.stringify(collectionGrants), tokenId)
      .run();
  }

  async rotateIdpRefreshTokenAtomic(
    oldTokenId: string,
    newTokenId: string,
    now?: string,
  ): Promise<boolean> {
    return this.#idpOps.rotateIdpRefreshTokenAtomic(oldTokenId, newTokenId, now);
  }

  async rotateAndInsertIdpTokensAtomic(
    oldRefreshTokenId: string,
    newAccessToken: CreateIdpTokenInput & { collectionGrants?: CollectionGrantsMap },
    newRefreshToken?: (CreateIdpTokenInput & { collectionGrants?: CollectionGrantsMap }) | null,
    now?: string,
  ): Promise<{ rotated: boolean; accessTokenId: string; refreshTokenId: string | null }> {
    const res = await this.#idpOps.rotateAndInsertIdpTokensAtomic(
      oldRefreshTokenId,
      newAccessToken,
      newRefreshToken,
      now,
    );
    if (res.rotated) {
      const statements: D1PreparedStatement[] = [];
      if (
        newAccessToken.collectionGrants &&
        Object.keys(newAccessToken.collectionGrants).length > 0
      ) {
        statements.push(
          this.#db
            .prepare("UPDATE idp_tokens SET collection_grants_json = ? WHERE id = ?")
            .bind(JSON.stringify(newAccessToken.collectionGrants), res.accessTokenId),
        );
      }
      if (
        res.refreshTokenId &&
        newRefreshToken?.collectionGrants &&
        Object.keys(newRefreshToken.collectionGrants).length > 0
      ) {
        statements.push(
          this.#db
            .prepare("UPDATE idp_tokens SET collection_grants_json = ? WHERE id = ?")
            .bind(JSON.stringify(newRefreshToken.collectionGrants), res.refreshTokenId),
        );
      }
      if (statements.length > 0) {
        await this.#db.batch(statements);
      }
    }
    return res;
  }

  async getIdpAppClientType(appId: string): Promise<"confidential" | "public"> {
    const row = await this.#db
      .prepare("SELECT client_type FROM idp_applications WHERE id = ?")
      .bind(appId)
      .first<{ client_type?: string }>();
    return row?.client_type === "public" ? "public" : "confidential";
  }

  async setIdpAppClientType(appId: string, clientType: "confidential" | "public"): Promise<void> {
    await this.#db
      .prepare("UPDATE idp_applications SET client_type = ?, updated_at = ? WHERE id = ?")
      .bind(clientType, nowIso(), appId)
      .run();
  }

  async rotateIdpAppClientSecret(
    appId: string,
    clientSecretEnvelopeJson: string,
  ): Promise<boolean> {
    const res = await this.#db
      .prepare(
        `UPDATE idp_applications
         SET client_secret_envelope_json = ?, client_type = 'confidential', updated_at = ?
         WHERE id = ?`,
      )
      .bind(clientSecretEnvelopeJson, nowIso(), appId)
      .run();
    return (res.meta.changes ?? 0) === 1;
  }

  async revokeAllTokensAndCodesForApp(
    appId: string,
    now: string = nowIso(),
  ): Promise<{ tokensRevoked: number; codesRevoked: number }> {
    const res = await this.#db.batch([
      this.#db
        .prepare("UPDATE idp_tokens SET revoked_at = ? WHERE app_id = ? AND revoked_at IS NULL")
        .bind(now, appId),
      this.#db
        .prepare(
          "UPDATE idp_auth_codes SET consumed_at = ? WHERE app_id = ? AND consumed_at IS NULL",
        )
        .bind(now, appId),
    ]);
    return {
      tokensRevoked: res[0]?.meta.changes ?? 0,
      codesRevoked: res[1]?.meta.changes ?? 0,
    };
  }

  // ---- Invite Links ----

  async createInvite(input: {
    id?: string;
    email: string;
    displayName?: string;
    role?: PresetRole;
    mfaRequired?: boolean;
    tokenHash: string;
    invitedByUserId: string;
    expiresAt: string;
  }): Promise<AccountInviteRecord> {
    const id = input.id ?? createId("inv");
    const now = nowIso();
    const normalizedEmail = input.email.trim().toLowerCase();
    const displayName = input.displayName ?? "";
    const role: PresetRole = input.role ?? "user";
    const mfaRequired = input.mfaRequired ?? true;
    // Atomically supersede any prior pending invites for the same normalized
    // email so only the newest invite link remains usable (mirrors the DELETE
    // semantics of revokeInvite; accepted invites are kept as the audit trail).
    // Delete-first inside ONE batch() so an INSERT failure (e.g. token_hash
    // UNIQUE) rolls back the whole transaction and leaves the prior pending
    // invite valid instead of stranded with no usable link.
    await this.#db.batch([
      this.#db
        .prepare("DELETE FROM account_invites WHERE email = ? AND accepted_at IS NULL AND id != ?")
        .bind(normalizedEmail, id),
      this.#db
        .prepare(
          `INSERT INTO account_invites (
            id, email, display_name, role, mfa_required, token_hash, invited_by_user_id, expires_at, accepted_at, accepted_user_id, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)`,
        )
        .bind(
          id,
          normalizedEmail,
          displayName,
          role,
          fromBool(mfaRequired),
          input.tokenHash,
          input.invitedByUserId,
          input.expiresAt,
          now,
        ),
    ]);
    // Return the record constructed from the bound inputs rather than re-SELECTing
    // by id: a concurrent re-invite for the same email could supersede this row
    // between the batch and a follow-up read, which would otherwise surface a
    // spurious "Failed to load created invite" after a successful insert.
    return {
      id,
      email: normalizedEmail,
      displayName,
      role,
      mfaRequired,
      tokenHash: input.tokenHash,
      invitedByUserId: input.invitedByUserId,
      expiresAt: input.expiresAt,
      acceptedAt: null,
      acceptedUserId: null,
      createdAt: now,
    };
  }

  async getInviteByTokenHash(tokenHash: string): Promise<AccountInviteRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM account_invites WHERE token_hash = ?")
      .bind(tokenHash)
      .first<RawInviteRow>();
    return row ? mapInvite(row) : null;
  }

  async consumeInvite(inviteId: string, acceptedUserId: string): Promise<boolean> {
    const now = nowIso();
    const res = await this.#db
      .prepare(
        `UPDATE account_invites
         SET accepted_at = ?, accepted_user_id = ?
         WHERE id = ? AND accepted_at IS NULL AND expires_at > ?`,
      )
      .bind(now, acceptedUserId, inviteId, now)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async listInvites(): Promise<AccountInviteRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM account_invites ORDER BY created_at DESC")
      .all<RawInviteRow>();
    return results.map(mapInvite);
  }

  /**
   * Atomically consumes a pending, unexpired invite and inserts the new user
   * inside ONE D1 `batch()` transaction. Returns `null` if the invite is invalid,
   * expired, or already accepted.
   */
  async acceptInviteAtomic(input: {
    tokenHash: string;
    displayName?: string;
    passwordHash?: string | null;
    recoveryEmail?: string | null;
    userId?: string;
    now?: string;
  }): Promise<UserRecord | null> {
    const userId = input.userId ?? createId("usr");
    const now = input.now ?? nowIso();
    const overrideDisplayName = input.displayName?.trim() ?? "";
    const recoveryEmail = input.recoveryEmail?.trim().toLowerCase() ?? null;

    const results = await this.#db.batch([
      this.#db
        .prepare(
          `INSERT INTO users (
            id, email, display_name, password_hash, avatar_url,
            recovery_email, recovery_email_verified, role, disabled, idp_managed,
            is_bootstrap_admin, mfa_required,
            auth_generation, directory_opt_in, directory_fields_json, created_at, updated_at
          )
          SELECT
            ?,
            lower(trim(i.email)),
            COALESCE(NULLIF(?, ''), NULLIF(trim(i.display_name), ''), lower(trim(i.email))),
            ?,
            NULL,
            ?,
            0,
            i.role,
            0,
            0,
            0,
            COALESCE(i.mfa_required, 1),
            1,
            0,
            '{}',
            ?,
            ?
          FROM account_invites i
          WHERE i.token_hash = ?
            AND i.accepted_at IS NULL
            AND i.expires_at > ?`,
        )
        .bind(
          userId,
          overrideDisplayName,
          input.passwordHash ?? null,
          recoveryEmail,
          now,
          now,
          input.tokenHash,
          now,
        ),
      this.#db
        .prepare(
          `UPDATE account_invites
           SET accepted_at = ?, accepted_user_id = ?
           WHERE token_hash = ?
             AND accepted_at IS NULL
             AND expires_at > ?
             AND changes() > 0`,
        )
        .bind(now, userId, input.tokenHash, now),
    ]);

    if ((results[1]?.meta.changes ?? 0) !== 1) {
      return null;
    }
    return this.getUserById(userId);
  }

  async revokeInvite(inviteId: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM account_invites WHERE id = ? AND accepted_at IS NULL")
      .bind(inviteId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  // ---- API Keys & Device Passwords ----

  async createApiKey(input: {
    id?: string;
    userId: string;
    kind: ApiKeyRecord["kind"];
    name: string;
    prefix: string;
    secretHash: string;
    scopes: TowerScope[];
    mailboxAllowlist?: string[];
    collectionGrants?: Record<string, "read" | "write">;
    ipAllowlist?: string[];
    expiresAt?: string | null;
  }): Promise<ApiKeyRecord> {
    const id = input.id ?? createId("key");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO api_keys (
          id, user_id, kind, name, prefix, secret_hash, previous_secret_hash, overlap_expires_at,
          scopes_json, mailbox_allowlist_json, collection_grants_json, ip_allowlist_json,
          expires_at, revoked_at, last_used_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, NULL, NULL, ?)`,
      )
      .bind(
        id,
        input.userId,
        input.kind,
        input.name,
        input.prefix,
        input.secretHash,
        JSON.stringify(input.scopes),
        JSON.stringify(input.mailboxAllowlist ?? []),
        JSON.stringify(input.collectionGrants ?? {}),
        JSON.stringify(input.ipAllowlist ?? []),
        input.expiresAt ?? null,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM api_keys WHERE id = ?")
      .bind(id)
      .first<RawApiKeyRow>();
    if (!row) throw new Error("Failed to load created API key.");
    return mapApiKey(row);
  }

  async getActiveApiKeyBySecretHash(
    secretHash: string,
    now: string = nowIso(),
  ): Promise<ApiKeyRecord | null> {
    let row = await this.#db
      .prepare(
        `SELECT * FROM api_keys
         WHERE secret_hash = ?
           AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > ?)`,
      )
      .bind(secretHash, now)
      .first<RawApiKeyRow>();
    if (!row) {
      row = await this.#db
        .prepare(
          `SELECT * FROM api_keys
           WHERE previous_secret_hash = ?
             AND overlap_expires_at IS NOT NULL
             AND overlap_expires_at > ?
             AND revoked_at IS NULL
             AND (expires_at IS NULL OR expires_at > ?)`,
        )
        .bind(secretHash, now, now)
        .first<RawApiKeyRow>();
    }
    return row ? mapApiKey(row) : null;
  }

  async listApiKeys(userId: string): Promise<ApiKeyRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM api_keys WHERE user_id = ? ORDER BY created_at DESC")
      .bind(userId)
      .all<RawApiKeyRow>();
    return results.map(mapApiKey);
  }

  async revokeApiKey(id: string, userId: string): Promise<boolean> {
    const res = await this.#db
      .prepare(
        "UPDATE api_keys SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
      )
      .bind(nowIso(), id, userId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async touchApiKey(apiKeyId: string, options?: number | TouchOptions): Promise<boolean> {
    const { now, cutoffIso, skipWrite } = resolveTouchWindow(options);
    if (skipWrite) return false;
    const res =
      cutoffIso !== null
        ? await this.#db
            .prepare(
              "UPDATE api_keys SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at < ?)",
            )
            .bind(now, apiKeyId, cutoffIso)
            .run()
        : await this.#db
            .prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?")
            .bind(now, apiKeyId)
            .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async touchScimToken(scimTokenId: string, options?: number | TouchOptions): Promise<boolean> {
    const { now, cutoffIso, skipWrite } = resolveTouchWindow(options);
    if (skipWrite) return false;
    const res =
      cutoffIso !== null
        ? await this.#db
            .prepare(
              "UPDATE scim_tokens SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at < ?)",
            )
            .bind(now, scimTokenId, cutoffIso)
            .run()
        : await this.#db
            .prepare("UPDATE scim_tokens SET last_used_at = ? WHERE id = ?")
            .bind(now, scimTokenId)
            .run();
    return (res.meta.changes ?? 0) > 0;
  }

  // ---- Password Reset Tokens ----

  async createPasswordResetToken(
    userId: string,
    tokenHash: string,
    expiresAt: string,
    id: string = createId("prt"),
    issuingAuthGeneration?: number,
  ): Promise<PasswordResetTokenRecord> {
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO password_reset_tokens (
          id, user_id, token_hash, issuing_auth_generation, expires_at, consumed_at, created_at
        ) VALUES (
          ?, ?, ?, COALESCE(?, (SELECT auth_generation FROM users WHERE id = ?), 1), ?, NULL, ?
        )`,
      )
      .bind(id, userId, tokenHash, issuingAuthGeneration ?? null, userId, expiresAt, now)
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM password_reset_tokens WHERE id = ?")
      .bind(id)
      .first<RawPasswordResetTokenRow>();
    if (!row) throw new Error("Failed to load created password reset token.");
    return mapPasswordResetToken(row);
  }

  /**
   * Cheap indexed pre-check before executing PBKDF2 password hashing on public reset requests.
   */
  async hasActivePasswordResetToken(tokenHash: string, now: string = nowIso()): Promise<boolean> {
    const row = await this.#db
      .prepare(
        `SELECT 1 AS ok
         FROM password_reset_tokens t
         INNER JOIN users u ON u.id = t.user_id
         WHERE t.token_hash = ?
           AND t.consumed_at IS NULL
           AND t.expires_at > ?
           AND u.disabled = 0
           AND u.idp_managed = 0
           AND u.auth_generation = t.issuing_auth_generation
         LIMIT 1`,
      )
      .bind(tokenHash, now)
      .first<{ ok: number }>();
    return row?.ok === 1;
  }

  /**
   * Atomically consumes a valid password reset token (matching live `auth_generation`,
   * `disabled = 0`, and `idp_managed = 0`), updates the user's password hash,
   * increments `auth_generation`, revokes all active sessions, and invalidates all sibling
   * unconsumed reset tokens for that user inside ONE D1 `batch()`.
   */
  async consumePasswordResetTokenAtomic(
    tokenHash: string,
    newPasswordHash: string,
    now: string = nowIso(),
  ): Promise<UserRecord | null> {
    const results = await this.#db.batch([
      this.#db
        .prepare(
          `UPDATE password_reset_tokens
           SET consumed_at = ?
           WHERE token_hash = ?
             AND consumed_at IS NULL
             AND expires_at > ?
             AND EXISTS (
               SELECT 1 FROM users u
               WHERE u.id = password_reset_tokens.user_id
                 AND u.disabled = 0
                 AND u.idp_managed = 0
                 AND u.auth_generation = password_reset_tokens.issuing_auth_generation
             )`,
        )
        .bind(now, tokenHash, now),
      this.#db
        .prepare(
          `UPDATE users
           SET password_hash = ?, auth_generation = auth_generation + 1, updated_at = ?
           WHERE id = (
             SELECT user_id FROM password_reset_tokens
             WHERE token_hash = ? AND consumed_at = ?
           )
           AND changes() > 0`,
        )
        .bind(newPasswordHash, now, tokenHash, now),
      this.#db
        .prepare(
          `UPDATE sessions
           SET revoked_at = ?
           WHERE user_id = (
             SELECT user_id FROM password_reset_tokens
             WHERE token_hash = ? AND consumed_at = ?
           )
           AND revoked_at IS NULL
           AND changes() > 0`,
        )
        .bind(now, tokenHash, now),
      this.#db
        .prepare(
          `UPDATE password_reset_tokens
           SET consumed_at = ?
           WHERE user_id = (
             SELECT user_id FROM password_reset_tokens
             WHERE token_hash = ? AND consumed_at = ?
           )
           AND token_hash != ?
           AND consumed_at IS NULL
           AND EXISTS (
             SELECT 1 FROM users u
             WHERE u.id = password_reset_tokens.user_id
               AND u.auth_generation > password_reset_tokens.issuing_auth_generation
           )`,
        )
        .bind(now, tokenHash, now, tokenHash),
    ]);

    if ((results[0]?.meta.changes ?? 0) !== 1) {
      return null;
    }
    const tokenRow = await this.#db
      .prepare("SELECT user_id FROM password_reset_tokens WHERE token_hash = ?")
      .bind(tokenHash)
      .first<{ user_id: string }>();
    if (!tokenRow) return null;
    return this.getUserById(tokenRow.user_id);
  }

  // ---- Step-Up Challenges ----

  async createStepUpChallenge(
    userId: string,
    sessionId: string,
    action: string,
    ttlSeconds = 300,
    now?: string,
    options?: { allowedMethods?: readonly string[] },
  ): Promise<StepUpChallengeRecord> {
    await this.#ensureStepUpAllowedMethodsColumn();
    const id = createId("stp");
    const safeTtl = Math.max(1, Math.trunc(ttlSeconds));
    const parsedNowMs = now ? Date.parse(now) : Date.now();
    const baseMs = Number.isNaN(parsedNowMs) ? Date.now() : parsedNowMs;
    const createdAt = new Date(baseMs).toISOString();
    const expiresAt = new Date(baseMs + safeTtl * 1000).toISOString();
    const allowedMethodsJson = options?.allowedMethods
      ? JSON.stringify(
          Array.from(new Set(options.allowedMethods.map((m) => m.trim()).filter(Boolean))),
        )
      : null;

    await this.#db
      .prepare(
        `INSERT INTO step_up_challenges (
          id, user_id, session_id, action, allowed_methods_json, verified_method, verified_at, expires_at, consumed_at, created_at
        ) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, NULL, ?)`,
      )
      .bind(id, userId, sessionId, action.trim(), allowedMethodsJson, expiresAt, createdAt)
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM step_up_challenges WHERE id = ?")
      .bind(id)
      .first<RawStepUpChallengeRow>();
    if (!row) throw new Error("Failed to load created step-up challenge.");
    return mapStepUpChallenge(row);
  }

  async getStepUpChallenge(
    challengeId: string,
    userId: string,
    sessionId: string,
  ): Promise<StepUpChallengeRecord | null> {
    await this.#ensureStepUpAllowedMethodsColumn();
    const row = await this.#db
      .prepare(
        `SELECT * FROM step_up_challenges
         WHERE id = ? AND user_id = ? AND session_id = ?`,
      )
      .bind(challengeId, userId, sessionId)
      .first<RawStepUpChallengeRow>();
    return row ? mapStepUpChallenge(row) : null;
  }

  async markStepUpVerified(
    challengeId: string,
    userId: string,
    method: string,
    now: string = nowIso(),
    options?: { sessionId?: string },
  ): Promise<StepUpChallengeRecord | null> {
    await this.#ensureStepUpAllowedMethodsColumn();
    const normalizedMethod = method.trim();
    const existing = await this.#db
      .prepare("SELECT * FROM step_up_challenges WHERE id = ? AND user_id = ?")
      .bind(challengeId, userId)
      .first<RawStepUpChallengeRow>();
    if (!existing) return null;
    if (options?.sessionId && existing.session_id !== options.sessionId) return null;
    if (existing.allowed_methods_json !== undefined && existing.allowed_methods_json !== null) {
      const allowed = parseJson<string[]>(existing.allowed_methods_json, []);
      if (!allowed.includes(normalizedMethod)) {
        return null;
      }
    }

    const conditions = [
      "id = ?",
      "user_id = ?",
      "verified_at IS NULL",
      "consumed_at IS NULL",
      "expires_at > ?",
    ];
    const bindings: unknown[] = [normalizedMethod, now, challengeId, userId, now];
    if (options?.sessionId) {
      conditions.push("session_id = ?");
      bindings.push(options.sessionId);
    }

    const updated = await this.#db
      .prepare(
        `UPDATE step_up_challenges
         SET verified_method = ?, verified_at = ?
         WHERE ${conditions.join(" AND ")}
         RETURNING *`,
      )
      .bind(...bindings)
      .first<RawStepUpChallengeRow>();
    return updated ? mapStepUpChallenge(updated) : null;
  }

  async consumeStepUpProof(
    challengeId: string,
    userId: string,
    action: string,
    nowOrOptions?: string | ConsumeStepUpProofOptions,
    extraOptions?: ConsumeStepUpProofOptions,
  ): Promise<boolean> {
    await this.#ensureStepUpAllowedMethodsColumn();
    const opts: ConsumeStepUpProofOptions =
      typeof nowOrOptions === "string"
        ? { ...(extraOptions ?? {}), now: nowOrOptions }
        : { ...(nowOrOptions ?? {}), ...(extraOptions ?? {}) };
    const now = opts.now ?? nowIso();
    const sessionId = opts.sessionId !== undefined ? opts.sessionId.trim() : undefined;
    const allowedMethods = opts.allowedMethods
      ? Array.from(new Set(opts.allowedMethods.map((m) => m.trim()).filter(Boolean)))
      : undefined;
    if (allowedMethods && allowedMethods.length === 0) {
      return false;
    }

    const conditions = [
      "id = ?",
      "user_id = ?",
      "action = ?",
      "verified_at IS NOT NULL",
      "consumed_at IS NULL",
      "expires_at > ?",
    ];
    const bindings: unknown[] = [now, challengeId, userId, action.trim(), now];

    if (sessionId !== undefined) {
      if (!sessionId) return false;
      conditions.push("session_id = ?");
      bindings.push(sessionId);
    }
    if (allowedMethods) {
      const placeholders = allowedMethods.map(() => "?").join(", ");
      conditions.push(`verified_method IN (${placeholders})`);
      bindings.push(...allowedMethods);
    }

    const row = await this.#db
      .prepare(
        `UPDATE step_up_challenges
         SET consumed_at = ?
         WHERE ${conditions.join(" AND ")}
         RETURNING *`,
      )
      .bind(...bindings)
      .first<RawStepUpChallengeRow>();
    return row !== null;
  }

  // ---- Upstream SSO Providers, States & Bindings ----

  async listUpstreamProviders(onlyEnabled = false): Promise<UpstreamSsoProviderRecord[]> {
    const { results } = onlyEnabled
      ? await this.#db
          .prepare("SELECT * FROM upstream_sso_providers WHERE enabled = 1 ORDER BY name ASC")
          .all<RawUpstreamSsoProviderRow>()
      : await this.#db
          .prepare("SELECT * FROM upstream_sso_providers ORDER BY name ASC")
          .all<RawUpstreamSsoProviderRow>();
    return results.map(mapUpstreamProvider);
  }

  async getUpstreamProvider(id: string): Promise<UpstreamSsoProviderRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM upstream_sso_providers WHERE id = ?")
      .bind(id)
      .first<RawUpstreamSsoProviderRow>();
    return row ? mapUpstreamProvider(row) : null;
  }

  async createUpstreamProvider(input: {
    id?: string;
    name: string;
    protocol: "oidc" | "saml2";
    issuerUrl: string;
    clientId?: string | null;
    clientSecretEnvelopeJson?: string | null;
    jwksUri?: string | null;
    samlMetadataXml?: string | null;
    samlCerts?: string[];
    enabled?: boolean;
    autoProvision?: boolean;
  }): Promise<UpstreamSsoProviderRecord> {
    const id = input.id ?? createId("usp");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO upstream_sso_providers (
          id, name, protocol, issuer_url, client_id, client_secret_envelope_json,
          jwks_uri, saml_metadata_xml, saml_certs_json, enabled, auto_provision, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.name.trim(),
        input.protocol,
        input.issuerUrl.trim(),
        input.clientId ?? null,
        input.clientSecretEnvelopeJson ?? null,
        input.jwksUri ?? null,
        input.samlMetadataXml ?? null,
        JSON.stringify(input.samlCerts ?? []),
        fromBool(input.enabled ?? true),
        fromBool(Boolean(input.autoProvision)),
        now,
        now,
      )
      .run();
    const created = await this.getUpstreamProvider(id);
    if (!created) throw new Error("Failed to load created upstream SSO provider.");
    return created;
  }

  async updateUpstreamProvider(
    id: string,
    patch: {
      name?: string;
      protocol?: "oidc" | "saml2";
      issuerUrl?: string;
      clientId?: string | null;
      clientSecretEnvelopeJson?: string | null;
      jwksUri?: string | null;
      samlMetadataXml?: string | null;
      samlCerts?: string[];
      enabled?: boolean;
      autoProvision?: boolean;
    },
  ): Promise<UpstreamSsoProviderRecord | null> {
    const existing = await this.getUpstreamProvider(id);
    if (!existing) return null;
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE upstream_sso_providers SET
          name = ?,
          protocol = ?,
          issuer_url = ?,
          client_id = ?,
          client_secret_envelope_json = ?,
          jwks_uri = ?,
          saml_metadata_xml = ?,
          saml_certs_json = ?,
          enabled = ?,
          auto_provision = ?,
          updated_at = ?
        WHERE id = ?`,
      )
      .bind(
        patch.name !== undefined ? patch.name.trim() : existing.name,
        patch.protocol ?? existing.protocol,
        patch.issuerUrl !== undefined ? patch.issuerUrl.trim() : existing.issuerUrl,
        patch.clientId !== undefined ? patch.clientId : existing.clientId,
        patch.clientSecretEnvelopeJson !== undefined
          ? patch.clientSecretEnvelopeJson
          : existing.clientSecretEnvelopeJson,
        patch.jwksUri !== undefined ? patch.jwksUri : existing.jwksUri,
        patch.samlMetadataXml !== undefined ? patch.samlMetadataXml : existing.samlMetadataXml,
        JSON.stringify(patch.samlCerts ?? existing.samlCerts),
        fromBool(patch.enabled ?? existing.enabled),
        fromBool(patch.autoProvision ?? existing.autoProvision),
        now,
        id,
      )
      .run();
    return this.getUpstreamProvider(id);
  }

  async deleteUpstreamProvider(id: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM upstream_sso_providers WHERE id = ?")
      .bind(id)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async createUpstreamSsoState(input: {
    id?: string;
    providerId: string;
    protocol: "oidc" | "saml2";
    stateHash: string;
    nonce?: string;
    codeVerifier?: string;
    redirectAfter?: string;
    expiresAt: string;
  }): Promise<UpstreamSsoStateRecord> {
    const id = input.id ?? createId("uss");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO upstream_sso_states (
          id, provider_id, protocol, state_hash, nonce, code_verifier, redirect_after, expires_at, consumed_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      )
      .bind(
        id,
        input.providerId,
        input.protocol,
        input.stateHash,
        input.nonce ?? "",
        input.codeVerifier ?? "",
        input.redirectAfter ?? "/",
        input.expiresAt,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM upstream_sso_states WHERE id = ?")
      .bind(id)
      .first<RawUpstreamSsoStateRow>();
    if (!row) throw new Error("Failed to load created upstream SSO state.");
    return mapUpstreamSsoState(row);
  }

  async consumeUpstreamSsoState(
    stateHash: string,
    now: string = nowIso(),
  ): Promise<UpstreamSsoStateRecord | null> {
    const res = await this.#db
      .prepare(
        `UPDATE upstream_sso_states
         SET consumed_at = ?
         WHERE state_hash = ? AND consumed_at IS NULL AND expires_at > ?`,
      )
      .bind(now, stateHash, now)
      .run();
    if ((res.meta.changes ?? 0) !== 1) return null;
    const row = await this.#db
      .prepare("SELECT * FROM upstream_sso_states WHERE state_hash = ?")
      .bind(stateHash)
      .first<RawUpstreamSsoStateRow>();
    return row ? mapUpstreamSsoState(row) : null;
  }

  async pruneExpiredUpstreamSsoStates(now: string = nowIso()): Promise<number> {
    const res = await this.#db
      .prepare("DELETE FROM upstream_sso_states WHERE expires_at <= ?")
      .bind(now)
      .run();
    return res.meta.changes ?? 0;
  }

  async findUpstreamBinding(
    providerId: string,
    externalSubject: string,
  ): Promise<UpstreamSsoBindingRecord | null> {
    const row = await this.#db
      .prepare(
        `SELECT * FROM upstream_sso_bindings
         WHERE provider_id = ? AND external_subject = ?`,
      )
      .bind(providerId, externalSubject)
      .first<RawUpstreamSsoBindingRow>();
    return row ? mapUpstreamBinding(row) : null;
  }

  async upsertUpstreamBinding(input: {
    id?: string;
    providerId: string;
    userId: string;
    externalSubject: string;
    externalEmail?: string;
    lastLoginAt?: string | null;
  }): Promise<UpstreamSsoBindingRecord> {
    const id = input.id ?? createId("usb");
    const now = nowIso();
    const lastLoginAt = input.lastLoginAt !== undefined ? input.lastLoginAt : now;
    await this.#db
      .prepare(
        `INSERT INTO upstream_sso_bindings (
          id, provider_id, user_id, external_subject, external_email, linked_at, last_login_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(provider_id, external_subject) DO UPDATE SET
          user_id = excluded.user_id,
          external_email = excluded.external_email,
          last_login_at = COALESCE(excluded.last_login_at, upstream_sso_bindings.last_login_at)`,
      )
      .bind(
        id,
        input.providerId,
        input.userId,
        input.externalSubject,
        (input.externalEmail ?? "").trim().toLowerCase(),
        now,
        lastLoginAt,
      )
      .run();
    const binding = await this.findUpstreamBinding(input.providerId, input.externalSubject);
    if (!binding) throw new Error("Failed to load upserted upstream SSO binding.");
    return binding;
  }

  async #ensureUpstreamGroupBindingsTable(): Promise<void> {
    await this.#db
      .prepare(
        `CREATE TABLE IF NOT EXISTS upstream_sso_group_bindings (
          id TEXT PRIMARY KEY,
          provider_id TEXT NOT NULL REFERENCES upstream_sso_providers(id) ON DELETE CASCADE,
          external_group TEXT NOT NULL,
          target_type TEXT NOT NULL CHECK (target_type IN ('role', 'mailbox', 'calendar', 'address_book')),
          target_id TEXT NOT NULL,
          access_level TEXT NOT NULL DEFAULT 'read',
          created_at TEXT NOT NULL,
          UNIQUE(provider_id, external_group, target_type, target_id)
        )`,
      )
      .run();
  }

  async listUpstreamGroupBindings(providerId: string): Promise<UpstreamSsoGroupBindingRecord[]> {
    await this.#ensureUpstreamGroupBindingsTable();
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM upstream_sso_group_bindings
         WHERE provider_id = ?
         ORDER BY created_at DESC`,
      )
      .bind(providerId)
      .all<RawUpstreamSsoGroupBindingRow>();
    return results.map(mapUpstreamGroupBinding);
  }

  async createUpstreamGroupBinding(input: {
    id?: string;
    providerId: string;
    externalGroup: string;
    targetType: "role" | "mailbox" | "calendar" | "address_book";
    targetId: string;
    accessLevel?: string;
  }): Promise<UpstreamSsoGroupBindingRecord> {
    await this.#ensureUpstreamGroupBindingsTable();
    const id = input.id ?? createId("ugb");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO upstream_sso_group_bindings (
          id, provider_id, external_group, target_type, target_id, access_level, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.providerId,
        input.externalGroup.trim(),
        input.targetType,
        input.targetId.trim(),
        (input.accessLevel ?? "read").trim(),
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM upstream_sso_group_bindings WHERE id = ?")
      .bind(id)
      .first<RawUpstreamSsoGroupBindingRow>();
    if (!row) throw new Error("Failed to load created upstream SSO group binding.");
    return mapUpstreamGroupBinding(row);
  }

  async deleteUpstreamGroupBinding(providerId: string, bindingId: string): Promise<boolean> {
    await this.#ensureUpstreamGroupBindingsTable();
    const res = await this.#db
      .prepare("DELETE FROM upstream_sso_group_bindings WHERE id = ? AND provider_id = ?")
      .bind(bindingId, providerId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  // ---- IP Allowlists ----

  async listIpAllowlists(scopeType?: string, scopeId?: string): Promise<IpAllowlistRecord[]> {
    if (scopeType !== undefined && scopeId !== undefined) {
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM ip_allowlists
           WHERE scope_type = ? AND scope_id = ?
           ORDER BY created_at DESC`,
        )
        .bind(scopeType, scopeId)
        .all<RawIpAllowlistRow>();
      return results.map(mapIpAllowlist);
    }
    if (scopeType !== undefined) {
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM ip_allowlists
           WHERE scope_type = ?
           ORDER BY created_at DESC`,
        )
        .bind(scopeType)
        .all<RawIpAllowlistRow>();
      return results.map(mapIpAllowlist);
    }
    const { results } = await this.#db
      .prepare("SELECT * FROM ip_allowlists ORDER BY created_at DESC")
      .all<RawIpAllowlistRow>();
    return results.map(mapIpAllowlist);
  }

  async createIpAllowlist(input: {
    id?: string;
    scopeType: string;
    scopeId?: string;
    cidr: string;
    description?: string;
    enabled?: boolean;
    createdByUserId?: string | null;
  }): Promise<IpAllowlistRecord> {
    const id = input.id ?? createId("ipa");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO ip_allowlists (
          id, scope_type, scope_id, cidr, description, enabled, created_by_user_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.scopeType.trim(),
        input.scopeId ?? "",
        input.cidr.trim(),
        input.description ?? "",
        fromBool(input.enabled ?? true),
        input.createdByUserId ?? null,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM ip_allowlists WHERE id = ?")
      .bind(id)
      .first<RawIpAllowlistRow>();
    if (!row) throw new Error("Failed to load created IP allowlist.");
    return mapIpAllowlist(row);
  }

  async deleteIpAllowlist(id: string): Promise<boolean> {
    const res = await this.#db.prepare("DELETE FROM ip_allowlists WHERE id = ?").bind(id).run();
    return (res.meta.changes ?? 0) > 0;
  }

  async resetOrgAdminIpAllowlists(
    options: {
      clearExisting?: boolean;
      allowCidr?: string | null;
      createdByUserId?: string | null;
    } = {},
  ): Promise<{ clearedCount: number; addedCidr: string | null }> {
    const clearExisting = options.clearExisting !== false;
    const allowCidr = options.allowCidr?.trim() || null;
    const now = nowIso();
    const statements: D1PreparedStatement[] = [];
    let deleteIndex = -1;

    if (clearExisting) {
      deleteIndex = statements.length;
      statements.push(
        this.#db.prepare("DELETE FROM ip_allowlists WHERE scope_type IN ('org', 'admin')"),
      );
    }

    if (allowCidr) {
      const buildInsert = (scopeType: "org" | "admin") =>
        this.#db
          .prepare(
            `INSERT INTO ip_allowlists (
              id, scope_type, scope_id, cidr, description, enabled, created_by_user_id, created_at
            ) VALUES (?, ?, '', ?, 'Break-glass recovery CIDR', 1, ?, ?)`,
          )
          .bind(createId("ipa"), scopeType, allowCidr, options.createdByUserId ?? null, now);

      if (clearExisting) {
        statements.push(buildInsert("org"));
      } else {
        const existing = await this.listIpAllowlists();
        const hasOrg = existing.some((r) => r.enabled && r.scopeType === "org");
        const hasAdmin = existing.some((r) => r.enabled && r.scopeType === "admin");
        if (hasOrg || !hasAdmin) {
          statements.push(buildInsert("org"));
        }
        if (hasAdmin) {
          statements.push(buildInsert("admin"));
        }
      }
    }

    let clearedCount = 0;
    if (statements.length > 0) {
      const results = await this.#db.batch(statements);
      if (deleteIndex >= 0) {
        clearedCount = results[deleteIndex]?.meta.changes ?? 0;
      }
    }

    return { clearedCount, addedCidr: allowCidr };
  }

  // ---- OAuth Consents (User Self-Service) ----

  async listConsentsForUser(userId: string): Promise<UserConsentWithAppRecord[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT c.*, a.name AS app_name, a.client_id AS app_client_id
         FROM idp_consents c
         INNER JOIN idp_applications a ON a.id = c.app_id
         WHERE c.user_id = ?
         ORDER BY c.granted_at DESC`,
      )
      .bind(userId)
      .all<RawConsentWithAppRow>();
    return results.map(mapConsentWithApp);
  }

  async getLatestConsentForAppUser(
    appId: string,
    userId: string,
    audience?: string,
  ): Promise<IdpConsentWithGrantsRecord | null> {
    const row =
      audience !== undefined
        ? await this.#db
            .prepare(
              `SELECT * FROM idp_consents
               WHERE app_id = ? AND user_id = ? AND (audience = '' OR audience = ?)
               ORDER BY granted_at DESC, rowid DESC
               LIMIT 1`,
            )
            .bind(appId, userId, audience)
            .first<RawIdpConsentRow>()
        : await this.#db
            .prepare(
              `SELECT * FROM idp_consents
               WHERE app_id = ? AND user_id = ?
               ORDER BY granted_at DESC, rowid DESC
               LIMIT 1`,
            )
            .bind(appId, userId)
            .first<RawIdpConsentRow>();
    return row ? mapConsent(row) : null;
  }

  async updateConsentForUser(
    userId: string,
    consentId: string,
    patch: {
      scopes?: string[];
      mailboxAllowlist?: string[];
      collectionGrants?: CollectionGrantsMap;
    },
    now: string = nowIso(),
  ): Promise<IdpConsentWithGrantsRecord | null> {
    const existing = await this.#db
      .prepare(
        `SELECT * FROM idp_consents
         WHERE id = ? AND user_id = ? AND revoked_at IS NULL`,
      )
      .bind(consentId, userId)
      .first<RawIdpConsentRow>();
    if (!existing) return null;

    const prevScopes = parseJson<string[]>(existing.scopes_json, []);
    const prevMailboxes = parseJson<string[]>(existing.mailbox_allowlist_json, []);
    const prevGrants = parseCollectionGrantsJson(existing.collection_grants_json);
    const nextScopes = patch.scopes !== undefined ? patch.scopes : prevScopes;
    const nextMailboxes =
      patch.mailboxAllowlist !== undefined ? patch.mailboxAllowlist : prevMailboxes;
    const nextGrants = patch.collectionGrants !== undefined ? patch.collectionGrants : prevGrants;

    const nextScopeSet = new Set(nextScopes);
    const nextMailboxSet = new Set(nextMailboxes);
    const narrowedScopes = prevScopes.some((s) => !nextScopeSet.has(s));
    const narrowedMailboxes = prevMailboxes.some((m) => !nextMailboxSet.has(m));
    const narrowedGrants = Object.entries(prevGrants).some(([colId, prevAccess]) => {
      const nextAccess = nextGrants[colId];
      if (!nextAccess) return true;
      return prevAccess === "write" && nextAccess === "read";
    });
    const narrowed = narrowedScopes || narrowedMailboxes || narrowedGrants;

    const nextScopesJson = JSON.stringify(nextScopes);
    const nextAllowlistJson = JSON.stringify(nextMailboxes);
    const nextGrantsJson = JSON.stringify(nextGrants);

    const statements: D1PreparedStatement[] = [
      this.#db
        .prepare(
          `UPDATE idp_consents
           SET scopes_json = ?, mailbox_allowlist_json = ?, collection_grants_json = ?
           WHERE id = ? AND user_id = ? AND revoked_at IS NULL`,
        )
        .bind(nextScopesJson, nextAllowlistJson, nextGrantsJson, consentId, userId),
    ];

    if (narrowed) {
      statements.push(
        this.#db
          .prepare(
            `UPDATE idp_tokens
             SET revoked_at = ?
             WHERE revoked_at IS NULL
               AND user_id = ?
               AND app_id = ?
               AND (? = '' OR audience = ?)`,
          )
          .bind(now, userId, existing.app_id, existing.audience, existing.audience),
        this.#db
          .prepare(
            `UPDATE idp_auth_codes
             SET consumed_at = ?
             WHERE consumed_at IS NULL
               AND user_id = ?
               AND app_id = ?
               AND (? = '' OR audience = ?)`,
          )
          .bind(now, userId, existing.app_id, existing.audience, existing.audience),
      );
    }

    const batchRes = await this.#db.batch(statements);
    if ((batchRes[0]?.meta.changes ?? 0) !== 1) return null;

    const updated = await this.#db
      .prepare("SELECT * FROM idp_consents WHERE id = ?")
      .bind(consentId)
      .first<RawIdpConsentRow>();
    return updated ? mapConsent(updated) : null;
  }

  async revokeConsentForUser(
    userId: string,
    consentId: string,
    now: string = nowIso(),
  ): Promise<boolean> {
    const existing = await this.#db
      .prepare(
        `SELECT app_id, audience FROM idp_consents
         WHERE id = ? AND user_id = ? AND revoked_at IS NULL`,
      )
      .bind(consentId, userId)
      .first<{ app_id: string; audience: string }>();
    if (!existing) return false;

    const results = await this.#db.batch([
      this.#db
        .prepare(
          `UPDATE idp_consents
           SET revoked_at = ?
           WHERE id = ? AND user_id = ? AND revoked_at IS NULL`,
        )
        .bind(now, consentId, userId),
      this.#db
        .prepare(
          `UPDATE idp_tokens
           SET revoked_at = ?
           WHERE revoked_at IS NULL
             AND user_id = ?
             AND app_id = ?
             AND (? = '' OR audience = ?)
             AND EXISTS (
               SELECT 1 FROM idp_consents
               WHERE id = ? AND user_id = ? AND revoked_at = ?
             )`,
        )
        .bind(
          now,
          userId,
          existing.app_id,
          existing.audience,
          existing.audience,
          consentId,
          userId,
          now,
        ),
      this.#db
        .prepare(
          `UPDATE idp_auth_codes
           SET consumed_at = ?
           WHERE consumed_at IS NULL
             AND user_id = ?
             AND app_id = ?
             AND (? = '' OR audience = ?)
             AND EXISTS (
               SELECT 1 FROM idp_consents
               WHERE id = ? AND user_id = ? AND revoked_at = ?
             )`,
        )
        .bind(
          now,
          userId,
          existing.app_id,
          existing.audience,
          existing.audience,
          consentId,
          userId,
          now,
        ),
    ]);
    return (results[0]?.meta.changes ?? 0) === 1;
  }

  // ---- SCIM Tokens, Full Groups & Group Mappings ----

  async listScimTokens(): Promise<ScimTokenRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM scim_tokens ORDER BY created_at DESC")
      .all<RawScimTokenRow>();
    return results.map(mapScimToken);
  }

  async createScimToken(input: {
    id?: string;
    name: string;
    tokenHash: string;
    createdByUserId: string;
    expiresAt?: string | null;
  }): Promise<ScimTokenRecord> {
    const id = input.id ?? createId("sct");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO scim_tokens (
          id, name, token_hash, created_by_user_id, expires_at, revoked_at, last_used_at, created_at
        ) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?)`,
      )
      .bind(
        id,
        input.name.trim(),
        input.tokenHash,
        input.createdByUserId,
        input.expiresAt ?? null,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM scim_tokens WHERE id = ?")
      .bind(id)
      .first<RawScimTokenRow>();
    if (!row) throw new Error("Failed to load created SCIM token.");
    return mapScimToken(row);
  }

  async revokeScimToken(id: string): Promise<boolean> {
    const res = await this.#db
      .prepare("UPDATE scim_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
      .bind(nowIso(), id)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async createScimGroup(input: {
    id?: string;
    externalId?: string | null;
    displayName: string;
    members?: string[];
  }): Promise<ScimGroupRecord> {
    const id = input.id ?? createId("grp");
    const now = nowIso();
    const etag = `W/"${createId("etag")}"`;
    const uniqueMembers = Array.from(new Set(input.members ?? []));

    const statements: D1PreparedStatement[] = [
      this.#db
        .prepare(
          `INSERT INTO scim_groups (id, external_id, display_name, etag, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .bind(id, input.externalId ?? null, input.displayName.trim(), etag, now, now),
    ];
    for (const userId of uniqueMembers) {
      statements.push(
        this.#db
          .prepare(
            "INSERT OR IGNORE INTO scim_group_members (group_id, user_id, added_at) VALUES (?, ?, ?)",
          )
          .bind(id, userId, now),
      );
    }
    await this.#db.batch(statements);

    const created = await this.getScimGroupById(id);
    if (!created) throw new Error("Failed to load created SCIM group.");
    return created;
  }

  async listScimGroups(): Promise<ScimGroupRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM scim_groups ORDER BY display_name ASC")
      .all<RawScimGroupRow>();
    const groups: ScimGroupRecord[] = [];
    for (const row of results) {
      const { results: memberRows } = await this.#db
        .prepare("SELECT user_id FROM scim_group_members WHERE group_id = ? ORDER BY user_id ASC")
        .bind(row.id)
        .all<{ user_id: string }>();
      groups.push(
        mapScimGroup(
          row,
          memberRows.map((m) => m.user_id),
        ),
      );
    }
    return groups;
  }

  async getScimGroupById(id: string): Promise<ScimGroupRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM scim_groups WHERE id = ?")
      .bind(id)
      .first<RawScimGroupRow>();
    if (!row) return null;
    const { results: memberRows } = await this.#db
      .prepare("SELECT user_id FROM scim_group_members WHERE group_id = ? ORDER BY user_id ASC")
      .bind(id)
      .all<{ user_id: string }>();
    return mapScimGroup(
      row,
      memberRows.map((m) => m.user_id),
    );
  }

  async updateScimGroup(
    id: string,
    patch: {
      displayName?: string;
      externalId?: string | null;
      members?: string[];
      addMembers?: string[];
      removeMembers?: string[];
    },
  ): Promise<ScimGroupRecord | null> {
    const existing = await this.getScimGroupById(id);
    if (!existing) return null;
    const now = nowIso();
    const etag = `W/"${createId("etag")}"`;

    const statements: D1PreparedStatement[] = [
      this.#db
        .prepare(
          `UPDATE scim_groups
           SET display_name = ?, external_id = ?, etag = ?, updated_at = ?
           WHERE id = ?`,
        )
        .bind(
          patch.displayName !== undefined ? patch.displayName.trim() : existing.displayName,
          patch.externalId !== undefined ? patch.externalId : existing.externalId,
          etag,
          now,
          id,
        ),
    ];

    if (patch.members !== undefined) {
      statements.push(
        this.#db.prepare("DELETE FROM scim_group_members WHERE group_id = ?").bind(id),
      );
      for (const userId of Array.from(new Set(patch.members))) {
        statements.push(
          this.#db
            .prepare(
              "INSERT OR IGNORE INTO scim_group_members (group_id, user_id, added_at) VALUES (?, ?, ?)",
            )
            .bind(id, userId, now),
        );
      }
    } else {
      if (patch.addMembers && patch.addMembers.length > 0) {
        for (const userId of Array.from(new Set(patch.addMembers))) {
          statements.push(
            this.#db
              .prepare(
                "INSERT OR IGNORE INTO scim_group_members (group_id, user_id, added_at) VALUES (?, ?, ?)",
              )
              .bind(id, userId, now),
          );
        }
      }
      if (patch.removeMembers && patch.removeMembers.length > 0) {
        for (const userId of Array.from(new Set(patch.removeMembers))) {
          statements.push(
            this.#db
              .prepare("DELETE FROM scim_group_members WHERE group_id = ? AND user_id = ?")
              .bind(id, userId),
          );
        }
      }
    }

    await this.#db.batch(statements);
    return this.getScimGroupById(id);
  }

  async deleteScimGroup(id: string): Promise<boolean> {
    const existing = await this.getScimGroupById(id);
    const hadRoleMappingRow = await this.#db
      .prepare(
        `SELECT 1 AS ok FROM scim_group_mappings
         WHERE scim_group_id = ? AND target_type = 'role' LIMIT 1`,
      )
      .bind(id)
      .first<{ ok: number }>();
    await this.removeScimGrantsForGroup(id);
    const res = await this.#db.prepare("DELETE FROM scim_groups WHERE id = ?").bind(id).run();
    const deleted = (res.meta.changes ?? 0) > 0;
    if (deleted && existing && existing.members.length > 0 && hadRoleMappingRow?.ok === 1) {
      await this.reconcileScimRolesForUsers(existing.members, true);
    }
    return deleted;
  }

  async listScimGroupMappings(): Promise<ScimGroupMappingRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM scim_group_mappings ORDER BY created_at DESC")
      .all<RawScimGroupMappingRow>();
    return results.map(mapScimGroupMapping);
  }

  async getScimGroupMappingById(id: string): Promise<ScimGroupMappingRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM scim_group_mappings WHERE id = ?")
      .bind(id)
      .first<RawScimGroupMappingRow>();
    return row ? mapScimGroupMapping(row) : null;
  }

  async createScimGroupMapping(input: {
    id?: string;
    scimGroupId: string;
    targetType: string;
    targetId: string;
    permission?: string;
  }): Promise<ScimGroupMappingRecord> {
    const normalizedType = input.targetType.trim();
    const normalizedTargetId = input.targetId.trim();
    if (normalizedType === "role" && SCIM_PROTECTED_ROLES.has(normalizedTargetId.toLowerCase())) {
      throw new Error(
        "PRIVILEGED_ROLE_SCIM_FORBIDDEN: SCIM group mappings cannot assign super_admin or mail_admin roles.",
      );
    }
    const id = input.id ?? createId("sgm");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO scim_group_mappings (
          id, scim_group_id, target_type, target_id, permission, created_at
        ) VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.scimGroupId,
        normalizedType,
        normalizedTargetId,
        input.permission ?? "read",
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM scim_group_mappings WHERE id = ?")
      .bind(id)
      .first<RawScimGroupMappingRow>();
    if (!row) throw new Error("Failed to load created SCIM group mapping.");
    return mapScimGroupMapping(row);
  }

  async deleteScimGroupMapping(id: string): Promise<boolean> {
    const existing = await this.getScimGroupMappingById(id);
    let groupMembers: string[] = [];
    if (existing?.targetType === "role") {
      const grp = await this.getScimGroupById(existing.scimGroupId);
      groupMembers = grp?.members ?? [];
    }
    const res = await this.#db
      .prepare("DELETE FROM scim_group_mappings WHERE id = ?")
      .bind(id)
      .run();
    const deleted = (res.meta.changes ?? 0) > 0;
    if (deleted) {
      await this.removeScimGrantsForMapping(id);
      if (existing?.targetType === "role" && groupMembers.length > 0) {
        await this.reconcileScimRolesForUsers(groupMembers, true);
      }
    }
    return deleted;
  }

  /**
   * Reconciles SCIM-managed `role`, `mailbox_grants`, `calendar_grants`, and `address_book_grants`
   * for all mappings belonging to `scimGroupId`, without altering manually granted delegations
   * and NEVER demoting an `is_bootstrap_admin` user.
   */
  async reconcileScimGrantsForGroup(
    scimGroupId: string,
    grantedByUserId: string,
    previousMemberIds: readonly string[] = [],
  ): Promise<void> {
    await this.reconcileScimMailboxGrantsForGroup(scimGroupId, grantedByUserId);

    const { results: mappingRows } = await this.#db
      .prepare(
        `SELECT * FROM scim_group_mappings
         WHERE scim_group_id = ?`,
      )
      .bind(scimGroupId)
      .all<RawScimGroupMappingRow>();

    const { results: memberRows } = await this.#db
      .prepare("SELECT user_id FROM scim_group_members WHERE group_id = ? ORDER BY user_id ASC")
      .bind(scimGroupId)
      .all<{ user_id: string }>();
    const memberIds = memberRows.map((r) => r.user_id);

    const now = nowIso();
    const statements: D1PreparedStatement[] = [];

    // 1. Reconcile calendar_grants (calg_scim_g_<mappingId> & calg_scim_u_<mappingId>_<userId>)
    const activeCalGroupGrantIds = new Set<string>();
    for (const mapping of mappingRows.filter((m) => m.target_type === "calendar")) {
      const calExists = await this.#db
        .prepare("SELECT 1 AS ok FROM calendars WHERE id = ? LIMIT 1")
        .bind(mapping.target_id)
        .first<{ ok: number }>();

      const groupGrantId = `calg_scim_g_${mapping.id}`;
      const userGrantPrefix = `calg_scim_u_${mapping.id}_`;
      statements.push(
        this.#db.prepare("DELETE FROM calendar_grants WHERE id LIKE ?").bind(`${userGrantPrefix}%`),
      );
      if (calExists?.ok !== 1) {
        statements.push(
          this.#db.prepare("DELETE FROM calendar_grants WHERE id = ?").bind(groupGrantId),
        );
        continue;
      }

      const normPerm =
        mapping.permission === "write" ||
        mapping.permission === "read" ||
        mapping.permission === "freebusy"
          ? mapping.permission
          : "read";

      activeCalGroupGrantIds.add(groupGrantId);
      statements.push(
        this.#db
          .prepare(
            `INSERT OR IGNORE INTO calendar_grants (
              id, calendar_id, grantee_type, grantee_id, permission, granted_by_user_id, created_at
            ) VALUES (?, ?, 'group', ?, ?, ?, ?)`,
          )
          .bind(groupGrantId, mapping.target_id, scimGroupId, normPerm, grantedByUserId, now),
      );
      for (const userId of memberIds) {
        statements.push(
          this.#db
            .prepare(
              `INSERT OR IGNORE INTO calendar_grants (
                id, calendar_id, grantee_type, grantee_id, permission, granted_by_user_id, created_at
              ) VALUES (?, ?, 'user', ?, ?, ?, ?)`,
            )
            .bind(
              `${userGrantPrefix}${userId}`,
              mapping.target_id,
              userId,
              normPerm,
              grantedByUserId,
              now,
            ),
        );
      }
    }

    const { results: existingCalGroupGrants } = await this.#db
      .prepare(
        `SELECT id FROM calendar_grants
         WHERE grantee_type = 'group' AND grantee_id = ? AND id LIKE 'calg_scim_g_%'`,
      )
      .bind(scimGroupId)
      .all<{ id: string }>();
    for (const row of existingCalGroupGrants) {
      if (!activeCalGroupGrantIds.has(row.id)) {
        const orphanMappingId = row.id.slice("calg_scim_g_".length);
        statements.push(
          this.#db
            .prepare("DELETE FROM calendar_grants WHERE id = ? OR id LIKE ?")
            .bind(row.id, `calg_scim_u_${orphanMappingId}_%`),
        );
      }
    }

    // 2. Reconcile address_book_grants (abg_scim_g_<mappingId> & abg_scim_u_<mappingId>_<userId>)
    const activeAbGroupGrantIds = new Set<string>();
    for (const mapping of mappingRows.filter((m) => m.target_type === "address_book")) {
      const abExists = await this.#db
        .prepare("SELECT 1 AS ok FROM address_books WHERE id = ? LIMIT 1")
        .bind(mapping.target_id)
        .first<{ ok: number }>();

      const groupGrantId = `abg_scim_g_${mapping.id}`;
      const userGrantPrefix = `abg_scim_u_${mapping.id}_`;
      statements.push(
        this.#db
          .prepare("DELETE FROM address_book_grants WHERE id LIKE ?")
          .bind(`${userGrantPrefix}%`),
      );
      if (abExists?.ok !== 1) {
        statements.push(
          this.#db.prepare("DELETE FROM address_book_grants WHERE id = ?").bind(groupGrantId),
        );
        continue;
      }

      const normPerm = mapping.permission === "write" ? "write" : "read";
      activeAbGroupGrantIds.add(groupGrantId);
      statements.push(
        this.#db
          .prepare(
            `INSERT OR IGNORE INTO address_book_grants (
              id, address_book_id, grantee_type, grantee_id, permission, granted_by_user_id, created_at
            ) VALUES (?, ?, 'group', ?, ?, ?, ?)`,
          )
          .bind(groupGrantId, mapping.target_id, scimGroupId, normPerm, grantedByUserId, now),
      );
      for (const userId of memberIds) {
        statements.push(
          this.#db
            .prepare(
              `INSERT OR IGNORE INTO address_book_grants (
                id, address_book_id, grantee_type, grantee_id, permission, granted_by_user_id, created_at
              ) VALUES (?, ?, 'user', ?, ?, ?, ?)`,
            )
            .bind(
              `${userGrantPrefix}${userId}`,
              mapping.target_id,
              userId,
              normPerm,
              grantedByUserId,
              now,
            ),
        );
      }
    }

    const { results: existingAbGroupGrants } = await this.#db
      .prepare(
        `SELECT id FROM address_book_grants
         WHERE grantee_type = 'group' AND grantee_id = ? AND id LIKE 'abg_scim_g_%'`,
      )
      .bind(scimGroupId)
      .all<{ id: string }>();
    for (const row of existingAbGroupGrants) {
      if (!activeAbGroupGrantIds.has(row.id)) {
        const orphanMappingId = row.id.slice("abg_scim_g_".length);
        statements.push(
          this.#db
            .prepare("DELETE FROM address_book_grants WHERE id = ? OR id LIKE ?")
            .bind(row.id, `abg_scim_u_${orphanMappingId}_%`),
        );
      }
    }

    if (statements.length > 0) {
      await this.#db.batch(statements);
    }

    // 3. Reconcile role mappings for current and removed members of this group
    // Hard role ceiling: ignore any SCIM mapping targeting privileged admin roles
    const hasRoleMappings = mappingRows.some(
      (m) =>
        m.target_type === "role" && !SCIM_PROTECTED_ROLES.has(m.target_id.trim().toLowerCase()),
    );
    if (hasRoleMappings) {
      const affected = Array.from(new Set([...previousMemberIds, ...memberIds]));
      await this.reconcileScimRolesForUsers(affected, true);
    }
  }

  /**
   * Reconciles `users.role` from all active SCIM `target_type = 'role'` mappings for the given
   * user IDs. Enforces a hard SCIM role ceiling: ignores any mapping targeting `super_admin` or
   * `mail_admin` (or legacy `owner`/`admin`), and NEVER modifies or demotes an existing
   * `super_admin`, `mail_admin`, or `is_bootstrap_admin = 1` user.
   */
  async reconcileScimRolesForUsers(
    userIds: readonly string[],
    demoteWhenUnmapped = false,
  ): Promise<void> {
    const uniqueUsers = Array.from(new Set(userIds.filter(Boolean)));
    if (uniqueUsers.length === 0) return;

    const now = nowIso();
    const statements: D1PreparedStatement[] = [];

    for (const userId of uniqueUsers) {
      const user = await this.getUserById(userId);
      if (!user || user.isBootstrapAdmin || SCIM_PROTECTED_ROLES.has(user.role)) continue;

      const { results: roleRows } = await this.#db
        .prepare(
          `SELECT m.target_id
           FROM scim_group_mappings m
           INNER JOIN scim_group_members gm ON gm.group_id = m.scim_group_id
           WHERE gm.user_id = ? AND m.target_type = 'role'`,
        )
        .bind(userId)
        .all<{ target_id: string }>();

      let bestRole: PresetRole | null = null;
      let bestRank = -1;
      for (const row of roleRows) {
        const candidate = row.target_id.trim();
        if (!VALID_PRESET_ROLE_SET.has(candidate) || SCIM_PROTECTED_ROLES.has(candidate)) {
          continue;
        }
        const rank = getScimRoleRank(candidate);
        if (rank > bestRank) {
          bestRank = rank;
          bestRole = candidate as PresetRole;
        }
      }

      if (bestRole && bestRole !== user.role) {
        statements.push(
          this.#db
            .prepare(
              `UPDATE users
               SET role = ?, updated_at = ?
               WHERE id = ?
                 AND is_bootstrap_admin = 0
                 AND role NOT IN ('super_admin', 'mail_admin', 'owner', 'admin')`,
            )
            .bind(bestRole, now, userId),
        );
      } else if (!bestRole && demoteWhenUnmapped && user.role !== "user") {
        statements.push(
          this.#db
            .prepare(
              `UPDATE users
               SET role = 'user', updated_at = ?
               WHERE id = ?
                 AND is_bootstrap_admin = 0
                 AND role NOT IN ('super_admin', 'mail_admin', 'owner', 'admin')`,
            )
            .bind(now, userId),
        );
      }
    }

    if (statements.length > 0) {
      await this.#db.batch(statements);
    }
  }

  async removeScimGrantsForMapping(mappingId: string): Promise<void> {
    await this.#db.batch([
      this.#db
        .prepare("DELETE FROM mailbox_grants WHERE id = ? OR id LIKE ?")
        .bind(`mbg_scim_g_${mappingId}`, `mbg_scim_u_${mappingId}_%`),
      this.#db
        .prepare("DELETE FROM calendar_grants WHERE id = ? OR id LIKE ?")
        .bind(`calg_scim_g_${mappingId}`, `calg_scim_u_${mappingId}_%`),
      this.#db
        .prepare("DELETE FROM address_book_grants WHERE id = ? OR id LIKE ?")
        .bind(`abg_scim_g_${mappingId}`, `abg_scim_u_${mappingId}_%`),
    ]);
  }

  async removeScimGrantsForGroup(scimGroupId: string): Promise<void> {
    await this.removeScimMailboxGrantsForGroup(scimGroupId);
    const { results: mappingRows } = await this.#db
      .prepare(
        `SELECT id, target_type FROM scim_group_mappings
         WHERE scim_group_id = ? AND target_type IN ('calendar', 'address_book')`,
      )
      .bind(scimGroupId)
      .all<{ id: string; target_type: string }>();

    const statements: D1PreparedStatement[] = [
      this.#db
        .prepare(
          `DELETE FROM calendar_grants
           WHERE grantee_type = 'group' AND grantee_id = ? AND id LIKE 'calg_scim_g_%'`,
        )
        .bind(scimGroupId),
      this.#db
        .prepare(
          `DELETE FROM address_book_grants
           WHERE grantee_type = 'group' AND grantee_id = ? AND id LIKE 'abg_scim_g_%'`,
        )
        .bind(scimGroupId),
    ];
    for (const row of mappingRows) {
      if (row.target_type === "calendar") {
        statements.push(
          this.#db
            .prepare("DELETE FROM calendar_grants WHERE id = ? OR id LIKE ?")
            .bind(`calg_scim_g_${row.id}`, `calg_scim_u_${row.id}_%`),
        );
      } else if (row.target_type === "address_book") {
        statements.push(
          this.#db
            .prepare("DELETE FROM address_book_grants WHERE id = ? OR id LIKE ?")
            .bind(`abg_scim_g_${row.id}`, `abg_scim_u_${row.id}_%`),
        );
      }
    }
    await this.#db.batch(statements);
  }

  /**
   * Reconciles SCIM-managed `mailbox_grants` rows (IDs prefixed with `mbg_scim_`) for all
   * `target_type = 'mailbox'` mappings belonging to `scimGroupId`, without altering any
   * manually granted mailbox delegations.
   */
  async reconcileScimMailboxGrantsForGroup(
    scimGroupId: string,
    grantedByUserId: string,
  ): Promise<void> {
    const { results: mappingRows } = await this.#db
      .prepare(
        `SELECT * FROM scim_group_mappings
         WHERE scim_group_id = ? AND target_type = 'mailbox'`,
      )
      .bind(scimGroupId)
      .all<RawScimGroupMappingRow>();

    const { results: memberRows } = await this.#db
      .prepare("SELECT user_id FROM scim_group_members WHERE group_id = ? ORDER BY user_id ASC")
      .bind(scimGroupId)
      .all<{ user_id: string }>();
    const memberIds = memberRows.map((r) => r.user_id);

    const now = nowIso();
    const statements: D1PreparedStatement[] = [];

    // Collect valid mapping IDs whose target mailbox actually exists in `mailboxes`
    const activeGroupGrantIds = new Set<string>();
    for (const mapping of mappingRows) {
      const mailboxExists = await this.#db
        .prepare("SELECT 1 AS ok FROM mailboxes WHERE id = ? LIMIT 1")
        .bind(mapping.target_id)
        .first<{ ok: number }>();

      const groupGrantId = `mbg_scim_g_${mapping.id}`;
      const userGrantPrefix = `mbg_scim_u_${mapping.id}_`;

      // Remove stale per-member SCIM grants for this mapping before re-inserting active members
      statements.push(
        this.#db.prepare("DELETE FROM mailbox_grants WHERE id LIKE ?").bind(`${userGrantPrefix}%`),
      );

      if (mailboxExists?.ok !== 1) {
        statements.push(
          this.#db.prepare("DELETE FROM mailbox_grants WHERE id = ?").bind(groupGrantId),
        );
        continue;
      }

      activeGroupGrantIds.add(groupGrantId);
      statements.push(
        this.#db
          .prepare(
            `INSERT OR IGNORE INTO mailbox_grants (
              id, mailbox_id, grantee_type, grantee_id, permission, granted_by_user_id, created_at
            ) VALUES (?, ?, 'group', ?, ?, ?, ?)`,
          )
          .bind(
            groupGrantId,
            mapping.target_id,
            scimGroupId,
            mapping.permission,
            grantedByUserId,
            now,
          ),
      );

      for (const userId of memberIds) {
        statements.push(
          this.#db
            .prepare(
              `INSERT OR IGNORE INTO mailbox_grants (
                id, mailbox_id, grantee_type, grantee_id, permission, granted_by_user_id, created_at
              ) VALUES (?, ?, 'user', ?, ?, ?, ?)`,
            )
            .bind(
              `${userGrantPrefix}${userId}`,
              mapping.target_id,
              userId,
              mapping.permission,
              grantedByUserId,
              now,
            ),
        );
      }
    }

    // Remove any orphaned SCIM group-level grants for this group whose mapping was deleted
    const { results: existingGroupGrants } = await this.#db
      .prepare(
        `SELECT id FROM mailbox_grants
         WHERE grantee_type = 'group' AND grantee_id = ? AND id LIKE 'mbg_scim_g_%'`,
      )
      .bind(scimGroupId)
      .all<{ id: string }>();
    for (const row of existingGroupGrants) {
      if (!activeGroupGrantIds.has(row.id)) {
        const orphanMappingId = row.id.slice("mbg_scim_g_".length);
        statements.push(
          this.#db
            .prepare("DELETE FROM mailbox_grants WHERE id = ? OR id LIKE ?")
            .bind(row.id, `mbg_scim_u_${orphanMappingId}_%`),
        );
      }
    }

    if (statements.length > 0) {
      await this.#db.batch(statements);
    }
  }

  async removeScimMailboxGrantsForMapping(mappingId: string): Promise<void> {
    await this.#db
      .prepare("DELETE FROM mailbox_grants WHERE id = ? OR id LIKE ?")
      .bind(`mbg_scim_g_${mappingId}`, `mbg_scim_u_${mappingId}_%`)
      .run();
  }

  async removeScimMailboxGrantsForGroup(scimGroupId: string): Promise<void> {
    const { results: mappingRows } = await this.#db
      .prepare(
        `SELECT id FROM scim_group_mappings
         WHERE scim_group_id = ? AND target_type = 'mailbox'`,
      )
      .bind(scimGroupId)
      .all<{ id: string }>();

    const statements: D1PreparedStatement[] = [
      this.#db
        .prepare(
          `DELETE FROM mailbox_grants
           WHERE grantee_type = 'group' AND grantee_id = ? AND id LIKE 'mbg_scim_g_%'`,
        )
        .bind(scimGroupId),
    ];
    for (const row of mappingRows) {
      statements.push(
        this.#db
          .prepare("DELETE FROM mailbox_grants WHERE id = ? OR id LIKE ?")
          .bind(`mbg_scim_g_${row.id}`, `mbg_scim_u_${row.id}_%`),
      );
    }
    await this.#db.batch(statements);
  }
}
