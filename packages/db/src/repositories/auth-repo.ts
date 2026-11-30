import type { PresetRole, TowerScope } from "@tower/contracts";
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
  authGeneration: number;
  directoryOptIn: boolean;
  directoryFields: Record<string, string>;
  createdAt: string;
  updatedAt: string;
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

export class AuthRepository {
  readonly #db: D1Database;
  readonly #idpOps: IdpOpsRepository;

  constructor(db: D1Database) {
    this.#db = db;
    this.#idpOps = new IdpOpsRepository(db);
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
  }): Promise<UserRecord> {
    const id = input.id ?? createId("usr");
    const now = nowIso();
    const email = input.email.trim().toLowerCase();
    await this.#db
      .prepare(
        `INSERT INTO users (
          id, email, display_name, password_hash, avatar_url,
          recovery_email, recovery_email_verified, role, disabled, idp_managed,
          auth_generation, directory_opt_in, directory_fields_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 1, 0, '{}', ?, ?)`,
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
        now,
        now,
      )
      .run();
    const created = await this.getUserById(id);
    if (!created) throw new Error("Failed to load created user.");
    return created;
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

  async listUsers(): Promise<UserRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM users ORDER BY created_at ASC")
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
    input: Parameters<IdpOpsRepository["recordIdpConsent"]>[0],
  ): Promise<IdpConsentRecord> {
    return this.#idpOps.recordIdpConsent(input);
  }

  async getLatestIdpConsent(appId: string, userId: string): Promise<IdpConsentRecord | null> {
    return this.#idpOps.getLatestIdpConsent(appId, userId);
  }

  async createIdpAuthCode(
    input: Parameters<IdpOpsRepository["createAuthCode"]>[0],
  ): Promise<IdpAuthCodeRecord> {
    return this.#idpOps.createAuthCode(input);
  }

  async getIdpAuthCodeByHash(codeHash: string): Promise<IdpAuthCodeRecord | null> {
    return this.#idpOps.getIdpAuthCodeByHash(codeHash);
  }

  async consumeIdpAuthCodeByIdAtomic(id: string, now?: string): Promise<boolean> {
    return this.#idpOps.consumeIdpAuthCodeByIdAtomic(id, now);
  }

  async createIdpToken(
    input: Parameters<IdpOpsRepository["createToken"]>[0],
  ): Promise<IdpTokenRecord> {
    return this.#idpOps.createToken(input);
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
    newAccessToken: CreateIdpTokenInput,
    newRefreshToken?: CreateIdpTokenInput | null,
    now?: string,
  ): Promise<{ rotated: boolean; accessTokenId: string; refreshTokenId: string | null }> {
    return this.#idpOps.rotateAndInsertIdpTokensAtomic(
      oldRefreshTokenId,
      newAccessToken,
      newRefreshToken,
      now,
    );
  }

  // ---- Invite Links ----

  async createInvite(input: {
    id?: string;
    email: string;
    displayName?: string;
    role?: PresetRole;
    tokenHash: string;
    invitedByUserId: string;
    expiresAt: string;
  }): Promise<AccountInviteRecord> {
    const id = input.id ?? createId("inv");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO account_invites (
          id, email, display_name, role, token_hash, invited_by_user_id, expires_at, accepted_at, accepted_user_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)`,
      )
      .bind(
        id,
        input.email.trim().toLowerCase(),
        input.displayName ?? "",
        input.role ?? "user",
        input.tokenHash,
        input.invitedByUserId,
        input.expiresAt,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM account_invites WHERE id = ?")
      .bind(id)
      .first<RawInviteRow>();
    if (!row) throw new Error("Failed to load created invite.");
    return mapInvite(row);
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
    const row = await this.#db
      .prepare(
        `SELECT * FROM api_keys
         WHERE revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > ?)
           AND (
             secret_hash = ?
             OR (previous_secret_hash = ? AND overlap_expires_at IS NOT NULL AND overlap_expires_at > ?)
           )`,
      )
      .bind(now, secretHash, secretHash, now)
      .first<RawApiKeyRow>();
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
}
