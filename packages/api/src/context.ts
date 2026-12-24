import {
  type AgentIdentityView,
  type CalendarEventView,
  type ChatChannelView,
  type ChatMessageView,
  type IdpAppView,
  type MailMessageView,
  type MeetingRoomView,
  TOWER_SCOPES,
  type TowerScope,
} from "@tower/contracts";
import {
  type Es256KeyPair,
  generateEs256KeyPair,
  generateKey256,
  generateSelfSignedX509CertPem,
  openAesGcmText,
  type PrivateEs256Jwk,
  type PublicEs256Jwk,
  randomBytes,
  resolveKekRing,
  type SealedEnvelope,
  sealAesGcm,
  sha256Hex,
  toBase64Url,
} from "@tower/core";
import {
  type AgentIdentityWithChannels,
  type ApiKeyRecord,
  AuthRepository,
  applyInitialMigration,
  type CalendarEventRecord,
  CalendarMeetingRepository,
  ChatAgentRepository,
  type ChatChannelWithAgents,
  type ChatMessageWithMeta,
  createId,
  createLocalD1Database,
  createTowerObjectStores,
  FileShareRepository,
  generateStorageDek,
  type IdpApplicationRecord,
  IdpOpsRepository,
  type IdpTokenRecord,
  type MailboxRecord,
  type MailMessageRecord,
  MailRepository,
  type MeetingRoomWithParticipants,
  MemoryR2Bucket,
  nowIso,
  type SessionRecord,
  seedDemoWorkspace,
  type TowerEnvBindings,
  type TowerObjectStorageSet,
  type UserRecord,
} from "@tower/db";
import type { Context } from "hono";

export interface CreateTowerApiOptions {
  /** Optional Cloudflare D1 or LocalD1Database instance injected directly (e.g. in tests). */
  db?: D1Database;
  /** Whether to seed the demo workspace when creating an automatic local SQLite DB (default true). */
  seedDemo?: boolean;
  /** Optional R2 buckets injected directly (defaults to env bindings or MemoryR2Bucket fallback). */
  buckets?: {
    MAIL_BUCKET?: R2Bucket;
    ARCHIVE_BUCKET?: R2Bucket;
    BACKUP_BUCKET?: R2Bucket;
  };
  /** Optional custom fetch implementation for Cloudflare RealtimeKit calls (primarily for tests). */
  realtimeFetch?: typeof fetch;
  /** Optional custom fetch implementation for the SSRF-safe remote image proxy (primarily for tests). */
  imageFetch?: typeof fetch;
}

export interface MailSettingsPreferences {
  signatureText?: string;
  signatureHtml?: string;
  signatureEnabled?: boolean;
  oooEnabled?: boolean;
  oooSubject?: string;
  oooBody?: string;
  oooStartDate?: string | null;
  oooEndDate?: string | null;
  blockRemoteImages?: boolean;
  defaultDensity?: "compact" | "comfortable" | "spacious";
  conversationViewEnabled?: boolean;
  keyboardShortcutsEnabled?: boolean;
  spamFilterEnabled?: boolean;
  autoMoveHighSpam?: boolean;
}

export interface TowerRepositories {
  db: D1Database;
  auth: AuthRepository;
  mail: MailRepository;
  chat: ChatAgentRepository;
  cal: CalendarMeetingRepository;
  ops: IdpOpsRepository;
  fileShares: FileShareRepository;
}

export interface ActorContext {
  kind: "session" | "api_key" | "oauth" | "agent" | "scim" | "device_password" | "demo";
  user: UserRecord;
  session?: SessionRecord;
  apiKey?: ApiKeyRecord;
  oauthToken?: IdpTokenRecord;
  agentId?: string;
  credentialId?: string;
  scopes: Set<string>;
  /** `null` = full user access (interactive session/demo); array = strict allowlist (empty = 0 mailboxes). */
  mailboxAllowlist: string[] | null;
  collectionGrants: Record<string, "read" | "write"> | null;
  mfaMethods: string[];
}

export const VALID_SCOPE_SET = new Set<string>(TOWER_SCOPES);

export const SESSION_COOKIE_NAME = "tower_session";
export const HOST_SESSION_COOKIE_NAME = "__Host-tower_session";
export const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60;

const MEMBER_SCOPES: readonly TowerScope[] = [
  "mail:read",
  "mail:write",
  "mail:send",
  "chat:read",
  "chat:write",
  "calendar:read",
  "calendar:write",
  "calendar:invite",
  "contacts:read",
  "contacts:write",
  "meetings:read",
  "meetings:write",
  "mcp:access",
  "jmap:access",
  "dav:access",
];

const OIDC_PASSTHROUGH_SCOPES = new Set<string>([
  "openid",
  "profile",
  "email",
  "groups",
  "roles",
  "offline_access",
]);

export class TowerHttpError extends Error {
  readonly status: 400 | 401 | 403 | 404 | 409 | 429 | 503;
  readonly code: string;

  constructor(status: 400 | 401 | 403 | 404 | 409 | 429 | 503, message: string, code: string) {
    super(message);
    this.name = "TowerHttpError";
    this.status = status;
    this.code = code;
  }
}

export function isStrictAuth(env: TowerEnvBindings): boolean {
  return (env as Record<string, unknown>).TOWER_STRICT_AUTH === "true";
}

export function isDemoModeAllowed(
  env: TowerEnvBindings,
  options: CreateTowerApiOptions = {},
): boolean {
  if (isStrictAuth(env)) return false;
  const envRec = env as Record<string, unknown>;
  if (envRec.TOWER_DEV_DEMO === "true") return true;
  if (options.seedDemo === false) return false;
  return options.db !== undefined || options.seedDemo === true;
}

export function getRoleRank(role: string): number {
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

export function isAdminOrOwner(actor: ActorContext): boolean {
  const role = actor.user.role as string;
  return role === "super_admin" || role === "owner" || role === "admin";
}

export function requireInteractiveSession(actor: ActorContext | null): boolean {
  return actor !== null && (actor.kind === "session" || actor.kind === "demo");
}

export function requireInteractiveAdmin(actor: ActorContext | null): boolean {
  return actor !== null && requireInteractiveSession(actor) && isAdminOrOwner(actor);
}

export function getScopesForRole(role: string): Set<string> {
  if (role === "super_admin" || role === "owner" || role === "admin") {
    return new Set<string>(TOWER_SCOPES);
  }
  const scopes = new Set<string>(MEMBER_SCOPES);
  if (role === "mail_admin") {
    scopes.add("domains:manage");
    scopes.add("transactional:send");
    scopes.add("transactional:read");
    scopes.add("webhooks:manage");
  } else if (role === "compliance_manager" || role === "hold_manager" || role === "dlp_reviewer") {
    scopes.add("compliance:read");
    scopes.add("compliance:review");
  } else if (role === "dsar_operator") {
    scopes.add("compliance:read");
  }
  return scopes;
}

function parseIpv4ToUint32(ip: string): number | null {
  const cleaned = ip
    .trim()
    .toLowerCase()
    .replace(/^::ffff:/, "");
  const parts = cleaned.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number.parseInt(part, 10);
    if (octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value >>> 0;
}

function parseIpv6ToBigInt(ip: string): bigint | null {
  const cleaned = ip
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  if (!cleaned.includes(":") || cleaned.includes(":::")) return null;
  const halves = cleaned.split("::");
  if (halves.length > 2) return null;

  const parseGroups = (segment: string): number[] | null => {
    if (!segment) return [];
    const parts = segment.split(":");
    const out: number[] = [];
    for (const p of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
      out.push(Number.parseInt(p, 16));
    }
    return out;
  };

  const left = parseGroups(halves[0] ?? "");
  const right = halves.length === 2 ? parseGroups(halves[1] ?? "") : [];
  if (!left || !right) return null;

  let groups: number[];
  if (halves.length === 1) {
    if (left.length !== 8) return null;
    groups = left;
  } else {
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

export function isIpMatchingEntry(clientIp: string, entry: string): boolean {
  const trimmedEntry = entry.trim();
  if (!trimmedEntry) return false;

  const slashIdx = trimmedEntry.indexOf("/");
  if (slashIdx < 0) {
    const clientV4 = parseIpv4ToUint32(clientIp);
    const entryV4 = parseIpv4ToUint32(trimmedEntry);
    if (clientV4 !== null && entryV4 !== null) {
      return clientV4 === entryV4;
    }
    const clientV6 = parseIpv6ToBigInt(clientIp);
    const entryV6 = parseIpv6ToBigInt(trimmedEntry);
    if (clientV6 !== null && entryV6 !== null) {
      return clientV6 === entryV6;
    }
    return false;
  }

  const baseIp = trimmedEntry.slice(0, slashIdx).trim();
  const prefixStr = trimmedEntry.slice(slashIdx + 1).trim();
  if (!/^\d{1,3}$/.test(prefixStr)) return false;
  const prefix = Number.parseInt(prefixStr, 10);

  const clientV4 = parseIpv4ToUint32(clientIp);
  const baseV4 = parseIpv4ToUint32(baseIp);
  if (clientV4 !== null && baseV4 !== null) {
    if (prefix < 0 || prefix > 32) return false;
    if (prefix === 0) return true;
    const mask = (~0 << (32 - prefix)) >>> 0;
    return (clientV4 & mask) >>> 0 === (baseV4 & mask) >>> 0;
  }

  const clientV6 = parseIpv6ToBigInt(clientIp);
  const baseV6 = parseIpv6ToBigInt(baseIp);
  if (clientV6 !== null && baseV6 !== null) {
    if (prefix < 0 || prefix > 128) return false;
    if (prefix === 0) return true;
    const shift = BigInt(128 - prefix);
    return clientV6 >> shift === baseV6 >> shift;
  }

  return false;
}

export function extractTrustedClientIp(c: Context, env: TowerEnvBindings): string | null {
  const cfIp = c.req.header("cf-connecting-ip")?.trim();
  if (cfIp) return cfIp;
  if (!env.TOWER_DB) {
    const xff = c.req.header("x-forwarded-for")?.split(",")[0]?.trim();
    if (xff) return xff;
  }
  return null;
}

export function isClientIpAllowed(clientIp: string | null, allowlist: readonly string[]): boolean {
  if (allowlist.length === 0) return true;
  if (!clientIp) return false;
  return allowlist.some((entry) => isIpMatchingEntry(clientIp, entry));
}

export function isMcpAudience(audience: string, requestOrigin: string): boolean {
  const normalized = audience.trim().replace(/\/+$/, "");
  const normalizedOrigin = requestOrigin.trim().replace(/\/+$/, "");
  return normalized === `${normalizedOrigin}/mcp`;
}

export function isDavAudience(audience: string, requestOrigin: string): boolean {
  const normalized = audience.trim().replace(/\/+$/, "");
  const normalizedOrigin = requestOrigin.trim().replace(/\/+$/, "");
  return normalized === `${normalizedOrigin}/dav` || normalized === `${normalizedOrigin}/api/v1`;
}

export function isTowerApiAudience(audience: string, requestOrigin: string): boolean {
  const normalized = audience.trim().replace(/\/+$/, "");
  const normalizedOrigin = requestOrigin.trim().replace(/\/+$/, "");
  if (normalized === `${normalizedOrigin}/mcp` || normalized === `${normalizedOrigin}/dav`) {
    return false;
  }
  return (
    normalized === normalizedOrigin ||
    normalized === `${normalizedOrigin}/api` ||
    normalized === `${normalizedOrigin}/api/v1` ||
    normalized === "tower:api"
  );
}

async function unwrapMailboxDek(
  encKeys: readonly string[],
  mailboxId: string,
  wrappedJson: string,
): Promise<string> {
  let envelope: SealedEnvelope;
  try {
    envelope = JSON.parse(wrappedJson) as SealedEnvelope;
    if (envelope?.v !== 1 || typeof envelope.ct !== "string" || typeof envelope.iv !== "string") {
      throw new Error("Invalid DEK envelope format");
    }
  } catch {
    throw new TowerHttpError(
      503,
      "Mailbox encryption key could not be unwrapped",
      "DEK_UNWRAP_FAILED",
    );
  }

  for (const key of encKeys) {
    try {
      return await openAesGcmText(key, envelope, `mailbox_dek:${mailboxId}`);
    } catch {
      // Try next KEK in ring (e.g., TOWER_KEK_PREVIOUS)
    }
  }
  throw new TowerHttpError(
    503,
    "Mailbox encryption key could not be unwrapped",
    "DEK_UNWRAP_FAILED",
  );
}

export class TowerRuntime {
  readonly #getEnv: () => TowerEnvBindings;
  readonly #options: CreateTowerApiOptions;
  #cachedReposPromise: Promise<TowerRepositories | null> | null = null;
  #cachedObjectStores: TowerObjectStorageSet | null = null;
  #fallbackMailBucket: MemoryR2Bucket | null = null;
  #mailboxDeks = new Map<string, string>();
  #mailboxPreferencesFallback = new Map<string, MailSettingsPreferences>();
  #hasMailboxPreferencesColumn: boolean | null = null;
  #d1Mode: "bound" | "injected" | "local_sqlite" | "memory_fallback" | "unconfigured" =
    "unconfigured";
  #signingKeyPromise: Promise<Es256KeyPair> | null = null;
  #signingCertPemPromise: Promise<string> | null = null;
  #encryptionKeyPromise: Promise<string> | null = null;
  #loginFailures = new Map<string, number[]>();
  #loginThrottleAuditAt = new Map<string, number>();
  #auditQueue: Promise<void> = Promise.resolve();

  constructor(getEnv?: () => TowerEnvBindings, options: CreateTowerApiOptions = {}) {
    this.#getEnv = getEnv ?? (() => ({}));
    this.#options = options;
  }

  getEnv(): TowerEnvBindings {
    return this.#getEnv();
  }

  isStrictAuth(): boolean {
    return isStrictAuth(this.getEnv());
  }

  isDemoAllowed(): boolean {
    return isDemoModeAllowed(this.getEnv(), this.#options);
  }

  checkLoginRateLimit(
    key: string,
    maxAttempts = 10,
    windowMs = 60_000,
    nowMs = Date.now(),
  ): { allowed: boolean; remaining: number; shouldAuditThrottle: boolean } {
    const cutoff = nowMs - windowMs;
    const recent = (this.#loginFailures.get(key) ?? []).filter((ts) => ts > cutoff);
    if (recent.length > 0) {
      this.#loginFailures.set(key, recent);
    } else {
      this.#loginFailures.delete(key);
    }
    if (recent.length >= maxAttempts) {
      const lastAudit = this.#loginThrottleAuditAt.get(key) ?? 0;
      const shouldAuditThrottle = nowMs - lastAudit >= windowMs;
      if (shouldAuditThrottle) {
        if (this.#loginThrottleAuditAt.size >= 2048) {
          const oldestKey = this.#loginThrottleAuditAt.keys().next().value;
          if (oldestKey !== undefined) this.#loginThrottleAuditAt.delete(oldestKey);
        }
        this.#loginThrottleAuditAt.set(key, nowMs);
      }
      return { allowed: false, remaining: 0, shouldAuditThrottle };
    }
    return { allowed: true, remaining: maxAttempts - recent.length, shouldAuditThrottle: false };
  }

  /**
   * NEW-COST-07: Atomically reserves a sliding-window login attempt slot BEFORE PBKDF2 executes
   * so concurrent brute-force requests cannot bypass the window while hashing is in flight.
   */
  reserveLoginAttempt(
    key: string,
    maxAttempts = 10,
    windowMs = 60_000,
    nowMs = Date.now(),
  ): { allowed: boolean; remaining: number; shouldAuditThrottle: boolean; token: number | null } {
    const cutoff = nowMs - windowMs;
    const recent = (this.#loginFailures.get(key) ?? []).filter((ts) => ts > cutoff);
    if (recent.length >= maxAttempts) {
      this.#loginFailures.set(key, recent);
      const lastAudit = this.#loginThrottleAuditAt.get(key) ?? 0;
      const shouldAuditThrottle = nowMs - lastAudit >= windowMs;
      if (shouldAuditThrottle) {
        if (this.#loginThrottleAuditAt.size >= 2048) {
          const oldestKey = this.#loginThrottleAuditAt.keys().next().value;
          if (oldestKey !== undefined) this.#loginThrottleAuditAt.delete(oldestKey);
        }
        this.#loginThrottleAuditAt.set(key, nowMs);
      }
      return { allowed: false, remaining: 0, shouldAuditThrottle, token: null };
    }
    if (!this.#loginFailures.has(key) && this.#loginFailures.size >= 2048) {
      const oldestKey = this.#loginFailures.keys().next().value;
      if (oldestKey !== undefined) this.#loginFailures.delete(oldestKey);
    }
    recent.push(nowMs);
    this.#loginFailures.set(key, recent);
    return {
      allowed: true,
      remaining: Math.max(0, maxAttempts - recent.length),
      shouldAuditThrottle: false,
      token: nowMs,
    };
  }

  releaseLoginAttempt(key: string, token: number | null): void {
    if (token === null) return;
    const list = this.#loginFailures.get(key);
    if (!list || list.length === 0) return;
    const idx = list.lastIndexOf(token);
    if (idx >= 0) {
      list.splice(idx, 1);
      if (list.length === 0) {
        this.#loginFailures.delete(key);
      }
    }
  }

  recordLoginFailure(key: string, windowMs = 60_000, nowMs = Date.now()): void {
    const cutoff = nowMs - windowMs;
    const recent = (this.#loginFailures.get(key) ?? []).filter((ts) => ts > cutoff);
    recent.push(nowMs);
    if (!this.#loginFailures.has(key) && this.#loginFailures.size >= 2048) {
      const oldestKey = this.#loginFailures.keys().next().value;
      if (oldestKey !== undefined) this.#loginFailures.delete(oldestKey);
    }
    this.#loginFailures.set(key, recent);
  }

  clearLoginFailures(key: string): void {
    this.#loginFailures.delete(key);
    this.#loginThrottleAuditAt.delete(key);
  }

  getRealtimeFetch(): typeof fetch | undefined {
    return this.#options.realtimeFetch;
  }

  getImageFetch(): typeof fetch {
    return this.#options.imageFetch ?? this.#options.realtimeFetch ?? fetch;
  }

  getMailboxPreferencesFallback(): Map<string, MailSettingsPreferences> {
    return this.#mailboxPreferencesFallback;
  }

  async hasMailboxPreferencesColumn(db: D1Database): Promise<boolean> {
    if (this.#hasMailboxPreferencesColumn !== null) {
      return this.#hasMailboxPreferencesColumn;
    }
    try {
      const { results } = await db.prepare("PRAGMA table_info(mailboxes)").all<{ name: string }>();
      this.#hasMailboxPreferencesColumn = results.some(
        (col) => col.name === "mailbox_preferences_json",
      );
    } catch {
      this.#hasMailboxPreferencesColumn = false;
    }
    return this.#hasMailboxPreferencesColumn;
  }

  hasConfiguredMailBucket(): boolean {
    const env = this.getEnv();
    return Boolean(this.#options.buckets?.MAIL_BUCKET ?? env.MAIL_BUCKET);
  }

  getRawMailBucket(): R2Bucket {
    const env = this.getEnv();
    const configured = this.#options.buckets?.MAIL_BUCKET ?? env.MAIL_BUCKET;
    if (configured) return configured;
    if (!this.#fallbackMailBucket) {
      this.#fallbackMailBucket = new MemoryR2Bucket();
    }
    return this.#fallbackMailBucket;
  }

  getObjectStores(): TowerObjectStorageSet {
    if (!this.#cachedObjectStores) {
      const env = this.getEnv();
      const MAIL_BUCKET = this.getRawMailBucket();
      const ARCHIVE_BUCKET =
        this.#options.buckets?.ARCHIVE_BUCKET ?? env.ARCHIVE_BUCKET ?? new MemoryR2Bucket();
      const BACKUP_BUCKET =
        this.#options.buckets?.BACKUP_BUCKET ?? env.BACKUP_BUCKET ?? new MemoryR2Bucket();
      this.#cachedObjectStores = createTowerObjectStores({
        MAIL_BUCKET,
        ARCHIVE_BUCKET,
        BACKUP_BUCKET,
      });
    }
    return this.#cachedObjectStores;
  }

  async getOrCreateMailboxDek(repos: TowerRepositories, mailboxId: string): Promise<string> {
    const cached = this.#mailboxDeks.get(mailboxId);
    if (cached) return cached;

    const kekRing = await this.getEncryptionKeyRing();
    const mailbox = await repos.mail.getMailboxById(mailboxId);
    if (!mailbox) {
      throw new TowerHttpError(404, "Mailbox not found", "MAILBOX_NOT_FOUND");
    }

    const existingWrapped = mailbox.wrappedDekJson?.trim() ?? "";
    if (existingWrapped && existingWrapped !== "{}") {
      const dek = await unwrapMailboxDek(kekRing.keys, mailboxId, existingWrapped);
      this.#mailboxDeks.set(mailboxId, dek);
      return dek;
    }

    const candidateDek = generateStorageDek();
    const sealed = await sealAesGcm(
      kekRing.primary,
      "kek_v1",
      candidateDek,
      `mailbox_dek:${mailboxId}`,
    );
    const claim = await repos.mail.claimMailboxDek(mailboxId, JSON.stringify(sealed));
    if (claim.claimed) {
      this.#mailboxDeks.set(mailboxId, candidateDek);
      return candidateDek;
    }

    const winningWrapped = claim.wrappedDekJson?.trim() ?? "";
    if (!winningWrapped || winningWrapped === "{}") {
      throw new TowerHttpError(
        503,
        "Mailbox encryption key could not be provisioned",
        "DEK_PROVISION_FAILED",
      );
    }
    const winningDek = await unwrapMailboxDek(kekRing.keys, mailboxId, winningWrapped);
    this.#mailboxDeks.set(mailboxId, winningDek);
    return winningDek;
  }

  get d1Mode(): "bound" | "injected" | "local_sqlite" | "memory_fallback" | "unconfigured" {
    return this.#d1Mode;
  }

  async getRepos(): Promise<TowerRepositories | null> {
    if (this.#options.db) {
      this.#d1Mode = "injected";
      if (!this.#cachedReposPromise) {
        this.#cachedReposPromise = (async () => {
          const db = this.#options.db as D1Database;
          if (this.#options.seedDemo === true) {
            await seedDemoWorkspace(db);
          }
          return this.#wrapDb(db);
        })();
      }
      return this.#cachedReposPromise;
    }

    const env = this.getEnv();
    const envDb = env.TOWER_DB;
    if (envDb) {
      this.#d1Mode = "bound";
      if (!this.#cachedReposPromise) {
        this.#cachedReposPromise = (async () => {
          // Ensure schema exists on fresh local D1 previews; in production migrations run in CI.
          try {
            const hasUsers = await envDb
              .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'users'")
              .first<{ name: string }>();
            if (!hasUsers) {
              await applyInitialMigration(envDb);
            }
            if (isDemoModeAllowed(env, this.#options)) {
              const userCount = await envDb
                .prepare("SELECT COUNT(*) AS count FROM users")
                .first<{ count: number }>();
              if ((userCount?.count ?? 0) === 0) {
                await seedDemoWorkspace(envDb);
              }
            }
          } catch {
            // If D1 is already migrated or read-only, continue directly with bound DB.
          }
          return this.#wrapDb(envDb);
        })();
      }
      return this.#cachedReposPromise;
    }

    // SEC-01: Never silently fall back to an implicit preview/memory workspace when TOWER_DB is missing
    // unless explicit dev/demo mode is allowed (TOWER_DEV_DEMO=true or options.seedDemo=true, and NOT strict auth).
    if (!isDemoModeAllowed(env, this.#options)) {
      this.#d1Mode = "unconfigured";
      throw new TowerHttpError(
        503,
        "Database binding TOWER_DB is not configured",
        "DB_UNCONFIGURED",
      );
    }

    if (!this.#cachedReposPromise) {
      this.#cachedReposPromise = (async () => {
        try {
          const localDb = createLocalD1Database();
          await applyInitialMigration(localDb);
          if (isDemoModeAllowed(this.getEnv(), this.#options)) {
            await seedDemoWorkspace(localDb);
          }
          this.#d1Mode = "local_sqlite";
          return this.#wrapDb(localDb);
        } catch {
          // Pure Cloudflare workerd preview explicitly opted into TOWER_DEV_DEMO=true
          this.#d1Mode = "memory_fallback";
          return null;
        }
      })();
    }

    return this.#cachedReposPromise;
  }

  #wrapDb(db: D1Database): TowerRepositories {
    return {
      db,
      auth: new AuthRepository(db),
      mail: new MailRepository(db),
      chat: new ChatAgentRepository(db),
      cal: new CalendarMeetingRepository(db),
      ops: new IdpOpsRepository(db),
      fileShares: new FileShareRepository(db),
    };
  }

  async getEncryptionKeyRing(): Promise<{ primary: string; keys: string[] }> {
    const env = this.getEnv();
    const envRec = env as Record<string, unknown>;
    const ring = await resolveKekRing({
      TOWER_ENCRYPTION_KEY:
        typeof envRec.TOWER_ENCRYPTION_KEY === "string" ? envRec.TOWER_ENCRYPTION_KEY : undefined,
      TOWER_KEK_PRIMARY: env.TOWER_KEK_PRIMARY,
      TOWER_KEK_PREVIOUS:
        typeof envRec.TOWER_KEK_PREVIOUS === "string" ? envRec.TOWER_KEK_PREVIOUS : undefined,
      TOWER_AUTH_SECRET: env.TOWER_AUTH_SECRET,
    });
    if (ring.primary) {
      return { primary: ring.primary, keys: ring.keys };
    }
    if (env.TOWER_DB && !isDemoModeAllowed(env, this.#options)) {
      throw new TowerHttpError(
        503,
        "TOWER_ENCRYPTION_KEY (or TOWER_KEK_PRIMARY) must be configured when TOWER_DB is bound",
        "ENCRYPTION_KEY_UNCONFIGURED",
      );
    }
    if (!this.#encryptionKeyPromise) {
      this.#encryptionKeyPromise = Promise.resolve(generateKey256());
    }
    const ephemeral = await this.#encryptionKeyPromise;
    return {
      primary: ephemeral,
      keys: [ephemeral, ...ring.keys.filter((k) => k !== ephemeral)],
    };
  }

  async openWithKekRing(envelopeInput: string | SealedEnvelope, aad: string): Promise<string> {
    const envelope: SealedEnvelope =
      typeof envelopeInput === "string"
        ? (JSON.parse(envelopeInput) as SealedEnvelope)
        : envelopeInput;
    if (envelope?.v !== 1 || typeof envelope.ct !== "string" || typeof envelope.iv !== "string") {
      throw new Error("Invalid sealed envelope format");
    }
    const ring = await this.getEncryptionKeyRing();
    let lastError: unknown;
    for (const key of ring.keys) {
      try {
        return await openAesGcmText(key, envelope, aad);
      } catch (err) {
        lastError = err;
      }
    }
    throw lastError ?? new Error("Failed to unwrap envelope with any KEK in ring");
  }

  async getEncryptionKey(): Promise<string> {
    const ring = await this.getEncryptionKeyRing();
    return ring.primary;
  }

  async getSigningKeyPair(): Promise<Es256KeyPair> {
    if (!this.#signingKeyPromise) {
      this.#signingKeyPromise = (async () => {
        const repos = await this.getRepos();
        const encKey = await this.getEncryptionKey();

        if (repos) {
          const row = await repos.db
            .prepare(
              `SELECT kid, public_jwk_json, private_key_envelope_json
               FROM idp_signing_keys
               WHERE status = 'active' AND algorithm = 'ES256'
               ORDER BY created_at DESC LIMIT 1`,
            )
            .first<{
              kid: string;
              public_jwk_json: string;
              private_key_envelope_json: string;
            }>();
          if (row) {
            try {
              const privateJson = await this.openWithKekRing(
                row.private_key_envelope_json,
                `idp_key:${row.kid}`,
              );
              const privateJwk = JSON.parse(privateJson) as PrivateEs256Jwk;
              const publicJwk = JSON.parse(row.public_jwk_json) as Es256KeyPair["publicJwk"];
              return { kid: row.kid, publicJwk, privateJwk };
            } catch {
              // Key rotation or KEK changed in test; generate fresh keypair below
            }
          }
        }

        const generated = await generateEs256KeyPair();
        if (repos) {
          const sealed = await sealAesGcm(
            encKey,
            "kek_v1",
            JSON.stringify(generated.privateJwk),
            `idp_key:${generated.kid}`,
          );
          const now = nowIso();
          await repos.db
            .prepare(
              `INSERT OR IGNORE INTO idp_signing_keys (
                id, kid, use, algorithm, public_jwk_json, private_key_envelope_json,
                status, not_before, created_at
              ) VALUES (?, ?, 'sig', 'ES256', ?, ?, 'active', ?, ?)`,
            )
            .bind(
              createId("isk"),
              generated.kid,
              JSON.stringify(generated.publicJwk),
              JSON.stringify(sealed),
              now,
              now,
            )
            .run();
        }
        return generated;
      })();
    }
    return this.#signingKeyPromise;
  }

  /**
   * Returns all active and non-expired rollover ES256 public JWKs persisted in `idp_signing_keys`
   * so downstream OIDC RPs experience zero-downtime key rotation (NEW-SEC-04).
   */
  async getPublishablePublicJwks(): Promise<PublicEs256Jwk[]> {
    const active = await this.getSigningKeyPair();
    const repos = await this.getRepos();
    const byKid = new Map<string, PublicEs256Jwk>();

    if (repos) {
      const now = nowIso();
      const { results } = await repos.db
        .prepare(
          `SELECT kid, public_jwk_json
           FROM idp_signing_keys
           WHERE status IN ('active', 'rollover', 'retiring', 'previous', 'next')
             AND algorithm = 'ES256'
             AND (expires_at IS NULL OR expires_at > ?)
           ORDER BY created_at DESC`,
        )
        .bind(now)
        .all<{ kid: string; public_jwk_json: string }>();

      for (const row of results) {
        try {
          const parsed = JSON.parse(row.public_jwk_json) as PublicEs256Jwk;
          if (parsed && parsed.kty === "EC" && parsed.crv === "P-256" && parsed.x && parsed.y) {
            const kid = parsed.kid || row.kid;
            byKid.set(kid, {
              kty: "EC",
              crv: "P-256",
              x: parsed.x,
              y: parsed.y,
              kid,
              alg: "ES256",
              use: "sig",
            });
          }
        } catch {
          // Ignore malformed persisted JWK row
        }
      }
    }

    if (!byKid.has(active.publicJwk.kid)) {
      byKid.set(active.publicJwk.kid, active.publicJwk);
    }

    return Array.from(byKid.values());
  }

  async getSigningX509CertPem(subjectCn?: string): Promise<string> {
    if (!this.#signingCertPemPromise) {
      const promise = (async () => {
        const keyPair = await this.getSigningKeyPair();
        const repos = await this.getRepos();
        if (repos) {
          const existing = await repos.db
            .prepare("SELECT x509_cert_pem FROM idp_signing_keys WHERE kid = ? LIMIT 1")
            .bind(keyPair.kid)
            .first<{ x509_cert_pem: string | null }>();
          if (existing?.x509_cert_pem?.includes("BEGIN CERTIFICATE")) {
            return existing.x509_cert_pem;
          }
        }

        const cn = subjectCn?.trim() || this.getEnv().TOWER_PRIMARY_DOMAIN || "tower.local";
        const pem = await generateSelfSignedX509CertPem(keyPair, {
          subjectCn: cn,
          validDays: 365,
        });

        if (repos) {
          await repos.db
            .prepare(
              `UPDATE idp_signing_keys
               SET x509_cert_pem = ?
               WHERE kid = ? AND (x509_cert_pem IS NULL OR x509_cert_pem = '')`,
            )
            .bind(pem, keyPair.kid)
            .run();
        }
        return pem;
      })();
      this.#signingCertPemPromise = promise;
      promise.catch(() => {
        if (this.#signingCertPemPromise === promise) {
          this.#signingCertPemPromise = null;
        }
      });
    }
    return this.#signingCertPemPromise;
  }

  async #enforceGlobalIpAllowlists(
    c: Context,
    env: TowerEnvBindings,
    repos: TowerRepositories,
    actor: ActorContext,
  ): Promise<void> {
    const allRules = await repos.auth.listIpAllowlists();
    if (allRules.length === 0) return;

    const orgCidrs = allRules.filter((r) => r.enabled && r.scopeType === "org").map((r) => r.cidr);
    const adminCidrs = allRules
      .filter((r) => r.enabled && r.scopeType === "admin")
      .map((r) => r.cidr);
    const credentialCidrs = actor.credentialId
      ? allRules
          .filter(
            (r) => r.enabled && r.scopeType === "credential" && r.scopeId === actor.credentialId,
          )
          .map((r) => r.cidr)
      : [];

    if (orgCidrs.length === 0 && adminCidrs.length === 0 && credentialCidrs.length === 0) return;

    const clientIp = extractTrustedClientIp(c, env);
    if (orgCidrs.length > 0 && !isClientIpAllowed(clientIp, orgCidrs)) {
      throw new TowerHttpError(
        403,
        "Client IP is not permitted by organization IP allowlist",
        "IP_ALLOWLIST_DENIED",
      );
    }

    if (adminCidrs.length > 0) {
      let isAdminPath = false;
      try {
        isAdminPath = new URL(c.req.url).pathname.startsWith("/api/v1/admin");
      } catch {
        isAdminPath = false;
      }
      if ((isAdminOrOwner(actor) || isAdminPath) && !isClientIpAllowed(clientIp, adminCidrs)) {
        throw new TowerHttpError(
          403,
          "Client IP is not permitted by admin IP allowlist",
          "IP_ALLOWLIST_DENIED",
        );
      }
    }

    if (credentialCidrs.length > 0 && !isClientIpAllowed(clientIp, credentialCidrs)) {
      throw new TowerHttpError(
        403,
        "Client IP is not permitted by credential IP allowlist",
        "IP_ALLOWLIST_DENIED",
      );
    }
  }

  async resolveActor(
    c: Context,
    repos: TowerRepositories,
    options: {
      allowDemoFallback?: boolean;
      allowBasic?: boolean;
      allowScim?: boolean;
      allowRpOidcToken?: boolean;
      rejectCookie?: boolean;
      rejectDevicePassword?: boolean;
      requireMcpAudience?: boolean;
      allowedAudience?: "api" | "mcp" | "dav";
    } = {},
  ): Promise<ActorContext | null> {
    const env = this.getEnv();
    const actor = await this.#resolveActorInternal(c, repos, env, options);
    if (actor) {
      await this.#enforceGlobalIpAllowlists(c, env, repos, actor);
    }
    return actor;
  }

  async #resolveActorInternal(
    c: Context,
    repos: TowerRepositories,
    env: TowerEnvBindings,
    options: {
      allowDemoFallback?: boolean;
      allowBasic?: boolean;
      allowScim?: boolean;
      allowRpOidcToken?: boolean;
      rejectCookie?: boolean;
      rejectDevicePassword?: boolean;
      requireMcpAudience?: boolean;
      allowedAudience?: "api" | "mcp" | "dav";
    },
  ): Promise<ActorContext | null> {
    const authHeader = c.req.header("Authorization") ?? "";
    const now = nowIso();

    // 1. Authorization: Bearer <token>
    if (authHeader.startsWith("Bearer ")) {
      const rawToken = authHeader.slice(7).trim();
      if (rawToken.length < 8) return null;
      const tokenHash = await sha256Hex(rawToken);

      // 1a. API Key (device_password is ONLY permitted via HTTP Basic auth for JMAP/DAV/SMTP gateway)
      const apiKey = await repos.auth.getActiveApiKeyBySecretHash(tokenHash, now);
      if (apiKey) {
        if (apiKey.kind === "device_password") {
          return null;
        }
        if (apiKey.ipAllowlist.length > 0) {
          const clientIp = extractTrustedClientIp(c, env);
          if (!isClientIpAllowed(clientIp, apiKey.ipAllowlist)) {
            throw new TowerHttpError(
              403,
              "Client IP is not permitted by credential IP allowlist",
              "IP_ALLOWLIST_DENIED",
            );
          }
        }
        const user = await repos.auth.getUserById(apiKey.userId);
        if (!user || user.disabled) return null;
        await repos.auth.touchApiKey(apiKey.id, { currentTimestamp: apiKey.lastUsedAt });
        return {
          kind: "api_key",
          user,
          apiKey,
          credentialId: apiKey.id,
          scopes: new Set(apiKey.scopes),
          mailboxAllowlist: apiKey.mailboxAllowlist,
          collectionGrants: apiKey.collectionGrants,
          mfaMethods: [],
        };
      }

      // 1b. OAuth 2.1 / OIDC Access Token
      const oauthToken = await repos.ops.getTokenByHash(tokenHash);
      if (
        oauthToken &&
        oauthToken.tokenType === "access" &&
        !oauthToken.revokedAt &&
        oauthToken.expiresAt > now
      ) {
        // SEC-02: Live app enforcement — reject tokens whose application was deleted or disabled
        const appRecord = await repos.ops.getIdpAppById(oauthToken.appId);
        if (!appRecord || appRecord.disabled) {
          return null;
        }

        const reqUrl = new URL(c.req.url);
        const requestOrigin = reqUrl.origin;
        const requestPath = reqUrl.pathname;
        const audienceMatchesMcp = isMcpAudience(oauthToken.audience, requestOrigin);
        const audienceMatchesDav = isDavAudience(oauthToken.audience, requestOrigin);
        const audienceMatchesTower = isTowerApiAudience(oauthToken.audience, requestOrigin);
        const isDavPath =
          requestPath === "/dav" ||
          requestPath.startsWith("/dav/") ||
          requestPath === "/.well-known/caldav" ||
          requestPath === "/.well-known/carddav";
        const effectiveAudience =
          options.allowedAudience ??
          (options.requireMcpAudience ? "mcp" : isDavPath ? "dav" : "api");

        if (effectiveAudience === "mcp") {
          if (!audienceMatchesMcp) {
            throw new TowerHttpError(401, "invalid_audience", "invalid_audience");
          }
        } else if (effectiveAudience === "dav") {
          if (
            audienceMatchesMcp ||
            (!audienceMatchesDav && !audienceMatchesTower && !options.allowRpOidcToken)
          ) {
            throw new TowerHttpError(
              401,
              "OAuth token audience is not permitted for DAV endpoints",
              "INVALID_AUDIENCE",
            );
          }
        } else {
          if (audienceMatchesMcp) {
            return null;
          }
          if (!audienceMatchesTower && !options.allowRpOidcToken) {
            return null;
          }
        }

        const user = await repos.auth.getUserById(oauthToken.userId);
        if (!user || user.disabled) return null;

        // Enforce live OAuth consent narrowing & revocation on every token verification
        const liveConsent = await repos.auth.getLatestConsentForAppUser(
          oauthToken.appId,
          oauthToken.userId,
          oauthToken.audience,
        );
        if (liveConsent?.revokedAt) {
          return null;
        }
        const liveConsentScopes = liveConsent ? new Set<string>(liveConsent.scopes) : null;
        const liveConsentMailboxes = liveConsent
          ? new Set<string>(liveConsent.mailboxAllowlist)
          : null;

        const appAllowedScopes = new Set<string>(appRecord.allowedScopes);
        if (appRecord.allowedGrants.includes("refresh_token")) {
          appAllowedScopes.add("offline_access");
        }
        const roleScopes = getScopesForRole(user.role);
        const boundedScopes = new Set<string>();
        for (const s of oauthToken.scopes) {
          if (!appAllowedScopes.has(s)) continue;
          if (liveConsentScopes && !liveConsentScopes.has(s)) continue;
          if (OIDC_PASSTHROUGH_SCOPES.has(s) || roleScopes.has(s)) {
            boundedScopes.add(s);
          }
        }

        // SEC-02: Bind mailbox access strictly to the token's persisted mailbox_allowlist_json
        // intersected with live consent (default-deny []).
        const rawMailboxes =
          audienceMatchesTower || (effectiveAudience === "mcp" && audienceMatchesMcp)
            ? [...oauthToken.mailboxAllowlist]
            : [];
        const mailboxAllowlist = liveConsentMailboxes
          ? rawMailboxes.filter((id) => liveConsentMailboxes.has(id))
          : rawMailboxes;

        // Hydrate collection_grants_json from idp_tokens intersected with live consent
        const tokenCollectionGrants = await repos.auth.getIdpTokenCollectionGrants(oauthToken.id);
        const effectiveCollectionGrants: Record<string, "read" | "write"> = {};
        for (const [collectionId, tokenAccess] of Object.entries(tokenCollectionGrants)) {
          if (liveConsent) {
            const consentAccess = liveConsent.collectionGrants[collectionId];
            if (!consentAccess) continue;
            effectiveCollectionGrants[collectionId] =
              tokenAccess === "write" && consentAccess === "write" ? "write" : "read";
          } else {
            effectiveCollectionGrants[collectionId] = tokenAccess;
          }
        }

        return {
          kind: "oauth",
          user,
          oauthToken,
          credentialId: oauthToken.id,
          scopes: boundedScopes,
          mailboxAllowlist,
          collectionGrants: effectiveCollectionGrants,
          mfaMethods: [],
        };
      }

      // 1c. First-Class Agent Identity Credential (independently indexed current + overlap lookups)
      let agentCred = await repos.db
        .prepare(
          `SELECT id, agent_id, scopes_json, collection_grants_json, last_used_at
           FROM agent_credentials
           WHERE secret_hash = ?
             AND revoked_at IS NULL
             AND (expires_at IS NULL OR expires_at > ?)`,
        )
        .bind(tokenHash, now)
        .first<{
          id: string;
          agent_id: string;
          scopes_json: string;
          collection_grants_json?: string;
          last_used_at: string | null;
        }>();
      if (!agentCred) {
        agentCred = await repos.db
          .prepare(
            `SELECT id, agent_id, scopes_json, collection_grants_json, last_used_at
             FROM agent_credentials
             WHERE previous_secret_hash = ?
               AND overlap_expires_at IS NOT NULL
               AND overlap_expires_at > ?
               AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > ?)`,
          )
          .bind(tokenHash, now, now)
          .first<{
            id: string;
            agent_id: string;
            scopes_json: string;
            collection_grants_json?: string;
            last_used_at: string | null;
          }>();
      }
      if (agentCred) {
        const agent = await repos.chat.getAgentById(agentCred.agent_id);
        if (!agent) return null;
        if (agent.paused) {
          let pathname = "";
          try {
            pathname = new URL(c.req.url).pathname;
          } catch {
            pathname = "";
          }
          if (c.req.method.toUpperCase() === "PATCH" && pathname === `/api/v1/agents/${agent.id}`) {
            throw new TowerHttpError(
              403,
              "Agents cannot unpause themselves; ask your sponsor or an admin",
              "AGENT_SELF_UNPAUSE_FORBIDDEN",
            );
          }
          throw new TowerHttpError(
            403,
            "Agent is paused and cannot access Tower APIs",
            "AGENT_PAUSED",
          );
        }
        const sponsor = await repos.auth.getUserById(agent.sponsorUserId);
        if (!sponsor || sponsor.disabled) return null;
        const touchCutoff = new Date(Date.now() - 5 * 60_000).toISOString();
        if (!agentCred.last_used_at || agentCred.last_used_at < touchCutoff) {
          await repos.db
            .prepare(
              `UPDATE agent_credentials
               SET last_used_at = ?
               WHERE id = ? AND (last_used_at IS NULL OR last_used_at < ?)`,
            )
            .bind(now, agentCred.id, touchCutoff)
            .run();
        }
        const scopes = JSON.parse(agentCred.scopes_json) as string[];
        const parsedAgentGrants: Record<string, "read" | "write"> = {};
        if (agentCred.collection_grants_json) {
          try {
            const rawGrants = JSON.parse(agentCred.collection_grants_json) as Record<
              string,
              unknown
            >;
            for (const [k, v] of Object.entries(rawGrants)) {
              if ((v === "read" || v === "write") && k.trim().length > 0) {
                parsedAgentGrants[k.trim()] = v;
              }
            }
          } catch {
            // Default to empty grants on malformed JSON
          }
        }
        return {
          kind: "agent",
          user: sponsor,
          agentId: agent.id,
          credentialId: agentCred.id,
          scopes: new Set(scopes),
          mailboxAllowlist: agent.mailboxId ? [agent.mailboxId] : [],
          collectionGrants: parsedAgentGrants,
          mfaMethods: [],
        };
      }

      // 1d. SCIM Provisioning Token
      if (options.allowScim) {
        const scimRow = await repos.db
          .prepare(
            `SELECT id, created_by_user_id, last_used_at
             FROM scim_tokens
             WHERE token_hash = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`,
          )
          .bind(tokenHash, now)
          .first<{ id: string; created_by_user_id: string; last_used_at: string | null }>();
        if (scimRow) {
          const user = await repos.auth.getUserById(scimRow.created_by_user_id);
          if (!user || user.disabled) return null;
          await repos.auth.touchScimToken(scimRow.id, { currentTimestamp: scimRow.last_used_at });
          return {
            kind: "scim",
            user,
            credentialId: scimRow.id,
            scopes: new Set(["scim:provision"]),
            mailboxAllowlist: [],
            collectionGrants: {},
            mfaMethods: [],
          };
        }
      }

      // Explicit Bearer header presented but did not match any valid credential -> fail closed!
      return null;
    }

    // 2. Authorization: Basic <base64(email:devicePassword)>
    if (authHeader.startsWith("Basic ") && options.allowBasic && !options.rejectDevicePassword) {
      try {
        const decoded = atob(authHeader.slice(6).trim());
        const colon = decoded.indexOf(":");
        if (colon <= 0) return null;
        const password = decoded.slice(colon + 1);
        const secretHash = await sha256Hex(password);
        const key = await repos.auth.getActiveApiKeyBySecretHash(secretHash, now);
        if (key?.kind !== "device_password") return null;
        if (key.ipAllowlist.length > 0) {
          const clientIp = extractTrustedClientIp(c, env);
          if (!isClientIpAllowed(clientIp, key.ipAllowlist)) {
            throw new TowerHttpError(
              403,
              "Client IP is not permitted by credential IP allowlist",
              "IP_ALLOWLIST_DENIED",
            );
          }
        }
        const user = await repos.auth.getUserById(key.userId);
        if (!user || user.disabled) return null;
        await repos.auth.touchApiKey(key.id, { currentTimestamp: key.lastUsedAt });
        return {
          kind: "device_password",
          user,
          apiKey: key,
          credentialId: key.id,
          scopes: new Set(key.scopes),
          mailboxAllowlist: key.mailboxAllowlist,
          collectionGrants: key.collectionGrants,
          mfaMethods: [],
        };
      } catch (err) {
        if (err instanceof TowerHttpError) throw err;
        return null;
      }
    }

    // 3. Browser Session Cookie
    const cookieToken = getSessionCookieToken(c);
    if (cookieToken) {
      if (options.rejectCookie) return null;
      const tokenHash = await sha256Hex(cookieToken);
      const found = await repos.auth.getActiveSessionByTokenHash(tokenHash, now);
      if (!found) return null;
      await repos.auth.touchSession(found.session.id, {
        currentTimestamp: found.session.lastSeenAt,
      });
      return {
        kind: "session",
        user: found.user,
        session: found.session,
        scopes: getScopesForRole(found.user.role),
        mailboxAllowlist: null,
        collectionGrants: null,
        mfaMethods: found.session.mfaMethods,
      };
    }

    // 4. Optional local preview demo fallback (ONLY when demo mode is explicitly allowed)
    if (options.allowDemoFallback && isDemoModeAllowed(env, this.#options)) {
      const demoAdmin = await repos.auth.getUserById("usr_demo_admin");
      if (demoAdmin && !demoAdmin.disabled) {
        return {
          kind: "demo",
          user: demoAdmin,
          scopes: getScopesForRole(demoAdmin.role),
          mailboxAllowlist: null,
          collectionGrants: null,
          mfaMethods: ["pwd", "otp"],
        };
      }
    }

    return null;
  }

  async appendAudit(
    repos: TowerRepositories,
    actor: ActorContext | null,
    action: string,
    target: string,
    outcome: "ok" | "denied" = "ok",
    metadata: Record<string, unknown> = {},
  ): Promise<void> {
    const actorPseudonym = actor?.agentId
      ? `agent:${actor.agentId}`
      : actor
        ? `user:${actor.user.id}`
        : "anonymous";
    const run = async () => {
      await repos.ops.appendAuditLog({
        actorPseudonym,
        agentId: actor?.agentId ?? null,
        sponsorUserId: actor?.agentId ? actor.user.id : null,
        credentialId: actor?.credentialId ?? null,
        action,
        target,
        outcome,
        metadata,
      });
    };
    const next = this.#auditQueue.then(run, run);
    this.#auditQueue = next.catch(() => {});
    await next;
  }
}

export function unauthorizedResponse(c: Context) {
  return c.json({ error: "Authentication required", code: "AUTH_REQUIRED" }, 401);
}

interface UserRealtimeHubBinding {
  idFromName(name: string): DurableObjectId;
  get(id: DurableObjectId): {
    fetch(input: string | Request, init?: RequestInit): Promise<Response>;
  };
}

/**
 * Best-effort notification to the user's `USER_REALTIME_HUB` Durable Object so active
 * WebSocket sockets bound to a revoked `sessionId` close immediately (SEC-16).
 */
export async function notifySessionRevoked(
  env: TowerEnvBindings,
  userId: string,
  sessionId: string,
): Promise<void> {
  if (!userId || !sessionId) return;
  try {
    const candidate = (env as Record<string, unknown>).USER_REALTIME_HUB as
      | Partial<UserRealtimeHubBinding>
      | undefined;
    if (
      !candidate ||
      typeof candidate.idFromName !== "function" ||
      typeof candidate.get !== "function"
    ) {
      return;
    }
    const stub = candidate.get(candidate.idFromName(userId));
    if (!stub || typeof stub.fetch !== "function") return;
    await stub.fetch("https://do/revoke-session", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ sessionId }),
    });
  } catch {
    // Best-effort DO notification; never break HTTP responses when DO is unbound or unreachable
  }
}

/**
 * Streaming request body reader with a hard byte limit (NEW-COST-03).
 * Reads `req.body.getReader()` chunk-by-chunk and cancels immediately once total bytes exceed `maxBytes`,
 * even when `Content-Length` is omitted (chunked transfer encoding).
 */
export async function readRequestTextWithLimit(
  req: Request,
  maxBytes: number,
): Promise<{ ok: true; text: string } | { ok: false; status: 413; error: string }> {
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
    return { ok: true, text: "" };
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

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder().decode(combined) };
}

export function hasScope(actor: ActorContext, required: TowerScope): boolean {
  if (actor.kind === "session" || actor.kind === "demo") {
    return getScopesForRole(actor.user.role).has(required);
  }
  if (actor.kind === "scim") {
    return actor.scopes.has(required);
  }
  return actor.scopes.has(required) && getScopesForRole(actor.user.role).has(required);
}

export function canAccessMailbox(actor: ActorContext, mailboxId: string): boolean {
  if (actor.mailboxAllowlist === null) return true;
  return actor.mailboxAllowlist.includes(mailboxId);
}

/**
 * Fail-closed check for whether an actor may view private Bcc headers in EML/mbox exports.
 * - Explicit `?redactBcc=1` / `redactBcc: true` always strips Bcc.
 * - Read-only API credentials (missing `mail:write`) always strip Bcc.
 * - Requires explicit mailbox ownership, `full_access`/`manage` delegation, OR explicit
 *   compliance scope (`compliance:read` / `compliance:write` / `compliance:review` / `audit:read`)
 *   on an interactive compliance session (NO ambient admin bypass on normal mail reads).
 */
export async function canViewPrivateBcc(
  repos: TowerRepositories,
  actor: ActorContext,
  mailboxId: string,
  redactRequested = false,
  options: { complianceContext?: boolean } = {},
): Promise<boolean> {
  if (redactRequested) return false;
  if (!canAccessMailbox(actor, mailboxId)) return false;
  if (actor.kind !== "session" && actor.kind !== "demo" && !hasScope(actor, "mail:write")) {
    return false;
  }
  const mailbox = await repos.mail.getMailboxById(mailboxId);
  if (!mailbox) return false;
  if (mailbox.ownerUserId === actor.user.id) {
    return true;
  }
  const delegation = await repos.mail.getMailboxDelegation(mailboxId, actor.user.id);
  if (delegation?.permission === "full_access" || delegation?.permission === "manage") {
    return true;
  }
  if (
    options.complianceContext &&
    requireInteractiveSession(actor) &&
    (actor.scopes.has("compliance:read") ||
      actor.scopes.has("compliance:write") ||
      actor.scopes.has("compliance:review") ||
      actor.scopes.has("audit:read"))
  ) {
    return true;
  }
  return false;
}

function isLocalLoopbackHostname(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return (
    host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host.endsWith(".localhost")
  );
}

function shouldUseSecureHostCookie(c: Context, env?: TowerEnvBindings): boolean {
  try {
    const url = new URL(c.req.url);
    if (url.protocol === "https:") return true;
    if (env?.TOWER_DB && !isLocalLoopbackHostname(url.hostname)) return true;
    return false;
  } catch {
    return Boolean(env?.TOWER_DB);
  }
}

export function getSessionCookieToken(c: Context): string | null {
  const raw = c.req.header("Cookie");
  if (!raw) return null;
  let hostToken: string | null = null;
  let legacyToken: string | null = null;
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (name === HOST_SESSION_COOKIE_NAME && value) {
      hostToken = decodeURIComponent(value);
    } else if (name === SESSION_COOKIE_NAME && value) {
      legacyToken = decodeURIComponent(value);
    }
  }
  // SEC-16: On HTTPS requests, accept ONLY the __Host-tower_session cookie (never downgraded plain tower_session).
  // Plain tower_session is accepted solely on local loopback HTTP (127.0.0.1 / localhost).
  try {
    const url = new URL(c.req.url);
    if (url.protocol === "https:") {
      return hostToken;
    }
    if (url.protocol === "http:" && isLocalLoopbackHostname(url.hostname)) {
      return hostToken ?? legacyToken;
    }
    return hostToken;
  } catch {
    return hostToken;
  }
}

export function setSessionCookie(
  c: Context,
  rawToken: string,
  maxAgeSeconds = SESSION_TTL_SECONDS,
  env?: TowerEnvBindings,
): void {
  const encoded = encodeURIComponent(rawToken);
  if (shouldUseSecureHostCookie(c, env)) {
    c.header(
      "Set-Cookie",
      `${HOST_SESSION_COOKIE_NAME}=${encoded}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=${maxAgeSeconds}`,
    );
    return;
  }
  c.header(
    "Set-Cookie",
    `${SESSION_COOKIE_NAME}=${encoded}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}`,
  );
}

export function clearSessionCookie(c: Context, env?: TowerEnvBindings): void {
  if (shouldUseSecureHostCookie(c, env)) {
    c.header(
      "Set-Cookie",
      `${HOST_SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0`,
    );
    c.header(
      "Set-Cookie",
      `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0`,
      { append: true },
    );
    return;
  }
  c.header("Set-Cookie", `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
}

export function generateOpaqueToken(prefix: string, byteLength = 24): string {
  return `${prefix}_${toBase64Url(randomBytes(byteLength))}`;
}

export function generateRecoveryCodes(count = 8): string[] {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    const bytes = randomBytes(8);
    let str = "";
    for (let j = 0; j < 8; j++) {
      str += alphabet[(bytes[j] ?? 0) % alphabet.length] ?? "A";
    }
    codes.push(`${str.slice(0, 4)}-${str.slice(4, 8)}`);
  }
  return codes;
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | (bytes[i] ?? 0);
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31] ?? "";
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31] ?? "";
  }
  return output;
}

export function base32Decode(input: string): Uint8Array<ArrayBuffer> {
  const cleaned = input.toUpperCase().replace(/=+$/g, "").replace(/\s+/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < cleaned.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(cleaned.charAt(i));
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const buf = new ArrayBuffer(out.length);
  const arr = new Uint8Array(buf);
  for (let i = 0; i < out.length; i++) {
    arr[i] = out[i] ?? 0;
  }
  return arr;
}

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

const SEND_DELEGATION_PERMISSIONS = new Set<string>([
  "send",
  "send_as",
  "send_on_behalf",
  "read_write",
  "manage",
  "full",
  "full_access",
  "admin",
  "owner",
]);

const MANAGE_DELEGATION_PERMISSIONS = new Set<string>([
  "manage",
  "full",
  "full_access",
  "admin",
  "owner",
]);

function delegationPermits(
  permission: string,
  requiredAccess: "read" | "send" | "manage",
): boolean {
  const norm = permission.trim().toLowerCase();
  if (requiredAccess === "manage") return MANAGE_DELEGATION_PERMISSIONS.has(norm);
  if (requiredAccess === "send") return SEND_DELEGATION_PERMISSIONS.has(norm);
  // SEC-04: Explicitly exclude send, send_as, and send_on_behalf from read access!
  return READ_DELEGATION_PERMISSIONS.has(norm);
}

async function userHasMailboxAccess(
  repos: TowerRepositories,
  userId: string,
  mailbox: MailboxRecord,
  requiredAccess: "read" | "send" | "manage",
): Promise<boolean> {
  if (mailbox.ownerUserId === userId) {
    return true;
  }
  const delegation = await repos.mail.getMailboxDelegation(mailbox.id, userId);
  if (delegation && delegationPermits(delegation.permission, requiredAccess)) {
    return true;
  }
  const allDelegations = await repos.mail.listActiveMailboxDelegations(mailbox.id, userId);
  return allDelegations.some((g) => delegationPermits(g.permission, requiredAccess));
}

export async function resolveAuthorizedMailbox(
  repos: TowerRepositories,
  actor: ActorContext,
  requestedMailboxId?: string | null,
  requiredAccess: "read" | "send" | "manage" = "read",
  options: { allowDisabledAdminOverride?: boolean } = {},
): Promise<
  | { mailbox: MailboxRecord; error?: never; status?: never }
  | { mailbox?: never; error: string; status: 403 | 404 }
> {
  const canBypassDisabled =
    options.allowDisabledAdminOverride === true && requireInteractiveAdmin(actor);

  if (requestedMailboxId) {
    let mailbox = await repos.mail.getMailboxById(requestedMailboxId);
    // Compatibility alias for legacy UI "mb_primary" ONLY for interactive sessions/demo
    if (
      !mailbox &&
      requestedMailboxId === "mb_primary" &&
      (actor.kind === "session" || actor.kind === "demo")
    ) {
      const owned = await repos.mail.listMailboxesForUser(actor.user.id);
      mailbox = owned.find((m) => !m.disabled || canBypassDisabled) ?? owned[0] ?? null;
    }
    if (!mailbox) {
      return { error: "Mailbox not found", status: 404 };
    }
    if (mailbox.disabled && !canBypassDisabled) {
      return { error: "Mailbox is disabled", status: 403 };
    }

    const authorizedByOwnerOrDelegation = await userHasMailboxAccess(
      repos,
      actor.user.id,
      mailbox,
      requiredAccess,
    );
    if (!authorizedByOwnerOrDelegation) {
      return { error: "Mailbox access denied", status: 403 };
    }

    if (actor.mailboxAllowlist !== null && !actor.mailboxAllowlist.includes(mailbox.id)) {
      return { error: "Credential not authorized for this mailbox", status: 403 };
    }

    return { mailbox };
  }

  const mailboxes =
    requiredAccess === "read"
      ? await repos.mail.listReadableMailboxesForUser(actor.user.id)
      : await repos.mail.listMailboxesForUser(actor.user.id);
  const ownedFirst = [
    ...mailboxes.filter((m) => m.ownerUserId === actor.user.id),
    ...mailboxes.filter((m) => m.ownerUserId !== actor.user.id),
  ];

  let sawDisabled = false;
  for (const candidate of ownedFirst) {
    if (candidate.disabled && !canBypassDisabled) {
      sawDisabled = true;
      continue;
    }
    if (actor.mailboxAllowlist !== null && !actor.mailboxAllowlist.includes(candidate.id)) {
      continue;
    }
    const ok = await userHasMailboxAccess(repos, actor.user.id, candidate, requiredAccess);
    if (ok) {
      return { mailbox: candidate };
    }
  }

  if (actor.mailboxAllowlist !== null && actor.mailboxAllowlist.length === 0) {
    return {
      error: "Credential has 0 granted mailboxes (default-deny allowlist)",
      status: 403,
    };
  }
  if (sawDisabled && mailboxes.every((m) => m.disabled)) {
    return { error: "Mailbox is disabled", status: 403 };
  }
  if (mailboxes.length > 0) {
    return { error: "Credential not authorized for this mailbox", status: 403 };
  }
  return { error: "No mailbox available for user", status: 404 };
}

export async function resolveMailboxForActor(
  repos: TowerRepositories,
  actor: ActorContext,
  requestedMailboxId?: string | null,
  requiredAccess: "read" | "send" | "manage" = "read",
): Promise<
  | { mailboxId: string; fromAddress: string; fromName: string }
  | { error: string; status: 403 | 404 }
> {
  const resolved = await resolveAuthorizedMailbox(repos, actor, requestedMailboxId, requiredAccess);
  if (!resolved.mailbox) {
    return { error: resolved.error, status: resolved.status };
  }
  const mbx = resolved.mailbox;
  const domains = await repos.mail.listDomains();
  const domainMap = new Map(domains.map((d) => [d.id, d.hostname]));
  return {
    mailboxId: mbx.id,
    fromAddress: `${mbx.localPart}@${domainMap.get(mbx.domainId) ?? "tower.local"}`,
    fromName: mbx.displayName || actor.user.displayName,
  };
}

// ============================================================================
// View Mappers (D1 Record -> @tower/contracts View)
// ============================================================================

export function mapMailMessageToView(msg: MailMessageRecord): MailMessageView {
  const mappedStatus: MailMessageView["status"] =
    msg.status === "received" ||
    msg.status === "archived" ||
    msg.status === "sent" ||
    msg.status === "draft" ||
    msg.status === "queued" ||
    msg.status === "spam" ||
    msg.status === "trashed"
      ? msg.status
      : "queued";
  return {
    id: msg.id,
    mailboxId: msg.mailboxId,
    threadId: msg.threadId,
    direction: msg.direction,
    status: mappedStatus,
    folderId: msg.folderId,
    fromName: msg.fromName,
    fromAddress: msg.fromAddress,
    to: msg.to,
    cc: msg.cc,
    subject: msg.subject,
    snippet: msg.snippet,
    textBody: msg.textBody,
    ...(msg.htmlBody ? { htmlBody: msg.htmlBody } : {}),
    hasRemoteImages: msg.hasRemoteImages,
    read: msg.read,
    starred: msg.starred,
    answered: msg.answered,
    forwarded: msg.forwarded,
    labels: msg.labels,
    spamScore: msg.spamScore,
    spamVerdict: msg.spamVerdict,
    authSummary: msg.authSummary,
    attachments: [],
    receivedAt: msg.receivedAt,
  };
}

export function mapChannelToView(ch: ChatChannelWithAgents): ChatChannelView {
  return {
    id: ch.id,
    slug: ch.slug,
    name: ch.name,
    kind: ch.kind,
    topic: ch.topic,
    unreadCount: 0,
    activeHuddleId: ch.activeHuddleId,
    agents: ch.agents.map((a) => ({
      agentId: a.agentId,
      handle: a.handle,
      displayName: a.displayName,
      visibility: a.visibility,
      paused: a.paused,
    })),
  };
}

export function mapChatMessageToView(
  msg: ChatMessageWithMeta,
  viewerId: string,
): ChatMessageView & { pinned: boolean } {
  return {
    id: msg.id,
    channelId: msg.channelId,
    threadRootId: msg.threadRootId,
    authorId: msg.authorId,
    authorName: msg.authorName,
    authorHandle: msg.authorHandle,
    authorType: msg.authorType,
    body: msg.body,
    attachments: msg.attachments ?? [],
    alsoSendToChannel: Boolean(msg.alsoSendToChannel),
    pinned: msg.pinned,
    reactions: msg.reactions.map((r) => ({
      emoji: r.emoji,
      count: r.count,
      reactedByMe: r.actorIds.includes(viewerId),
    })),
    replyCount: msg.replyCount,
    editedAt: msg.editedAt,
    createdAt: msg.createdAt,
  };
}

export function mapAgentToView(
  agent: AgentIdentityWithChannels,
  sponsorName: string,
  mailboxAddress: string | null = null,
): AgentIdentityView {
  return {
    id: agent.id,
    displayName: agent.displayName,
    handle: agent.handle,
    description: agent.description,
    sponsorName,
    mailboxAddress,
    paused: agent.paused,
    maxConsecutiveTurns: agent.maxConsecutiveTurns,
    requireApprovalForExternalMail: agent.requireApprovalExternalMail,
    joinedChannels: agent.joinedChannels.map((jc) => ({
      channelId: jc.channelId,
      channelName: jc.channelName.startsWith("#") ? jc.channelName : `#${jc.channelName}`,
      visibility: jc.visibility,
    })),
    transportMode: agent.transportMode,
    webhookUrl: agent.webhookUrl,
    lastActiveAt: agent.lastActiveAt,
  };
}

export function mapEventToView(evt: CalendarEventRecord): CalendarEventView {
  return {
    id: evt.id,
    calendarId: evt.calendarId,
    etag: evt.etag,
    title: evt.title,
    startsAt: evt.startsAt,
    endsAt: evt.endsAt,
    allDay: evt.allDay,
    timezone: evt.timezone,
    rrule: evt.rrule,
    exdates: evt.exdates,
    privacy: evt.privacy,
    hideGuestList: evt.hideGuestList,
    location: evt.location,
    description: evt.description,
    attendees: evt.attendees,
    meetingId: evt.meetingId,
    meetingUrl: evt.meetingId ? `/#meetings/${evt.meetingId}` : null,
  };
}

export function mapMeetingToView(mtg: MeetingRoomWithParticipants): MeetingRoomView {
  const mtgExt = mtg as MeetingRoomWithParticipants & {
    passcodeHash?: string | null;
    hasPasscode?: boolean;
  };
  return {
    id: mtg.id,
    title: mtg.title,
    provider: mtg.provider,
    status: mtg.status,
    waitingRoomEnabled: mtg.waitingRoomEnabled,
    allowGuests: mtg.allowGuests,
    recordingEnabled: mtg.recordingEnabled,
    transcriptionEnabled: Boolean(mtg.transcriptionEnabled),
    locked: mtg.locked,
    hasPasscode: Boolean(mtgExt.passcodeHash || mtgExt.hasPasscode),
    joinUrl: `/#meetings/${mtg.id}`,
    participants: mtg.participants.map((p) => ({
      id: p.id,
      name: p.displayName,
      role: p.role === "cohost" ? "participant" : p.role,
      audioMuted: p.audioMuted,
      videoMuted: p.videoMuted,
      screenSharing: p.screenSharing,
    })),
    createdAt: mtg.createdAt,
  };
}

export function mapIdpAppToView(
  app: IdpApplicationRecord & { clientType?: "confidential" | "public" },
): IdpAppView {
  return {
    id: app.id,
    name: app.name,
    protocol: app.protocol,
    ...(app.clientType ? { clientType: app.clientType } : {}),
    launchUrl: app.launchUrl,
    description: app.description,
    mfaPolicy: app.mfaPolicy,
    assignedGroups: app.assignedGroups,
    status: app.disabled ? "disabled" : "active",
  };
}
