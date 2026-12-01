import {
  acceptAccountInviteSchema,
  adminUpdateUserSchema,
  breakGlassIpResetSchema,
  cidrSchema,
  createAccountInviteSchema,
  type DomainDnsStatusView,
  emergencyRevokeAllSchema,
  forgotPasswordSchema,
  MAIL_LIMITS,
  resetPasswordSchema,
  selfProfileUpdateSchema,
  stepUpChallengeRequestSchema,
  stepUpProofVerifySchema,
  type TowerScope,
} from "@tower/contracts";
import {
  buildAuthenticationOptions,
  buildRegistrationOptions,
  computeAddressHmac,
  constantTimeEqual,
  fromBase64Url,
  generateEmailOtp,
  hashPassword,
  parseAuthenticatorData,
  randomBytes,
  sealAesGcm,
  sha256Hex,
  toBase64Url,
  verifyClientDataJson,
  verifyDomainDns,
  verifyPassword,
  verifyRpIdHash,
  verifyTotpCodeDetailed,
  verifyWebAuthnAssertion,
} from "@tower/core";
import {
  createId,
  nowIso,
  type OutboundTransportRecord,
  type SessionRecord,
  type TowerEnvBindings,
  type UserRecord,
} from "@tower/db";
import type { Context, Hono } from "hono";
import { z } from "zod";
import {
  base32Encode,
  clearSessionCookie,
  extractTrustedClientIp,
  generateOpaqueToken,
  generateRecoveryCodes,
  getRoleRank,
  getScopesForRole,
  hasScope,
  isClientIpAllowed,
  notifySessionRevoked,
  requireInteractiveAdmin,
  requireInteractiveSession,
  resolveAuthorizedMailbox,
  SESSION_TTL_SECONDS,
  setSessionCookie,
  type TowerRepositories,
  type TowerRuntime,
  unauthorizedResponse,
  VALID_SCOPE_SET,
} from "../context.ts";

interface EmailOtpQueueBinding {
  send(message: {
    type: "email_otp";
    challengeId: string;
    userId: string;
    to: string;
    subject: string;
    textBody: string;
    purpose: string;
    expiresAt: string;
  }): Promise<void>;
}

function getEmailOtpQueue(env: TowerEnvBindings): EmailOtpQueueBinding | null {
  const candidate = (env as Record<string, unknown>).OUTBOUND_MAIL_QUEUE;
  if (
    candidate &&
    typeof candidate === "object" &&
    "send" in candidate &&
    typeof (candidate as { send?: unknown }).send === "function"
  ) {
    return candidate as EmailOtpQueueBinding;
  }
  return null;
}

function hasNonEmptyRecordField(record: Record<string, unknown>, keys: readonly string[]): boolean {
  for (const key of keys) {
    const value = record[key];
    if (typeof value === "string" && value.trim().length > 0) {
      return true;
    }
  }
  return false;
}

function shouldSkipBootstrapDnsVerify(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase();
  return (
    !lower ||
    lower === "localhost" ||
    lower.endsWith(".local") ||
    lower.endsWith(".example") ||
    lower.endsWith(".test") ||
    lower === "example.com" ||
    lower.endsWith(".example.com") ||
    lower === "example.net" ||
    lower.endsWith(".example.net") ||
    lower === "example.org" ||
    lower.endsWith(".example.org")
  );
}

/**
 * SEC-09: Verifies an enabled outbound transport actually has runtime credentials / binding ready
 * (e.g., Cloudflare Edge Email requires `env.SEND_EMAIL` to be bound; SES / Resend require credentials).
 */
function isOutboundTransportReady(
  transport: OutboundTransportRecord,
  env: TowerEnvBindings,
): boolean {
  if (!transport.enabled) return false;
  const envRec = env as Record<string, unknown>;
  const kind = String(transport.kind).trim().toLowerCase();

  if (kind === "edge_email" || kind === "cloudflare_edge" || kind === "edge") {
    return Boolean(envRec.SEND_EMAIL);
  }

  const hasStoredSecret =
    Boolean(transport.secretEnvelopeJson && transport.secretEnvelopeJson.trim().length > 0) ||
    Boolean(transport.secretRef && transport.secretRef.trim().length > 0);

  if (kind === "aws_ses" || kind === "aws_ses_v2" || kind === "ses") {
    const hasCreds =
      hasStoredSecret ||
      hasNonEmptyRecordField(transport.config, ["secretAccessKey", "secret_access_key"]) ||
      (hasNonEmptyRecordField(envRec, ["AWS_ACCESS_KEY_ID", "AWS_SES_ACCESS_KEY_ID"]) &&
        hasNonEmptyRecordField(envRec, ["AWS_SECRET_ACCESS_KEY", "AWS_SES_SECRET_ACCESS_KEY"]));
    const hasConfig =
      hasNonEmptyRecordField(transport.config, ["region", "accessKeyId", "access_key_id"]) ||
      hasNonEmptyRecordField(envRec, ["AWS_REGION", "AWS_SES_REGION"]);
    return hasCreds && hasConfig;
  }

  if (kind === "resend") {
    return (
      hasStoredSecret ||
      hasNonEmptyRecordField(transport.config, ["apiKey", "api_key"]) ||
      hasNonEmptyRecordField(envRec, ["RESEND_API_KEY"])
    );
  }

  return false;
}

/**
 * SEC-15: Always creates a brand-new session row with fresh `created_at = nowIso()`, sets the
 * session cookie, and revokes any prior browser session cleanly (never reusing stale sessions).
 */
async function mintFreshBrowserSession(
  c: Context,
  runtime: TowerRuntime,
  repos: TowerRepositories,
  input: {
    user: UserRecord;
    mfaMethods: string[];
    priorSession?: SessionRecord | null;
  },
): Promise<SessionRecord> {
  const env = runtime.getEnv();
  if (input.priorSession) {
    await repos.auth.revokeSession(input.priorSession.id, input.priorSession.userId);
    await notifySessionRevoked(env, input.priorSession.userId, input.priorSession.id);
  }

  const rawSessionToken = generateOpaqueToken("ses");
  const tokenHash = await sha256Hex(rawSessionToken);
  const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();
  const session = await repos.auth.createSession({
    userId: input.user.id,
    tokenHash,
    authGeneration: input.user.authGeneration,
    mfaMethods: Array.from(new Set(input.mfaMethods)),
    userAgent: c.req.header("User-Agent") ?? "",
    ipAddress: c.req.header("CF-Connecting-IP") ?? "127.0.0.1",
    expiresAt,
  });
  setSessionCookie(c, rawSessionToken, SESSION_TTL_SECONDS, env);
  return session;
}

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

/**
 * Constant precomputed PBKDF2-SHA256 hash (100,000 iterations, 16-byte salt, 32-byte digest)
 * executed on unknown, disabled, or passwordless login attempts to equalize response timing.
 */
const DUMMY_PASSWORD_HASH =
  "pbkdf2_sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

async function isEmailErasedReserved(
  runtime: TowerRuntime,
  repos: TowerRepositories,
  email: string,
): Promise<boolean> {
  const normalized = email.trim().toLowerCase();
  if (!normalized) return false;
  const shaHash = await sha256Hex(normalized);
  if (await repos.ops.isAddressErasedReserved(shaHash)) {
    return true;
  }
  try {
    const ring = await runtime.getEncryptionKeyRing();
    for (const key of ring.keys) {
      const mac = await computeAddressHmac(normalized, key);
      if (await repos.ops.isAddressErasedReserved(mac)) {
        return true;
      }
    }
  } catch {
    // Ignore if KEK unavailable; sha256 check above already ran
  }
  return false;
}

const MAX_CBOR_INPUT_BYTES = 32_768;
const MAX_CBOR_DEPTH = 16;
const MAX_CBOR_COLLECTION_ITEMS = 512;

const bootstrapInputSchema = z.object({
  email: z.string().email().max(254),
  displayName: z.string().trim().min(1).max(120),
  password: z.string().min(12).max(256),
  orgName: z.string().trim().min(1).max(120).optional(),
  primaryDomain: z.string().trim().min(3).max(253).optional(),
  recoveryEmail: z.string().email().max(254).optional(),
  bootstrapSecret: z.string().max(256).optional(),
});

const loginInputSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(1).max(256),
  rememberDevice: z.boolean().default(false),
});

const createConnectionKeySchema = z.object({
  name: z.string().trim().min(1).max(120),
  kind: z
    .enum(["agent_api_key", "device_password", "transactional_http", "transactional_smtp"])
    .default("agent_api_key"),
  scopes: z.array(z.string().min(1)).min(1).max(32),
  mailboxAllowlist: z.array(z.string().min(1).max(64)).max(200).default([]),
  collectionGrants: z.record(z.string(), z.enum(["read", "write"])).default({}),
  ipAllowlist: z.array(z.string().min(1).max(64)).max(64).default([]),
  expiresInDays: z.number().int().min(1).max(MAIL_LIMITS.maxAgentApiKeyLifetimeDays).default(90),
});

const breakGlassIpResetRouteSchema = breakGlassIpResetSchema.extend({
  bootstrapSecret: z.string().max(256).optional(),
  password: z.string().max(256).optional(),
  totp: z.string().trim().min(6).max(16).optional(),
});

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(256).optional(),
  newPassword: z.string().min(12, "New password must be at least 12 characters").max(256),
});

const recoveryEmailSchema = z.object({
  recoveryEmail: z.string().trim().email("Invalid recovery email address").max(254),
});

const verifyRecoveryEmailSchema = z.object({
  challengeId: z.string().trim().min(1).max(128),
  code: z.string().trim().min(1).max(32),
});

const createPasskeySchema = z.object({
  challengeId: z.string().trim().min(1).max(64).optional(),
  label: z.string().trim().min(1).max(120).optional(),
  name: z.string().trim().min(1).max(120).optional(),
  credentialId: z.string().trim().min(4).max(512).optional(),
  id: z.string().trim().min(4).max(512).optional(),
  rawId: z.string().trim().min(4).max(512).optional(),
  publicKeyCose: z.string().trim().min(4).max(4096).optional(),
  publicKeySpki: z.string().trim().min(4).max(4096).optional(),
  publicKeyJwk: z.unknown().optional(),
  publicKey: z.unknown().optional(),
  clientDataJSON: z.string().min(4).max(8192).optional(),
  authenticatorData: z.string().min(4).max(8192).optional(),
  attestationObject: z.string().min(4).max(32768).optional(),
  response: z
    .object({
      clientDataJSON: z.string().min(4).max(8192).optional(),
      authenticatorData: z.string().min(4).max(8192).optional(),
      attestationObject: z.string().min(4).max(32768).optional(),
      publicKey: z.unknown().optional(),
      transports: z.array(z.string().trim().min(1).max(32)).max(8).optional(),
    })
    .optional(),
  transports: z.array(z.string().trim().min(1).max(32)).max(8).optional(),
  authenticatorType: z.enum(["platform", "roaming"]).optional(),
  signCount: z.number().int().min(0).default(0),
});

interface CanonicalP256Jwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
}

interface CborCursor {
  bytes: Uint8Array<ArrayBuffer>;
  view: DataView;
  offset: number;
}

function readCborUintArg(cursor: CborCursor, additionalInfo: number): number {
  if (additionalInfo < 24) return additionalInfo;
  if (additionalInfo === 24) {
    if (cursor.offset + 1 > cursor.bytes.byteLength) {
      throw new Error("Truncated CBOR 1-byte argument");
    }
    const val = cursor.bytes[cursor.offset] ?? 0;
    cursor.offset += 1;
    return val;
  }
  if (additionalInfo === 25) {
    if (cursor.offset + 2 > cursor.bytes.byteLength) {
      throw new Error("Truncated CBOR 2-byte argument");
    }
    const val = cursor.view.getUint16(cursor.offset, false);
    cursor.offset += 2;
    return val;
  }
  if (additionalInfo === 26) {
    if (cursor.offset + 4 > cursor.bytes.byteLength) {
      throw new Error("Truncated CBOR 4-byte argument");
    }
    const val = cursor.view.getUint32(cursor.offset, false);
    cursor.offset += 4;
    return val;
  }
  if (additionalInfo === 27) {
    if (cursor.offset + 8 > cursor.bytes.byteLength) {
      throw new Error("Truncated CBOR 8-byte argument");
    }
    const hi = cursor.view.getUint32(cursor.offset, false);
    const lo = cursor.view.getUint32(cursor.offset + 4, false);
    cursor.offset += 8;
    const val = hi * 2 ** 32 + lo;
    if (!Number.isSafeInteger(val)) {
      throw new Error("CBOR integer exceeds safe integer range");
    }
    return val;
  }
  throw new Error(`Unsupported CBOR additional info: ${additionalInfo}`);
}

function decodeCborItem(cursor: CborCursor, depth = 0): unknown {
  if (depth > MAX_CBOR_DEPTH) {
    throw new Error("CBOR nesting depth limit exceeded");
  }
  if (cursor.offset >= cursor.bytes.byteLength) {
    throw new Error("Unexpected end of CBOR input");
  }

  const initial = cursor.bytes[cursor.offset] ?? 0;
  cursor.offset += 1;
  const major = initial >> 5;
  const ai = initial & 0x1f;

  switch (major) {
    case 0:
      return readCborUintArg(cursor, ai);
    case 1:
      return -1 - readCborUintArg(cursor, ai);
    case 2: {
      const len = readCborUintArg(cursor, ai);
      if (len < 0 || cursor.offset + len > cursor.bytes.byteLength) {
        throw new Error("Truncated CBOR byte string");
      }
      const copyBuf = new ArrayBuffer(len);
      const copy = new Uint8Array(copyBuf);
      copy.set(cursor.bytes.subarray(cursor.offset, cursor.offset + len));
      cursor.offset += len;
      return copy;
    }
    case 3: {
      const len = readCborUintArg(cursor, ai);
      if (len < 0 || cursor.offset + len > cursor.bytes.byteLength) {
        throw new Error("Truncated CBOR text string");
      }
      const text = utf8Decoder.decode(cursor.bytes.subarray(cursor.offset, cursor.offset + len));
      cursor.offset += len;
      return text;
    }
    case 4: {
      const len = readCborUintArg(cursor, ai);
      if (len < 0 || len > MAX_CBOR_COLLECTION_ITEMS) {
        throw new Error("CBOR array length exceeds limit");
      }
      const arr: unknown[] = [];
      for (let i = 0; i < len; i++) {
        arr.push(decodeCborItem(cursor, depth + 1));
      }
      return arr;
    }
    case 5: {
      const len = readCborUintArg(cursor, ai);
      if (len < 0 || len > MAX_CBOR_COLLECTION_ITEMS) {
        throw new Error("CBOR map length exceeds limit");
      }
      const map = new Map<unknown, unknown>();
      for (let i = 0; i < len; i++) {
        const key = decodeCborItem(cursor, depth + 1);
        const value = decodeCborItem(cursor, depth + 1);
        map.set(key, value);
      }
      return map;
    }
    case 6: {
      readCborUintArg(cursor, ai);
      return decodeCborItem(cursor, depth + 1);
    }
    case 7: {
      if (ai < 20) return ai;
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
      if (ai === 23) return undefined;
      if (ai === 24) {
        if (cursor.offset + 1 > cursor.bytes.byteLength) {
          throw new Error("Truncated CBOR simple value");
        }
        const simple = cursor.bytes[cursor.offset] ?? 0;
        cursor.offset += 1;
        return simple;
      }
      if (ai === 25) {
        if (cursor.offset + 2 > cursor.bytes.byteLength) {
          throw new Error("Truncated CBOR float16");
        }
        cursor.offset += 2;
        return 0;
      }
      if (ai === 26) {
        if (cursor.offset + 4 > cursor.bytes.byteLength) {
          throw new Error("Truncated CBOR float32");
        }
        const val = cursor.view.getFloat32(cursor.offset, false);
        cursor.offset += 4;
        return val;
      }
      if (ai === 27) {
        if (cursor.offset + 8 > cursor.bytes.byteLength) {
          throw new Error("Truncated CBOR float64");
        }
        const val = cursor.view.getFloat64(cursor.offset, false);
        cursor.offset += 8;
        return val;
      }
      throw new Error(`Unsupported CBOR simple/float value: ${ai}`);
    }
    default:
      throw new Error(`Invalid CBOR major type: ${major}`);
  }
}

function decodeCborPrefix(bytes: Uint8Array<ArrayBuffer>): { value: unknown; bytesRead: number } {
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_CBOR_INPUT_BYTES) {
    throw new Error("Invalid CBOR payload size");
  }
  const cursor: CborCursor = {
    bytes,
    view: new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength),
    offset: 0,
  };
  const value = decodeCborItem(cursor, 0);
  return { value, bytesRead: cursor.offset };
}

function extractAuthDataFromAttestationObject(
  attestationObjectBase64Url: string,
): Uint8Array<ArrayBuffer> {
  const bytes = fromBase64Url(attestationObjectBase64Url.trim());
  const { value, bytesRead } = decodeCborPrefix(bytes);
  if (bytesRead !== bytes.byteLength) {
    throw new Error("Trailing bytes in CBOR attestationObject");
  }
  if (!(value instanceof Map)) {
    throw new Error("WebAuthn attestationObject must be a CBOR map");
  }
  const fmt = value.get("fmt");
  if (typeof fmt !== "string" || fmt.length === 0) {
    throw new Error("WebAuthn attestationObject missing fmt");
  }
  const authData = value.get("authData");
  if (!(authData instanceof Uint8Array)) {
    throw new Error("WebAuthn attestationObject missing authData bytes");
  }
  const copyBuf = new ArrayBuffer(authData.byteLength);
  const copy = new Uint8Array(copyBuf);
  copy.set(authData);
  return copy;
}

async function extractP256JwkFromCoseKeyBytes(
  coseBytes: Uint8Array<ArrayBuffer>,
  allowTrailingExtensionData: boolean,
): Promise<CanonicalP256Jwk> {
  const { value, bytesRead } = decodeCborPrefix(coseBytes);
  if (!allowTrailingExtensionData && bytesRead !== coseBytes.byteLength) {
    throw new Error("Unexpected trailing bytes after COSE_Key in authenticatorData");
  }
  if (allowTrailingExtensionData && bytesRead < coseBytes.byteLength) {
    const extSlice = coseBytes.subarray(bytesRead);
    const extBuf = new ArrayBuffer(extSlice.byteLength);
    const extBytes = new Uint8Array(extBuf);
    extBytes.set(extSlice);
    const extDecoded = decodeCborPrefix(extBytes);
    if (extDecoded.bytesRead !== extBytes.byteLength || !(extDecoded.value instanceof Map)) {
      throw new Error("Malformed CBOR extensions in authenticatorData");
    }
  }
  if (!(value instanceof Map)) {
    throw new Error("COSE_Key must be a CBOR map");
  }

  const kty = value.get(1);
  const alg = value.get(3);
  const crv = value.get(-1);
  const x = value.get(-2);
  const y = value.get(-3);

  if (kty !== 2) {
    throw new Error(`Unsupported COSE_Key kty: expected 2 (EC2), got ${String(kty)}`);
  }
  if (alg !== -7) {
    throw new Error(`Unsupported COSE_Key alg: expected -7 (ES256), got ${String(alg)}`);
  }
  if (crv !== 1) {
    throw new Error(`Unsupported COSE_Key crv: expected 1 (P-256), got ${String(crv)}`);
  }
  if (!(x instanceof Uint8Array) || x.byteLength !== 32) {
    throw new Error("COSE_Key x coordinate must be a 32-byte byte string");
  }
  if (!(y instanceof Uint8Array) || y.byteLength !== 32) {
    throw new Error("COSE_Key y coordinate must be a 32-byte byte string");
  }

  const uncompressed = new Uint8Array(new ArrayBuffer(65));
  uncompressed[0] = 0x04;
  uncompressed.set(x, 1);
  uncompressed.set(y, 33);

  const normalized = await importAndExportP256Jwk("raw", uncompressed);
  if (!normalized) {
    throw new Error("COSE_Key coordinates are not a valid NIST P-256 curve point");
  }
  return normalized;
}

function canonicalP256KeysEqual(a: CanonicalP256Jwk, b: CanonicalP256Jwk): boolean {
  try {
    return (
      constantTimeEqual(fromBase64Url(a.x), fromBase64Url(b.x)) &&
      constantTimeEqual(fromBase64Url(a.y), fromBase64Url(b.y))
    );
  } catch {
    return false;
  }
}

async function importAndExportP256Jwk(
  format: "jwk" | "spki" | "raw",
  keyData: JsonWebKey | Uint8Array<ArrayBuffer>,
): Promise<CanonicalP256Jwk | null> {
  try {
    const imported =
      format === "jwk"
        ? await crypto.subtle.importKey(
            "jwk",
            keyData as JsonWebKey,
            { name: "ECDSA", namedCurve: "P-256" },
            true,
            ["verify"],
          )
        : await crypto.subtle.importKey(
            format,
            keyData as Uint8Array<ArrayBuffer>,
            { name: "ECDSA", namedCurve: "P-256" },
            true,
            ["verify"],
          );
    const exported = (await crypto.subtle.exportKey("jwk", imported)) as JsonWebKey;
    if (
      exported.kty === "EC" &&
      exported.crv === "P-256" &&
      typeof exported.x === "string" &&
      exported.x.length > 0 &&
      typeof exported.y === "string" &&
      exported.y.length > 0
    ) {
      return { kty: "EC", crv: "P-256", x: exported.x, y: exported.y };
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Cryptographically validates that `input` is a genuine NIST P-256 public key
 * (JWK object/JSON, `{ format: "spki" | "raw", key }`, or base64url SPKI / raw 65-byte point)
 * via Web Crypto `importKey` + `exportKey("jwk")`.
 */
async function parseAndNormalizeP256PublicKey(input: unknown): Promise<CanonicalP256Jwk | null> {
  if (!input) return null;

  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed) return null;
    if (trimmed.startsWith("{")) {
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        return parseAndNormalizeP256PublicKey(parsed);
      } catch {
        return null;
      }
    }
    try {
      const bytes = fromBase64Url(trimmed);
      if (bytes.byteLength === 65 && bytes[0] === 0x04) {
        return await importAndExportP256Jwk("raw", bytes);
      }
      const spkiKey = await importAndExportP256Jwk("spki", bytes);
      if (spkiKey) return spkiKey;
      return await extractP256JwkFromCoseKeyBytes(bytes, false);
    } catch {
      return null;
    }
  }

  if (typeof input === "object") {
    const rec = input as Record<string, unknown>;
    if (
      rec.kty === "EC" &&
      rec.crv === "P-256" &&
      typeof rec.x === "string" &&
      typeof rec.y === "string"
    ) {
      return importAndExportP256Jwk("jwk", {
        kty: "EC",
        crv: "P-256",
        x: rec.x,
        y: rec.y,
      });
    }
    if ((rec.format === "spki" || rec.format === "raw") && typeof rec.key === "string") {
      try {
        const bytes = fromBase64Url(rec.key.trim());
        return await importAndExportP256Jwk(rec.format, bytes);
      } catch {
        return null;
      }
    }
  }

  return null;
}

function maskEmail(email: string): string {
  const at = email.indexOf("@");
  if (at <= 1) return `***${email.slice(Math.max(0, at))}`;
  return `${email.slice(0, 2)}***${email.slice(at)}`;
}

function toSafeUserView(user: UserRecord) {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    avatarUrl: user.avatarUrl,
    recoveryEmail: user.recoveryEmail,
    recoveryEmailVerified: user.recoveryEmailVerified,
    role: user.role,
    disabled: user.disabled,
    idpManaged: user.idpManaged,
    isBootstrapAdmin: user.isBootstrapAdmin,
    mfaRequired: user.mfaRequired,
    directoryOptIn: user.directoryOptIn,
    directoryFields: user.directoryFields,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
  };
}

const createIpAllowlistEntrySchema = z
  .object({
    scopeType: z.enum(["org", "admin", "credential"]).optional(),
    scope: z.enum(["org", "admin", "credential"]).optional(),
    scopeId: z.string().trim().max(64).default(""),
    targetId: z.string().trim().max(64).optional(),
    cidr: cidrSchema.optional(),
    cidrs: z.array(cidrSchema).min(1).max(128).optional(),
    description: z.string().trim().max(240).default(""),
    enabled: z.boolean().default(true),
    requireCurrentIpIncluded: z.boolean().default(true),
  })
  .superRefine((data, ctx) => {
    if (!data.scopeType && !data.scope) {
      ctx.addIssue({
        code: "custom",
        message: "scopeType (or scope) is required",
        path: ["scopeType"],
      });
    }
    if (!data.cidr && (!data.cidrs || data.cidrs.length === 0)) {
      ctx.addIssue({
        code: "custom",
        message: "cidr (or cidrs) is required",
        path: ["cidr"],
      });
    }
  });

const updateOauthConsentSchema = z.object({
  scopes: z.array(z.string().trim().min(1).max(64)).min(1).max(32).optional(),
  mailboxAllowlist: z.array(z.string().trim().min(1).max(64)).max(200).optional(),
  mailboxIds: z.array(z.string().trim().min(1).max(64)).max(200).optional(),
  collectionGrants: z.record(z.string(), z.enum(["read", "write"])).optional(),
});

const totpDisableRequestSchema = z.object({
  currentPassword: z.string().min(1).max(256).optional(),
  code: z.string().trim().min(6).max(6).optional(),
  recoveryCode: z.string().trim().min(4).max(32).optional(),
});

const regenerateRecoveryRequestSchema = z.object({
  currentPassword: z.string().min(1).max(256).optional(),
  code: z.string().trim().min(6).max(6).optional(),
});

const rotateKeyBodySchema = z.object({
  overlapHours: z.number().int().min(0).max(MAIL_LIMITS.maxRotationOverlapHours).default(24),
});

export function registerAuthRoutes(app: Hono, runtime: TowerRuntime): void {
  // GET /api/v1/auth/status
  app.get("/api/v1/auth/status", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) {
      if (!runtime.isDemoAllowed()) {
        return c.json({ error: "Database binding TOWER_DB is not configured" }, 503);
      }
      return c.json({ bootstrapped: true, userCount: 1, ssoProviders: [] });
    }
    const userCount = await repos.auth.countUsers();
    const { results: ssoRows } = await repos.db
      .prepare(
        "SELECT id, name, protocol FROM upstream_sso_providers WHERE enabled = 1 ORDER BY name ASC",
      )
      .all<{ id: string; name: string; protocol: string }>();

    return c.json({
      bootstrapped: userCount > 0,
      userCount,
      ssoProviders: ssoRows,
    });
  });

  // POST /api/v1/auth/bootstrap
  app.post("/api/v1/auth/bootstrap", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 database is required for bootstrap" }, 503);

    const env = runtime.getEnv();
    const envRec = env as Record<string, unknown>;
    const configuredBootstrapSecret =
      typeof envRec.TOWER_BOOTSTRAP_SECRET === "string" ? envRec.TOWER_BOOTSTRAP_SECRET.trim() : "";
    const isBoundProdD1 = Boolean(env.TOWER_DB) && !runtime.isDemoAllowed();

    if (!configuredBootstrapSecret && isBoundProdD1) {
      return c.json({ error: "Bootstrap secret not configured" }, 503);
    }

    const existingCount = await repos.auth.countUsers();
    if (existingCount > 0) {
      return c.json({ error: "Workspace is already bootstrapped" }, 409);
    }

    const parsed = bootstrapInputSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid bootstrap payload", details: parsed.error.flatten() }, 400);
    }

    if (configuredBootstrapSecret) {
      const providedSecret = parsed.data.bootstrapSecret?.trim() ?? "";
      if (
        !providedSecret ||
        !constantTimeEqual(
          utf8Encoder.encode(providedSecret),
          utf8Encoder.encode(configuredBootstrapSecret),
        )
      ) {
        await runtime.appendAudit(repos, null, "auth.bootstrap", "invalid_secret", "denied");
        return c.json({ error: "Invalid bootstrap secret" }, 403);
      }
    }

    const email = parsed.data.email.trim().toLowerCase();
    const domainPart = (
      parsed.data.primaryDomain ||
      email.split("@")[1] ||
      env.TOWER_PRIMARY_DOMAIN ||
      "tower.local"
    )
      .trim()
      .toLowerCase();
    const localPart = (email.split("@")[0] || "admin").trim().toLowerCase();
    const passwordHash = await hashPassword(parsed.data.password);

    const userId = createId("usr");
    const now = nowIso();
    let inserted = 0;
    try {
      const claimRes = await repos.db
        .prepare(
          `INSERT INTO users (
             id, email, display_name, password_hash, avatar_url,
             recovery_email, recovery_email_verified, role, disabled, idp_managed,
             is_bootstrap_admin, mfa_required,
             auth_generation, directory_opt_in, directory_fields_json, created_at, updated_at
           )
           SELECT ?, ?, ?, ?, NULL, ?, ?, 'super_admin', 0, 0, 1, 0, 1, 0, '{}', ?, ?
           WHERE NOT EXISTS (SELECT 1 FROM users)`,
        )
        .bind(
          userId,
          email,
          parsed.data.displayName.trim(),
          passwordHash,
          parsed.data.recoveryEmail?.trim().toLowerCase() ?? null,
          parsed.data.recoveryEmail ? 1 : 0,
          now,
          now,
        )
        .run();
      inserted = claimRes.meta.changes ?? 0;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/UNIQUE constraint failed|SQLITE_CONSTRAINT/i.test(msg)) {
        return c.json({ error: "Workspace is already bootstrapped" }, 409);
      }
      throw err;
    }

    if (inserted === 0) {
      return c.json({ error: "Workspace is already bootstrapped" }, 409);
    }

    const user = await repos.auth.getUserById(userId);
    if (!user) {
      return c.json({ error: "Workspace is already bootstrapped" }, 409);
    }

    const domain = await repos.mail.createDomain({
      hostname: domainPart,
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });

    // Best-effort DNS verification on initial bootstrap so fresh deploys with pre-wired DNS
    // start 4/4 green with zero setup banner on first login. Never blocks or fails bootstrap.
    if (!shouldSkipBootstrapDnsVerify(domain.hostname)) {
      try {
        const dnsResult = await verifyDomainDns(domain.hostname, {
          domainId: domain.id,
          dkimSelector: domain.dkimSelector,
          timeoutMs: 3500,
        });
        if (dnsResult.records.some((rec) => rec.state !== "pending")) {
          const coreVerified =
            dnsResult.mx === "verified" &&
            dnsResult.spf === "verified" &&
            dnsResult.dmarc === "verified";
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

          await repos.mail.updateDomain(domain.id, {
            status: nextStatus,
            inboundEnabled: nextInbound,
            outboundEnabled: nextOutbound,
            dnsAuditJson: JSON.stringify(finalView),
          });
        }
      } catch {
        // Ignore DNS verification errors during bootstrap so initialization stays non-blocking.
      }
    }

    const mailbox = await repos.mail.createMailbox({
      ownerUserId: user.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart,
      displayName: user.displayName,
      kind: "personal",
    });

    await repos.cal.createCalendar({
      mailboxId: mailbox.id,
      ownerUserId: user.id,
      name: "Primary",
      timezone: "UTC",
    });

    await repos.cal.createAddressBook({
      mailboxId: mailbox.id,
      ownerUserId: user.id,
      name: "Personal",
    });

    await repos.chat.createChannel({
      slug: "general",
      name: "general",
      kind: "public",
      topic: "Workspace announcements",
      createdBy: user.id,
    });

    // Auto-wire a default outbound mail transport from Worker environment bindings/secrets
    // when no transport has been configured yet. Credentials are also sealed into
    // `secretEnvelopeJson` using `transport:<id>` AAD so the Worker queue consumer can unwrap
    // and dispatch outbound mail immediately without manual Admin UI setup.
    const existingTransports = await repos.ops.listOutboundTransports();
    if (existingTransports.length === 0) {
      const resendApiKey =
        typeof envRec.RESEND_API_KEY === "string" ? envRec.RESEND_API_KEY.trim() : "";
      const hasEdgeEmailBinding = Boolean(envRec.SEND_EMAIL);
      const awsSesAccessKeyId =
        typeof envRec.AWS_SES_ACCESS_KEY_ID === "string" ? envRec.AWS_SES_ACCESS_KEY_ID.trim() : "";
      const awsSesSecretAccessKey =
        typeof envRec.AWS_SES_SECRET_ACCESS_KEY === "string"
          ? envRec.AWS_SES_SECRET_ACCESS_KEY.trim()
          : "";
      const awsSesRegion =
        (typeof envRec.AWS_SES_REGION === "string" ? envRec.AWS_SES_REGION.trim() : "") ||
        "us-east-1";

      const sealTransportSecrets = async (
        transportId: string,
        secrets: Record<string, string>,
      ): Promise<string | null> => {
        try {
          const encKey = await runtime.getEncryptionKey();
          const sealed = await sealAesGcm(
            encKey,
            "kek_v1",
            JSON.stringify(secrets),
            `transport:${transportId}`,
          );
          return JSON.stringify(sealed);
        } catch {
          return null;
        }
      };

      if (resendApiKey) {
        const transportId = createId("trn");
        const secretEnvelopeJson = await sealTransportSecrets(transportId, {
          apiKey: resendApiKey,
        });
        await repos.ops.createOutboundTransport({
          id: transportId,
          name: "Resend (Env)",
          kind: "resend",
          secretRef: "env:RESEND_API_KEY",
          secretEnvelopeJson,
          isDefault: true,
          dataResidencyAccepted: true,
        });
      } else if (hasEdgeEmailBinding) {
        await repos.ops.createOutboundTransport({
          name: "Cloudflare Email Service",
          kind: "edge_email",
          isDefault: true,
          dataResidencyAccepted: true,
        });
      } else if (awsSesAccessKeyId && awsSesSecretAccessKey) {
        const transportId = createId("trn");
        const secretEnvelopeJson = await sealTransportSecrets(transportId, {
          accessKeyId: awsSesAccessKeyId,
          secretAccessKey: awsSesSecretAccessKey,
        });
        await repos.ops.createOutboundTransport({
          id: transportId,
          name: "AWS SES (Env)",
          kind: "aws_ses",
          config: { region: awsSesRegion },
          secretRef: "env:AWS_SES",
          secretEnvelopeJson,
          isDefault: true,
          dataResidencyAccepted: true,
        });
      }
    }

    const configuredTransports = await repos.ops.listOutboundTransports();
    const hasReadyOutboundTransport = configuredTransports.some((t) =>
      isOutboundTransportReady(t, env),
    );

    const rawSessionToken = generateOpaqueToken("ses");
    const tokenHash = await sha256Hex(rawSessionToken);
    const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();
    const session = await repos.auth.createSession({
      userId: user.id,
      tokenHash,
      authGeneration: user.authGeneration,
      mfaMethods: ["pwd"],
      userAgent: c.req.header("User-Agent") ?? "",
      ipAddress: c.req.header("CF-Connecting-IP") ?? "127.0.0.1",
      expiresAt,
    });

    setSessionCookie(c, rawSessionToken, SESSION_TTL_SECONDS, env);
    await runtime.appendAudit(
      repos,
      {
        kind: "session",
        user,
        session,
        scopes: new Set(),
        mailboxAllowlist: null,
        collectionGrants: null,
        mfaMethods: ["pwd"],
      },
      "auth.bootstrap",
      `user:${user.id}`,
    );

    return c.json(
      {
        user: {
          id: user.id,
          email: user.email,
          displayName: user.displayName,
          role: user.role,
          isBootstrapAdmin: user.isBootstrapAdmin,
          mfaRequired: user.mfaRequired,
          recoveryEmail: user.recoveryEmail,
          recoveryEmailVerified: user.recoveryEmailVerified,
        },
        session: { id: session.id, expiresAt: session.expiresAt, mfaMethods: session.mfaMethods },
        mailbox: { id: mailbox.id, address: `${mailbox.localPart}@${domain.hostname}` },
        mailSetup: {
          primaryDomain: domain.hostname,
          hasReadyOutboundTransport,
        },
      },
      201,
    );
  });

  // POST /api/v1/auth/login
  app.post("/api/v1/auth/login", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 database is required for login" }, 503);

    const parsed = loginInputSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid login payload", details: parsed.error.flatten() }, 400);
    }

    const env = runtime.getEnv();
    const clientIp = extractTrustedClientIp(c, env) ?? "local";
    const normalizedEmail = parsed.data.email.trim().toLowerCase();
    const accountRateKey = `acct:${clientIp}|${normalizedEmail}`;
    const ipRateKey = `ip:${clientIp}`;

    // NEW-COST-07: Atomically reserve sliding-window capacity BEFORE PBKDF2 executes so
    // concurrent brute-force requests cannot bypass the window while password hashing is in flight
    const attemptNowMs = Date.now();
    const acctReservation = runtime.reserveLoginAttempt(accountRateKey, 10, 60_000, attemptNowMs);
    const ipReservation = runtime.reserveLoginAttempt(ipRateKey, 30, 60_000, attemptNowMs);
    if (!acctReservation.allowed || !ipReservation.allowed) {
      if (acctReservation.allowed) {
        runtime.releaseLoginAttempt(accountRateKey, acctReservation.token);
      }
      if (ipReservation.allowed) {
        runtime.releaseLoginAttempt(ipRateKey, ipReservation.token);
      }
      if (acctReservation.shouldAuditThrottle || ipReservation.shouldAuditThrottle) {
        await runtime.appendAudit(repos, null, "auth.login", normalizedEmail, "denied", {
          reason: "rate_limited",
        });
      }
      c.header("Retry-After", "60");
      return c.json(
        { error: "Too many failed login attempts; please try again later", code: "RATE_LIMITED" },
        429,
      );
    }

    const user = await repos.auth.getUserByEmail(normalizedEmail);
    let valid = false;
    if (user && !user.disabled && user.passwordHash) {
      valid = await verifyPassword(parsed.data.password, user.passwordHash);
    } else {
      // Equalize PBKDF2 execution timing against user enumeration
      await verifyPassword(parsed.data.password, DUMMY_PASSWORD_HASH);
      valid = false;
    }

    if (!user || !valid) {
      await runtime.appendAudit(repos, null, "auth.login", normalizedEmail, "denied");
      return c.json({ error: "Invalid email or password" }, 401);
    }

    runtime.clearLoginFailures(accountRateKey);
    runtime.releaseLoginAttempt(ipRateKey, ipReservation.token);

    const totp = await repos.auth.getTotp(user.id);
    const userPasskeys = await repos.auth.listPasskeys(user.id);
    if (totp?.enabled) {
      const availableMethods = ["totp", "recovery_code"];
      if (userPasskeys.length > 0) {
        availableMethods.push("passkey");
      }
      if (user.recoveryEmail && user.recoveryEmailVerified && user.recoveryEmail !== user.email) {
        availableMethods.push("email_otp");
      }
      const ticket = await repos.auth.createLoginTicket({
        userId: user.id,
        authGeneration: user.authGeneration,
        availableMethods,
        expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
      });
      return c.json({
        mfaRequired: true,
        loginTicketId: ticket.id,
        ticketId: ticket.id,
        availableMethods,
      });
    }

    const needsMfaEnrollment = user.mfaRequired && userPasskeys.length === 0;
    const priorActor = await runtime.resolveActor(c, repos);
    const session = await mintFreshBrowserSession(c, runtime, repos, {
      user,
      mfaMethods: ["pwd"],
      priorSession: priorActor?.session ?? null,
    });

    await runtime.appendAudit(
      repos,
      {
        kind: "session",
        user,
        session,
        scopes: new Set(),
        mailboxAllowlist: null,
        collectionGrants: null,
        mfaMethods: ["pwd"],
      },
      "auth.login",
      `session:${session.id}`,
    );

    return c.json({
      mfaRequired: needsMfaEnrollment,
      ...(needsMfaEnrollment ? { nextStep: "mfa_enroll" as const } : {}),
      user: {
        id: user.id,
        email: user.email,
        displayName: user.displayName,
        role: user.role,
        isBootstrapAdmin: user.isBootstrapAdmin,
        mfaRequired: user.mfaRequired,
      },
      session: { id: session.id, expiresAt: session.expiresAt, mfaMethods: session.mfaMethods },
    });
  });

  // POST /api/v1/auth/logout
  app.post("/api/v1/auth/logout", async (c) => {
    const repos = await runtime.getRepos();
    if (repos) {
      const actor = await runtime.resolveActor(c, repos);
      if (actor?.session) {
        await repos.auth.revokeSession(actor.session.id, actor.user.id);
        await notifySessionRevoked(runtime.getEnv(), actor.user.id, actor.session.id);
        await runtime.appendAudit(repos, actor, "auth.logout", `session:${actor.session.id}`);
      }
    }
    clearSessionCookie(c, runtime.getEnv());
    return c.json({ ok: true });
  });

  // GET /api/v1/auth/me
  app.get("/api/v1/auth/me", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos);
    if (!actor) return unauthorizedResponse(c);

    const totp = await repos.auth.getTotp(actor.user.id);
    const passkeys = await repos.auth.listPasskeys(actor.user.id);
    const needsMfaEnrollment = actor.user.mfaRequired && !totp?.enabled && passkeys.length === 0;
    return c.json({
      user: {
        id: actor.user.id,
        email: actor.user.email,
        displayName: actor.user.displayName,
        role: actor.user.role,
        isBootstrapAdmin: actor.user.isBootstrapAdmin,
        mfaRequired: actor.user.mfaRequired,
        idpManaged: actor.user.idpManaged,
        directoryOptIn: actor.user.directoryOptIn,
        directoryFields: actor.user.directoryFields,
        recoveryEmail: actor.user.recoveryEmail,
        recoveryEmailVerified: actor.user.recoveryEmailVerified,
      },
      authKind: actor.kind,
      mfaMethods: actor.mfaMethods,
      totpEnabled: Boolean(totp?.enabled),
      passkeyCount: passkeys.length,
      sessionId: actor.session?.id ?? null,
      ...(needsMfaEnrollment ? { nextStep: "mfa_enroll" as const } : {}),
    });
  });

  // PATCH /api/v1/auth/profile (self-service profile update for interactive sessions)
  app.patch("/api/v1/auth/profile", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor)) {
      return c.json({ error: "Interactive session required to update profile" }, 403);
    }

    const parsed = selfProfileUpdateSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid profile update payload", details: parsed.error.flatten() },
        400,
      );
    }

    if (
      parsed.data.displayName !== undefined &&
      parsed.data.displayName.trim() !== actor.user.displayName &&
      actor.user.idpManaged
    ) {
      await runtime.appendAudit(
        repos,
        actor,
        "auth.profile.update",
        `user:${actor.user.id}`,
        "denied",
        {
          reason: "idp_managed_display_name",
        },
      );
      return c.json(
        {
          error: "Display name is managed by your external identity provider",
          code: "IDP_MANAGED_PROFILE_LOCKED",
        },
        403,
      );
    }

    const mergedDirectoryFields = { ...actor.user.directoryFields };
    if (parsed.data.department !== undefined) {
      mergedDirectoryFields.department = parsed.data.department;
    }
    if (parsed.data.title !== undefined) {
      mergedDirectoryFields.title = parsed.data.title;
    }

    const nextDirectoryOptIn =
      parsed.data.directoryVisible !== undefined
        ? parsed.data.directoryVisible
        : parsed.data.directoryOptIn;

    const updated = await repos.auth.updateUser(actor.user.id, {
      displayName: parsed.data.displayName,
      directoryOptIn: nextDirectoryOptIn,
      directoryFields: mergedDirectoryFields,
    });
    if (!updated) {
      return c.json({ error: "User not found" }, 404);
    }

    await runtime.appendAudit(repos, actor, "auth.profile.update", `user:${actor.user.id}`, "ok", {
      directoryVisible: updated.directoryOptIn,
    });

    return c.json({
      user: {
        ...toSafeUserView(updated),
        directoryVisible: updated.directoryOptIn,
      },
    });
  });

  // GET /api/v1/auth/sessions
  app.get("/api/v1/auth/sessions", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ sessions: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);

    const sessions = await repos.auth.listActiveSessions(actor.user.id);
    return c.json({
      sessions: sessions.map((s) => ({
        id: s.id,
        userId: s.userId,
        userAgent: s.userAgent,
        ipAddress: s.ipAddress,
        mfaMethods: s.mfaMethods,
        current: s.id === actor.session?.id,
        createdAt: s.createdAt,
        lastActiveAt: s.lastSeenAt,
        expiresAt: s.expiresAt,
      })),
    });
  });

  // DELETE /api/v1/auth/sessions/:id
  app.delete("/api/v1/auth/sessions/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);

    const sessionId = c.req.param("id");
    const revoked = await repos.auth.revokeSession(sessionId, actor.user.id);
    if (!revoked) return c.json({ error: "Session not found" }, 404);

    await notifySessionRevoked(runtime.getEnv(), actor.user.id, sessionId);
    await runtime.appendAudit(repos, actor, "auth.sessions.revoke", `session:${sessionId}`);
    return c.json({ ok: true, revokedId: sessionId });
  });

  // POST /api/v1/auth/password/change
  app.post("/api/v1/auth/password/change", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor)) {
      return c.json({ error: "Interactive session required to change password" }, 403);
    }
    if (actor.user.idpManaged) {
      await runtime.appendAudit(
        repos,
        actor,
        "auth.password.change",
        `user:${actor.user.id}`,
        "denied",
        { reason: "idp_managed_user" },
      );
      return c.json(
        {
          error: "Password changes are managed by your external identity provider",
          code: "IDP_MANAGED_PASSWORD_FORBIDDEN",
        },
        403,
      );
    }

    const parsed = changePasswordSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "New password must be at least 12 characters", details: parsed.error.flatten() },
        400,
      );
    }

    if (actor.user.passwordHash && actor.user.passwordHash.trim().length > 0) {
      if (!parsed.data.currentPassword) {
        await runtime.appendAudit(
          repos,
          actor,
          "auth.password.change",
          `user:${actor.user.id}`,
          "denied",
          { reason: "missing_current_password" },
        );
        return c.json({ error: "Current password is required" }, 400);
      }
      const validCurrent = await verifyPassword(
        parsed.data.currentPassword,
        actor.user.passwordHash,
      );
      if (!validCurrent) {
        await runtime.appendAudit(
          repos,
          actor,
          "auth.password.change",
          `user:${actor.user.id}`,
          "denied",
          { reason: "invalid_current_password" },
        );
        return c.json({ error: "Current password is incorrect" }, 401);
      }
    }

    const nextHash = await hashPassword(parsed.data.newPassword);
    await repos.auth.updateUser(actor.user.id, { passwordHash: nextHash });
    const nextAuthGeneration = await repos.auth.bumpAuthGeneration(actor.user.id);

    let revokedOtherSessions = 0;
    const now = nowIso();
    const sessionsToRevoke = actor.session
      ? (
          await repos.db
            .prepare("SELECT id FROM sessions WHERE user_id = ? AND id != ? AND revoked_at IS NULL")
            .bind(actor.user.id, actor.session.id)
            .all<{ id: string }>()
        ).results.map((r) => r.id)
      : (
          await repos.db
            .prepare("SELECT id FROM sessions WHERE user_id = ? AND revoked_at IS NULL")
            .bind(actor.user.id)
            .all<{ id: string }>()
        ).results.map((r) => r.id);

    if (actor.session) {
      const revokeRes = await repos.db
        .prepare(
          "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL",
        )
        .bind(now, actor.user.id, actor.session.id)
        .run();
      revokedOtherSessions = revokeRes.meta.changes ?? 0;

      // Advance the active caller session to the new auth_generation so the user stays signed in.
      await repos.db
        .prepare("UPDATE sessions SET auth_generation = ? WHERE id = ?")
        .bind(nextAuthGeneration, actor.session.id)
        .run();
    } else {
      revokedOtherSessions = await repos.auth.revokeAllUserSessions(actor.user.id);
    }

    const env = runtime.getEnv();
    await Promise.all(sessionsToRevoke.map((sid) => notifySessionRevoked(env, actor.user.id, sid)));

    await runtime.appendAudit(repos, actor, "auth.password.change", `user:${actor.user.id}`, "ok", {
      authGeneration: nextAuthGeneration,
      revokedOtherSessions,
    });

    return c.json({
      ok: true,
      authGeneration: nextAuthGeneration,
      revokedOtherSessions,
    });
  });

  // POST /api/v1/auth/recovery-email (with strict anti-lockout rule)
  app.post("/api/v1/auth/recovery-email", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (actor.kind !== "session" && actor.kind !== "demo") {
      return c.json({ error: "Interactive session required to update recovery email" }, 403);
    }

    const parsed = recoveryEmailSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid recovery email address", details: parsed.error.flatten() },
        400,
      );
    }

    const normalizedRecovery = parsed.data.recoveryEmail.trim().toLowerCase();
    const ownAddresses = new Set<string>([actor.user.email.trim().toLowerCase()]);
    const domains = await repos.mail.listDomains();
    const domainMap = new Map(domains.map((d) => [d.id, d.hostname.toLowerCase()]));
    const mailboxes = await repos.mail.listMailboxesForUser(actor.user.id);
    for (const mbx of mailboxes) {
      const host = domainMap.get(mbx.domainId);
      if (host) {
        ownAddresses.add(`${mbx.localPart.toLowerCase()}@${host}`);
      }
    }

    if (ownAddresses.has(normalizedRecovery)) {
      await runtime.appendAudit(
        repos,
        actor,
        "auth.recovery_email.update",
        `user:${actor.user.id}`,
        "denied",
        { reason: "anti_lockout_same_as_primary" },
      );
      return c.json(
        {
          error: "Anti-lockout policy: recovery email cannot match your primary account email",
          code: "RECOVERY_EMAIL_SAME_AS_PRIMARY",
        },
        400,
      );
    }

    await repos.auth.updateUser(actor.user.id, {
      recoveryEmail: normalizedRecovery,
      recoveryEmailVerified: false,
    });

    // SEC-09: Mint a 6-digit recovery verification challenge and enqueue delivery when ready
    const verificationCode = generateEmailOtp();
    const codeHash = await sha256Hex(verificationCode);
    const expiresAt = new Date(Date.now() + 10 * 60_000).toISOString();
    const challenge = await repos.auth.createEmailOtpChallenge({
      userId: actor.user.id,
      targetEmail: normalizedRecovery,
      purpose: "recovery_verify",
      loginTicketId: null,
      codeHash,
      maxAttempts: 5,
      expiresAt,
    });

    const env = runtime.getEnv();
    const isDemoMode = runtime.isDemoAllowed();
    const otpQueue = getEmailOtpQueue(env);
    const transports = await repos.ops.listOutboundTransports();
    const hasSendEmailBinding = Boolean((env as Record<string, unknown>).SEND_EMAIL);
    const hasReadyTransport =
      transports.some((t) => isOutboundTransportReady(t, env)) ||
      (transports.length === 0 && hasSendEmailBinding);

    let dispatched = false;
    if (otpQueue && hasReadyTransport) {
      const appName = env.TOWER_APP_NAME || "Cockpit Tower";
      await otpQueue.send({
        type: "email_otp",
        challengeId: challenge.id,
        userId: actor.user.id,
        to: normalizedRecovery,
        subject: `Verify your ${appName} recovery email`,
        textBody: `Your ${appName} recovery email verification code is ${verificationCode}. It expires in 10 minutes.`,
        purpose: "recovery_verify",
        expiresAt: challenge.expiresAt,
      });
      dispatched = true;
    }

    await runtime.appendAudit(
      repos,
      actor,
      "auth.recovery_email.update",
      `user:${actor.user.id}`,
      "ok",
      {
        recoveryEmailMasked: maskEmail(normalizedRecovery),
        verificationChallengeId: challenge.id,
        dispatched,
      },
    );

    return c.json({
      ok: true,
      recoveryEmail: normalizedRecovery,
      recoveryEmailVerified: false,
      verificationChallengeId: challenge.id,
      expiresAt: challenge.expiresAt,
      dispatched,
      ...(isDemoMode ? { devCode: verificationCode } : {}),
    });
  });

  // POST /api/v1/auth/recovery-email/verify (SEC-09: verify recovery email via 6-digit OTP)
  app.post("/api/v1/auth/recovery-email/verify", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor)) {
      return c.json({ error: "Interactive session required to verify recovery email" }, 403);
    }

    const parsed = verifyRecoveryEmailSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid recovery email verification payload", details: parsed.error.flatten() },
        400,
      );
    }

    const currentRecovery = actor.user.recoveryEmail?.trim().toLowerCase() ?? "";
    if (!currentRecovery) {
      return c.json({ error: "No recovery email is configured for this account" }, 400);
    }

    const challengeRow = await repos.db
      .prepare("SELECT target_email FROM email_otp_challenges WHERE id = ? AND user_id = ?")
      .bind(parsed.data.challengeId, actor.user.id)
      .first<{ target_email: string }>();
    if (!challengeRow || challengeRow.target_email.trim().toLowerCase() !== currentRecovery) {
      return c.json(
        { error: "Verification challenge does not match the current recovery email" },
        401,
      );
    }

    const verifyRes = await repos.auth.verifyAndConsumeEmailOtp(
      parsed.data.challengeId,
      await sha256Hex(parsed.data.code),
      {
        userId: actor.user.id,
        purpose: "recovery_verify",
      },
    );
    if (!verifyRes.ok) {
      await runtime.appendAudit(
        repos,
        actor,
        "auth.recovery_email.verify",
        `user:${actor.user.id}`,
        "denied",
        { reason: verifyRes.reason ?? "invalid_code" },
      );
      return c.json({ error: `Recovery email verification failed: ${verifyRes.reason}` }, 401);
    }

    const marked = await repos.auth.markRecoveryEmailVerified(actor.user.id, currentRecovery);
    if (!marked) {
      return c.json(
        { error: "Recovery email changed concurrently before verification completed" },
        409,
      );
    }

    await runtime.appendAudit(
      repos,
      actor,
      "auth.recovery_email.verify",
      `user:${actor.user.id}`,
      "ok",
      { recoveryEmailMasked: maskEmail(currentRecovery) },
    );

    return c.json({
      verified: true,
      recoveryEmail: currentRecovery,
      recoveryEmailVerified: true,
    });
  });

  // GET /api/v1/auth/passkeys
  app.get("/api/v1/auth/passkeys", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ passkeys: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);

    const passkeys = await repos.auth.listPasskeys(actor.user.id);
    return c.json({
      passkeys: passkeys.map((pk) => ({
        id: pk.id,
        credentialId: pk.credentialId,
        label: pk.label,
        name: pk.label,
        transports: pk.transports,
        authenticatorType: pk.transports.includes("internal") ? "platform" : "roaming",
        signCount: pk.signCount,
        lastUsedAt: pk.lastUsedAt,
        createdAt: pk.createdAt,
      })),
    });
  });

  const handleVerifiedPasskeyRegistration = async (
    c: Context,
    options: { allowDemoPlaceholder: boolean },
  ) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor)) {
      return c.json({ error: "Interactive session required to enroll passkeys" }, 403);
    }

    const parsed = createPasskeySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid passkey payload", details: parsed.error.flatten() }, 400);
    }

    const label = (
      parsed.data.label ??
      parsed.data.name ??
      (options.allowDemoPlaceholder ? "" : "Passkey")
    ).trim();
    if (!label) {
      return c.json({ error: "Passkey label or name is required" }, 400);
    }

    const rawCredentialId = (
      parsed.data.credentialId ??
      parsed.data.id ??
      parsed.data.rawId ??
      ""
    ).trim();
    const clientDataJSON = parsed.data.clientDataJSON ?? parsed.data.response?.clientDataJSON;
    const authenticatorData =
      parsed.data.authenticatorData ?? parsed.data.response?.authenticatorData;
    const attestationObject =
      parsed.data.attestationObject ?? parsed.data.response?.attestationObject;
    const callerPublicKeyInputs = [
      parsed.data.publicKeyJwk,
      parsed.data.publicKey,
      parsed.data.response?.publicKey,
      parsed.data.publicKeySpki,
      parsed.data.publicKeyCose,
    ].filter((value) => value !== undefined);

    const requireWebAuthnVerification =
      !options.allowDemoPlaceholder ||
      !runtime.isDemoAllowed() ||
      Boolean(
        clientDataJSON ||
          authenticatorData ||
          attestationObject ||
          parsed.data.publicKeyJwk ||
          parsed.data.publicKey ||
          parsed.data.publicKeySpki ||
          parsed.data.response,
      );

    let verifiedPublicKeyJson: string;
    let verifiedSignCount = parsed.data.signCount;
    let credentialId = rawCredentialId;

    if (requireWebAuthnVerification) {
      if (
        !parsed.data.challengeId ||
        !rawCredentialId ||
        !clientDataJSON ||
        (!attestationObject && !authenticatorData)
      ) {
        return c.json(
          {
            error:
              "WEBAUTHN_VERIFICATION_REQUIRED — use /api/v1/auth/passkeys/register/begin and /finish with attestationObject or authenticatorData",
            code: "WEBAUTHN_VERIFICATION_REQUIRED",
          },
          400,
        );
      }

      const activeChallenge = await repos.auth.getActivePasskeyChallenge(parsed.data.challengeId);
      if (activeChallenge?.mode !== "register" || activeChallenge.userId !== actor.user.id) {
        return c.json({ error: "Passkey registration challenge expired or already used" }, 401);
      }

      const clientRes = verifyClientDataJson(clientDataJSON, {
        type: "webauthn.create",
        challenge: activeChallenge.challenge,
        origin: activeChallenge.origin,
      });
      if (!clientRes.valid) {
        return c.json({ error: clientRes.error, code: "WEBAUTHN_VERIFICATION_FAILED" }, 400);
      }

      // SEC-09: Extract authenticatorData from CBOR attestationObject (or direct authenticatorData)
      // and bind credentialId + NIST P-256 public key cryptographically to attestedCredentialData.
      let authDataBytes: Uint8Array<ArrayBuffer>;
      try {
        const fromAttestation = attestationObject
          ? extractAuthDataFromAttestationObject(attestationObject)
          : null;
        const fromAuthDataParam = authenticatorData
          ? fromBase64Url(authenticatorData.trim())
          : null;
        if (
          fromAttestation &&
          fromAuthDataParam &&
          !constantTimeEqual(fromAttestation, fromAuthDataParam)
        ) {
          return c.json(
            {
              error: "authenticatorData does not match attestationObject.authData",
              code: "WEBAUTHN_VERIFICATION_FAILED",
            },
            400,
          );
        }
        const resolvedAuthData = fromAttestation ?? fromAuthDataParam;
        if (!resolvedAuthData || resolvedAuthData.byteLength < 55) {
          return c.json(
            {
              error:
                "authenticatorData must be at least 55 bytes and include attestedCredentialData",
              code: "WEBAUTHN_VERIFICATION_FAILED",
            },
            400,
          );
        }
        authDataBytes = resolvedAuthData;
      } catch (err) {
        return c.json(
          {
            error:
              err instanceof Error
                ? err.message
                : "Malformed WebAuthn attestationObject or authenticatorData",
            code: "WEBAUTHN_VERIFICATION_FAILED",
          },
          400,
        );
      }

      let parsedAuthData: ReturnType<typeof parseAuthenticatorData>;
      try {
        parsedAuthData = parseAuthenticatorData(authDataBytes);
      } catch (err) {
        return c.json(
          {
            error: err instanceof Error ? err.message : "Malformed authenticatorData",
            code: "WEBAUTHN_VERIFICATION_FAILED",
          },
          400,
        );
      }

      const rpOk = await verifyRpIdHash(parsedAuthData, activeChallenge.rpId);
      if (!rpOk) {
        return c.json(
          {
            error: "authenticatorData RP ID hash mismatch",
            code: "WEBAUTHN_VERIFICATION_FAILED",
          },
          400,
        );
      }
      if (!parsedAuthData.flags.up) {
        return c.json(
          {
            error: "Authenticator did not assert User Presence (UP)",
            code: "WEBAUTHN_VERIFICATION_FAILED",
          },
          400,
        );
      }
      if (!parsedAuthData.flags.at || !parsedAuthData.attestedCredentialData) {
        return c.json(
          {
            error: "Authenticator did not include Attested Credential Data (AT flag)",
            code: "WEBAUTHN_VERIFICATION_FAILED",
          },
          400,
        );
      }

      let suppliedCredIdBytes: Uint8Array<ArrayBuffer>;
      try {
        suppliedCredIdBytes = fromBase64Url(rawCredentialId);
      } catch {
        return c.json(
          {
            error: "Invalid base64url credentialId",
            code: "WEBAUTHN_VERIFICATION_FAILED",
          },
          400,
        );
      }

      const attestedCredId = parsedAuthData.attestedCredentialData.credentialId;
      if (
        attestedCredId.byteLength === 0 ||
        !constantTimeEqual(attestedCredId, suppliedCredIdBytes)
      ) {
        return c.json(
          {
            error: "credentialId does not match attestedCredentialData in authenticatorData",
            code: "WEBAUTHN_VERIFICATION_FAILED",
          },
          400,
        );
      }

      let attestedPublicKey: CanonicalP256Jwk;
      try {
        attestedPublicKey = await extractP256JwkFromCoseKeyBytes(
          parsedAuthData.attestedCredentialData.credentialPublicKeyBytes,
          parsedAuthData.flags.ed,
        );
      } catch (err) {
        return c.json(
          {
            error:
              err instanceof Error ? err.message : "Failed to parse attested COSE_Key public key",
            code: "WEBAUTHN_VERIFICATION_FAILED",
          },
          400,
        );
      }

      for (const rawKeyInput of callerPublicKeyInputs) {
        const suppliedKey = await parseAndNormalizeP256PublicKey(rawKeyInput);
        if (!suppliedKey || !canonicalP256KeysEqual(attestedPublicKey, suppliedKey)) {
          return c.json(
            {
              error: "Supplied public key does not match attested credential public key",
              code: "WEBAUTHN_VERIFICATION_FAILED",
            },
            400,
          );
        }
      }

      verifiedSignCount = parsedAuthData.signCount;

      const consumedChallenge = await repos.auth.consumePasskeyChallengeAtomic(
        parsed.data.challengeId,
        { mode: "register", userId: actor.user.id },
      );
      if (!consumedChallenge) {
        return c.json({ error: "Passkey registration challenge expired or already used" }, 401);
      }

      verifiedPublicKeyJson = JSON.stringify(attestedPublicKey);
    } else {
      // Explicit dev/demo mode only
      if (parsed.data.challengeId) {
        const consumedChallenge = await repos.auth.consumePasskeyChallengeAtomic(
          parsed.data.challengeId,
          { mode: "register", userId: actor.user.id },
        );
        if (!consumedChallenge) {
          return c.json({ error: "Passkey registration challenge expired or already used" }, 401);
        }
      }
      credentialId = rawCredentialId || generateOpaqueToken("cred", 24);
      verifiedPublicKeyJson = parsed.data.publicKeyCose ?? toBase64Url(randomBytes(32));
    }

    const existing = await repos.auth.getPasskeyByCredentialId(credentialId);
    if (existing) {
      return c.json({ error: "Passkey credentialId is already registered" }, 409);
    }

    const transports =
      parsed.data.transports ??
      parsed.data.response?.transports ??
      (parsed.data.authenticatorType === "roaming" ? ["usb", "nfc"] : ["internal", "hybrid"]);

    const created = await repos.auth.createPasskey({
      userId: actor.user.id,
      credentialId,
      publicKeyCose: verifiedPublicKeyJson,
      signCount: verifiedSignCount,
      transports,
      label,
    });

    await runtime.appendAudit(repos, actor, "auth.passkeys.create", `passkey:${created.id}`, "ok", {
      label: created.label,
      verified: requireWebAuthnVerification,
    });

    return c.json(
      {
        passkey: {
          id: created.id,
          credentialId: created.credentialId,
          label: created.label,
          name: created.label,
          transports: created.transports,
          authenticatorType: created.transports.includes("internal") ? "platform" : "roaming",
          signCount: created.signCount,
          lastUsedAt: created.lastUsedAt,
          createdAt: created.createdAt,
        },
      },
      201,
    );
  };

  // POST /api/v1/auth/passkeys (SEC-09: rejects placeholder writes outside explicit demo mode)
  app.post("/api/v1/auth/passkeys", async (c) =>
    handleVerifiedPasskeyRegistration(c, { allowDemoPlaceholder: true }),
  );

  // POST /api/v1/auth/passkeys/register/finish (always requires verified WebAuthn registration)
  app.post("/api/v1/auth/passkeys/register/finish", async (c) =>
    handleVerifiedPasskeyRegistration(c, { allowDemoPlaceholder: false }),
  );

  // DELETE /api/v1/auth/passkeys/:id
  app.delete("/api/v1/auth/passkeys/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (actor.kind !== "session" && actor.kind !== "demo") {
      return c.json({ error: "Interactive session required to delete passkeys" }, 403);
    }

    const passkeyId = c.req.param("id");
    const deleted = await repos.auth.deletePasskey(passkeyId, actor.user.id);
    if (!deleted) return c.json({ error: "Passkey not found" }, 404);

    await runtime.appendAudit(repos, actor, "auth.passkeys.delete", `passkey:${passkeyId}`);
    return c.json({ ok: true, deletedId: passkeyId });
  });

  const handlePasskeyBegin = async (c: Context, forcedMode?: "register" | "authenticate") => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const url = new URL(c.req.url);
    const rpId = url.hostname;
    const origin = url.origin;
    const body = (await c.req.json().catch(() => ({}))) as {
      mode?: "register" | "authenticate";
      email?: string;
      loginTicketId?: string;
      ticketId?: string;
      loginTicket?: string;
    };

    const actor = await runtime.resolveActor(c, repos);
    const mode = forcedMode ?? body.mode ?? (actor ? "register" : "authenticate");
    const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();

    if (mode === "register") {
      if (!actor) return c.json({ error: "Session required for passkey registration" }, 401);
      if (!requireInteractiveSession(actor)) {
        return c.json({ error: "Interactive session required for passkey registration" }, 403);
      }
      const existing = await repos.auth.listPasskeys(actor.user.id);
      const options = buildRegistrationOptions({
        rpId,
        rpName: runtime.getEnv().TOWER_APP_NAME || "Cockpit Tower",
        userId: actor.user.id,
        userName: actor.user.email,
        userDisplayName: actor.user.displayName,
        excludeCredentials: existing.map((p) => ({
          type: "public-key",
          id: p.credentialId,
        })),
      });
      const persisted = await repos.auth.createPasskeyChallenge({
        mode: "register",
        userId: actor.user.id,
        challenge: options.challenge,
        rpId,
        origin,
        expiresAt,
      });
      return c.json({ challengeId: persisted.id, mode, options });
    }

    let allowCredentials: Array<{ type: "public-key"; id: string }> = [];
    let userId: string | undefined;
    const suppliedTicketId = body.loginTicketId ?? body.ticketId ?? body.loginTicket;
    if (suppliedTicketId) {
      const ticket = await repos.auth.getActiveLoginTicket(suppliedTicketId);
      if (ticket) {
        userId = ticket.userId;
        const keys = await repos.auth.listPasskeys(ticket.userId);
        allowCredentials = keys.map((k) => ({ type: "public-key", id: k.credentialId }));
      }
    } else if (body.email) {
      const user = await repos.auth.getUserByEmail(body.email);
      if (user) {
        userId = user.id;
        const keys = await repos.auth.listPasskeys(user.id);
        allowCredentials = keys.map((k) => ({ type: "public-key", id: k.credentialId }));
      }
    } else if (actor) {
      userId = actor.user.id;
      const keys = await repos.auth.listPasskeys(actor.user.id);
      allowCredentials = keys.map((k) => ({ type: "public-key", id: k.credentialId }));
    }

    const options = buildAuthenticationOptions({ rpId, allowCredentials });
    const persisted = await repos.auth.createPasskeyChallenge({
      mode: "authenticate",
      userId: userId ?? null,
      challenge: options.challenge,
      rpId,
      origin,
      expiresAt,
    });
    return c.json({ challengeId: persisted.id, mode, options });
  };

  // POST /api/v1/auth/passkey/begin, /passkeys/register/begin, /passkeys/authenticate/begin
  app.post("/api/v1/auth/passkey/begin", async (c) => handlePasskeyBegin(c));
  app.post("/api/v1/auth/passkeys/register/begin", async (c) => handlePasskeyBegin(c, "register"));
  app.post("/api/v1/auth/passkeys/authenticate/begin", async (c) =>
    handlePasskeyBegin(c, "authenticate"),
  );

  // POST /api/v1/auth/passkeys/authenticate/finish (SEC-09: real WebAuthn ES256 assertion verification)
  app.post("/api/v1/auth/passkeys/authenticate/finish", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const body = (await c.req.json().catch(() => null)) as {
      challengeId?: string;
      credentialId?: string;
      id?: string;
      rawId?: string;
      clientDataJSON?: string;
      authenticatorData?: string;
      signature?: string;
      response?: {
        clientDataJSON?: string;
        authenticatorData?: string;
        signature?: string;
      };
      loginTicketId?: string;
      ticketId?: string;
      loginTicket?: string;
    } | null;

    const challengeId = body?.challengeId?.trim() ?? "";
    const credentialId = (body?.credentialId ?? body?.id ?? body?.rawId ?? "").trim();
    const clientDataJSON = body?.clientDataJSON ?? body?.response?.clientDataJSON ?? "";
    const authenticatorData = body?.authenticatorData ?? body?.response?.authenticatorData ?? "";
    const signature = body?.signature ?? body?.response?.signature ?? "";

    if (!challengeId || !credentialId || !clientDataJSON || !authenticatorData || !signature) {
      return c.json(
        {
          error:
            "challengeId, credentialId, clientDataJSON, authenticatorData, and signature are required",
          code: "WEBAUTHN_VERIFICATION_REQUIRED",
        },
        400,
      );
    }

    const challengeRow = await repos.auth.getActivePasskeyChallenge(challengeId);
    if (challengeRow?.mode !== "authenticate") {
      return c.json({ error: "Passkey authentication challenge expired or already used" }, 401);
    }

    const passkey = await repos.auth.getPasskeyByCredentialId(credentialId);
    if (!passkey) {
      return c.json({ error: "Unknown passkey credential" }, 401);
    }

    const user = await repos.auth.getUserById(passkey.userId);
    if (!user || user.disabled) {
      return c.json({ error: "Account unavailable" }, 401);
    }
    if (challengeRow.userId !== null && challengeRow.userId !== user.id) {
      return c.json({ error: "Passkey does not match authentication challenge user" }, 401);
    }

    const suppliedTicketId = (
      body?.loginTicketId ??
      body?.ticketId ??
      body?.loginTicket ??
      ""
    ).trim();
    let ticketAuthGeneration: number | undefined;
    if (suppliedTicketId) {
      const ticket = await repos.auth.getActiveLoginTicket(suppliedTicketId);
      if (!ticket || ticket.userId !== user.id || ticket.authGeneration !== user.authGeneration) {
        return c.json({ error: "Login ticket expired, consumed, or invalidated" }, 401);
      }
      ticketAuthGeneration = ticket.authGeneration;
    }

    const storedJwk = await parseAndNormalizeP256PublicKey(passkey.publicKeyCose);
    if (!storedJwk) {
      return c.json(
        {
          error: "Stored passkey does not contain a valid P-256 public key",
          code: "INVALID_PASSKEY_PUBLIC_KEY",
        },
        401,
      );
    }

    const assertion = await verifyWebAuthnAssertion({
      clientDataJSON,
      authenticatorData,
      signature,
      publicKey: storedJwk,
      expectedChallenge: challengeRow.challenge,
      expectedOrigin: challengeRow.origin,
      expectedRpId: challengeRow.rpId,
      expectedSignCount: passkey.signCount,
      requireUserVerification: true,
    });
    if (!assertion.valid) {
      await runtime.appendAudit(
        repos,
        null,
        "auth.passkeys.authenticate",
        `passkey:${passkey.id}`,
        "denied",
        { reason: assertion.error },
      );
      return c.json({ error: assertion.error, code: "WEBAUTHN_ASSERTION_FAILED" }, 401);
    }

    const consumedChallenge = await repos.auth.consumePasskeyChallengeAtomic(challengeId, {
      mode: "authenticate",
      ...(challengeRow.userId !== null ? { userId: user.id } : {}),
    });
    if (!consumedChallenge) {
      return c.json({ error: "Passkey authentication challenge expired or already used" }, 401);
    }

    await repos.auth.updatePasskeyUsage(passkey.id, assertion.newSignCount);

    const existingActor = await runtime.resolveActor(c, repos);
    const priorSession = existingActor?.session ?? null;

    let activeSession: SessionRecord;
    if (suppliedTicketId) {
      const consumedTicket = await repos.auth.consumeLoginTicketAtomic(
        suppliedTicketId,
        ticketAuthGeneration,
      );
      if (!consumedTicket) {
        return c.json({ error: "Login ticket expired, already consumed, or invalidated" }, 401);
      }
      activeSession = await mintFreshBrowserSession(c, runtime, repos, {
        user,
        mfaMethods: ["pwd", "hwk"],
        priorSession,
      });
    } else {
      const mergedMethods =
        priorSession && existingActor?.user.id === user.id
          ? Array.from(new Set([...priorSession.mfaMethods, "hwk"]))
          : ["hwk"];
      activeSession = await mintFreshBrowserSession(c, runtime, repos, {
        user,
        mfaMethods: mergedMethods,
        priorSession,
      });
    }

    await runtime.appendAudit(
      repos,
      {
        kind: "session",
        user,
        session: activeSession,
        scopes: new Set(),
        mailboxAllowlist: null,
        collectionGrants: null,
        mfaMethods: activeSession.mfaMethods,
      },
      "auth.passkeys.authenticate",
      `passkey:${passkey.id}`,
    );

    return c.json({
      verified: true,
      method: "passkey",
      user: {
        id: user.id,
        email: user.email,
        displayName: user.displayName,
        role: user.role,
      },
      session: {
        id: activeSession.id,
        expiresAt: activeSession.expiresAt,
        mfaMethods: activeSession.mfaMethods,
      },
    });
  });

  // POST /api/v1/auth/mfa/totp/enroll & POST /api/v1/auth/totp/setup (alias)
  const handleTotpEnroll = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos);
    if (!actor) return c.json({ error: "Browser session required for TOTP enrollment" }, 401);
    if (!requireInteractiveSession(actor)) {
      return c.json({ error: "Interactive session required for TOTP enrollment" }, 403);
    }

    const body = (await c.req.json().catch(() => ({}))) as { currentPassword?: string };
    const existingTotp = await repos.auth.getTotp(actor.user.id);
    if (existingTotp?.enabled) {
      if (actor.user.passwordHash && actor.user.passwordHash.trim().length > 0) {
        if (!body.currentPassword) {
          await runtime.appendAudit(
            repos,
            actor,
            "auth.mfa.totp.enroll",
            `user:${actor.user.id}`,
            "denied",
            { reason: "reauth_required" },
          );
          return c.json(
            {
              error: "Current password is required to re-enroll active TOTP",
              code: "REAUTH_REQUIRED",
            },
            403,
          );
        }
        const validPwd = await verifyPassword(body.currentPassword, actor.user.passwordHash);
        if (!validPwd) {
          await runtime.appendAudit(
            repos,
            actor,
            "auth.mfa.totp.enroll",
            `user:${actor.user.id}`,
            "denied",
            { reason: "invalid_current_password" },
          );
          return c.json({ error: "Current password is incorrect" }, 401);
        }
      } else {
        const sessionCreatedMs = actor.session ? Date.parse(actor.session.createdAt) : 0;
        const recentMfa =
          sessionCreatedMs > 0 &&
          Date.now() - sessionCreatedMs <= 10 * 60_000 &&
          (actor.mfaMethods.includes("hwk") || actor.mfaMethods.includes("otp"));
        if (!recentMfa) {
          return c.json(
            {
              error: "Recent multi-factor re-authentication is required to re-enroll active TOTP",
              code: "REAUTH_REQUIRED",
            },
            403,
          );
        }
      }
    }

    const secretBytes = randomBytes(20);
    const secretBase32 = base32Encode(secretBytes);
    const encKey = await runtime.getEncryptionKey();
    const sealed = await sealAesGcm(encKey, "kek_v1", secretBase32, `totp:${actor.user.id}`);

    const recoveryCodes = generateRecoveryCodes(8);
    const hashedCodes = await Promise.all(recoveryCodes.map((code) => sha256Hex(code)));

    await repos.auth.savePendingTotpEnrollment(actor.user.id, JSON.stringify(sealed), hashedCodes);

    const issuer = encodeURIComponent(runtime.getEnv().TOWER_APP_NAME || "Cockpit Tower");
    const account = encodeURIComponent(actor.user.email);
    const otpauthUri = `otpauth://totp/${issuer}:${account}?secret=${secretBase32}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;

    await runtime.appendAudit(repos, actor, "auth.mfa.totp.enroll", `user:${actor.user.id}`, "ok", {
      reEnrollment: Boolean(existingTotp?.enabled),
    });
    return c.json({ secretBase32, otpauthUri, recoveryCodes });
  };

  app.post("/api/v1/auth/mfa/totp/enroll", handleTotpEnroll);
  app.post("/api/v1/auth/totp/setup", handleTotpEnroll);

  // POST /api/v1/auth/mfa/totp/confirm
  app.post("/api/v1/auth/mfa/totp/confirm", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos);
    if (!actor) return c.json({ error: "Browser session required" }, 401);
    if (!requireInteractiveSession(actor)) {
      return c.json({ error: "Interactive session required" }, 403);
    }

    const body = (await c.req.json().catch(() => ({}))) as { code?: string };
    const code = (body.code ?? "").trim();
    if (!/^\d{6}$/.test(code)) {
      return c.json({ error: "A 6-digit TOTP code is required" }, 400);
    }

    const totp = await repos.auth.getTotp(actor.user.id);
    if (!totp) return c.json({ error: "TOTP enrollment has not been started" }, 404);

    const hasPending = Boolean(totp.pendingSecretEnvelopeJson);
    const candidateEnvelopeJson = hasPending
      ? totp.pendingSecretEnvelopeJson
      : !totp.enabled && totp.secretEnvelopeJson
        ? totp.secretEnvelopeJson
        : null;
    if (!candidateEnvelopeJson) {
      return c.json({ error: "No pending TOTP enrollment found" }, 404);
    }

    const secretBase32 = await runtime.openWithKekRing(
      candidateEnvelopeJson,
      `totp:${actor.user.id}`,
    );

    const nowMs = Date.now();
    const verification = await verifyTotpCodeDetailed(secretBase32, code, { nowMs });
    if (!verification.valid || verification.matchedStep === null) {
      return c.json({ error: "Invalid TOTP verification code" }, 401);
    }

    if (hasPending) {
      const activation = await repos.auth.activatePendingTotp(
        actor.user.id,
        undefined,
        verification.matchedStep,
        candidateEnvelopeJson,
      );
      if (!activation.activated) {
        return c.json(
          {
            error: "Pending TOTP enrollment changed concurrently; please retry confirmation",
            code: "TOTP_ENROLLMENT_CONFLICT",
          },
          409,
        );
      }
    } else {
      await repos.auth.enableTotp(actor.user.id, verification.matchedStep);
    }
    await runtime.appendAudit(repos, actor, "auth.mfa.totp.confirm", `user:${actor.user.id}`);

    return c.json({ enabled: true });
  });

  // POST /api/v1/auth/mfa/totp/disable
  app.post("/api/v1/auth/mfa/totp/disable", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos);
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor)) {
      return c.json({ error: "Interactive session required to disable TOTP" }, 403);
    }

    const parsed = totpDisableRequestSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid TOTP disable payload", details: parsed.error.flatten() },
        400,
      );
    }

    const totp = await repos.auth.getTotp(actor.user.id);
    if (!totp?.enabled) {
      return c.json({ error: "TOTP is not enabled for this account" }, 400);
    }

    // Require current password if user has one
    if (actor.user.passwordHash && actor.user.passwordHash.trim().length > 0) {
      if (!parsed.data.currentPassword) {
        return c.json({ error: "Current password is required to disable TOTP" }, 400);
      }
      const validPwd = await verifyPassword(parsed.data.currentPassword, actor.user.passwordHash);
      if (!validPwd) {
        await runtime.appendAudit(
          repos,
          actor,
          "auth.mfa.totp.disable",
          `user:${actor.user.id}`,
          "denied",
          { reason: "invalid_current_password" },
        );
        return c.json({ error: "Current password is incorrect" }, 401);
      }
    }

    // Require either valid TOTP code OR valid recovery code
    const code = parsed.data.code?.trim() ?? "";
    const recoveryCode = parsed.data.recoveryCode?.trim() ?? "";
    if (!code && !recoveryCode) {
      return c.json(
        { error: "A current TOTP code or recoveryCode is required to disable TOTP" },
        400,
      );
    }

    if (code) {
      const secretBase32 = await runtime.openWithKekRing(
        totp.secretEnvelopeJson,
        `totp:${actor.user.id}`,
      );
      const verification = await verifyTotpCodeDetailed(secretBase32, code, {
        nowMs: Date.now(),
        lastUsedStep: totp.lastUsedStep,
      });
      if (!verification.valid || verification.matchedStep === null) {
        return c.json({ error: "Invalid or already used TOTP code" }, 401);
      }
      const advanced = await repos.auth.consumeTotpStepAtomic(
        actor.user.id,
        verification.matchedStep,
      );
      if (!advanced) {
        return c.json({ error: "TOTP code already used (replay protection)" }, 401);
      }
    } else {
      const hashed = await sha256Hex(recoveryCode);
      const consumed = await repos.auth.consumeRecoveryCode(actor.user.id, hashed);
      if (!consumed) {
        return c.json({ error: "Invalid recovery code" }, 401);
      }
    }

    // Enforce mfaRequired policy: cannot disable TOTP if no passkeys remain
    if (actor.user.mfaRequired) {
      const passkeys = await repos.auth.listPasskeys(actor.user.id);
      if (passkeys.length === 0) {
        await runtime.appendAudit(
          repos,
          actor,
          "auth.mfa.totp.disable",
          `user:${actor.user.id}`,
          "denied",
          { reason: "mfa_required_last_factor" },
        );
        return c.json(
          {
            error: "Cannot disable TOTP while MFA is required and no passkeys remain enrolled",
            code: "MFA_REQUIRED_LAST_FACTOR",
          },
          403,
        );
      }
    }

    await repos.auth.disableTotp(actor.user.id);
    await runtime.appendAudit(repos, actor, "auth.mfa.totp.disable", `user:${actor.user.id}`);
    return c.json({ ok: true, enabled: false });
  });

  // POST /api/v1/auth/mfa/totp/recovery-codes/regenerate
  app.post("/api/v1/auth/mfa/totp/recovery-codes/regenerate", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos);
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor)) {
      return c.json({ error: "Interactive session required to regenerate recovery codes" }, 403);
    }

    const parsed = regenerateRecoveryRequestSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid recovery code regeneration payload", details: parsed.error.flatten() },
        400,
      );
    }

    const totp = await repos.auth.getTotp(actor.user.id);
    if (!totp?.enabled) {
      return c.json({ error: "TOTP is not enabled for this account" }, 400);
    }

    const hasPwdInput = Boolean(parsed.data.currentPassword);
    const hasTotpInput = Boolean(parsed.data.code);
    if (!hasPwdInput && !hasTotpInput) {
      return c.json(
        { error: "Current password or a valid TOTP code is required to regenerate recovery codes" },
        400,
      );
    }

    let verified = false;
    if (parsed.data.currentPassword) {
      if (!actor.user.passwordHash) {
        return c.json({ error: "Password verification is not available for this account" }, 400);
      }
      const validPwd = await verifyPassword(parsed.data.currentPassword, actor.user.passwordHash);
      if (!validPwd) {
        return c.json({ error: "Current password is incorrect" }, 401);
      }
      verified = true;
    }

    if (!verified && parsed.data.code) {
      const secretBase32 = await runtime.openWithKekRing(
        totp.secretEnvelopeJson,
        `totp:${actor.user.id}`,
      );
      const check = await verifyTotpCodeDetailed(secretBase32, parsed.data.code.trim(), {
        nowMs: Date.now(),
        lastUsedStep: totp.lastUsedStep,
      });
      if (!check.valid || check.matchedStep === null) {
        return c.json({ error: "Invalid or already used TOTP code" }, 401);
      }
      const advanced = await repos.auth.consumeTotpStepAtomic(actor.user.id, check.matchedStep);
      if (!advanced) {
        return c.json({ error: "TOTP code already used (replay protection)" }, 401);
      }
      verified = true;
    }

    if (!verified) {
      return c.json({ error: "Verification failed" }, 401);
    }

    const freshCodes = generateRecoveryCodes(8);
    const hashedCodes = await Promise.all(freshCodes.map((rc) => sha256Hex(rc)));
    const replaced = await repos.auth.replaceTotpRecoveryCodes(actor.user.id, hashedCodes);
    if (!replaced) {
      return c.json({ error: "Failed to replace recovery codes" }, 409);
    }

    await runtime.appendAudit(
      repos,
      actor,
      "auth.mfa.totp.recovery_codes.regenerate",
      `user:${actor.user.id}`,
    );

    return c.json({
      codes: freshCodes,
      recoveryCodes: freshCodes,
      remainingCount: freshCodes.length,
      generatedAt: nowIso(),
    });
  });

  // POST /api/v1/auth/mfa/email-otp/send
  app.post("/api/v1/auth/mfa/email-otp/send", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const body = (await c.req.json().catch(() => ({}))) as {
      loginTicketId?: string;
      ticketId?: string;
      loginTicket?: string;
      purpose?: string;
    };

    const resolvedActor = await runtime.resolveActor(c, repos);
    let targetUser: UserRecord | null = null;
    let boundLoginTicketId: string | null = null;
    const suppliedTicketId = body.loginTicketId ?? body.ticketId ?? body.loginTicket;
    if (suppliedTicketId) {
      const ticket = await repos.auth.getActiveLoginTicket(suppliedTicketId);
      if (ticket) {
        targetUser = await repos.auth.getUserById(ticket.userId);
        boundLoginTicketId = ticket.id;
      }
    } else {
      targetUser = resolvedActor?.user ?? null;
    }
    if (!targetUser) return c.json({ error: "Unauthorized" }, 401);

    // Anti-lockout guardrail: recovery email must be configured, verified, and distinct from primary inbox
    if (!targetUser.recoveryEmail || !targetUser.recoveryEmailVerified) {
      return c.json({ error: "A verified recovery email address is required for Email OTP" }, 422);
    }
    if (targetUser.recoveryEmail.trim().toLowerCase() === targetUser.email.trim().toLowerCase()) {
      return c.json(
        {
          error:
            "Anti-lockout policy: Email OTP cannot be delivered solely to the primary locked mailbox",
        },
        422,
      );
    }

    const env = runtime.getEnv();
    const isDemoMode = runtime.isDemoAllowed();
    const otpQueue = getEmailOtpQueue(env);
    const transports = await repos.ops.listOutboundTransports();
    const hasSendEmailBinding = Boolean((env as Record<string, unknown>).SEND_EMAIL);
    const hasReadyTransport =
      transports.some((t) => isOutboundTransportReady(t, env)) ||
      (transports.length === 0 && hasSendEmailBinding);

    // SEC-09: Outside explicit dev/demo mode, require BOTH OUTBOUND_MAIL_QUEUE AND at least one
    // ready outbound transport (e.g. SEND_EMAIL bound for edge_email, or configured SES/Resend)
    // so OTP challenges are never enqueued only to fail in the consumer.
    if (!isDemoMode && (!otpQueue || !hasReadyTransport)) {
      return c.json(
        {
          error: "Outbound mail delivery is not configured for Email OTP",
          code: "EMAIL_OTP_TRANSPORT_UNAVAILABLE",
        },
        503,
      );
    }

    const purpose = body.purpose?.trim() || (boundLoginTicketId ? "login" : "mfa");
    const code = generateEmailOtp();
    const codeHash = await sha256Hex(code);
    const expiresAt = new Date(Date.now() + 10 * 60_000).toISOString();
    const challenge = await repos.auth.createEmailOtpChallenge({
      userId: targetUser.id,
      targetEmail: targetUser.recoveryEmail,
      purpose,
      loginTicketId: boundLoginTicketId,
      codeHash,
      maxAttempts: 5,
      expiresAt,
    });

    let dispatched = false;
    if (otpQueue) {
      const appName = env.TOWER_APP_NAME || "Cockpit Tower";
      await otpQueue.send({
        type: "email_otp",
        challengeId: challenge.id,
        userId: targetUser.id,
        to: targetUser.recoveryEmail,
        subject: `${appName} verification code`,
        textBody: `Your ${appName} one-time verification code is ${code}. It expires in 10 minutes.`,
        purpose,
        expiresAt: challenge.expiresAt,
      });
      dispatched = true;
    }

    return c.json({
      challengeId: challenge.id,
      targetEmail: maskEmail(challenge.targetEmail),
      expiresAt: challenge.expiresAt,
      dispatched,
      ...(isDemoMode ? { devCode: code } : {}),
    });
  });

  // POST /api/v1/auth/mfa/verify & POST /api/v1/auth/login/mfa
  const handleMfaVerify = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const body = (await c.req.json().catch(() => ({}))) as {
      method?: "totp" | "recovery_code" | "email_otp";
      code?: string;
      loginTicketId?: string;
      ticketId?: string;
      loginTicket?: string;
      challengeId?: string;
      purpose?: string;
    };

    const method = body.method ?? (body.challengeId ? "email_otp" : "totp");
    const code = (body.code ?? "").trim();
    if (!code) return c.json({ error: "Verification code is required" }, 400);

    const resolvedActor = await runtime.resolveActor(c, repos);
    const priorSession = resolvedActor?.session ?? null;
    let user: UserRecord | null = null;
    let fromTicket = false;
    let activeTicketId: string | null = null;
    let ticketAuthGeneration: number | undefined;

    const suppliedTicketId = body.loginTicketId ?? body.ticketId ?? body.loginTicket;
    if (suppliedTicketId) {
      const ticket = await repos.auth.getActiveLoginTicket(suppliedTicketId);
      if (!ticket) {
        return c.json({ error: "Login ticket expired, consumed, or invalidated" }, 401);
      }
      user = await repos.auth.getUserById(ticket.userId);
      if (!user || user.disabled || user.authGeneration !== ticket.authGeneration) {
        return c.json({ error: "Login ticket invalidated" }, 401);
      }
      fromTicket = true;
      activeTicketId = ticket.id;
      ticketAuthGeneration = ticket.authGeneration;
    } else {
      user = resolvedActor?.user ?? null;
    }

    if (!user || user.disabled) {
      return c.json({ error: "Unauthorized" }, 401);
    }

    let amrTag = "otp";
    if (method === "totp") {
      const totp = await repos.auth.getTotp(user.id);
      if (!totp?.enabled) return c.json({ error: "TOTP is not enabled for this account" }, 400);
      const secretBase32 = await runtime.openWithKekRing(
        totp.secretEnvelopeJson,
        `totp:${user.id}`,
      );
      const nowMs = Date.now();
      const verification = await verifyTotpCodeDetailed(secretBase32, code, {
        nowMs,
        lastUsedStep: totp.lastUsedStep,
      });
      if (!verification.valid || verification.matchedStep === null) {
        return c.json({ error: "Invalid or already used TOTP code" }, 401);
      }

      const advanced = await repos.auth.consumeTotpStepAtomic(user.id, verification.matchedStep);
      if (!advanced) {
        return c.json({ error: "TOTP code already used (replay protection)" }, 401);
      }
      amrTag = "otp";
    } else if (method === "recovery_code") {
      const rawTotp = await repos.db
        .prepare("SELECT enabled, recovery_codes_json FROM user_totp WHERE user_id = ?")
        .bind(user.id)
        .first<{ enabled: number; recovery_codes_json: string }>();
      if (rawTotp?.enabled !== 1) {
        return c.json({ error: "Recovery codes are not enabled for this account" }, 400);
      }
      let currentCodes: string[] = [];
      try {
        currentCodes = JSON.parse(rawTotp.recovery_codes_json) as string[];
      } catch {
        currentCodes = [];
      }
      const hashed = await sha256Hex(code);
      const idx = currentCodes.indexOf(hashed);
      if (idx < 0) return c.json({ error: "Invalid recovery code" }, 401);
      const nextCodes = [...currentCodes.slice(0, idx), ...currentCodes.slice(idx + 1)];
      const consumed = await repos.auth.consumeRecoveryCodeAtomic(
        user.id,
        rawTotp.recovery_codes_json,
        JSON.stringify(nextCodes),
      );
      if (!consumed) return c.json({ error: "Recovery code already consumed" }, 401);
      amrTag = "otp";
    } else if (method === "email_otp") {
      if (!body.challengeId) {
        return c.json({ error: "challengeId is required for email_otp verification" }, 400);
      }
      const expectedPurpose = body.purpose?.trim() || (fromTicket ? "login" : "mfa");
      const res = await repos.auth.verifyAndConsumeEmailOtp(
        body.challengeId,
        await sha256Hex(code),
        {
          userId: user.id,
          purpose: expectedPurpose,
          loginTicketId: fromTicket ? activeTicketId : null,
        },
      );
      if (!res.ok) {
        return c.json({ error: `Email OTP verification failed: ${res.reason}` }, 401);
      }
      amrTag = "email";
    } else {
      return c.json({ error: "Unsupported MFA method" }, 400);
    }

    let activeSession: SessionRecord;
    if (fromTicket && activeTicketId) {
      const consumedTicket = await repos.auth.consumeLoginTicketAtomic(
        activeTicketId,
        ticketAuthGeneration,
      );
      if (!consumedTicket) {
        return c.json({ error: "Login ticket expired, already consumed, or invalidated" }, 401);
      }
      activeSession = await mintFreshBrowserSession(c, runtime, repos, {
        user,
        mfaMethods: ["pwd", amrTag],
        priorSession,
      });
    } else {
      const mergedMethods =
        priorSession && resolvedActor?.user.id === user.id
          ? Array.from(new Set([...priorSession.mfaMethods, amrTag]))
          : [amrTag];
      activeSession = await mintFreshBrowserSession(c, runtime, repos, {
        user,
        mfaMethods: mergedMethods,
        priorSession,
      });
    }

    await runtime.appendAudit(
      repos,
      {
        kind: "session",
        user,
        session: activeSession,
        scopes: new Set(),
        mailboxAllowlist: null,
        collectionGrants: null,
        mfaMethods: activeSession.mfaMethods,
      },
      "auth.mfa.verify",
      `method:${method}`,
    );

    return c.json({
      verified: true,
      method,
      user: { id: user.id, email: user.email, displayName: user.displayName, role: user.role },
      session: {
        id: activeSession.id,
        expiresAt: activeSession.expiresAt,
        mfaMethods: activeSession.mfaMethods,
      },
    });
  };

  app.post("/api/v1/auth/mfa/verify", handleMfaVerify);
  app.post("/api/v1/auth/login/mfa", handleMfaVerify);

  // GET /api/v1/connections/keys
  app.get("/api/v1/connections/keys", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ keys: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);

    const keys = await repos.auth.listApiKeys(actor.user.id);
    return c.json({
      keys: keys.map((k) => ({
        id: k.id,
        name: k.name,
        kind: k.kind,
        prefix: k.prefix,
        scopes: k.scopes,
        mailboxAllowlist: k.mailboxAllowlist,
        collectionGrants: k.collectionGrants,
        ipAllowlist: k.ipAllowlist,
        expiresAt: k.expiresAt,
        lastUsedAt: k.lastUsedAt,
        revokedAt: k.revokedAt,
        createdAt: k.createdAt,
      })),
    });
  });

  // POST /api/v1/connections/keys (Browser-only minting; finite scopes; default-deny 0-mailbox allowlist!)
  app.post("/api/v1/connections/keys", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);

    // Browser-only credential minting invariant (Module C.3)
    if (!requireInteractiveSession(actor)) {
      return c.json(
        { error: "Programmatic credentials cannot mint or widen other credentials" },
        403,
      );
    }

    const parsed = createConnectionKeySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid key payload", details: parsed.error.flatten() }, 400);
    }

    // Reject wildcards/unknown scopes (400) and scopes not held by the issuing principal (403)
    for (const scope of parsed.data.scopes) {
      if (scope.includes("*") || !VALID_SCOPE_SET.has(scope)) {
        return c.json({ error: `Invalid or wildcard scope rejected: ${scope}` }, 400);
      }
      if (!hasScope(actor, scope as TowerScope)) {
        await runtime.appendAudit(
          repos,
          actor,
          "connections.keys.create",
          `scope:${scope}`,
          "denied",
          { reason: "scope_not_held_by_issuer" },
        );
        return c.json(
          { error: `Cannot delegate scope not held by issuing principal: ${scope}` },
          403,
        );
      }
    }

    for (const mbxId of parsed.data.mailboxAllowlist) {
      const check = await resolveAuthorizedMailbox(repos, actor, mbxId, "read");
      if (check.error) {
        return c.json({ error: `Cannot delegate unauthorized mailbox: ${mbxId}` }, 403);
      }
    }

    const existingKeys = await repos.auth.listApiKeys(actor.user.id);
    const activeAgentKeys = existingKeys.filter(
      (k) => k.kind === "agent_api_key" && k.revokedAt === null,
    );
    if (
      parsed.data.kind === "agent_api_key" &&
      activeAgentKeys.length >= MAIL_LIMITS.maxAgentApiKeysPerUser
    ) {
      return c.json(
        { error: `Maximum of ${MAIL_LIMITS.maxAgentApiKeysPerUser} active Agent API keys reached` },
        422,
      );
    }

    const prefixTag = parsed.data.kind === "device_password" ? "twr_dev" : "twr_key";
    const rawSecret = generateOpaqueToken(prefixTag, 24);
    const secretHash = await sha256Hex(rawSecret);
    const prefix = rawSecret.slice(0, 14);
    const expiresAt = new Date(
      Date.now() + parsed.data.expiresInDays * 24 * 60 * 60 * 1000,
    ).toISOString();

    const created = await repos.auth.createApiKey({
      userId: actor.user.id,
      kind: parsed.data.kind,
      name: parsed.data.name,
      prefix,
      secretHash,
      scopes: parsed.data.scopes as TowerScope[],
      mailboxAllowlist: parsed.data.mailboxAllowlist,
      collectionGrants: parsed.data.collectionGrants,
      ipAllowlist: parsed.data.ipAllowlist,
      expiresAt,
    });

    await runtime.appendAudit(repos, actor, "connections.keys.create", `key:${created.id}`, "ok", {
      kind: created.kind,
      mailboxCount: created.mailboxAllowlist.length,
    });

    return c.json(
      {
        key: {
          id: created.id,
          name: created.name,
          kind: created.kind,
          prefix: created.prefix,
          scopes: created.scopes,
          mailboxAllowlist: created.mailboxAllowlist,
          collectionGrants: created.collectionGrants,
          expiresAt: created.expiresAt,
          createdAt: created.createdAt,
        },
        secret: rawSecret,
      },
      201,
    );
  });

  // DELETE /api/v1/connections/keys/:id
  app.delete("/api/v1/connections/keys/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor)) {
      return c.json({ error: "Interactive session required to revoke credentials" }, 403);
    }

    const keyId = c.req.param("id");
    const revoked = await repos.auth.revokeApiKey(keyId, actor.user.id);
    if (!revoked) return c.json({ error: "Key not found" }, 404);

    await runtime.appendAudit(repos, actor, "connections.keys.revoke", `key:${keyId}`);
    return c.json({ ok: true, revokedId: keyId });
  });

  // POST /api/v1/connections/keys/:id/rotate
  app.post("/api/v1/connections/keys/:id/rotate", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor)) {
      return c.json({ error: "Interactive session required to rotate credentials" }, 403);
    }

    const rawBody = await c.req.json().catch(() => ({}));
    const parsed = rotateKeyBodySchema.safeParse(rawBody ?? {});
    if (!parsed.success) {
      return c.json(
        { error: "Invalid key rotation payload", details: parsed.error.flatten() },
        400,
      );
    }

    const keyId = c.req.param("id");
    const keys = await repos.auth.listApiKeys(actor.user.id);
    const existing = keys.find((k) => k.id === keyId);
    const now = nowIso();
    if (!existing || existing.revokedAt || (existing.expiresAt && existing.expiresAt <= now)) {
      return c.json({ error: "Key not found" }, 404);
    }

    const prefixTag = existing.kind === "device_password" ? "twr_dev" : "twr_key";
    const rawSecret = generateOpaqueToken(prefixTag, 24);
    const newSecretHash = await sha256Hex(rawSecret);
    const newPrefix = rawSecret.slice(0, 14);
    const overlapHours = parsed.data.overlapHours;
    const overlapExpiresAt =
      overlapHours > 0 ? new Date(Date.now() + overlapHours * 3600_000).toISOString() : null;
    const previousSecretHash = overlapHours > 0 ? existing.secretHash : null;

    const updateRes = await repos.db
      .prepare(
        `UPDATE api_keys
         SET previous_secret_hash = ?,
             secret_hash = ?,
             prefix = ?,
             overlap_expires_at = ?
         WHERE id = ? AND user_id = ? AND revoked_at IS NULL`,
      )
      .bind(previousSecretHash, newSecretHash, newPrefix, overlapExpiresAt, keyId, actor.user.id)
      .run();
    if ((updateRes.meta.changes ?? 0) !== 1) {
      return c.json({ error: "Key not found" }, 404);
    }

    await runtime.appendAudit(repos, actor, "connections.keys.rotate", `key:${keyId}`, "ok", {
      overlapHours,
      overlapExpiresAt,
    });

    return c.json({
      key: {
        id: existing.id,
        name: existing.name,
        kind: existing.kind,
        prefix: newPrefix,
        scopes: existing.scopes,
        mailboxAllowlist: existing.mailboxAllowlist,
        collectionGrants: existing.collectionGrants,
        ipAllowlist: existing.ipAllowlist,
        expiresAt: existing.expiresAt,
        overlapExpiresAt,
        lastUsedAt: existing.lastUsedAt,
        createdAt: existing.createdAt,
      },
      secret: rawSecret,
      token: rawSecret,
      overlapExpiresAt,
    });
  });

  // ============================================================================
  // Admin Users & Organization Directory
  // ============================================================================

  // GET /api/v1/admin/users
  app.get("/api/v1/admin/users", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const limitParam = c.req.query("limit");
    const parsedLimit = limitParam ? Number.parseInt(limitParam, 10) : undefined;
    const limit =
      parsedLimit !== undefined && Number.isFinite(parsedLimit) && parsedLimit > 0
        ? parsedLimit
        : undefined;

    const users = await repos.auth.listUsers(limit);
    return c.json({ users: users.map(toSafeUserView) });
  });

  // PATCH /api/v1/admin/users/:id
  app.patch("/api/v1/admin/users/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    const actorRank = getRoleRank(actor.user.role);
    if (!requireInteractiveSession(actor) || actorRank < 40) {
      return c.json({ error: "Interactive administrative session required" }, 403);
    }

    const parsed = adminUpdateUserSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid user update payload", details: parsed.error.flatten() }, 400);
    }

    const targetId = c.req.param("id");
    if (parsed.data.disabled === true && targetId === actor.user.id) {
      await runtime.appendAudit(repos, actor, "admin.users.update", `user:${targetId}`, "denied", {
        reason: "self_disable_forbidden",
      });
      return c.json(
        {
          error: "Administrators cannot disable their own account",
          code: "SELF_DISABLE_FORBIDDEN",
        },
        400,
      );
    }

    const existing = await repos.auth.getUserById(targetId);
    if (!existing) {
      return c.json({ error: "User not found" }, 404);
    }

    const targetRank = getRoleRank(existing.role);
    const requestedRoleRank = parsed.data.role !== undefined ? getRoleRank(parsed.data.role) : null;

    // Rank-based RBAC ladder: non-super_admin cannot modify equal/higher-rank users or assign roles >= own rank
    if (actorRank < 100) {
      if (targetRank >= actorRank) {
        await runtime.appendAudit(
          repos,
          actor,
          "admin.users.update",
          `user:${targetId}`,
          "denied",
          { reason: "rbac_target_rank_insufficient", actorRank, targetRank },
        );
        return c.json(
          {
            error: "Insufficient role rank to modify a user of equal or higher privilege",
            code: "RBAC_RANK_INSUFFICIENT",
          },
          403,
        );
      }
      if (requestedRoleRank !== null && requestedRoleRank >= actorRank) {
        await runtime.appendAudit(
          repos,
          actor,
          "admin.users.update",
          `user:${targetId}`,
          "denied",
          { reason: "rbac_assigned_role_too_high", actorRank, requestedRoleRank },
        );
        return c.json(
          {
            error: "Insufficient role rank to assign a role equal to or above your own rank",
            code: "RBAC_RANK_INSUFFICIENT",
          },
          403,
        );
      }
    }

    const isDemotingSuperAdmin =
      existing.role === "super_admin" &&
      parsed.data.role !== undefined &&
      parsed.data.role !== "super_admin";
    const isDisabling = parsed.data.disabled === true;

    // Bootstrap admin protection: nobody (not even another super_admin) can demote or disable bootstrap admin
    if (existing.isBootstrapAdmin && (isDemotingSuperAdmin || isDisabling)) {
      await runtime.appendAudit(repos, actor, "admin.users.update", `user:${targetId}`, "denied", {
        reason: "bootstrap_admin_protected",
      });
      return c.json(
        {
          error: "The bootstrap administrator account cannot be demoted or disabled",
          code: "BOOTSTRAP_ADMIN_PROTECTED",
        },
        403,
      );
    }

    // Last active super_admin protection
    if (
      existing.role === "super_admin" &&
      !existing.disabled &&
      (isDemotingSuperAdmin || isDisabling)
    ) {
      const activeSuperAdmins = await repos.auth.countActiveSuperAdmins();
      if (activeSuperAdmins <= 1) {
        await runtime.appendAudit(
          repos,
          actor,
          "admin.users.update",
          `user:${targetId}`,
          "denied",
          { reason: "last_super_admin_protected" },
        );
        return c.json(
          {
            error: "Cannot demote or disable the last active super_admin",
            code: "LAST_SUPER_ADMIN_PROTECTED",
          },
          403,
        );
      }
    }

    // Protect idpManaged users' email/displayName from conflicting local edits unless localOverride=true
    const changingEmail =
      parsed.data.email !== undefined &&
      parsed.data.email.trim().toLowerCase() !== existing.email.trim().toLowerCase();
    const changingDisplayName =
      parsed.data.displayName !== undefined &&
      parsed.data.displayName.trim() !== existing.displayName;
    if (
      existing.idpManaged &&
      (changingEmail || changingDisplayName) &&
      !parsed.data.localOverride
    ) {
      await runtime.appendAudit(repos, actor, "admin.users.update", `user:${targetId}`, "denied", {
        reason: "idp_managed_fields_protected",
      });
      return c.json(
        {
          error:
            "email and displayName are managed by an external identity provider; set localOverride=true to force local edit",
          code: "IDP_MANAGED_FIELD_PROTECTED",
        },
        403,
      );
    }

    const mergedDirectoryFields = { ...existing.directoryFields };
    if (parsed.data.directoryDepartment !== undefined) {
      mergedDirectoryFields.department = parsed.data.directoryDepartment;
    }
    if (parsed.data.directoryTitle !== undefined) {
      mergedDirectoryFields.title = parsed.data.directoryTitle;
    }

    const updated = await repos.auth.updateUserAdmin(targetId, {
      email: parsed.data.email,
      displayName: parsed.data.displayName,
      role: parsed.data.role,
      disabled: parsed.data.disabled,
      mfaRequired: parsed.data.mfaRequired,
      directoryOptIn: parsed.data.directoryOptIn,
      directoryFields: mergedDirectoryFields,
    });
    if (!updated) {
      return c.json({ error: "User not found" }, 404);
    }

    if (parsed.data.disabled === true && !existing.disabled) {
      const activeSessions = await repos.auth.listActiveSessions(targetId);
      await repos.auth.disableUserAndRevokeAllCredentials(targetId);
      const env = runtime.getEnv();
      await Promise.all(activeSessions.map((s) => notifySessionRevoked(env, targetId, s.id)));
    }

    const latest = (await repos.auth.getUserById(targetId)) ?? updated;
    await runtime.appendAudit(repos, actor, "admin.users.update", `user:${targetId}`, "ok", {
      role: latest.role,
      disabled: latest.disabled,
      mfaRequired: latest.mfaRequired,
      directoryOptIn: latest.directoryOptIn,
    });

    return c.json({ user: toSafeUserView(latest) });
  });

  // GET /api/v1/admin/users/:id/effective-capabilities
  app.get("/api/v1/admin/users/:id/effective-capabilities", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    const actorRank = getRoleRank(actor.user.role);
    if (!requireInteractiveSession(actor) || actorRank < 40) {
      return c.json({ error: "Interactive administrative session required" }, 403);
    }

    const targetId = c.req.param("id");
    const targetUser = await repos.auth.getUserById(targetId);
    if (!targetUser) {
      return c.json({ error: "User not found" }, 404);
    }

    const rank = getRoleRank(targetUser.role);
    const scopes = Array.from(getScopesForRole(targetUser.role));
    const [mailboxes, allDomains, totp, passkeys] = await Promise.all([
      repos.mail.listMailboxesForUser(targetUser.id),
      repos.mail.listDomains(),
      repos.auth.getTotp(targetUser.id),
      repos.auth.listPasskeys(targetUser.id),
    ]);

    const ownedDomainIds = new Set(
      mailboxes.filter((m) => m.ownerUserId === targetUser.id).map((m) => m.domainId),
    );
    const managedDomains =
      rank >= 80 ? allDomains : allDomains.filter((d) => ownedDomainIds.has(d.id));

    return c.json({
      userId: targetUser.id,
      email: targetUser.email,
      role: targetUser.role,
      rank,
      isBootstrapAdmin: targetUser.isBootstrapAdmin,
      disabled: targetUser.disabled,
      idpManaged: targetUser.idpManaged,
      scopes,
      managedDomains: managedDomains.map((d) => ({
        id: d.id,
        hostname: d.hostname,
        status: d.status,
      })),
      managedMailboxes: mailboxes.map((m) => ({
        id: m.id,
        localPart: m.localPart,
        domainId: m.domainId,
        ownerUserId: m.ownerUserId,
        disabled: m.disabled,
      })),
      mfa: {
        required: targetUser.mfaRequired,
        totpEnabled: Boolean(totp?.enabled),
        passkeyCount: passkeys.length,
        enrolled: Boolean(totp?.enabled) || passkeys.length > 0,
      },
    });
  });

  // POST /api/v1/admin/emergency/revoke-all (Interactive super_admin ONLY)
  app.post("/api/v1/admin/emergency/revoke-all", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos);
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor) || actor.user.role !== "super_admin") {
      await runtime.appendAudit(repos, actor, "admin.emergency.revoke_all", "org:all", "denied", {
        reason: "super_admin_interactive_required",
      });
      return c.json(
        { error: "Interactive super_admin session required for emergency revoke-all" },
        403,
      );
    }

    const parsed = emergencyRevokeAllSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid emergency revoke-all payload", details: parsed.error.flatten() },
        400,
      );
    }

    const [totp, passkeys] = await Promise.all([
      repos.auth.getTotp(actor.user.id),
      repos.auth.listPasskeys(actor.user.id),
    ]);
    const hasMfa = Boolean(totp?.enabled) || passkeys.length > 0;
    const suppliedProofId = (
      parsed.data.stepUpProof ??
      parsed.data.stepUpProofId ??
      c.req.header("X-Tower-Step-Up-Proof") ??
      ""
    ).trim();

    if (suppliedProofId) {
      const consumed = actor.session
        ? await repos.auth.consumeStepUpProof(
            suppliedProofId,
            actor.user.id,
            "emergency_revoke_all",
            {
              sessionId: actor.session.id,
              ...(hasMfa ? { allowedMethods: ["passkey", "totp"] } : {}),
            },
          )
        : false;
      if (!consumed) {
        await runtime.appendAudit(repos, actor, "admin.emergency.revoke_all", "org:all", "denied", {
          reason: "invalid_step_up_proof",
        });
        return c.json(
          {
            error: "Valid step-up proof for emergency_revoke_all is required",
            code: "INVALID_STEP_UP_PROOF",
          },
          403,
        );
      }
    } else if (hasMfa) {
      await runtime.appendAudit(repos, actor, "admin.emergency.revoke_all", "org:all", "denied", {
        reason: "step_up_required",
      });
      return c.json(
        {
          error: "Step-up verification proof is required for accounts with MFA enrolled",
          code: "STEP_UP_REQUIRED",
        },
        403,
      );
    } else {
      if (parsed.data.confirmPhrase !== "REVOKE ALL") {
        return c.json(
          {
            error: 'confirmPhrase must equal "REVOKE ALL" when no step-up proof is supplied',
            code: "CONFIRMATION_REQUIRED",
          },
          400,
        );
      }
      if (!parsed.data.password || !actor.user.passwordHash) {
        return c.json(
          { error: "Password re-verification is required", code: "REAUTH_REQUIRED" },
          401,
        );
      }
      const validPwd = await verifyPassword(parsed.data.password, actor.user.passwordHash);
      if (!validPwd) {
        await runtime.appendAudit(repos, actor, "admin.emergency.revoke_all", "org:all", "denied", {
          reason: "invalid_password",
        });
        return c.json({ error: "Invalid password" }, 401);
      }
    }

    const keepSessionId = parsed.data.keepCurrentSession ? (actor.session?.id ?? null) : null;
    const { results: activeSessionRows } = await repos.db
      .prepare("SELECT id, user_id FROM sessions WHERE revoked_at IS NULL")
      .all<{ id: string; user_id: string }>();

    const counts = await repos.auth.emergencyRevokeAll({
      keepSessionId,
      callerUserId: actor.user.id,
    });

    const env = runtime.getEnv();
    await Promise.all(
      activeSessionRows
        .filter((s) => s.id !== keepSessionId)
        .map((s) => notifySessionRevoked(env, s.user_id, s.id)),
    );

    if (!keepSessionId) {
      clearSessionCookie(c, env);
    }

    await runtime.appendAudit(repos, actor, "admin.emergency.revoke_all", "org:all", "ok", {
      keepCurrentSession: Boolean(keepSessionId),
      ...counts,
    });

    return c.json({
      ok: true,
      keptCurrentSession: Boolean(keepSessionId),
      ...counts,
    });
  });

  // POST /api/v1/admin/break-glass/ip-reset (Unauthenticated emergency IP allowlist recovery)
  app.post("/api/v1/admin/break-glass/ip-reset", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const env = runtime.getEnv();
    const envRec = env as Record<string, unknown>;
    const configuredBootstrapSecret =
      typeof envRec.TOWER_BOOTSTRAP_SECRET === "string" ? envRec.TOWER_BOOTSTRAP_SECRET.trim() : "";
    if (!configuredBootstrapSecret) {
      return c.json(
        {
          error: "TOWER_BOOTSTRAP_SECRET is not configured",
          code: "BOOTSTRAP_SECRET_UNCONFIGURED",
        },
        503,
      );
    }

    const parsed = breakGlassIpResetRouteSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid break-glass IP reset payload", details: parsed.error.flatten() },
        400,
      );
    }

    const normalizedEmail = parsed.data.email.trim().toLowerCase();
    const clientIp = extractTrustedClientIp(c, env) ?? "unknown";
    const ipLimit = await repos.auth.consumeAuthRateLimit(
      `break_glass:ip:${await sha256Hex(clientIp)}`,
      5,
      15 * 60_000,
    );
    if (!ipLimit.allowed) {
      await runtime.appendAudit(
        repos,
        null,
        "admin.break_glass.ip_reset",
        normalizedEmail,
        "denied",
        { reason: "rate_limited_ip" },
      );
      c.header("Retry-After", String(ipLimit.retryAfterSeconds));
      return c.json(
        {
          error: "Too many break-glass recovery attempts. Please try again later.",
          code: "RATE_LIMITED",
        },
        429,
      );
    }

    const emailLimit = await repos.auth.consumeAuthRateLimit(
      `break_glass:email:${await sha256Hex(normalizedEmail)}`,
      5,
      15 * 60_000,
    );
    if (!emailLimit.allowed) {
      await runtime.appendAudit(
        repos,
        null,
        "admin.break_glass.ip_reset",
        normalizedEmail,
        "denied",
        { reason: "rate_limited_email" },
      );
      c.header("Retry-After", String(emailLimit.retryAfterSeconds));
      return c.json(
        {
          error: "Too many break-glass recovery attempts. Please try again later.",
          code: "RATE_LIMITED",
        },
        429,
      );
    }

    // JSON bootstrapSecret is primary; X-Tower-Bootstrap-Secret header is ONLY a fallback when JSON field is absent
    const jsonSecret = parsed.data.bootstrapSecret;
    const providedSecret = (
      jsonSecret !== undefined ? jsonSecret : (c.req.header("X-Tower-Bootstrap-Secret") ?? "")
    ).trim();
    if (!providedSecret) {
      return c.json(
        {
          error: "bootstrapSecret is required in JSON body or X-Tower-Bootstrap-Secret header",
          code: "BOOTSTRAP_SECRET_REQUIRED",
        },
        400,
      );
    }
    if (
      !constantTimeEqual(
        utf8Encoder.encode(providedSecret),
        utf8Encoder.encode(configuredBootstrapSecret),
      )
    ) {
      await runtime.appendAudit(
        repos,
        null,
        "admin.break_glass.ip_reset",
        "invalid_bootstrap_secret",
        "denied",
      );
      return c.json({ error: "Invalid bootstrap secret" }, 403);
    }

    const user = await repos.auth.getUserByEmail(normalizedEmail);
    const suppliedPassword = parsed.data.password ?? "";
    if (user && !user.disabled && user.isBootstrapAdmin && !user.passwordHash) {
      await verifyPassword(suppliedPassword || "break-glass-dummy", DUMMY_PASSWORD_HASH);
      await runtime.appendAudit(
        repos,
        null,
        "admin.break_glass.ip_reset",
        `user:${user.id}`,
        "denied",
        { reason: "break_glass_password_required" },
      );
      return c.json(
        {
          error: "Break-glass IP reset requires a local password on the bootstrap admin account",
          code: "BREAK_GLASS_PASSWORD_REQUIRED",
        },
        403,
      );
    }

    let validPassword = false;
    if (user && !user.disabled && user.isBootstrapAdmin && user.passwordHash && suppliedPassword) {
      validPassword = await verifyPassword(suppliedPassword, user.passwordHash);
    } else {
      await verifyPassword(suppliedPassword || "break-glass-dummy", DUMMY_PASSWORD_HASH);
      validPassword = false;
    }

    if (!user?.isBootstrapAdmin || !validPassword) {
      await runtime.appendAudit(
        repos,
        null,
        "admin.break_glass.ip_reset",
        normalizedEmail,
        "denied",
        { reason: "invalid_bootstrap_admin_credentials" },
      );
      return c.json({ error: "Invalid bootstrap admin credentials" }, 401);
    }

    const totp = await repos.auth.getTotp(user.id);
    if (totp?.enabled) {
      const code = (parsed.data.totpCode ?? parsed.data.totp ?? "").trim();
      if (!code) {
        await runtime.appendAudit(
          repos,
          null,
          "admin.break_glass.ip_reset",
          `user:${user.id}`,
          "denied",
          { reason: "totp_required" },
        );
        return c.json({ error: "TOTP code is required for break-glass IP reset" }, 401);
      }
      const secretBase32 = await runtime.openWithKekRing(
        totp.secretEnvelopeJson,
        `totp:${user.id}`,
      );
      const verification = await verifyTotpCodeDetailed(secretBase32, code, {
        nowMs: Date.now(),
        lastUsedStep: totp.lastUsedStep,
      });
      if (!verification.valid || verification.matchedStep === null) {
        await runtime.appendAudit(
          repos,
          null,
          "admin.break_glass.ip_reset",
          `user:${user.id}`,
          "denied",
          { reason: "invalid_totp" },
        );
        return c.json({ error: "Invalid or already used TOTP code" }, 401);
      }
      const advanced = await repos.auth.consumeTotpStepAtomic(user.id, verification.matchedStep);
      if (!advanced) {
        return c.json({ error: "TOTP code already used (replay protection)" }, 401);
      }
    }

    const resetResult = await repos.auth.resetOrgAdminIpAllowlists({
      clearExisting: parsed.data.clearExisting,
      allowCidr: parsed.data.allowCidr ?? null,
      createdByUserId: user.id,
    });

    await runtime.appendAudit(
      repos,
      {
        kind: "session",
        user,
        scopes: getScopesForRole(user.role),
        mailboxAllowlist: null,
        collectionGrants: null,
        mfaMethods: totp?.enabled ? ["pwd", "otp"] : ["pwd"],
      },
      "admin.break_glass.ip_reset",
      "ip_allowlists:org_admin",
      "ok",
      {
        clearedCount: resetResult.clearedCount,
        addedCidr: resetResult.addedCidr,
        clearExisting: parsed.data.clearExisting,
      },
    );

    return c.json({
      ok: true,
      clearedCount: resetResult.clearedCount,
      addedCidr: resetResult.addedCidr,
    });
  });

  // GET /api/v1/directory
  app.get("/api/v1/directory", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ users: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);

    const q = c.req.query("q");
    const users = await repos.auth.listDirectoryUsers(q);
    return c.json({
      users: users.map((u) => ({
        id: u.id,
        email: u.email,
        displayName: u.displayName,
        avatarUrl: u.avatarUrl,
        role: u.role,
        directoryFields: u.directoryFields,
      })),
    });
  });

  // ============================================================================
  // Account Invites
  // ============================================================================

  // GET /api/v1/admin/invites
  app.get("/api/v1/admin/invites", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const now = nowIso();
    const invites = await repos.auth.listInvites();
    return c.json({
      invites: invites.map((inv) => ({
        id: inv.id,
        email: inv.email,
        displayName: inv.displayName,
        role: inv.role,
        roles: [inv.role],
        mfaRequired: inv.mfaRequired,
        invitedByUserId: inv.invitedByUserId,
        status: inv.acceptedAt ? "accepted" : inv.expiresAt <= now ? "expired" : "pending",
        expiresAt: inv.expiresAt,
        acceptedAt: inv.acceptedAt,
        acceptedUserId: inv.acceptedUserId,
        createdAt: inv.createdAt,
      })),
    });
  });

  // POST /api/v1/admin/invites
  app.post("/api/v1/admin/invites", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    const actorRank = getRoleRank(actor.user.role);
    if (!requireInteractiveSession(actor) || actorRank < 40) {
      return c.json({ error: "Interactive administrative session required" }, 403);
    }

    const rawBody = await c.req.json().catch(() => null);
    const normalizedBody =
      rawBody &&
      typeof rawBody === "object" &&
      !Array.isArray(rawBody) &&
      !("roles" in rawBody) &&
      typeof (rawBody as Record<string, unknown>).role === "string"
        ? {
            ...(rawBody as Record<string, unknown>),
            roles: [(rawBody as Record<string, unknown>).role],
          }
        : rawBody;

    const parsed = createAccountInviteSchema.safeParse(normalizedBody);
    if (!parsed.success) {
      return c.json({ error: "Invalid invite payload", details: parsed.error.flatten() }, 400);
    }

    const role = parsed.data.roles[0] ?? "user";
    if (actorRank < 100 && getRoleRank(role) >= actorRank) {
      await runtime.appendAudit(repos, actor, "admin.invites.create", `role:${role}`, "denied", {
        reason: "rbac_assigned_role_too_high",
      });
      return c.json(
        {
          error: "Insufficient role rank to invite a user with equal or higher privilege",
          code: "RBAC_RANK_INSUFFICIENT",
        },
        403,
      );
    }

    const normalizedEmail = parsed.data.email.trim().toLowerCase();
    if (await isEmailErasedReserved(runtime, repos, normalizedEmail)) {
      await runtime.appendAudit(
        repos,
        actor,
        "admin.invites.create",
        `email:${maskEmail(normalizedEmail)}`,
        "denied",
        { reason: "address_erased_reserved" },
      );
      return c.json(
        {
          error: "This email address is reserved following GDPR erasure",
          code: "ADDRESS_ERASED_RESERVED",
        },
        409,
      );
    }

    const existingUser = await repos.auth.getUserByEmail(normalizedEmail);
    if (existingUser) {
      return c.json({ error: "A user with this email already exists" }, 409);
    }

    const rawToken = generateOpaqueToken("inv", 24);
    const tokenHash = await sha256Hex(rawToken);
    const expiresAt = new Date(Date.now() + parsed.data.expiresInHours * 3600_000).toISOString();

    const invite = await repos.auth.createInvite({
      email: normalizedEmail,
      displayName: parsed.data.displayName,
      role,
      mfaRequired: parsed.data.mfaRequired,
      tokenHash,
      invitedByUserId: actor.user.id,
      expiresAt,
    });

    const origin = new URL(c.req.url).origin;
    const inviteUrl = `${origin}/invite/${rawToken}`;

    const env = runtime.getEnv();
    const mailQueue = getEmailOtpQueue(env);
    const transports = await repos.ops.listOutboundTransports();
    const hasSendEmailBinding = Boolean((env as Record<string, unknown>).SEND_EMAIL);
    const hasReadyTransport =
      transports.some((t) => isOutboundTransportReady(t, env)) ||
      (transports.length === 0 && hasSendEmailBinding);
    let dispatched = false;
    if (mailQueue && hasReadyTransport) {
      const appName = env.TOWER_APP_NAME || "Cockpit Tower";
      await mailQueue.send({
        type: "email_otp",
        challengeId: invite.id,
        userId: actor.user.id,
        to: normalizedEmail,
        subject: `You have been invited to ${appName}`,
        textBody: `You have been invited to join ${appName}. Accept your invitation here: ${inviteUrl}\n\nThis invitation expires at ${invite.expiresAt}.`,
        purpose: "account_invite",
        expiresAt: invite.expiresAt,
      });
      dispatched = true;
    }

    await runtime.appendAudit(repos, actor, "admin.invites.create", `invite:${invite.id}`, "ok", {
      role: invite.role,
      mfaRequired: invite.mfaRequired,
      dispatched,
    });

    return c.json(
      {
        invite: {
          id: invite.id,
          email: invite.email,
          displayName: invite.displayName,
          role: invite.role,
          roles: [invite.role],
          mfaRequired: invite.mfaRequired,
          invitedByUserId: invite.invitedByUserId,
          status: "pending" as const,
          expiresAt: invite.expiresAt,
          createdAt: invite.createdAt,
        },
        token: rawToken,
        inviteUrl,
        dispatched,
      },
      201,
    );
  });

  // DELETE /api/v1/admin/invites/:id
  app.delete("/api/v1/admin/invites/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const inviteId = c.req.param("id");
    const revoked = await repos.auth.revokeInvite(inviteId);
    if (!revoked) {
      return c.json({ error: "Invite not found or already accepted" }, 404);
    }

    await runtime.appendAudit(repos, actor, "admin.invites.revoke", `invite:${inviteId}`);
    return c.json({ ok: true, revokedId: inviteId });
  });

  // GET /api/v1/auth/invite/:token (public)
  app.get("/api/v1/auth/invite/:token", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const rawToken = (c.req.param("token") ?? "").trim();
    if (rawToken.length < 16) {
      return c.json({ error: "Invite not found" }, 404);
    }

    const tokenHash = await sha256Hex(rawToken);
    const invite = await repos.auth.getInviteByTokenHash(tokenHash);
    if (!invite) {
      return c.json({ error: "Invite not found" }, 404);
    }
    if (invite.acceptedAt) {
      return c.json({ error: "Invite has already been accepted", code: "INVITE_ACCEPTED" }, 409);
    }
    if (invite.expiresAt <= nowIso()) {
      return c.json({ error: "Invite has expired", code: "INVITE_EXPIRED" }, 410);
    }

    return c.json({
      email: invite.email,
      displayName: invite.displayName,
      role: invite.role,
      mfaRequired: invite.mfaRequired,
      expiresAt: invite.expiresAt,
    });
  });

  // POST /api/v1/auth/invite/accept (public)
  app.post("/api/v1/auth/invite/accept", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const parsed = acceptAccountInviteSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid invite acceptance payload", details: parsed.error.flatten() },
        400,
      );
    }

    const tokenHash = await sha256Hex(parsed.data.token.trim());
    const invite = await repos.auth.getInviteByTokenHash(tokenHash);
    if (!invite) {
      return c.json({ error: "Invite not found" }, 404);
    }
    if (invite.acceptedAt) {
      return c.json({ error: "Invite has already been accepted", code: "INVITE_ACCEPTED" }, 409);
    }
    if (invite.expiresAt <= nowIso()) {
      return c.json({ error: "Invite has expired", code: "INVITE_EXPIRED" }, 410);
    }

    const normalizedRecovery = parsed.data.recoveryEmail?.trim().toLowerCase() ?? null;
    if (normalizedRecovery && normalizedRecovery === invite.email.trim().toLowerCase()) {
      return c.json(
        {
          error: "Anti-lockout policy: recovery email cannot match your primary account email",
          code: "RECOVERY_EMAIL_SAME_AS_PRIMARY",
        },
        400,
      );
    }

    const existingUser = await repos.auth.getUserByEmail(invite.email);
    if (existingUser) {
      return c.json({ error: "A user with this email already exists" }, 409);
    }

    const passwordHash = await hashPassword(parsed.data.password);
    let user: UserRecord | null = null;
    try {
      user = await repos.auth.acceptInviteAtomic({
        tokenHash,
        displayName: parsed.data.displayName,
        passwordHash,
        recoveryEmail: normalizedRecovery,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/UNIQUE constraint failed|SQLITE_CONSTRAINT/i.test(msg)) {
        return c.json({ error: "A user with this email already exists" }, 409);
      }
      throw err;
    }

    if (!user) {
      return c.json({ error: "Invite is invalid, expired, or already accepted" }, 409);
    }

    // Provision primary mailbox, calendar, and address book on active domain if available
    let provisionedMailbox: { id: string; address: string } | null = null;
    try {
      const domains = await repos.mail.listDomains();
      const emailParts = user.email.split("@");
      const localPart = (emailParts[0] ?? "user").trim().toLowerCase();
      const emailDomain = (emailParts[1] ?? "").trim().toLowerCase();
      const targetDomain =
        domains.find((d) => d.status === "active" && d.hostname.toLowerCase() === emailDomain) ??
        domains.find((d) => d.status === "active");

      if (targetDomain && localPart) {
        const mailbox = await repos.mail.createMailbox({
          ownerUserId: user.id,
          domainId: targetDomain.id,
          domainHostname: targetDomain.hostname,
          localPart,
          displayName: user.displayName,
          kind: "personal",
        });
        await repos.cal.createCalendar({
          mailboxId: mailbox.id,
          ownerUserId: user.id,
          name: "Primary",
          timezone: "UTC",
        });
        await repos.cal.createAddressBook({
          mailboxId: mailbox.id,
          ownerUserId: user.id,
          name: "Personal",
        });
        provisionedMailbox = {
          id: mailbox.id,
          address: `${mailbox.localPart}@${targetDomain.hostname}`,
        };
      }
    } catch {
      // Best-effort mailbox provisioning; account creation and session still succeed cleanly
    }

    const session = await mintFreshBrowserSession(c, runtime, repos, {
      user,
      mfaMethods: ["pwd"],
    });

    await runtime.appendAudit(
      repos,
      {
        kind: "session",
        user,
        session,
        scopes: new Set(),
        mailboxAllowlist: null,
        collectionGrants: null,
        mfaMethods: ["pwd"],
      },
      "auth.invite.accept",
      `user:${user.id}`,
      "ok",
      { inviteId: invite.id, mailboxProvisioned: Boolean(provisionedMailbox) },
    );

    return c.json(
      {
        user: toSafeUserView(user),
        session: {
          id: session.id,
          expiresAt: session.expiresAt,
          mfaMethods: session.mfaMethods,
        },
        mfaRequired: invite.mfaRequired,
        ...(invite.mfaRequired ? { nextStep: "mfa_enroll" as const } : {}),
        ...(provisionedMailbox ? { mailbox: provisionedMailbox } : {}),
      },
      201,
    );
  });

  // ============================================================================
  // Password Reset (Forgot / Reset)
  // ============================================================================

  // POST /api/v1/auth/forgot-password (public, non-enumerating, rate-limited)
  app.post("/api/v1/auth/forgot-password", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const env = runtime.getEnv();
    const clientIp = extractTrustedClientIp(c, env) ?? "unknown";
    const ipLimit = runtime.reserveLoginAttempt(`forgot:ip:${clientIp}`, 10, 15 * 60_000);
    if (!ipLimit.allowed) {
      if (ipLimit.shouldAuditThrottle) {
        await runtime.appendAudit(repos, null, "auth.password.forgot", `ip:${clientIp}`, "denied", {
          reason: "rate_limited",
        });
      }
      return c.json(
        {
          error: "Too many password reset requests. Please try again later.",
          code: "RATE_LIMITED",
        },
        429,
      );
    }

    const parsed = forgotPasswordSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid forgot-password payload", details: parsed.error.flatten() },
        400,
      );
    }

    const normalizedEmail = parsed.data.email.trim().toLowerCase();
    const emailLimit = runtime.reserveLoginAttempt(
      `forgot:email:${normalizedEmail}`,
      5,
      15 * 60_000,
    );
    if (!emailLimit.allowed) {
      if (emailLimit.shouldAuditThrottle) {
        await runtime.appendAudit(
          repos,
          null,
          "auth.password.forgot",
          `email:${maskEmail(normalizedEmail)}`,
          "denied",
          { reason: "rate_limited" },
        );
      }
      return c.json(
        {
          error: "Too many password reset requests for this address. Please try again later.",
          code: "RATE_LIMITED",
        },
        429,
      );
    }

    const user = await repos.auth.getUserByEmail(normalizedEmail);
    if (user && !user.disabled && !user.idpManaged) {
      const targetEmail =
        user.recoveryEmail && user.recoveryEmailVerified ? user.recoveryEmail : user.email;
      const rawToken = generateOpaqueToken("rst", 24);
      const tokenHash = await sha256Hex(rawToken);
      const expiresAt = new Date(Date.now() + 60 * 60_000).toISOString();
      const resetRecord = await repos.auth.createPasswordResetToken(
        user.id,
        tokenHash,
        expiresAt,
        undefined,
        user.authGeneration,
      );

      const mailQueue = getEmailOtpQueue(env);
      const transports = await repos.ops.listOutboundTransports();
      const hasReadyTransport = transports.some((t) => isOutboundTransportReady(t, env));
      let dispatched = false;
      if (mailQueue && hasReadyTransport) {
        const origin = new URL(c.req.url).origin;
        const appName = env.TOWER_APP_NAME || "Cockpit Tower";
        const resetUrl = `${origin}/login?mode=reset&token=${encodeURIComponent(rawToken)}`;
        await mailQueue.send({
          type: "email_otp",
          challengeId: resetRecord.id,
          userId: user.id,
          to: targetEmail,
          subject: `Reset your ${appName} password`,
          textBody: `A password reset was requested for your ${appName} account. Use the link below within 1 hour to set a new password:\n\n${resetUrl}`,
          purpose: "password_reset",
          expiresAt,
        });
        dispatched = true;
      }

      await runtime.appendAudit(repos, null, "auth.password.forgot", `user:${user.id}`, "ok", {
        targetMasked: maskEmail(targetEmail),
        dispatched,
      });
    }

    // Always return { ok: true } to prevent account enumeration
    return c.json({ ok: true });
  });

  // POST /api/v1/auth/reset-password (public, rate-limited, pre-checked before PBKDF2)
  app.post("/api/v1/auth/reset-password", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const env = runtime.getEnv();
    const clientIp = extractTrustedClientIp(c, env) ?? "unknown";
    const ipLimit = runtime.reserveLoginAttempt(`reset:ip:${clientIp}`, 10, 15 * 60_000);
    if (!ipLimit.allowed) {
      if (ipLimit.shouldAuditThrottle) {
        await runtime.appendAudit(repos, null, "auth.password.reset", `ip:${clientIp}`, "denied", {
          reason: "rate_limited",
        });
      }
      return c.json(
        {
          error: "Too many password reset attempts. Please try again later.",
          code: "RATE_LIMITED",
        },
        429,
      );
    }

    const parsed = resetPasswordSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid reset-password payload", details: parsed.error.flatten() },
        400,
      );
    }

    const tokenHash = await sha256Hex(parsed.data.token.trim());
    // Pre-check token validity (unconsumed, unexpired, active locally-managed user, matching generation)
    // BEFORE running expensive PBKDF2 password hashing.
    const hasLiveToken = await repos.auth.hasActivePasswordResetToken(tokenHash);
    if (!hasLiveToken) {
      await runtime.appendAudit(repos, null, "auth.password.reset", "invalid_token", "denied");
      return c.json(
        {
          error: "Password reset token is invalid, expired, or already used",
          code: "INVALID_RESET_TOKEN",
        },
        400,
      );
    }

    const newPasswordHash = await hashPassword(parsed.data.newPassword);
    const updatedUser = await repos.auth.consumePasswordResetTokenAtomic(
      tokenHash,
      newPasswordHash,
    );
    if (!updatedUser) {
      await runtime.appendAudit(repos, null, "auth.password.reset", "invalid_token", "denied");
      return c.json(
        {
          error: "Password reset token is invalid, expired, or already used",
          code: "INVALID_RESET_TOKEN",
        },
        400,
      );
    }

    clearSessionCookie(c, env);
    await runtime.appendAudit(repos, null, "auth.password.reset", `user:${updatedUser.id}`, "ok", {
      authGeneration: updatedUser.authGeneration,
    });

    return c.json({ ok: true });
  });

  // ============================================================================
  // Step-Up Re-Authentication
  // ============================================================================

  // POST /api/v1/auth/step-up/begin
  app.post("/api/v1/auth/step-up/begin", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos);
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor) || !actor.session) {
      return c.json({ error: "Active browser session required for step-up authentication" }, 403);
    }

    const parsed = stepUpChallengeRequestSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid step-up request", details: parsed.error.flatten() }, 400);
    }

    const [passkeys, totp] = await Promise.all([
      repos.auth.listPasskeys(actor.user.id),
      repos.auth.getTotp(actor.user.id),
    ]);
    const hasPasskey = passkeys.length > 0;
    const hasTotp = Boolean(totp?.enabled);
    const hasMfa = hasPasskey || hasTotp;

    const allowedMethods: string[] = [];
    if (hasPasskey) allowedMethods.push("passkey");
    if (!parsed.data.requirePhishingResistant) {
      if (hasTotp) allowedMethods.push("totp");
      // Disallow password fallback whenever passkey or TOTP MFA is enrolled
      if (!hasMfa && actor.user.passwordHash) {
        allowedMethods.push("password");
      }
    }

    if (allowedMethods.length === 0) {
      return c.json(
        {
          error: parsed.data.requirePhishingResistant
            ? "A phishing-resistant passkey must be enrolled for this step-up action"
            : "No eligible step-up verification method is available for this account",
          code: "STEP_UP_METHOD_UNAVAILABLE",
        },
        403,
      );
    }

    const challenge = await repos.auth.createStepUpChallenge(
      actor.user.id,
      actor.session.id,
      parsed.data.action,
      300,
      undefined,
      { allowedMethods },
    );

    await runtime.appendAudit(
      repos,
      actor,
      "auth.step_up.begin",
      `challenge:${challenge.id}`,
      "ok",
      {
        action: challenge.action,
        allowedMethods,
      },
    );

    return c.json(
      {
        challengeId: challenge.id,
        action: challenge.action,
        allowedMethods,
        expiresAt: challenge.expiresAt,
        issuedAt: challenge.createdAt,
      },
      201,
    );
  });

  // POST /api/v1/auth/step-up/verify
  app.post("/api/v1/auth/step-up/verify", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos);
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor) || !actor.session) {
      return c.json({ error: "Active browser session required for step-up verification" }, 403);
    }

    const parsed = stepUpProofVerifySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid step-up verification payload", details: parsed.error.flatten() },
        400,
      );
    }

    const now = nowIso();
    const challengeRow = await repos.auth.getStepUpChallenge(
      parsed.data.challengeId,
      actor.user.id,
      actor.session.id,
    );

    if (
      !challengeRow ||
      challengeRow.verifiedAt ||
      challengeRow.consumedAt ||
      challengeRow.expiresAt <= now
    ) {
      return c.json({ error: "Step-up challenge not found, expired, or already used" }, 401);
    }

    if (
      challengeRow.allowedMethods !== null &&
      !challengeRow.allowedMethods.includes(parsed.data.method)
    ) {
      await runtime.appendAudit(
        repos,
        actor,
        "auth.step_up.verify",
        `challenge:${challengeRow.id}`,
        "denied",
        {
          method: parsed.data.method,
          reason: "step_up_method_not_allowed",
          allowedMethods: challengeRow.allowedMethods,
        },
      );
      return c.json(
        {
          error: `Step-up method '${parsed.data.method}' is not allowed for this challenge`,
          code: "STEP_UP_METHOD_NOT_ALLOWED",
        },
        403,
      );
    }

    if (challengeRow.allowedMethods === null && parsed.data.method === "password") {
      const [userPasskeys, userTotp] = await Promise.all([
        repos.auth.listPasskeys(actor.user.id),
        repos.auth.getTotp(actor.user.id),
      ]);
      if (userPasskeys.length > 0 || userTotp?.enabled) {
        await runtime.appendAudit(
          repos,
          actor,
          "auth.step_up.verify",
          `challenge:${challengeRow.id}`,
          "denied",
          { method: "password", reason: "step_up_method_not_allowed" },
        );
        return c.json(
          {
            error: "Password step-up is not allowed when MFA is enrolled",
            code: "STEP_UP_METHOD_NOT_ALLOWED",
          },
          403,
        );
      }
    }

    if (parsed.data.method === "password") {
      if (!parsed.data.password || !actor.user.passwordHash) {
        return c.json({ error: "Password is required for password step-up verification" }, 400);
      }
      const validPwd = await verifyPassword(parsed.data.password, actor.user.passwordHash);
      if (!validPwd) {
        await runtime.appendAudit(
          repos,
          actor,
          "auth.step_up.verify",
          `challenge:${challengeRow.id}`,
          "denied",
          { method: "password" },
        );
        return c.json({ error: "Invalid password" }, 401);
      }
    } else if (parsed.data.method === "totp") {
      const code = parsed.data.code?.trim() ?? "";
      if (!/^\d{6}$/.test(code)) {
        return c.json({ error: "A 6-digit TOTP code is required" }, 400);
      }
      const totp = await repos.auth.getTotp(actor.user.id);
      if (!totp?.enabled) {
        return c.json({ error: "TOTP is not enabled for this account" }, 400);
      }
      const secretBase32 = await runtime.openWithKekRing(
        totp.secretEnvelopeJson,
        `totp:${actor.user.id}`,
      );
      const verification = await verifyTotpCodeDetailed(secretBase32, code, {
        nowMs: Date.now(),
        lastUsedStep: totp.lastUsedStep,
      });
      if (!verification.valid || verification.matchedStep === null) {
        await runtime.appendAudit(
          repos,
          actor,
          "auth.step_up.verify",
          `challenge:${challengeRow.id}`,
          "denied",
          { method: "totp" },
        );
        return c.json({ error: "Invalid or already used TOTP code" }, 401);
      }
      const advanced = await repos.auth.consumeTotpStepAtomic(
        actor.user.id,
        verification.matchedStep,
      );
      if (!advanced) {
        return c.json({ error: "TOTP code already used (replay protection)" }, 401);
      }
    } else if (parsed.data.method === "passkey") {
      const assertionInput = parsed.data.passkeyAssertion;
      if (!assertionInput) {
        return c.json(
          { error: "passkeyAssertion is required for passkey step-up verification" },
          400,
        );
      }
      const pkChallenge = await repos.auth.getActivePasskeyChallenge(assertionInput.challengeId);
      if (
        pkChallenge?.mode !== "authenticate" ||
        (pkChallenge.userId !== null && pkChallenge.userId !== actor.user.id)
      ) {
        return c.json({ error: "Passkey authentication challenge expired or already used" }, 401);
      }
      const passkey = await repos.auth.getPasskeyByCredentialId(assertionInput.credentialId);
      if (!passkey || passkey.userId !== actor.user.id) {
        return c.json({ error: "Unknown passkey credential for this account" }, 401);
      }
      const storedJwk = await parseAndNormalizeP256PublicKey(passkey.publicKeyCose);
      if (!storedJwk) {
        return c.json({ error: "Stored passkey does not contain a valid P-256 public key" }, 401);
      }
      const assertion = await verifyWebAuthnAssertion({
        clientDataJSON: assertionInput.clientDataJSON,
        authenticatorData: assertionInput.authenticatorData,
        signature: assertionInput.signature,
        publicKey: storedJwk,
        expectedChallenge: pkChallenge.challenge,
        expectedOrigin: pkChallenge.origin,
        expectedRpId: pkChallenge.rpId,
        expectedSignCount: passkey.signCount,
        requireUserVerification: true,
      });
      if (!assertion.valid) {
        await runtime.appendAudit(
          repos,
          actor,
          "auth.step_up.verify",
          `challenge:${challengeRow.id}`,
          "denied",
          { method: "passkey", reason: assertion.error },
        );
        return c.json({ error: assertion.error, code: "WEBAUTHN_ASSERTION_FAILED" }, 401);
      }
      const consumedPkChallenge = await repos.auth.consumePasskeyChallengeAtomic(
        assertionInput.challengeId,
        {
          mode: "authenticate",
          ...(pkChallenge.userId !== null ? { userId: actor.user.id } : {}),
        },
      );
      if (!consumedPkChallenge) {
        return c.json({ error: "Passkey authentication challenge expired or already used" }, 401);
      }
      await repos.auth.updatePasskeyUsage(passkey.id, assertion.newSignCount);
    } else {
      return c.json(
        { error: `Unsupported step-up verification method: ${parsed.data.method}` },
        400,
      );
    }

    const verified = await repos.auth.markStepUpVerified(
      challengeRow.id,
      actor.user.id,
      parsed.data.method,
      nowIso(),
      { sessionId: actor.session.id },
    );
    if (!verified) {
      return c.json({ error: "Step-up challenge expired or already verified" }, 401);
    }

    await runtime.appendAudit(
      repos,
      actor,
      "auth.step_up.verify",
      `challenge:${verified.id}`,
      "ok",
      {
        action: verified.action,
        method: parsed.data.method,
      },
    );

    return c.json({
      proofId: verified.id,
      action: verified.action,
      verifiedMethod: verified.verifiedMethod,
      phishingResistant: verified.verifiedMethod === "passkey",
      verifiedAt: verified.verifiedAt,
      expiresAt: verified.expiresAt,
    });
  });

  // ============================================================================
  // IP Allowlists CRUD (Admin)
  // ============================================================================

  // GET /api/v1/admin/ip-allowlists
  app.get("/api/v1/admin/ip-allowlists", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const scopeType = (c.req.query("scopeType") ?? c.req.query("scope") ?? "").trim() || undefined;
    const scopeId = (c.req.query("scopeId") ?? c.req.query("targetId") ?? "").trim() || undefined;
    const allowlists = await repos.auth.listIpAllowlists(scopeType, scopeId);
    return c.json({ allowlists });
  });

  // POST /api/v1/admin/ip-allowlists
  app.post("/api/v1/admin/ip-allowlists", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const parsed = createIpAllowlistEntrySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid IP allowlist payload", details: parsed.error.flatten() },
        400,
      );
    }

    const scopeType = (parsed.data.scopeType ?? parsed.data.scope) as
      | "org"
      | "admin"
      | "credential";
    const scopeId = (parsed.data.scopeId || parsed.data.targetId || "").trim();
    if (scopeType === "credential" && !scopeId) {
      return c.json(
        { error: "scopeId (credentialId) is required for credential-scoped IP allowlists" },
        400,
      );
    }
    const cidrsToAdd = parsed.data.cidrs ?? (parsed.data.cidr ? [parsed.data.cidr] : []);

    // Self-lockout protection when enabling org/admin IP allowlists
    if (
      parsed.data.enabled &&
      parsed.data.requireCurrentIpIncluded !== false &&
      (scopeType === "org" || scopeType === "admin")
    ) {
      const existing = await repos.auth.listIpAllowlists(scopeType);
      const candidateCidrs = [
        ...existing.filter((r) => r.enabled).map((r) => r.cidr),
        ...cidrsToAdd,
      ];
      const clientIp = extractTrustedClientIp(c, runtime.getEnv());
      if (!isClientIpAllowed(clientIp, candidateCidrs)) {
        await runtime.appendAudit(
          repos,
          actor,
          "admin.ip_allowlists.create",
          `scope:${scopeType}`,
          "denied",
          { reason: "self_lockout_prevented" },
        );
        return c.json(
          {
            error:
              "Self-lockout protection: your current client IP is not permitted by this allowlist",
            code: "IP_ALLOWLIST_SELF_LOCKOUT",
          },
          400,
        );
      }
    }

    const created = [];
    for (const cidr of cidrsToAdd) {
      const record = await repos.auth.createIpAllowlist({
        scopeType,
        scopeId,
        cidr,
        description: parsed.data.description,
        enabled: parsed.data.enabled,
        createdByUserId: actor.user.id,
      });
      created.push(record);
    }

    await runtime.appendAudit(
      repos,
      actor,
      "admin.ip_allowlists.create",
      `ip_allowlist:${created[0]?.id ?? scopeType}`,
      "ok",
      { scopeType, count: created.length },
    );

    return c.json(
      {
        allowlist: created[0],
        allowlists: created,
      },
      201,
    );
  });

  // DELETE /api/v1/admin/ip-allowlists/:id
  app.delete("/api/v1/admin/ip-allowlists/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const id = c.req.param("id");
    const deleted = await repos.auth.deleteIpAllowlist(id);
    if (!deleted) {
      return c.json({ error: "IP allowlist entry not found" }, 404);
    }

    await runtime.appendAudit(repos, actor, "admin.ip_allowlists.delete", `ip_allowlist:${id}`);
    return c.json({ ok: true, deletedId: id });
  });

  // ============================================================================
  // OAuth Consents Self-Service CRUD
  // ============================================================================

  // GET /api/v1/oauth/consents
  app.get("/api/v1/oauth/consents", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ consents: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor)) {
      return c.json({ error: "Interactive session required to view OAuth consents" }, 403);
    }

    const consents = await repos.auth.listConsentsForUser(actor.user.id);
    return c.json({ consents });
  });

  // PATCH /api/v1/oauth/consents/:id
  app.patch("/api/v1/oauth/consents/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor)) {
      return c.json({ error: "Interactive session required to modify OAuth consents" }, 403);
    }

    const parsed = updateOauthConsentSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid OAuth consent update payload", details: parsed.error.flatten() },
        400,
      );
    }

    const consentId = c.req.param("id");
    const userConsents = await repos.auth.listConsentsForUser(actor.user.id);
    const existing = userConsents.find((item) => item.id === consentId && item.revokedAt === null);
    if (!existing) {
      return c.json({ error: "OAuth consent not found" }, 404);
    }

    let nextScopes: string[] | undefined;
    if (parsed.data.scopes !== undefined) {
      const deduped = Array.from(new Set(parsed.data.scopes));
      const existingScopeSet = new Set(existing.scopes);
      for (const s of deduped) {
        if (s.includes("*") || !existingScopeSet.has(s)) {
          return c.json(
            {
              error: `Consent updates can only narrow previously granted scopes: ${s}`,
              code: "CONSENT_WIDENING_FORBIDDEN",
            },
            403,
          );
        }
      }
      nextScopes = deduped;
    }

    const requestedMailboxes = parsed.data.mailboxAllowlist ?? parsed.data.mailboxIds;
    let nextMailboxAllowlist: string[] | undefined;
    if (requestedMailboxes !== undefined) {
      const dedupedMailboxes = Array.from(new Set(requestedMailboxes));
      const existingMbxSet = new Set(existing.mailboxAllowlist);
      for (const mbxId of dedupedMailboxes) {
        if (!existingMbxSet.has(mbxId)) {
          return c.json(
            {
              error: `Consent updates can only narrow previously granted mailboxes: ${mbxId}`,
              code: "CONSENT_WIDENING_FORBIDDEN",
            },
            403,
          );
        }
      }
      nextMailboxAllowlist = dedupedMailboxes;
    }

    let nextCollectionGrants: Record<string, "read" | "write"> | undefined;
    if (parsed.data.collectionGrants !== undefined) {
      const narrowedGrants: Record<string, "read" | "write"> = {};
      for (const [colId, reqLevel] of Object.entries(parsed.data.collectionGrants)) {
        const existingLevel = existing.collectionGrants[colId];
        if (!existingLevel || (existingLevel === "read" && reqLevel === "write")) {
          return c.json(
            {
              error: `Consent updates can only narrow previously granted collection access: ${colId}`,
              code: "CONSENT_WIDENING_FORBIDDEN",
            },
            403,
          );
        }
        narrowedGrants[colId] = reqLevel;
      }
      nextCollectionGrants = narrowedGrants;
    }

    const updated = await repos.auth.updateConsentForUser(actor.user.id, consentId, {
      scopes: nextScopes,
      mailboxAllowlist: nextMailboxAllowlist,
      collectionGrants: nextCollectionGrants,
    });
    if (!updated) {
      return c.json({ error: "OAuth consent not found" }, 404);
    }

    await runtime.appendAudit(repos, actor, "oauth.consents.update", `consent:${consentId}`, "ok", {
      scopeCount: updated.scopes.length,
      mailboxCount: updated.mailboxAllowlist.length,
    });

    return c.json({ consent: updated });
  });

  // DELETE /api/v1/oauth/consents/:id
  app.delete("/api/v1/oauth/consents/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor)) {
      return c.json({ error: "Interactive session required to revoke OAuth consents" }, 403);
    }

    const consentId = c.req.param("id");
    const revoked = await repos.auth.revokeConsentForUser(actor.user.id, consentId);
    if (!revoked) {
      return c.json({ error: "OAuth consent not found" }, 404);
    }

    await runtime.appendAudit(repos, actor, "oauth.consents.revoke", `consent:${consentId}`);
    return c.json({ ok: true, revokedId: consentId });
  });
}
