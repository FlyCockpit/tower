/**
 * Clean-room compliance, SIEM streaming, WORM journaling, DSAR ledger,
 * anomaly evaluation, KEK envelope rewrapping, and eDiscovery export helpers.
 * Pure Web Crypto (zero Node-only runtime dependencies).
 */

import {
  fromBase64Url,
  openAesGcm,
  type SealedEnvelope,
  sealAesGcm,
  sha256Hex,
  toBase64Url,
} from "./crypto.ts";

const encoder = new TextEncoder();

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function toArrayBufferBytes(input: string): Uint8Array<ArrayBuffer> {
  const encoded = encoder.encode(input);
  const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  out.set(encoded);
  return out;
}

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  if (!secret) {
    throw new Error("HMAC secret must not be empty");
  }
  const key = await crypto.subtle.importKey(
    "raw",
    toArrayBufferBytes(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, toArrayBufferBytes(message)));
  return toHex(sig);
}

/**
 * Derives a deterministic 32-byte base64url AES-256-GCM key from raw KEK secret material
 * via SHA-256, matching the API (`TowerRuntime.getEncryptionKey`) and Worker KEK readers.
 */
export async function deriveKekKey(secret: string): Promise<string> {
  const trimmed = secret.trim();
  if (!trimmed) {
    throw new Error("KEK secret must not be empty");
  }
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", toArrayBufferBytes(trimmed)));
  return toBase64Url(digest);
}

export interface KekEnvLike {
  TOWER_ENCRYPTION_KEY?: string;
  TOWER_KEK_PRIMARY?: string;
  TOWER_KEK_PREVIOUS?: string;
  TOWER_AUTH_SECRET?: string;
}

export interface ResolvedKekRing {
  /** Primary active derived KEK for sealing new envelopes (TOWER_ENCRYPTION_KEY > TOWER_KEK_PRIMARY > TOWER_AUTH_SECRET). */
  primary: string | null;
  /** Ordered deduplicated derived read keyring (TOWER_ENCRYPTION_KEY, TOWER_KEK_PRIMARY, TOWER_KEK_PREVIOUS, TOWER_AUTH_SECRET). */
  keys: string[];
}

/**
 * Resolves the unified deployment KEK read/write keyring using the exact precedence
 * (`TOWER_ENCRYPTION_KEY`, `TOWER_KEK_PRIMARY`, `TOWER_KEK_PREVIOUS`, `TOWER_AUTH_SECRET`)
 * and consistent SHA-256 key derivation across rotation, API, and Worker readers.
 */
export async function resolveKekRing(env: KekEnvLike): Promise<ResolvedKekRing> {
  const candidates = [
    env.TOWER_ENCRYPTION_KEY?.trim() ?? "",
    env.TOWER_KEK_PRIMARY?.trim() ?? "",
    env.TOWER_KEK_PREVIOUS?.trim() ?? "",
    env.TOWER_AUTH_SECRET?.trim() ?? "",
  ].filter((val) => val.length >= 16);

  const primarySeed =
    (env.TOWER_ENCRYPTION_KEY?.trim() && env.TOWER_ENCRYPTION_KEY.trim().length >= 16
      ? env.TOWER_ENCRYPTION_KEY.trim()
      : null) ??
    (env.TOWER_KEK_PRIMARY?.trim() && env.TOWER_KEK_PRIMARY.trim().length >= 16
      ? env.TOWER_KEK_PRIMARY.trim()
      : null) ??
    (env.TOWER_AUTH_SECRET?.trim() && env.TOWER_AUTH_SECRET.trim().length >= 16
      ? env.TOWER_AUTH_SECRET.trim()
      : null);

  const seenSecrets = new Set<string>();
  const seenKeys = new Set<string>();
  const keys: string[] = [];

  for (const seed of candidates) {
    if (seenSecrets.has(seed)) continue;
    seenSecrets.add(seed);
    const derived = await deriveKekKey(seed);
    if (!seenKeys.has(derived)) {
      seenKeys.add(derived);
      keys.push(derived);
    }
  }

  const primary = primarySeed ? await deriveKekKey(primarySeed) : null;
  return { primary, keys };
}

/**
 * Normalizes a KEK secret into a 32-byte base64url AES-256-GCM key.
 * When `deriveFromSecret` is true, always derives via SHA-256 (`deriveKekKey`)
 * to match API/Worker env secret derivation even for 43-char base64url secrets.
 * Otherwise, accepts pre-derived raw 32-byte base64url keys directly (e.g. `generateKey256()`).
 */
async function normalizeKekBase64Url(secret: string, deriveFromSecret = false): Promise<string> {
  if (!secret) {
    throw new Error("KEK secret must not be empty");
  }
  if (!deriveFromSecret && /^[A-Za-z0-9_-]{43}={0,2}$/.test(secret)) {
    try {
      const decoded = fromBase64Url(secret);
      if (decoded.byteLength === 32) {
        return toBase64Url(decoded);
      }
    } catch {
      // Fall through to SHA-256 derivation
    }
  }
  return deriveKekKey(secret);
}

function nextRotatedKid(currentKid: string): string {
  const match = /^(.*?)(\d+)$/.exec(currentKid);
  if (match?.[1] !== undefined && match[2] !== undefined) {
    const num = Number.parseInt(match[2], 10);
    if (Number.isSafeInteger(num)) {
      return `${match[1]}${num + 1}`;
    }
  }
  return `${currentKid}-rotated`;
}

/**
 * Formats an array of structured records into Newline-Delimited JSON (NDJSON).
 */
export function formatSiemNdjsonBatch(entries: Array<Record<string, unknown>>): string {
  if (entries.length === 0) return "";
  return `${entries.map((entry) => JSON.stringify(entry)).join("\n")}\n`;
}

export interface SignedSiemBatch {
  signatureHeader: string;
  timestamp: string;
}

/**
 * Signs an NDJSON SIEM batch body with HMAC-SHA256 (`t=<ts>,v1=<hex>`).
 */
export async function signSiemBatch(
  ndjsonBody: string,
  secret: string,
  timestampSeconds = Math.floor(Date.now() / 1000),
): Promise<SignedSiemBatch> {
  if (!Number.isInteger(timestampSeconds) || timestampSeconds < 0) {
    throw new Error("timestampSeconds must be a non-negative integer");
  }
  const timestamp = String(timestampSeconds);
  const sigHex = await hmacSha256Hex(secret, `${timestamp}.${ndjsonBody}`);
  return {
    signatureHeader: `t=${timestamp},v1=${sigHex}`,
    timestamp,
  };
}

export interface WormManifestEntryInput {
  direction: string;
  mailboxId: string;
  messageId: string;
  contentSha256: string;
  createdAt: string;
}

/**
 * Computes the next SHA-256 hash-chain link for an immutable WORM journal manifest.
 */
export async function computeWormManifestHash(
  prevHash: string,
  entry: WormManifestEntryInput,
): Promise<string> {
  return sha256Hex(
    `${prevHash}|${entry.direction}|${entry.mailboxId}|${entry.messageId}|${entry.contentSha256}|${entry.createdAt}`,
  );
}

/**
 * Computes a keyed HMAC-SHA256 hex digest of a normalized lowercase email address
 * for privacy-preserving DSAR reservations and deletion ledgers.
 */
export async function computeAddressHmac(email: string, secret: string): Promise<string> {
  const normalized = email.trim().toLowerCase();
  if (!normalized) {
    throw new Error("Email address must not be empty");
  }
  return hmacSha256Hex(secret, normalized);
}

export interface DeletionLedgerEntrySignInput {
  id: string;
  dsarRequestId: string;
  entityType: string;
  entityId: string;
  addressHmac: string;
  reason: string;
  createdAt: string;
}

/**
 * Signs a single DSAR deletion ledger entry with HMAC-SHA256 over canonical fields.
 */
export async function signDeletionLedgerEntry(
  entry: DeletionLedgerEntrySignInput,
  secret: string,
): Promise<string> {
  const canonicalPayload = JSON.stringify({
    id: entry.id,
    dsarRequestId: entry.dsarRequestId,
    entityType: entry.entityType,
    entityId: entry.entityId,
    addressHmac: entry.addressHmac,
    reason: entry.reason,
    createdAt: entry.createdAt,
  });
  return hmacSha256Hex(secret, canonicalPayload);
}

export interface AnomalyThresholdEvaluation {
  triggered: boolean;
  ratio: number;
}

/**
 * Evaluates an observed metric count against an anomaly alert threshold.
 */
export function evaluateAnomalyThreshold(
  count: number,
  threshold: number,
): AnomalyThresholdEvaluation {
  const safeCount = Number.isFinite(count) ? Math.max(0, count) : 0;
  if (!Number.isFinite(threshold) || threshold <= 0) {
    return { triggered: false, ratio: 0 };
  }
  const ratio = safeCount / threshold;
  return {
    triggered: safeCount >= threshold,
    ratio,
  };
}

export interface RewrapKeyEnvelopeOptions {
  /**
   * When true, always derive both `oldKekSecret` and `newKekSecret` through `deriveKekKey`
   * (SHA-256 -> base64url) rather than treating 43-char base64url strings as pre-derived raw keys.
   */
  deriveFromSecrets?: boolean;
}

/**
 * Re-wraps a mailbox DEK `SealedEnvelope` JSON from an old KEK secret to a new KEK secret
 * using AES-256-GCM with the same AAD binding, without touching encrypted R2 message objects.
 */
export async function rewrapKeyEnvelope(
  wrappedEnvelopeJson: string,
  oldKekSecret: string,
  newKekSecret: string,
  aad: string,
  newKid?: string,
  options?: RewrapKeyEnvelopeOptions,
): Promise<string> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(wrappedEnvelopeJson);
  } catch {
    throw new Error("Invalid wrapped key envelope JSON");
  }

  if (
    !parsed ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    (parsed as Partial<SealedEnvelope>).v !== 1 ||
    typeof (parsed as Partial<SealedEnvelope>).kid !== "string" ||
    typeof (parsed as Partial<SealedEnvelope>).iv !== "string" ||
    typeof (parsed as Partial<SealedEnvelope>).ct !== "string"
  ) {
    throw new Error("Malformed SealedEnvelope structure");
  }

  const envelope = parsed as SealedEnvelope;
  const deriveFromSecrets = options?.deriveFromSecrets === true;
  const oldKekB64 = await normalizeKekBase64Url(oldKekSecret, deriveFromSecrets);
  const newKekB64 = await normalizeKekBase64Url(newKekSecret, deriveFromSecrets);

  const plaintextDek = await openAesGcm(oldKekB64, envelope, aad);
  const resolvedKid = newKid?.trim() || nextRotatedKid(envelope.kid);
  const rewrapped = await sealAesGcm(newKekB64, resolvedKid, plaintextDek, aad);

  return JSON.stringify(rewrapped);
}

export interface EdiscoveryNdjsonExport {
  ndjson: string;
  sha256: string;
  sizeBytes: number;
}

/**
 * Builds an eDiscovery NDJSON export along with its UTF-8 byte size and SHA-256 integrity hash.
 */
export async function buildEdiscoveryNdjsonExport(
  records: Array<Record<string, unknown>>,
): Promise<EdiscoveryNdjsonExport> {
  const ndjson = formatSiemNdjsonBatch(records);
  const bytes = toArrayBufferBytes(ndjson);
  const sha256 = await sha256Hex(bytes);
  return {
    ndjson,
    sha256,
    sizeBytes: bytes.byteLength,
  };
}

// ============================================================================
// Pure Web Crypto Audit Checkpoint Signing & Verification (Ed25519 + P-256 fallback)
// ============================================================================

export interface AuditCheckpointPayload {
  lastSeq: number;
  chainHash: string;
  createdAt: string;
}

export interface AuditCheckpointKeypair {
  publicKeyB64: string;
  privateKeyB64: string;
  algorithm: "Ed25519" | "ECDSA-P256";
}

function canonicalizeAuditCheckpoint(payload: AuditCheckpointPayload): Uint8Array<ArrayBuffer> {
  if (!Number.isSafeInteger(payload.lastSeq) || payload.lastSeq < 0) {
    throw new Error("Audit checkpoint lastSeq must be a non-negative integer");
  }
  const chainHash = payload.chainHash.trim();
  const createdAt = payload.createdAt.trim();
  if (!chainHash || !createdAt) {
    throw new Error("Audit checkpoint chainHash and createdAt must not be empty");
  }
  return toArrayBufferBytes(
    JSON.stringify({
      v: 1,
      domain: "tower-audit-checkpoint-v1",
      lastSeq: payload.lastSeq,
      chainHash,
      createdAt,
    }),
  );
}

function isCryptoKeyPair(value: CryptoKey | CryptoKeyPair): value is CryptoKeyPair {
  return "publicKey" in value && "privateKey" in value;
}

/**
 * Generates an asymmetric audit checkpoint signing keypair via pure Web Crypto.
 * Prefers Ed25519 (natively supported in Node 26 and Cloudflare Workers `workerd`),
 * with graceful fallback to ECDSA P-256 if the runtime lacks Ed25519.
 */
export async function generateAuditCheckpointKeypair(): Promise<AuditCheckpointKeypair> {
  try {
    const generated = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ]);
    if (!isCryptoKeyPair(generated)) {
      throw new Error("Ed25519 generateKey did not return a CryptoKeyPair");
    }
    const [spki, pkcs8] = await Promise.all([
      crypto.subtle.exportKey("spki", generated.publicKey),
      crypto.subtle.exportKey("pkcs8", generated.privateKey),
    ]);
    return {
      publicKeyB64: toBase64Url(new Uint8Array(spki)),
      privateKeyB64: toBase64Url(new Uint8Array(pkcs8)),
      algorithm: "Ed25519",
    };
  } catch {
    const generated = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    if (!isCryptoKeyPair(generated)) {
      throw new Error("ECDSA P-256 generateKey did not return a CryptoKeyPair");
    }
    const [spki, pkcs8] = await Promise.all([
      crypto.subtle.exportKey("spki", generated.publicKey),
      crypto.subtle.exportKey("pkcs8", generated.privateKey),
    ]);
    return {
      publicKeyB64: toBase64Url(new Uint8Array(spki)),
      privateKeyB64: toBase64Url(new Uint8Array(pkcs8)),
      algorithm: "ECDSA-P256",
    };
  }
}

/**
 * Signs an audit log checkpoint payload with an exported PKCS#8 Ed25519 (or ECDSA P-256)
 * private key using pure Web Crypto and returns a base64url signature.
 */
export async function signAuditCheckpoint(
  payload: AuditCheckpointPayload,
  privateKeyB64: string,
): Promise<string> {
  const cleanKey = privateKeyB64.trim();
  if (!cleanKey) {
    throw new Error("Audit checkpoint private key must not be empty");
  }
  const data = canonicalizeAuditCheckpoint(payload);
  const keyBytes = fromBase64Url(cleanKey);

  try {
    const privateKey = await crypto.subtle.importKey(
      "pkcs8",
      keyBytes,
      { name: "Ed25519" },
      false,
      ["sign"],
    );
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, data));
    return toBase64Url(sig);
  } catch {
    const privateKey = await crypto.subtle.importKey(
      "pkcs8",
      keyBytes,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
    const sig = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, data),
    );
    return toBase64Url(sig);
  }
}

/**
 * Verifies an audit log checkpoint signature against an exported SPKI Ed25519 (or ECDSA P-256)
 * public key using pure Web Crypto. Fails closed (`false`) on invalid keys, payloads, or signatures.
 */
export async function verifyAuditCheckpoint(
  payload: AuditCheckpointPayload,
  signatureB64: string,
  publicKeyB64: string,
): Promise<boolean> {
  const cleanSig = signatureB64.trim();
  const cleanPub = publicKeyB64.trim();
  if (!cleanSig || !cleanPub) {
    return false;
  }

  let data: Uint8Array<ArrayBuffer>;
  let sigBytes: Uint8Array<ArrayBuffer>;
  let keyBytes: Uint8Array<ArrayBuffer>;
  try {
    data = canonicalizeAuditCheckpoint(payload);
    sigBytes = fromBase64Url(cleanSig);
    keyBytes = fromBase64Url(cleanPub);
  } catch {
    return false;
  }

  try {
    const publicKey = await crypto.subtle.importKey("spki", keyBytes, { name: "Ed25519" }, false, [
      "verify",
    ]);
    return await crypto.subtle.verify({ name: "Ed25519" }, publicKey, sigBytes, data);
  } catch {
    try {
      const publicKey = await crypto.subtle.importKey(
        "spki",
        keyBytes,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
      return await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        publicKey,
        sigBytes,
        data,
      );
    } catch {
      return false;
    }
  }
}
