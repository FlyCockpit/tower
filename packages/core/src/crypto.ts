const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(input: string): Uint8Array<ArrayBuffer> {
  const padded = input + "=".repeat((4 - (input.length % 4)) % 4);
  const b64 = padded.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(b64);
  const buffer = new ArrayBuffer(binary.length);
  const out = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(length);
  const bytes = new Uint8Array(buffer);
  crypto.getRandomValues(bytes);
  return bytes;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const data = typeof input === "string" ? encoder.encode(input) : new Uint8Array(input);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return Array.from(digest)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Generates a raw 256-bit AES key encoded as base64url (used for DEKs and KEKs).
 */
export function generateKey256(): string {
  return toBase64Url(randomBytes(32));
}

async function importAesGcmKey(keyB64: string, usages: KeyUsage[]): Promise<CryptoKey> {
  const raw = fromBase64Url(keyB64);
  if (raw.length !== 32) {
    throw new Error("AES-256-GCM key must be exactly 32 bytes.");
  }
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, usages);
}

export interface SealedEnvelope {
  v: 1;
  kid: string;
  iv: string;
  ct: string;
}

/**
 * AES-256-GCM authenticated encryption with mandatory AAD binding.
 */
export async function sealAesGcm(
  keyB64: string,
  kid: string,
  plaintext: string | Uint8Array,
  aad: string,
): Promise<SealedEnvelope> {
  const key = await importAesGcmKey(keyB64, ["encrypt"]);
  const iv = randomBytes(12);
  const data =
    typeof plaintext === "string" ? encoder.encode(plaintext) : new Uint8Array(plaintext);
  const cipher = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: encoder.encode(aad) },
      key,
      data,
    ),
  );
  return {
    v: 1,
    kid,
    iv: toBase64Url(iv),
    ct: toBase64Url(cipher),
  };
}

export async function openAesGcm(
  keyB64: string,
  envelope: SealedEnvelope,
  aad: string,
): Promise<Uint8Array> {
  if (envelope.v !== 1) throw new Error("Unsupported envelope version");
  const key = await importAesGcmKey(keyB64, ["decrypt"]);
  const plain = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: fromBase64Url(envelope.iv),
      additionalData: encoder.encode(aad),
    },
    key,
    fromBase64Url(envelope.ct),
  );
  return new Uint8Array(plain);
}

export async function openAesGcmText(
  keyB64: string,
  envelope: SealedEnvelope,
  aad: string,
): Promise<string> {
  return decoder.decode(await openAesGcm(keyB64, envelope, aad));
}

/**
 * Password hashing using PBKDF2-HMAC-SHA256 (Workers Web Crypto native).
 */
export async function hashPassword(password: string, iterations = 100_000): Promise<string> {
  const salt = randomBytes(16);
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const derived = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
      keyMaterial,
      256,
    ),
  );
  return `pbkdf2_sha256$${iterations}$${toBase64Url(salt)}$${toBase64Url(derived)}`;
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") return false;
  const iterations = Number.parseInt(parts[1] ?? "0", 10);
  if (!Number.isFinite(iterations) || iterations < 10_000 || iterations > 600_000) return false;
  const salt = fromBase64Url(parts[2] ?? "");
  const expected = fromBase64Url(parts[3] ?? "");
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const derived = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
      keyMaterial,
      expected.length * 8,
    ),
  );
  return constantTimeEqual(derived, expected);
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function decodeBase32Secret(input: string): Uint8Array<ArrayBuffer> | null {
  const cleaned = input
    .toUpperCase()
    .replace(/[\s-]+/g, "")
    .replace(/=+$/g, "");
  if (cleaned.length === 0) return null;

  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (let i = 0; i < cleaned.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(cleaned.charAt(i));
    if (idx < 0) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  if (bytes.length === 0) return null;
  const buffer = new ArrayBuffer(bytes.length);
  const out = new Uint8Array(buffer);
  for (let i = 0; i < bytes.length; i++) {
    out[i] = bytes[i] ?? 0;
  }
  return out;
}

async function generateTotpCodeForStep(secretBytes: Uint8Array, counter: number): Promise<string> {
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  view.setUint32(0, Math.floor(counter / 0x1_0000_0000), false);
  view.setUint32(4, counter >>> 0, false);

  const key = await crypto.subtle.importKey(
    "raw",
    new Uint8Array(secretBytes),
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"],
  );
  const hmac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counterBuf));
  const offset = (hmac[hmac.length - 1] ?? 0) & 0x0f;
  const code =
    (((hmac[offset] ?? 0) & 0x7f) << 24) |
    (((hmac[offset + 1] ?? 0) & 0xff) << 16) |
    (((hmac[offset + 2] ?? 0) & 0xff) << 8) |
    ((hmac[offset + 3] ?? 0) & 0xff);
  return String(code % 1_000_000).padStart(6, "0");
}

export interface VerifyTotpCodeOptions {
  nowMs?: number;
  windowSteps?: number;
  lastUsedStep?: number | null;
  stepSeconds?: number;
}

export interface TotpVerificationResult {
  valid: boolean;
  matchedStep: number | null;
}

/**
 * RFC 6238 TOTP (SHA-1, 6 digits, 30s period) via pure Web Crypto.
 */
export async function generateTotpCode(
  secretBytes: Uint8Array,
  timestampMs = Date.now(),
  stepSeconds = 30,
): Promise<string> {
  const counter = Math.floor(timestampMs / 1000 / stepSeconds);
  return generateTotpCodeForStep(secretBytes, counter);
}

/**
 * Verifies an RFC 6238 TOTP code within `[-windowSteps, +windowSteps]` and returns the
 * exact `matchedStep` so callers can persist monotonic replay protection (`candidateStep > lastUsedStep`).
 * Accepts either a Base32-encoded secret string or raw secret bytes.
 */
export async function verifyTotpCodeDetailed(
  secret: string | Uint8Array,
  code: string,
  options: VerifyTotpCodeOptions = {},
): Promise<TotpVerificationResult> {
  const cleaned = code.trim();
  if (!/^\d{6}$/.test(cleaned)) {
    return { valid: false, matchedStep: null };
  }

  const secretBytes = typeof secret === "string" ? decodeBase32Secret(secret) : secret;
  if (!secretBytes || secretBytes.byteLength === 0) {
    return { valid: false, matchedStep: null };
  }

  const nowMs = options.nowMs ?? Date.now();
  const stepSeconds = options.stepSeconds ?? 30;
  if (!Number.isFinite(stepSeconds) || stepSeconds <= 0) {
    return { valid: false, matchedStep: null };
  }
  const windowSteps = Math.max(0, Math.floor(options.windowSteps ?? 1));
  const lastUsedStep = options.lastUsedStep ?? null;
  const currentStep = Math.floor(nowMs / 1000 / stepSeconds);
  const target = encoder.encode(cleaned);

  let matchedStep: number | null = null;
  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const candidateStep = currentStep + delta;
    if (candidateStep < 0) continue;
    if (lastUsedStep !== null && candidateStep <= lastUsedStep) continue;
    const candidate = await generateTotpCodeForStep(secretBytes, candidateStep);
    if (constantTimeEqual(encoder.encode(candidate), target) && matchedStep === null) {
      matchedStep = candidateStep;
    }
  }

  if (matchedStep !== null) {
    return { valid: true, matchedStep };
  }
  return { valid: false, matchedStep: null };
}

export async function verifyTotpCode(
  secretBytes: Uint8Array,
  code: string,
  timestampMs = Date.now(),
  windowSteps = 1,
): Promise<boolean> {
  const result = await verifyTotpCodeDetailed(secretBytes, code, {
    nowMs: timestampMs,
    windowSteps,
  });
  return result.valid;
}

/**
 * Cryptographically uniform 6-digit numeric Email OTP generator.
 */
export function generateEmailOtp(): string {
  const bytes = randomBytes(4);
  const num = new DataView(bytes.buffer).getUint32(0, false) % 1_000_000;
  return String(num).padStart(6, "0");
}

/**
 * Computes the next SHA-256 link in the append-only audit hash chain.
 */
export async function computeAuditChainHash(
  prevHash: string,
  seq: number,
  actorPseudonym: string,
  action: string,
  target: string,
  createdAt: string,
  metadataJson: string,
): Promise<string> {
  return sha256Hex(
    `${prevHash}|${seq}|${actorPseudonym}|${action}|${target}|${createdAt}|${metadataJson}`,
  );
}
