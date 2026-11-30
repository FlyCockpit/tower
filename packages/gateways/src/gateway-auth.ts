/**
 * Pure Web Crypto HMAC-SHA256 signed client-IP assertion builder & verifier
 * for strictly optional IMAP and SMTP sidecar gateways.
 *
 * Allows a VPS/VPN gateway sidecar to forward the true end-user client IP
 * to the Cloudflare Worker for IP allowlists and per-IP rate limiting without
 * trusting spoofable X-Forwarded-For headers.
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const GATEWAY_ASSERTION_HEADER = "x-tower-gateway-assertion";
export const GATEWAY_ASSERTION_VERSION = 1 as const;
export const DEFAULT_TOLERANCE_SECONDS = 60;
const MIN_NONCE_LENGTH = 16;
const MAX_NONCE_LENGTH = 128;
const MAX_GATEWAY_ID_LENGTH = 128;

export type GatewayProtocol = "imap" | "smtp";

export interface GatewayClientAssertionPayload {
  v: 1;
  protocol: GatewayProtocol;
  gatewayId: string;
  clientIp: string;
  /** Unix epoch timestamp in whole seconds. */
  timestamp: number;
  /** Per-request cryptographic replay nonce (base64url). */
  nonce: string;
  /** Optional account/mailbox hint for logging correlation (never credentials). */
  accountHint?: string;
}

export interface BuildGatewayAssertionInput {
  secret: string | Uint8Array;
  protocol: GatewayProtocol;
  gatewayId: string;
  clientIp: string;
  accountHint?: string;
  nowMs?: number;
  nonce?: string;
}

export interface NonceReplayStore {
  has(nonce: string, nowMs?: number): boolean;
  record(nonce: string, expiresAtMs: number, nowMs?: number): void;
}

export interface VerifyGatewayAssertionOptions {
  secret: string | Uint8Array;
  expectedProtocol?: GatewayProtocol;
  toleranceSeconds?: number;
  nowMs?: number;
  replayStore?: NonceReplayStore;
}

export type VerifyGatewayAssertionErrorCode =
  | "malformed"
  | "unsupported_version"
  | "invalid_ip"
  | "invalid_signature"
  | "expired"
  | "clock_skew"
  | "protocol_mismatch"
  | "replay_detected";

export type VerifyGatewayAssertionResult =
  | {
      ok: true;
      payload: GatewayClientAssertionPayload;
    }
  | {
      ok: false;
      code: VerifyGatewayAssertionErrorCode;
      reason: string;
    };

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(input: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    return null;
  }
  const padded = input + "=".repeat((4 - (input.length % 4)) % 4);
  const b64 = padded.replace(/-/g, "+").replace(/_/g, "/");
  try {
    const binary = atob(b64);
    const buffer = new ArrayBuffer(binary.length);
    const out = new Uint8Array(buffer);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

function generateNonce(): string {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

function isValidIpv4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return false;
    const n = Number.parseInt(part, 10);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function isValidIpv6(ip: string): boolean {
  if (ip.includes("%") || ip.length < 2 || ip.length > 45) return false;
  const doubleColonParts = ip.split("::");
  if (doubleColonParts.length > 2) return false;

  const leftRaw = doubleColonParts[0] ?? "";
  const rightRaw = doubleColonParts[1] ?? "";
  const left = leftRaw === "" ? [] : leftRaw.split(":");
  const right = rightRaw === "" ? [] : rightRaw.split(":");

  let ipv4Tail = false;
  const lastRight = right[right.length - 1];
  const lastLeft = left[left.length - 1];
  const tailCandidate = right.length > 0 ? lastRight : lastLeft;

  if (tailCandidate?.includes(".")) {
    if (!isValidIpv4(tailCandidate)) return false;
    ipv4Tail = true;
    if (right.length > 0) {
      right.pop();
    } else {
      left.pop();
    }
  }

  for (const group of [...left, ...right]) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return false;
  }

  const totalGroups = left.length + right.length + (ipv4Tail ? 2 : 0);
  if (doubleColonParts.length === 1) {
    return totalGroups === 8;
  }
  return totalGroups < 8;
}

/**
 * Validates strict IPv4 or IPv6 literal format (no CIDR, no zone ID, no whitespace).
 */
export function isValidClientIp(ip: string): boolean {
  if (!ip || ip.trim() !== ip) return false;
  if (ip.includes(":")) return isValidIpv6(ip);
  return isValidIpv4(ip);
}

function normalizeSecretBytes(secret: string | Uint8Array): Uint8Array<ArrayBuffer> {
  const raw = typeof secret === "string" ? encoder.encode(secret) : secret;
  if (raw.byteLength < 16) {
    throw new Error("Gateway HMAC secret must be at least 16 bytes.");
  }
  const copy = new Uint8Array(new ArrayBuffer(raw.byteLength));
  copy.set(raw);
  return copy;
}

async function importHmacKey(secret: string | Uint8Array): Promise<CryptoKey> {
  const bytes = normalizeSecretBytes(secret);
  return crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}

async function signCanonical(
  secret: string | Uint8Array,
  canonicalInput: string,
): Promise<Uint8Array> {
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(canonicalInput));
  return new Uint8Array(sig);
}

/**
 * Bounded in-memory replay cache suitable for a single gateway/Worker isolate.
 */
export class InMemoryNonceReplayStore implements NonceReplayStore {
  readonly #seen = new Map<string, number>();
  readonly #maxEntries: number;

  constructor(maxEntries = 10_000) {
    this.#maxEntries = Math.max(1, maxEntries);
  }

  #prune(nowMs: number): void {
    for (const [nonce, expiresAt] of this.#seen) {
      if (expiresAt <= nowMs) {
        this.#seen.delete(nonce);
      }
    }
  }

  has(nonce: string, nowMs = Date.now()): boolean {
    const expiresAt = this.#seen.get(nonce);
    if (expiresAt === undefined) return false;
    if (expiresAt <= nowMs) {
      this.#seen.delete(nonce);
      return false;
    }
    return true;
  }

  record(nonce: string, expiresAtMs: number, nowMs = Date.now()): void {
    if (this.#seen.size >= this.#maxEntries) {
      this.#prune(nowMs);
    }
    if (this.#seen.size >= this.#maxEntries) {
      const oldestKey = this.#seen.keys().next().value;
      if (oldestKey !== undefined) {
        this.#seen.delete(oldestKey);
      }
    }
    this.#seen.set(nonce, expiresAtMs);
  }

  get size(): number {
    return this.#seen.size;
  }
}

/**
 * Builds an HMAC-SHA256 signed client-IP assertion token: `v1.<payload_b64url>.<sig_b64url>`.
 */
export async function buildGatewayClientAssertion(
  input: BuildGatewayAssertionInput,
): Promise<string> {
  if (!isValidClientIp(input.clientIp)) {
    throw new Error(`Invalid client IP address: "${input.clientIp}"`);
  }
  const gatewayId = input.gatewayId.trim();
  if (!gatewayId || gatewayId.length > MAX_GATEWAY_ID_LENGTH || /[\r\n\0]/.test(gatewayId)) {
    throw new Error("Invalid gatewayId.");
  }
  const nonce = input.nonce ?? generateNonce();
  if (
    nonce.length < MIN_NONCE_LENGTH ||
    nonce.length > MAX_NONCE_LENGTH ||
    !/^[A-Za-z0-9_-]+$/.test(nonce)
  ) {
    throw new Error("Replay nonce must be 16..128 base64url characters.");
  }

  const nowMs = input.nowMs ?? Date.now();
  const payload: GatewayClientAssertionPayload = {
    v: GATEWAY_ASSERTION_VERSION,
    protocol: input.protocol,
    gatewayId,
    clientIp: input.clientIp,
    timestamp: Math.floor(nowMs / 1000),
    nonce,
  };
  if (input.accountHint !== undefined && input.accountHint.trim() !== "") {
    payload.accountHint = input.accountHint.trim().slice(0, 256);
  }

  const payloadB64 = toBase64Url(encoder.encode(JSON.stringify(payload)));
  const canonical = `v1.${payloadB64}`;
  const signature = await signCanonical(input.secret, canonical);
  return `${canonical}.${toBase64Url(signature)}`;
}

/**
 * Convenience helper returning the HTTP header map for Worker requests.
 */
export async function buildGatewayAuthHeaders(
  input: BuildGatewayAssertionInput,
): Promise<Record<string, string>> {
  const token = await buildGatewayClientAssertion(input);
  return {
    [GATEWAY_ASSERTION_HEADER]: token,
  };
}

/**
 * Verifies an HMAC-SHA256 signed client-IP assertion token, enforcing:
 *  - constant-time HMAC-SHA256 verification
 *  - strict IPv4/IPv6 client IP validation
 *  - +/- 60s timestamp tolerance (configurable)
 *  - optional protocol binding & replay-nonce enforcement
 */
export async function verifyGatewayClientAssertion(
  token: string,
  options: VerifyGatewayAssertionOptions,
): Promise<VerifyGatewayAssertionResult> {
  if (typeof token !== "string" || token.length === 0 || token.length > 4096) {
    return { ok: false, code: "malformed", reason: "Assertion token is empty or oversized." };
  }

  const parts = token.split(".");
  if (parts.length !== 3) {
    return { ok: false, code: "malformed", reason: "Assertion token must have 3 dot parts." };
  }

  const [versionTag, payloadB64, sigB64] = parts;
  if (versionTag !== "v1") {
    return {
      ok: false,
      code: "unsupported_version",
      reason: `Unsupported assertion version "${versionTag ?? ""}".`,
    };
  }
  if (!payloadB64 || !sigB64) {
    return { ok: false, code: "malformed", reason: "Assertion payload or signature missing." };
  }

  const providedSig = fromBase64Url(sigB64);
  if (providedSig?.length !== 32) {
    return { ok: false, code: "invalid_signature", reason: "Signature encoding is invalid." };
  }

  const expectedSig = await signCanonical(options.secret, `${versionTag}.${payloadB64}`);
  if (!constantTimeEqual(providedSig, expectedSig)) {
    return { ok: false, code: "invalid_signature", reason: "HMAC-SHA256 signature mismatch." };
  }

  const payloadBytes = fromBase64Url(payloadB64);
  if (!payloadBytes) {
    return { ok: false, code: "malformed", reason: "Payload base64url decoding failed." };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(decoder.decode(payloadBytes));
  } catch {
    return { ok: false, code: "malformed", reason: "Payload JSON is malformed." };
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { ok: false, code: "malformed", reason: "Payload must be a JSON object." };
  }

  const record = parsed as Record<string, unknown>;
  if (record.v !== GATEWAY_ASSERTION_VERSION) {
    return { ok: false, code: "unsupported_version", reason: "Payload version must be 1." };
  }
  if (record.protocol !== "imap" && record.protocol !== "smtp") {
    return { ok: false, code: "malformed", reason: "Invalid gateway protocol." };
  }
  if (options.expectedProtocol && record.protocol !== options.expectedProtocol) {
    return {
      ok: false,
      code: "protocol_mismatch",
      reason: `Expected "${options.expectedProtocol}" assertion, received "${record.protocol}".`,
    };
  }
  if (
    typeof record.gatewayId !== "string" ||
    record.gatewayId.trim().length === 0 ||
    record.gatewayId.length > MAX_GATEWAY_ID_LENGTH
  ) {
    return { ok: false, code: "malformed", reason: "Invalid gatewayId in payload." };
  }
  if (typeof record.clientIp !== "string" || !isValidClientIp(record.clientIp)) {
    return { ok: false, code: "invalid_ip", reason: "Client IP is not a valid IPv4/IPv6 literal." };
  }
  if (typeof record.timestamp !== "number" || !Number.isInteger(record.timestamp)) {
    return { ok: false, code: "malformed", reason: "Timestamp must be an integer Unix epoch." };
  }
  if (
    typeof record.nonce !== "string" ||
    record.nonce.length < MIN_NONCE_LENGTH ||
    record.nonce.length > MAX_NONCE_LENGTH ||
    !/^[A-Za-z0-9_-]+$/.test(record.nonce)
  ) {
    return { ok: false, code: "malformed", reason: "Replay nonce is missing or malformed." };
  }

  const nowMs = options.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const tolerance = options.toleranceSeconds ?? DEFAULT_TOLERANCE_SECONDS;
  const ageSec = nowSec - record.timestamp;

  if (ageSec > tolerance) {
    return {
      ok: false,
      code: "expired",
      reason: `Assertion expired (${ageSec}s old; tolerance ${tolerance}s).`,
    };
  }
  if (ageSec < -tolerance) {
    return {
      ok: false,
      code: "clock_skew",
      reason: `Assertion timestamp is ${-ageSec}s in the future (tolerance ${tolerance}s).`,
    };
  }

  if (options.replayStore) {
    if (options.replayStore.has(record.nonce, nowMs)) {
      return {
        ok: false,
        code: "replay_detected",
        reason: "Assertion nonce has already been used.",
      };
    }
    const expiresAtMs = (record.timestamp + tolerance + 5) * 1000;
    options.replayStore.record(record.nonce, expiresAtMs, nowMs);
  }

  const payload: GatewayClientAssertionPayload = {
    v: 1,
    protocol: record.protocol,
    gatewayId: record.gatewayId,
    clientIp: record.clientIp,
    timestamp: record.timestamp,
    nonce: record.nonce,
  };
  if (typeof record.accountHint === "string" && record.accountHint.length > 0) {
    payload.accountHint = record.accountHint;
  }

  return { ok: true, payload };
}
