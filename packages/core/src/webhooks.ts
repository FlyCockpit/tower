/**
 * Clean-room outbound webhook HMAC-SHA256 signing/verification (with rotation overlap)
 * and inbound provider bounce/complaint feedback verification & normalization.
 * Pure Web Crypto (zero Node-only runtime dependencies).
 */

import { constantTimeEqual, sha256Hex } from "./crypto.ts";

const encoder = new TextEncoder();

export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const SOFT_BOUNCE_SUPPRESSION_THRESHOLD = 5;
export const SOFT_BOUNCE_WINDOW_HOURS = 24;

export interface WebhookSecretRing {
  active: string;
  previous?: string;
}

export interface SignedWebhookResult {
  timestamp: number;
  signature: string;
  headerValue: string;
  signatures: string[];
  eventId?: string;
}

export interface SignWebhookOptions {
  /** Optional event ID cryptographically bound into the HMAC-SHA256 signature (`t=<ts>,id=<eventId>,v1=<hex>`). */
  eventId?: string;
}

export interface VerifyWebhookOptions {
  nowSeconds?: number;
  toleranceSeconds?: number;
}

export interface VerifyWebhookResult {
  valid: boolean;
  reason?: string;
  matchedSlot?: "active" | "previous";
  timestamp?: number;
  eventId?: string;
}

export interface VerifyTowerWebhookResult extends VerifyWebhookResult {
  /** Canonical dedup event ID derived strictly from verified signed inputs (HMAC-signed `id` or `sha256(signedBody)`). */
  eventId?: string;
}

function toBytes(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
  if (typeof input === "string") {
    const encoded = encoder.encode(input);
    const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
    out.set(encoded);
    return out;
  }
  const out = new Uint8Array(new ArrayBuffer(input.byteLength));
  out.set(input);
  return out;
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(a.byteLength + b.byteLength));
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function toStandardBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

function fromStandardBase64(input: string): Uint8Array<ArrayBuffer> {
  const binary = atob(input.trim());
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function computeHmacSha256(
  secretBytes: Uint8Array<ArrayBuffer>,
  payloadBytes: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey(
    "raw",
    secretBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, payloadBytes);
  return new Uint8Array(sig);
}

/**
 * Derives a deterministic canonical dedup event ID strictly from the verified
 * signed webhook payload bytes (`sha256:<hex>`), never from an unauthenticated header.
 */
export async function deriveCanonicalWebhookEventId(payload: string | Uint8Array): Promise<string> {
  const digest = await sha256Hex(toBytes(payload));
  return `sha256:${digest}`;
}

function buildTowerSigningBytes(
  timestamp: number,
  payload: string | Uint8Array,
  eventId?: string,
): Uint8Array<ArrayBuffer> {
  const prefix = encoder.encode(eventId ? `${timestamp}.${eventId}.` : `${timestamp}.`);
  const body = toBytes(payload);
  return concatBytes(prefix, body);
}

/**
 * Signs an outbound webhook payload using HMAC-SHA256 over exact bytes (`${timestamp}.${rawBytes}`
 * or `${timestamp}.${eventId}.${rawBytes}` when `eventId` is supplied).
 * Supports rotation overlap by optionally emitting dual `v1` signatures for `active` + `previous` secrets.
 */
export async function signWebhookPayload(
  payload: string | Uint8Array,
  secrets: string | WebhookSecretRing,
  timestampSeconds = Math.floor(Date.now() / 1000),
  optionsOrEventId?: string | SignWebhookOptions,
): Promise<SignedWebhookResult> {
  if (!Number.isInteger(timestampSeconds) || timestampSeconds < 0) {
    throw new Error("timestampSeconds must be a non-negative integer");
  }
  const ring: WebhookSecretRing = typeof secrets === "string" ? { active: secrets } : secrets;
  if (!ring.active) {
    throw new Error("Active webhook signing secret must not be empty");
  }

  const rawEventId =
    typeof optionsOrEventId === "string" ? optionsOrEventId : optionsOrEventId?.eventId;
  const eventId = rawEventId !== undefined ? rawEventId.trim() : undefined;
  if (eventId !== undefined) {
    if (eventId.length === 0 || /[\s,=]/.test(eventId)) {
      throw new Error(
        "Webhook eventId must be non-empty and must not contain whitespace, ',', or '='",
      );
    }
  }

  const signingBytes = buildTowerSigningBytes(timestampSeconds, payload, eventId);
  const activeSig = toHex(await computeHmacSha256(toBytes(ring.active), signingBytes));
  const signatures = [activeSig];

  if (ring.previous && ring.previous !== ring.active) {
    const prevSig = toHex(await computeHmacSha256(toBytes(ring.previous), signingBytes));
    signatures.push(prevSig);
  }

  const headerParts = [`t=${timestampSeconds}`];
  if (eventId !== undefined) {
    headerParts.push(`id=${eventId}`);
  }
  for (const s of signatures) {
    headerParts.push(`v1=${s}`);
  }
  const headerValue = headerParts.join(",");

  return {
    timestamp: timestampSeconds,
    signature: activeSig,
    headerValue,
    signatures,
    ...(eventId !== undefined ? { eventId } : {}),
  };
}

function parseTowerSignatureHeader(
  headerValue: string,
): { timestamp: number; eventId?: string; signatures: string[] } | null {
  const parts = headerValue
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);

  let timestamp: number | null = null;
  let eventId: string | undefined;
  const signatures: string[] = [];

  for (const part of parts) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key === "t" && /^\d+$/.test(val)) {
      timestamp = Number.parseInt(val, 10);
    } else if (key === "id" && val.length > 0 && !/[\s,=]/.test(val)) {
      eventId = val;
    } else if (key === "v1" && /^[0-9a-f]{64}$/i.test(val)) {
      signatures.push(val.toLowerCase());
    }
  }

  if (timestamp === null || signatures.length === 0) {
    return null;
  }
  return { timestamp, ...(eventId !== undefined ? { eventId } : {}), signatures };
}

/**
 * Verifies an outbound webhook signature over exact payload bytes with timestamp replay protection
 * (default +/-300s) and `active` + `previous` secret rotation overlap.
 */
export async function verifyWebhookSignature(
  payload: string | Uint8Array,
  signatureHeader: string,
  secrets: string | WebhookSecretRing,
  options: VerifyWebhookOptions = {},
): Promise<VerifyWebhookResult> {
  const parsed = parseTowerSignatureHeader(signatureHeader);
  if (!parsed) {
    return { valid: false, reason: "malformed_signature_header" };
  }

  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const toleranceSeconds = options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (Math.abs(nowSeconds - parsed.timestamp) > toleranceSeconds) {
    return {
      valid: false,
      reason: "timestamp_out_of_tolerance",
      timestamp: parsed.timestamp,
    };
  }

  const ring: WebhookSecretRing = typeof secrets === "string" ? { active: secrets } : secrets;
  if (!ring.active) {
    return { valid: false, reason: "missing_secret" };
  }

  const signingBytes = buildTowerSigningBytes(parsed.timestamp, payload, parsed.eventId);

  const slots: Array<{ slot: "active" | "previous"; secret: string }> = [
    { slot: "active", secret: ring.active },
  ];
  if (ring.previous) {
    slots.push({ slot: "previous", secret: ring.previous });
  }

  for (const { slot, secret } of slots) {
    const expectedHex = toHex(await computeHmacSha256(toBytes(secret), signingBytes));
    const expectedBytes = encoder.encode(expectedHex);
    for (const candidate of parsed.signatures) {
      if (constantTimeEqual(encoder.encode(candidate), expectedBytes)) {
        return {
          valid: true,
          matchedSlot: slot,
          timestamp: parsed.timestamp,
          ...(parsed.eventId !== undefined ? { eventId: parsed.eventId } : {}),
        };
      }
    }
  }

  return {
    valid: false,
    reason: "signature_mismatch",
    timestamp: parsed.timestamp,
  };
}

/**
 * Verifies a Tower HMAC-SHA256 webhook signature and ALWAYS returns a canonical dedup
 * `eventId` derived strictly from verified signed inputs (the HMAC-bound `id` field when
 * present, or `sha256(signedBody)` otherwise — never from an unauthenticated external header).
 */
export async function verifyTowerWebhookSignature(
  payload: string | Uint8Array,
  signatureHeader: string,
  secrets: string | WebhookSecretRing,
  options: VerifyWebhookOptions = {},
): Promise<VerifyTowerWebhookResult> {
  const result = await verifyWebhookSignature(payload, signatureHeader, secrets, options);
  if (!result.valid) {
    return result;
  }
  const eventId = result.eventId ?? (await deriveCanonicalWebhookEventId(payload));
  return {
    ...result,
    eventId,
  };
}

// ---------------------------------------------------------------------------
// Standard Webhooks / Svix Signature Verification (Resend & Operator Relays)
// ---------------------------------------------------------------------------

export interface StandardWebhookHeaders {
  id: string;
  timestamp: string;
  signature: string;
}

/**
 * Verifies a Standard Webhooks / Svix HMAC-SHA256 signature (`whsec_<base64>` secret).
 */
export async function verifyStandardWebhookSignature(
  rawBody: string | Uint8Array,
  headers: StandardWebhookHeaders,
  secret: string,
  options: VerifyWebhookOptions = {},
): Promise<VerifyWebhookResult> {
  const id = headers.id.trim();
  const tsRaw = headers.timestamp.trim();
  if (!id || !/^\d+$/.test(tsRaw)) {
    return { valid: false, reason: "malformed_standard_webhook_headers" };
  }
  if (!headers.signature.trim()) {
    return { valid: false, reason: "missing_signature" };
  }
  if (!secret.trim()) {
    return { valid: false, reason: "missing_secret" };
  }

  const timestamp = Number.parseInt(tsRaw, 10);
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const toleranceSeconds = options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (Math.abs(nowSeconds - timestamp) > toleranceSeconds) {
    return { valid: false, reason: "timestamp_out_of_tolerance", timestamp };
  }

  const secretRaw = secret.startsWith("whsec_") ? secret.slice("whsec_".length) : secret;
  let secretBytes: Uint8Array<ArrayBuffer>;
  try {
    secretBytes = fromStandardBase64(secretRaw);
  } catch {
    return { valid: false, reason: "invalid_standard_webhook_secret" };
  }
  if (secretBytes.byteLength === 0) {
    return { valid: false, reason: "invalid_standard_webhook_secret" };
  }

  const signingBytes = concatBytes(encoder.encode(`${id}.${timestamp}.`), toBytes(rawBody));
  const expectedB64 = toStandardBase64(await computeHmacSha256(secretBytes, signingBytes));
  const expectedBytes = encoder.encode(expectedB64);

  const tokens = headers.signature
    .split(/\s+/)
    .map((t) => t.trim())
    .filter(Boolean);

  for (const token of tokens) {
    if (!token.startsWith("v1,")) continue;
    const candidate = token.slice(3);
    if (constantTimeEqual(encoder.encode(candidate), expectedBytes)) {
      return { valid: true, matchedSlot: "active", timestamp };
    }
  }

  return { valid: false, reason: "signature_mismatch", timestamp };
}

// ---------------------------------------------------------------------------
// AWS SNS X.509 Certificate & RSA Signature Verification (Pure Web Crypto)
// ---------------------------------------------------------------------------

const AWS_SNS_CERT_HOST_RE = /^sns\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?$/i;

export const SNS_CERT_FETCH_TIMEOUT_MS = 5_000;
export const SNS_CERT_MAX_BYTES = 65_536;
export const SNS_CERT_CACHE_TTL_MS = 60 * 60 * 1_000; // 1 hour
export const SNS_CERT_CACHE_MAX_ENTRIES = 32;

const snsCertCache = new Map<string, { pem: string; expiresAt: number }>();

/**
 * Clears the in-isolate AWS SNS X.509 certificate LRU/TTL cache.
 */
export function clearSnsCertificateCache(): void {
  snsCertCache.clear();
}

export interface SnsWebhookVerificationOptions {
  /** Exact SNS TopicArn required for this webhook endpoint. */
  expectedTopicArn?: string;
  /** Optional allowlist of accepted SNS TopicArns. */
  allowedTopicArns?: string[];
  /**
   * Optional custom certificate loader for caching, pinning, or offline testing.
   * Invoked only after `SigningCertURL` passes strict AWS SNS HTTPS allowlist validation.
   */
  fetchCertificate?: (certUrl: string) => Promise<string | CryptoKey>;
  /**
   * Optional `fetch` implementation used by the default bounded, redirect-free,
   * cached SNS certificate loader (defaults to global `fetch`).
   */
  fetchImpl?: typeof fetch;
  /** Optional pinned/preloaded X.509 PEM certificate (or SPKI PEM). */
  certificatePem?: string;
  /** Optional pre-imported RSA verification CryptoKey. */
  publicKey?: CryptoKey;
  /** Optional reference clock for replay tolerance checks (epoch seconds). */
  nowSeconds?: number;
  /** Optional timestamp replay tolerance in seconds (defaults to 300s when `nowSeconds` is provided). */
  toleranceSeconds?: number;
}

/**
 * Validates that an AWS SNS `SigningCertURL` uses HTTPS, an official regional
 * `sns.<region>.amazonaws.com` hostname, no credentials/custom port, and a `.pem` path.
 */
export function isValidSnsSigningCertUrl(certUrl: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(certUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:") return false;
  if (parsed.username || parsed.password || parsed.port) return false;
  if (!AWS_SNS_CERT_HOST_RE.test(parsed.hostname)) return false;
  if (!parsed.pathname.endsWith(".pem")) return false;
  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(parsed.pathname);
  } catch {
    return false;
  }
  if (decodedPath.includes("..") || decodedPath.includes("\\")) return false;
  return true;
}

interface DerTlv {
  tag: number;
  start: number;
  contentStart: number;
  contentEnd: number;
  nextOffset: number;
}

function readDerTlv(bytes: Uint8Array, offset: number): DerTlv {
  if (offset + 2 > bytes.length) {
    throw new Error("Truncated ASN.1 DER element");
  }
  const tag = bytes[offset] ?? 0;
  const lenByte = bytes[offset + 1] ?? 0;
  let length: number;
  let contentStart: number;

  if ((lenByte & 0x80) === 0) {
    length = lenByte;
    contentStart = offset + 2;
  } else {
    const numBytes = lenByte & 0x7f;
    if (numBytes === 0 || numBytes > 4 || offset + 2 + numBytes > bytes.length) {
      throw new Error("Invalid ASN.1 DER length encoding");
    }
    length = 0;
    for (let i = 0; i < numBytes; i++) {
      length = (length << 8) | (bytes[offset + 2 + i] ?? 0);
    }
    contentStart = offset + 2 + numBytes;
  }

  const contentEnd = contentStart + length;
  if (contentEnd > bytes.length) {
    throw new Error("ASN.1 DER element exceeds buffer bounds");
  }
  return { tag, start: offset, contentStart, contentEnd, nextOffset: contentEnd };
}

/**
 * Extracts the ASN.1 DER `SubjectPublicKeyInfo` slice from a PEM-encoded X.509
 * certificate (`-----BEGIN CERTIFICATE-----`) or SPKI public key (`-----BEGIN PUBLIC KEY-----`).
 */
export function extractSpkiFromX509Pem(pem: string): Uint8Array<ArrayBuffer> {
  const isSpki = /-----BEGIN PUBLIC KEY-----/.test(pem);
  const body = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  if (!body) {
    throw new Error("Empty PEM certificate");
  }
  const der = fromStandardBase64(body);

  if (isSpki) {
    const outer = readDerTlv(der, 0);
    if (outer.tag !== 0x30 || outer.nextOffset !== der.length) {
      throw new Error("Invalid SPKI DER structure");
    }
    return der;
  }

  // X.509 Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
  const certSeq = readDerTlv(der, 0);
  if (certSeq.tag !== 0x30 || certSeq.nextOffset !== der.length) {
    throw new Error("Invalid X.509 Certificate DER outer SEQUENCE");
  }

  const tbsSeq = readDerTlv(der, certSeq.contentStart);
  if (tbsSeq.tag !== 0x30) {
    throw new Error("Invalid X.509 TBSCertificate DER SEQUENCE");
  }

  let cursor = tbsSeq.contentStart;
  // Optional explicit [0] version tag (0xa0)
  const firstField = readDerTlv(der, cursor);
  if (firstField.tag === 0xa0) {
    cursor = firstField.nextOffset;
  }

  // serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE), validity (SEQUENCE), subject (SEQUENCE)
  for (let i = 0; i < 5; i++) {
    const field = readDerTlv(der, cursor);
    cursor = field.nextOffset;
  }

  // subjectPublicKeyInfo (SEQUENCE)
  const spki = readDerTlv(der, cursor);
  if (spki.tag !== 0x30) {
    throw new Error("Invalid X.509 SubjectPublicKeyInfo DER SEQUENCE");
  }

  const sliceLen = spki.nextOffset - spki.start;
  const out = new Uint8Array(new ArrayBuffer(sliceLen));
  out.set(der.subarray(spki.start, spki.nextOffset));
  return out;
}

function buildSnsCanonicalSigningString(envelope: Record<string, unknown>): string | null {
  const type = typeof envelope.Type === "string" ? envelope.Type : "";
  let keys: string[];

  if (type === "Notification") {
    keys = ["Message", "MessageId"];
    if (typeof envelope.Subject === "string") {
      keys.push("Subject");
    }
    keys.push("Timestamp", "TopicArn", "Type");
  } else if (type === "SubscriptionConfirmation" || type === "UnsubscribeConfirmation") {
    keys = ["Message", "MessageId", "SubscribeURL", "Timestamp", "Token", "TopicArn", "Type"];
  } else {
    return null;
  }

  let canonical = "";
  for (const key of keys) {
    const val = envelope[key];
    if (typeof val !== "string") return null;
    canonical += `${key}\n${val}\n`;
  }
  return canonical;
}

function getCachedSnsCertificatePem(certUrl: string, nowMs: number): string | null {
  const entry = snsCertCache.get(certUrl);
  if (!entry) return null;
  if (entry.expiresAt <= nowMs) {
    snsCertCache.delete(certUrl);
    return null;
  }
  // Refresh LRU recency
  snsCertCache.delete(certUrl);
  snsCertCache.set(certUrl, entry);
  return entry.pem;
}

function setCachedSnsCertificatePem(certUrl: string, pem: string, nowMs: number): void {
  snsCertCache.delete(certUrl);
  snsCertCache.set(certUrl, { pem, expiresAt: nowMs + SNS_CERT_CACHE_TTL_MS });
  while (snsCertCache.size > SNS_CERT_CACHE_MAX_ENTRIES) {
    const oldestKey = snsCertCache.keys().next().value;
    if (oldestKey === undefined) break;
    snsCertCache.delete(oldestKey);
  }
}

async function readResponseTextWithCap(response: Response, maxBytes: number): Promise<string> {
  const contentLengthHeader = response.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => {});
      throw new Error(`SNS signing certificate exceeds maximum allowed size (${maxBytes} bytes)`);
    }
  }

  if (response.body) {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Error(
            `SNS signing certificate exceeds maximum allowed size (${maxBytes} bytes)`,
          );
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
    return new TextDecoder().decode(combined);
  }

  const buffer = await response.arrayBuffer();
  if (buffer.byteLength > maxBytes) {
    throw new Error(`SNS signing certificate exceeds maximum allowed size (${maxBytes} bytes)`);
  }
  return new TextDecoder().decode(buffer);
}

async function defaultFetchSnsCertificatePem(
  certUrl: string,
  fetchImpl: typeof fetch = fetch,
  nowMs = Date.now(),
): Promise<string> {
  const cached = getCachedSnsCertificatePem(certUrl, nowMs);
  if (cached !== null) {
    return cached;
  }

  const response = await fetchImpl(certUrl, {
    method: "GET",
    // Cloudflare Workers rejects `redirect: "error"` with a TypeError; `"manual"` +
    // the explicit 3xx guard below blocks redirects identically.
    redirect: "manual",
    signal: AbortSignal.timeout(SNS_CERT_FETCH_TIMEOUT_MS),
    headers: { Accept: "application/x-pem-file, text/plain" },
  });

  if (response.redirected || (response.status >= 300 && response.status < 400)) {
    await response.body?.cancel().catch(() => {});
    throw new Error(
      `Redirects are forbidden when fetching SNS signing certificate (${response.status})`,
    );
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => {});
    throw new Error(`Failed to fetch SNS signing certificate (${response.status})`);
  }

  const pem = await readResponseTextWithCap(response, SNS_CERT_MAX_BYTES);
  // Validate DER/SPKI structure before admitting into the in-isolate LRU cache
  extractSpkiFromX509Pem(pem);
  setCachedSnsCertificatePem(certUrl, pem, nowMs);
  return pem;
}

/**
 * Verifies an AWS SNS webhook envelope signature (SignatureVersion 1/2 RSA),
 * `SigningCertURL` AWS host allowlist, and optional `TopicArn` restrictions.
 */
export async function verifySnsWebhookSignature(
  envelope: Record<string, unknown>,
  options: SnsWebhookVerificationOptions = {},
): Promise<VerifyWebhookResult> {
  const canonical = buildSnsCanonicalSigningString(envelope);
  if (!canonical) {
    return { valid: false, reason: "malformed_sns_envelope" };
  }

  const topicArn = typeof envelope.TopicArn === "string" ? envelope.TopicArn.trim() : "";
  if (!topicArn) {
    return { valid: false, reason: "missing_sns_topic_arn" };
  }
  if (options.expectedTopicArn && topicArn !== options.expectedTopicArn) {
    return { valid: false, reason: "sns_topic_arn_mismatch" };
  }
  if (
    options.allowedTopicArns &&
    options.allowedTopicArns.length > 0 &&
    !options.allowedTopicArns.includes(topicArn)
  ) {
    return { valid: false, reason: "sns_topic_arn_not_allowed" };
  }

  const certUrl = typeof envelope.SigningCertURL === "string" ? envelope.SigningCertURL.trim() : "";
  if (!certUrl || !isValidSnsSigningCertUrl(certUrl)) {
    return { valid: false, reason: "invalid_sns_signing_cert_url" };
  }

  const sigVersion =
    typeof envelope.SignatureVersion === "string" ? envelope.SignatureVersion.trim() : "";
  const hashName = sigVersion === "2" ? "SHA-256" : sigVersion === "1" ? "SHA-1" : null;
  if (!hashName) {
    return { valid: false, reason: "unsupported_sns_signature_version" };
  }

  const tsStr = typeof envelope.Timestamp === "string" ? envelope.Timestamp : "";
  const tsMs = Date.parse(tsStr);
  if (!Number.isFinite(tsMs)) {
    return { valid: false, reason: "invalid_sns_timestamp" };
  }
  const timestamp = Math.floor(tsMs / 1000);
  if (options.nowSeconds !== undefined || options.toleranceSeconds !== undefined) {
    const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
    const toleranceSeconds = options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
    if (Math.abs(nowSeconds - timestamp) > toleranceSeconds) {
      return { valid: false, reason: "timestamp_out_of_tolerance", timestamp };
    }
  }

  const sigB64 = typeof envelope.Signature === "string" ? envelope.Signature.trim() : "";
  if (!sigB64) {
    return { valid: false, reason: "missing_sns_signature", timestamp };
  }

  let sigBytes: Uint8Array<ArrayBuffer>;
  try {
    sigBytes = fromStandardBase64(sigB64);
  } catch {
    return { valid: false, reason: "malformed_sns_signature", timestamp };
  }

  let verifyKey: CryptoKey;
  try {
    if (options.publicKey) {
      verifyKey = options.publicKey;
    } else {
      const certOrKey =
        options.certificatePem !== undefined
          ? options.certificatePem
          : options.fetchCertificate
            ? await options.fetchCertificate(certUrl)
            : await defaultFetchSnsCertificatePem(
                certUrl,
                options.fetchImpl ?? fetch,
                options.nowSeconds !== undefined ? options.nowSeconds * 1000 : Date.now(),
              );

      if (typeof certOrKey !== "string") {
        verifyKey = certOrKey;
      } else {
        const spkiBytes = extractSpkiFromX509Pem(certOrKey);
        verifyKey = await crypto.subtle.importKey(
          "spki",
          spkiBytes,
          { name: "RSASSA-PKCS1-v1_5", hash: hashName },
          false,
          ["verify"],
        );
      }
    }
  } catch {
    return { valid: false, reason: "sns_certificate_load_failed", timestamp };
  }

  const ok = await crypto.subtle.verify(
    { name: "RSASSA-PKCS1-v1_5" },
    verifyKey,
    sigBytes,
    toBytes(canonical),
  );
  if (!ok) {
    return { valid: false, reason: "sns_signature_mismatch", timestamp };
  }

  return { valid: true, matchedSlot: "active", timestamp };
}

// ---------------------------------------------------------------------------
// Inbound Provider Bounce / Complaint Feedback Normalizer
// ---------------------------------------------------------------------------

export type FeedbackEventType = "hard_bounce" | "soft_bounce" | "complaint";

export interface NormalizedFeedbackEvent {
  eventType: FeedbackEventType;
  recipient: string;
  providerEventId: string;
  occurredAt: string;
  provider: "aws_ses" | "resend" | "standard_webhooks";
  diagnosticCode?: string;
}

export type ProviderFeedbackEvent = NormalizedFeedbackEvent;

export interface VerifiedProviderFeedbackResult {
  verified: boolean;
  reason?: string;
  events: NormalizedFeedbackEvent[];
}

export interface ParseProviderFeedbackOptions {
  /**
   * Standard Webhooks / Svix verification (for Resend or operator relays).
   */
  standardWebhook?: {
    secret: string;
    headers: StandardWebhookHeaders;
    nowSeconds?: number;
    toleranceSeconds?: number;
  };
  /**
   * Tower HMAC verification (for signed internal/relay webhooks).
   */
  towerWebhook?: {
    secrets: string | WebhookSecretRing;
    signatureHeader: string;
    nowSeconds?: number;
    toleranceSeconds?: number;
  };
  /**
   * AWS SNS X.509 RSA signature + TopicArn verification (for AWS SES via SNS).
   */
  snsWebhook?: SnsWebhookVerificationOptions;
  /**
   * Optional external provider event ID fallback (e.g., from `svix-id` / `webhook-id` header).
   */
  fallbackEventId?: string;
  /**
   * Fail-closed signature enforcement (defaults to `true`).
   * Set to `false` ONLY for controlled offline tests.
   */
  requireSignature?: boolean;
  /**
   * Explicit opt-in for unit tests to parse unsigned provider fixtures (defaults to `false`).
   */
  allowUnsignedForTesting?: boolean;
}

function normalizeRecipientEmail(value: string): string {
  const trimmed = value.trim();
  const angle = /<([^<>]+)>/.exec(trimmed);
  return (angle?.[1] ?? trimmed).trim().toLowerCase();
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function normalizeIsoTimestamp(value: unknown): string {
  if (typeof value === "string" && value.trim().length > 0) {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) {
      return new Date(parsed).toISOString();
    }
  }
  return new Date().toISOString();
}

function parseAwsSesNotification(
  sesPayload: Record<string, unknown>,
  snsMessageId?: string,
  snsTimestamp?: string,
): NormalizedFeedbackEvent[] {
  const notificationType =
    typeof sesPayload.notificationType === "string"
      ? sesPayload.notificationType
      : typeof sesPayload.eventType === "string"
        ? sesPayload.eventType
        : "";

  const mailObj = isRecord(sesPayload.mail) ? sesPayload.mail : null;
  const mailMessageId = typeof mailObj?.messageId === "string" ? mailObj.messageId : undefined;
  const mailTimestamp = typeof mailObj?.timestamp === "string" ? mailObj.timestamp : undefined;

  if (notificationType === "Bounce" && isRecord(sesPayload.bounce)) {
    const bounce = sesPayload.bounce;
    const bounceType = typeof bounce.bounceType === "string" ? bounce.bounceType : "";
    const eventType: FeedbackEventType =
      bounceType.toLowerCase() === "permanent" ? "hard_bounce" : "soft_bounce";
    const occurredAt = normalizeIsoTimestamp(bounce.timestamp ?? snsTimestamp ?? mailTimestamp);
    const baseId =
      (typeof bounce.feedbackId === "string" && bounce.feedbackId) ||
      snsMessageId ||
      mailMessageId ||
      `ses-bounce-${occurredAt}`;

    const recipients = Array.isArray(bounce.bouncedRecipients) ? bounce.bouncedRecipients : [];
    const events: NormalizedFeedbackEvent[] = [];

    for (let i = 0; i < recipients.length; i++) {
      const entry = recipients[i];
      if (!isRecord(entry) || typeof entry.emailAddress !== "string") continue;
      const recipient = normalizeRecipientEmail(entry.emailAddress);
      if (!recipient) continue;
      const diagnosticCode =
        typeof entry.diagnosticCode === "string" ? entry.diagnosticCode.slice(0, 500) : undefined;
      events.push({
        eventType,
        recipient,
        providerEventId: recipients.length > 1 ? `${baseId}:${recipient}` : baseId,
        occurredAt,
        provider: "aws_ses",
        ...(diagnosticCode ? { diagnosticCode } : {}),
      });
    }
    return events;
  }

  if (notificationType === "Complaint" && isRecord(sesPayload.complaint)) {
    const complaint = sesPayload.complaint;
    const occurredAt = normalizeIsoTimestamp(complaint.timestamp ?? snsTimestamp ?? mailTimestamp);
    const baseId =
      (typeof complaint.feedbackId === "string" && complaint.feedbackId) ||
      snsMessageId ||
      mailMessageId ||
      `ses-complaint-${occurredAt}`;

    const recipients = Array.isArray(complaint.complainedRecipients)
      ? complaint.complainedRecipients
      : [];
    const events: NormalizedFeedbackEvent[] = [];

    for (let i = 0; i < recipients.length; i++) {
      const entry = recipients[i];
      if (!isRecord(entry) || typeof entry.emailAddress !== "string") continue;
      const recipient = normalizeRecipientEmail(entry.emailAddress);
      if (!recipient) continue;
      events.push({
        eventType: "complaint",
        recipient,
        providerEventId: recipients.length > 1 ? `${baseId}:${recipient}` : baseId,
        occurredAt,
        provider: "aws_ses",
      });
    }
    return events;
  }

  return [];
}

function parseResendOrStandardPayload(
  payload: Record<string, unknown>,
  signedHeaderEventId?: string,
  bodyFallbackEventId?: string,
): NormalizedFeedbackEvent[] {
  const type = typeof payload.type === "string" ? payload.type.toLowerCase() : "";
  const data = isRecord(payload.data) ? payload.data : payload;

  let eventType: FeedbackEventType | null = null;
  let provider: "resend" | "standard_webhooks" = "resend";
  let diagnosticCode: string | undefined;

  if (type === "email.bounced") {
    const bounceObj = isRecord(data.bounce) ? data.bounce : null;
    const bounceType =
      typeof bounceObj?.type === "string"
        ? bounceObj.type.toLowerCase()
        : typeof data.bounce_type === "string"
          ? data.bounce_type.toLowerCase()
          : "permanent";
    eventType = bounceType === "transient" || bounceType === "soft" ? "soft_bounce" : "hard_bounce";
    if (typeof bounceObj?.message === "string") {
      diagnosticCode = bounceObj.message.slice(0, 500);
    }
  } else if (type === "email.delivery_delayed") {
    eventType = "soft_bounce";
  } else if (type === "email.complained") {
    eventType = "complaint";
  } else if (type === "bounce.hard" || type === "bounce.soft" || type === "complaint") {
    provider = "standard_webhooks";
    eventType =
      type === "bounce.hard" ? "hard_bounce" : type === "bounce.soft" ? "soft_bounce" : "complaint";
    if (typeof data.diagnosticCode === "string") {
      diagnosticCode = data.diagnosticCode.slice(0, 500);
    }
  }

  if (!eventType) return [];

  const occurredAt = normalizeIsoTimestamp(
    payload.created_at ?? data.created_at ?? payload.occurredAt ?? data.occurredAt,
  );
  const baseId =
    signedHeaderEventId ||
    (typeof payload.id === "string" && payload.id) ||
    (typeof data.email_id === "string" && data.email_id) ||
    (typeof data.event_id === "string" && data.event_id) ||
    bodyFallbackEventId ||
    `resend-${type}-${occurredAt}`;

  const rawRecipients: string[] = [];
  if (Array.isArray(data.to)) {
    for (const item of data.to) {
      if (typeof item === "string") rawRecipients.push(item);
    }
  } else if (typeof data.to === "string") {
    rawRecipients.push(data.to);
  }
  if (typeof data.recipient === "string") {
    rawRecipients.push(data.recipient);
  }
  if (typeof data.email === "string" && rawRecipients.length === 0) {
    rawRecipients.push(data.email);
  }

  const uniqueRecipients = [...new Set(rawRecipients.map(normalizeRecipientEmail).filter(Boolean))];
  return uniqueRecipients.map((recipient) => ({
    eventType,
    recipient,
    providerEventId: uniqueRecipients.length > 1 ? `${baseId}:${recipient}` : baseId,
    occurredAt,
    provider,
    ...(diagnosticCode ? { diagnosticCode } : {}),
  }));
}

interface VerifiedEventIdContext {
  /** Event ID cryptographically covered by the webhook signature header (e.g. Svix `svix-id` or Tower signed `id=`). */
  signedHeaderEventId?: string;
  /** Canonical event ID derived strictly from `sha256(signedBody)` when no signed header ID is present. */
  canonicalBodyEventId?: string;
}

function extractNormalizedFeedbackEvents(
  parsedObj: Record<string, unknown>,
  options: ParseProviderFeedbackOptions,
  verifiedEventIds?: VerifiedEventIdContext,
): NormalizedFeedbackEvent[] {
  // Case 1: AWS SNS envelope wrapping SES JSON in `Message`
  if (parsedObj.Type === "Notification" && typeof parsedObj.Message === "string") {
    let inner: unknown;
    try {
      inner = JSON.parse(parsedObj.Message);
    } catch {
      throw new Error("Invalid JSON inside AWS SNS Message field");
    }
    if (!isRecord(inner)) {
      return [];
    }
    const snsMessageId = typeof parsedObj.MessageId === "string" ? parsedObj.MessageId : undefined;
    const snsTimestamp = typeof parsedObj.Timestamp === "string" ? parsedObj.Timestamp : undefined;
    return parseAwsSesNotification(inner, snsMessageId, snsTimestamp);
  }

  // Case 2: Direct AWS SES notification payload
  if (
    parsedObj.notificationType === "Bounce" ||
    parsedObj.notificationType === "Complaint" ||
    parsedObj.eventType === "Bounce" ||
    parsedObj.eventType === "Complaint"
  ) {
    // Never accept unauthenticated fallbackEventId when verified via Tower HMAC
    const safeFallback = options.towerWebhook
      ? (verifiedEventIds?.signedHeaderEventId ?? verifiedEventIds?.canonicalBodyEventId)
      : (verifiedEventIds?.signedHeaderEventId ?? options.fallbackEventId);
    return parseAwsSesNotification(parsedObj, safeFallback);
  }

  // Case 3: Resend / Svix Standard Webhooks or Tower HMAC relay payload
  if (options.towerWebhook) {
    // Strictly derive event ID from verified signed header id, signed JSON body, or sha256(signedBody)
    return parseResendOrStandardPayload(
      parsedObj,
      verifiedEventIds?.signedHeaderEventId,
      verifiedEventIds?.canonicalBodyEventId,
    );
  }
  const signedHeaderEventId = options.standardWebhook?.headers.id ?? options.fallbackEventId;
  return parseResendOrStandardPayload(parsedObj, signedHeaderEventId);
}

/**
 * Verifies inbound provider webhook signatures (fail-closed by default) and returns
 * a structured result `{ verified, reason?, events }` without throwing on signature failures.
 * Never returns unverified events unless `allowUnsignedForTesting: true` or `requireSignature: false`.
 */
export async function verifyAndParseProviderFeedback(
  rawPayload: string | Uint8Array | Record<string, unknown>,
  options: ParseProviderFeedbackOptions = {},
): Promise<VerifiedProviderFeedbackResult> {
  const allowUnsigned =
    options.allowUnsignedForTesting === true || options.requireSignature === false;
  const hasVerifier = Boolean(
    options.standardWebhook || options.towerWebhook || options.snsWebhook,
  );

  let rawBytesOrString: string | Uint8Array | null = null;
  let parsedObj: unknown;

  if (typeof rawPayload === "string" || rawPayload instanceof Uint8Array) {
    rawBytesOrString = rawPayload;
    const text = typeof rawPayload === "string" ? rawPayload : new TextDecoder().decode(rawPayload);
    try {
      parsedObj = JSON.parse(text);
    } catch {
      return { verified: false, reason: "invalid_json_payload", events: [] };
    }
  } else {
    if (options.standardWebhook || options.towerWebhook) {
      return {
        verified: false,
        reason: "raw_payload_required_for_signature_verification",
        events: [],
      };
    }
    parsedObj = rawPayload;
  }

  if (!isRecord(parsedObj)) {
    return { verified: false, reason: "payload_must_be_json_object", events: [] };
  }

  if (!hasVerifier) {
    if (!allowUnsigned) {
      return {
        verified: false,
        reason: "missing_webhook_signature_verification",
        events: [],
      };
    }
    try {
      const events = extractNormalizedFeedbackEvents(parsedObj, options);
      return {
        verified: false,
        reason: "unsigned_allowed_for_testing",
        events,
      };
    } catch {
      return { verified: false, reason: "invalid_inner_sns_json", events: [] };
    }
  }

  const verifiedEventIds: VerifiedEventIdContext = {};

  if (options.standardWebhook) {
    if (rawBytesOrString === null) {
      return {
        verified: false,
        reason: "raw_payload_required_for_signature_verification",
        events: [],
      };
    }
    const verification = await verifyStandardWebhookSignature(
      rawBytesOrString,
      options.standardWebhook.headers,
      options.standardWebhook.secret,
      {
        ...(options.standardWebhook.nowSeconds !== undefined
          ? { nowSeconds: options.standardWebhook.nowSeconds }
          : {}),
        ...(options.standardWebhook.toleranceSeconds !== undefined
          ? { toleranceSeconds: options.standardWebhook.toleranceSeconds }
          : {}),
      },
    );
    if (!verification.valid) {
      return {
        verified: false,
        reason: `invalid_standard_webhook_signature:${verification.reason ?? "unknown"}`,
        events: [],
      };
    }
    verifiedEventIds.signedHeaderEventId = options.standardWebhook.headers.id.trim();
  }

  if (options.towerWebhook) {
    if (rawBytesOrString === null) {
      return {
        verified: false,
        reason: "raw_payload_required_for_signature_verification",
        events: [],
      };
    }
    const parsedHeader = parseTowerSignatureHeader(options.towerWebhook.signatureHeader);
    const verification = await verifyTowerWebhookSignature(
      rawBytesOrString,
      options.towerWebhook.signatureHeader,
      options.towerWebhook.secrets,
      {
        ...(options.towerWebhook.nowSeconds !== undefined
          ? { nowSeconds: options.towerWebhook.nowSeconds }
          : {}),
        ...(options.towerWebhook.toleranceSeconds !== undefined
          ? { toleranceSeconds: options.towerWebhook.toleranceSeconds }
          : {}),
      },
    );
    if (!verification.valid) {
      return {
        verified: false,
        reason: `invalid_tower_webhook_signature:${verification.reason ?? "unknown"}`,
        events: [],
      };
    }
    if (parsedHeader?.eventId) {
      verifiedEventIds.signedHeaderEventId = parsedHeader.eventId;
    }
    verifiedEventIds.canonicalBodyEventId =
      verification.eventId ?? (await deriveCanonicalWebhookEventId(rawBytesOrString));
  }

  if (options.snsWebhook) {
    const verification = await verifySnsWebhookSignature(parsedObj, options.snsWebhook);
    if (!verification.valid) {
      return {
        verified: false,
        reason: `invalid_sns_webhook_signature:${verification.reason ?? "unknown"}`,
        events: [],
      };
    }
  }

  try {
    const events = extractNormalizedFeedbackEvents(parsedObj, options, verifiedEventIds);
    return { verified: true, events };
  } catch {
    return { verified: false, reason: "invalid_inner_sns_json", events: [] };
  }
}

/**
 * Verifies (fail-closed by default) and normalizes inbound AWS SNS/SES
 * and Resend/Svix Standard Webhooks bounce/complaint notifications.
 * Throws unless cryptographic signature verification succeeds or
 * `allowUnsignedForTesting: true` / `requireSignature: false` is explicitly set.
 */
export async function parseProviderFeedback(
  rawPayload: string | Uint8Array | Record<string, unknown>,
  options: ParseProviderFeedbackOptions = {},
): Promise<NormalizedFeedbackEvent[]> {
  const allowUnsigned =
    options.allowUnsignedForTesting === true || options.requireSignature === false;
  const result = await verifyAndParseProviderFeedback(rawPayload, options);

  if (result.verified) {
    return result.events;
  }

  if (allowUnsigned && result.reason === "unsigned_allowed_for_testing") {
    return result.events;
  }

  const reason = result.reason ?? "unknown";
  if (reason === "invalid_json_payload") {
    throw new Error("Invalid JSON in provider feedback payload");
  }
  if (reason === "payload_must_be_json_object") {
    throw new Error("Provider feedback payload must be a JSON object");
  }
  if (reason === "invalid_inner_sns_json") {
    throw new Error("Invalid JSON inside AWS SNS Message field");
  }
  if (reason === "raw_payload_required_for_signature_verification") {
    throw new Error(
      "Raw string or Uint8Array payload is required when verifying webhook signatures",
    );
  }
  if (reason.startsWith("invalid_standard_webhook_signature:")) {
    throw new Error(
      `Invalid Standard Webhook signature: ${reason.slice("invalid_standard_webhook_signature:".length)}`,
    );
  }
  if (reason.startsWith("invalid_tower_webhook_signature:")) {
    throw new Error(
      `Invalid webhook signature: ${reason.slice("invalid_tower_webhook_signature:".length)}`,
    );
  }
  if (reason.startsWith("invalid_sns_webhook_signature:")) {
    throw new Error(
      `Invalid AWS SNS webhook signature: ${reason.slice("invalid_sns_webhook_signature:".length)}`,
    );
  }

  throw new Error(
    `Webhook signature verification required: ${reason} (provide standardWebhook, towerWebhook, or snsWebhook credentials)`,
  );
}

/**
 * Returns true when a recipient has accumulated >= 5 distinct soft bounces within 24 hours
 * and should be auto-suppressed for 24h.
 */
export function shouldSuppressAfterSoftBounces(recentDistinctCount: number): boolean {
  return (
    Number.isFinite(recentDistinctCount) && recentDistinctCount >= SOFT_BOUNCE_SUPPRESSION_THRESHOLD
  );
}
