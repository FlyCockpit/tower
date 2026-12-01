import { isAllowedPushEndpoint, type PushSubscriptionInput } from "@tower/contracts";
import { fromBase64Url, randomBytes, toBase64Url } from "./crypto.ts";

const encoder = new TextEncoder();

export interface VapidConfig {
  publicKey: string;
  privateKey: string;
  subject: string;
}

export interface WebPushPayload {
  title: string;
  body: string;
  url?: string;
  tag?: string;
  badgeCount?: number;
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const buffer = new ArrayBuffer(total);
  const out = new Uint8Array(buffer);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

/**
 * Generates an uncompressed P-256 VAPID keypair (base64url public & private scalar)
 * using pure Web Crypto (runs on Cloudflare Workers and Node 22+/26+).
 */
export async function generateVapidKeyPair(): Promise<{ publicKey: string; privateKey: string }> {
  const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ]);
  const jwk = await crypto.subtle.exportKey("jwk", keyPair.privateKey);
  if (!jwk.x || !jwk.y || !jwk.d) {
    throw new Error("Failed to export P-256 VAPID JWK");
  }
  const x = fromBase64Url(jwk.x);
  const y = fromBase64Url(jwk.y);
  const uncompressedPublic = concatBytes(new Uint8Array([0x04]), x, y);
  return {
    publicKey: toBase64Url(uncompressedPublic),
    privateKey: jwk.d,
  };
}

/**
 * Builds an RFC 8292 ES256 VAPID Authorization header (`vapid t=..., k=...`).
 */
export async function buildVapidAuthHeader(
  endpoint: string,
  vapid: VapidConfig,
  ttlSeconds = 12 * 60 * 60,
): Promise<string> {
  const audience = new URL(endpoint).origin;
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;

  const pubBytes = fromBase64Url(vapid.publicKey);
  if (pubBytes.length !== 65 || pubBytes[0] !== 0x04) {
    throw new Error("Invalid uncompressed P-256 VAPID public key");
  }

  const privateKey = await crypto.subtle.importKey(
    "jwk",
    {
      kty: "EC",
      crv: "P-256",
      x: toBase64Url(pubBytes.subarray(1, 33)),
      y: toBase64Url(pubBytes.subarray(33, 65)),
      d: vapid.privateKey,
    },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );

  const header = toBase64Url(encoder.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const claims = toBase64Url(
    encoder.encode(JSON.stringify({ aud: audience, exp, sub: vapid.subject })),
  );
  const signingInput = `${header}.${claims}`;

  const signature = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      privateKey,
      encoder.encode(signingInput),
    ),
  );

  return `vapid t=${signingInput}.${toBase64Url(signature)}, k=${vapid.publicKey}`;
}

async function hkdfExtractAndExpand(
  salt: Uint8Array<ArrayBuffer>,
  ikm: Uint8Array<ArrayBuffer>,
  info: Uint8Array<ArrayBuffer>,
  lengthBytes: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info },
    key,
    lengthBytes * 8,
  );
  return new Uint8Array(bits);
}

/**
 * Encrypts a push payload using RFC 8291 (`aes128gcm` content encoding) via pure Web Crypto.
 */
export async function encryptWebPushPayload(
  subscription: PushSubscriptionInput,
  payloadJson: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const uaPublicBytes = fromBase64Url(subscription.keys.p256dh);
  const authSecret = fromBase64Url(subscription.keys.auth);

  const uaPublicKey = await crypto.subtle.importKey(
    "raw",
    uaPublicBytes,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );

  const asKeyPair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, [
    "deriveBits",
  ]);
  const asPublicBytes = new Uint8Array(await crypto.subtle.exportKey("raw", asKeyPair.publicKey));

  const sharedSecret = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: uaPublicKey },
      asKeyPair.privateKey,
      256,
    ),
  );

  const keyInfo = concatBytes(encoder.encode("WebPush: info\0"), uaPublicBytes, asPublicBytes);
  const ikm = await hkdfExtractAndExpand(authSecret, sharedSecret, keyInfo, 32);

  const salt = randomBytes(16);
  const cek = await hkdfExtractAndExpand(
    salt,
    ikm,
    concatBytes(encoder.encode("Content-Encoding: aes128gcm\0")),
    16,
  );
  const nonce = await hkdfExtractAndExpand(
    salt,
    ikm,
    concatBytes(encoder.encode("Content-Encoding: nonce\0")),
    12,
  );

  const aesKey = await crypto.subtle.importKey("raw", cek, { name: "AES-GCM" }, false, ["encrypt"]);
  const paddedPlaintext = concatBytes(encoder.encode(payloadJson), new Uint8Array([0x02]));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aesKey, paddedPlaintext),
  );

  const recordSize = new Uint8Array(4);
  new DataView(recordSize.buffer).setUint32(0, 4096, false);

  return concatBytes(
    salt,
    recordSize,
    new Uint8Array([asPublicBytes.length]),
    asPublicBytes,
    ciphertext,
  );
}

export interface SendPushResult {
  ok: boolean;
  status: number;
  stale: boolean;
}

/**
 * Cloudflare Workers-native Web Push sender (RFC 8291 + RFC 8292).
 * Enforces vendor push endpoint allowlist and a strict 10-second timeout.
 */
export async function sendWebPush(
  subscription: PushSubscriptionInput,
  payload: WebPushPayload,
  vapid: VapidConfig,
  fetchImpl: typeof fetch = fetch,
): Promise<SendPushResult> {
  if (!isAllowedPushEndpoint(subscription.endpoint)) {
    throw new Error("Refused to send push to disallowed endpoint host");
  }
  const authorization = await buildVapidAuthHeader(subscription.endpoint, vapid);
  const body = await encryptWebPushPayload(subscription, JSON.stringify(payload));

  const response = await fetchImpl(subscription.endpoint, {
    method: "POST",
    headers: {
      Authorization: authorization,
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      TTL: "3600",
      Urgency: "high",
    },
    body,
    // Cloudflare Workers rejects `redirect: "error"` with a TypeError; `"manual"` prevents
    // following redirects and `response.ok` treats 3xx as failed.
    redirect: "manual",
    signal: AbortSignal.timeout(10_000),
  });

  if (response.redirected || (response.status >= 300 && response.status < 400)) {
    await response.body?.cancel().catch(() => {});
    return { ok: false, status: response.status, stale: false };
  }

  return {
    ok: response.ok,
    status: response.status,
    stale: response.status === 404 || response.status === 410,
  };
}
