import { constantTimeEqual, fromBase64Url, randomBytes, toBase64Url } from "./crypto.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export interface WebAuthnCredentialDescriptor {
  type: "public-key";
  id: string;
  transports?: Array<"usb" | "nfc" | "ble" | "internal" | "hybrid">;
}

export interface WebAuthnRegistrationOptionsInput {
  rpId: string;
  rpName: string;
  userId: string | Uint8Array;
  userName: string;
  userDisplayName: string;
  challenge?: string;
  timeoutMs?: number;
  attestation?: "none" | "indirect" | "direct";
  residentKey?: "discouraged" | "preferred" | "required";
  userVerification?: "discouraged" | "preferred" | "required";
  authenticatorAttachment?: "platform" | "cross-platform";
  excludeCredentials?: WebAuthnCredentialDescriptor[];
}

export interface WebAuthnRegistrationOptions {
  challenge: string;
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: Array<{ type: "public-key"; alg: number }>;
  timeout: number;
  attestation: "none" | "indirect" | "direct";
  authenticatorSelection: {
    residentKey: "discouraged" | "preferred" | "required";
    requireResidentKey: boolean;
    userVerification: "discouraged" | "preferred" | "required";
    authenticatorAttachment?: "platform" | "cross-platform";
  };
  excludeCredentials: WebAuthnCredentialDescriptor[];
}

export interface WebAuthnAuthenticationOptionsInput {
  rpId: string;
  challenge?: string;
  timeoutMs?: number;
  userVerification?: "discouraged" | "preferred" | "required";
  allowCredentials?: WebAuthnCredentialDescriptor[];
}

export interface WebAuthnAuthenticationOptions {
  challenge: string;
  rpId: string;
  timeout: number;
  userVerification: "discouraged" | "preferred" | "required";
  allowCredentials: WebAuthnCredentialDescriptor[];
}

/**
 * Generates a cryptographically random WebAuthn challenge encoded as base64url.
 */
export function generateWebAuthnChallenge(byteLength = 32): string {
  if (byteLength < 16 || byteLength > 128) {
    throw new Error("WebAuthn challenge length must be between 16 and 128 bytes");
  }
  return toBase64Url(randomBytes(byteLength));
}

export function buildRegistrationOptions(
  input: WebAuthnRegistrationOptionsInput,
): WebAuthnRegistrationOptions {
  const userIdBytes =
    typeof input.userId === "string" ? encoder.encode(input.userId) : input.userId;
  const residentKey = input.residentKey ?? "preferred";
  const userVerification = input.userVerification ?? "required";

  return {
    challenge: input.challenge ?? generateWebAuthnChallenge(32),
    rp: { id: input.rpId, name: input.rpName },
    user: {
      id: toBase64Url(userIdBytes),
      name: input.userName,
      displayName: input.userDisplayName,
    },
    pubKeyCredParams: [
      { type: "public-key", alg: -7 }, // ES256 (P-256 + SHA-256) only — matches P-256 server verifier
    ],
    timeout: input.timeoutMs ?? 60_000,
    attestation: input.attestation ?? "none",
    authenticatorSelection: {
      residentKey,
      requireResidentKey: residentKey === "required",
      userVerification,
      ...(input.authenticatorAttachment
        ? { authenticatorAttachment: input.authenticatorAttachment }
        : {}),
    },
    excludeCredentials: input.excludeCredentials ?? [],
  };
}

export function buildAuthenticationOptions(
  input: WebAuthnAuthenticationOptionsInput,
): WebAuthnAuthenticationOptions {
  return {
    challenge: input.challenge ?? generateWebAuthnChallenge(32),
    rpId: input.rpId,
    timeout: input.timeoutMs ?? 60_000,
    userVerification: input.userVerification ?? "required",
    allowCredentials: input.allowCredentials ?? [],
  };
}

// ============================================================================
// clientDataJSON Verification
// ============================================================================

export interface ClientDataJson {
  type: string;
  challenge: string;
  origin: string;
  crossOrigin?: boolean;
  topOrigin?: string;
}

export interface VerifyClientDataExpectations {
  type: "webauthn.create" | "webauthn.get";
  challenge: string;
  origin: string | string[];
  allowCrossOrigin?: boolean;
}

export type VerifyClientDataResult =
  | { valid: true; clientData: ClientDataJson; clientDataBytes: Uint8Array<ArrayBuffer> }
  | { valid: false; error: string };

function decodeWebAuthnBytes(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
  if (typeof input !== "string") {
    const buf = new ArrayBuffer(input.byteLength);
    const out = new Uint8Array(buf);
    out.set(input);
    return out;
  }
  return fromBase64Url(input);
}

/**
 * Verifies WebAuthn `clientDataJSON` (type, challenge, origin, crossOrigin).
 * Accepts either base64url-encoded bytes, raw UTF-8 JSON string, or Uint8Array.
 */
export function verifyClientDataJson(
  input: string | Uint8Array,
  expected: VerifyClientDataExpectations,
): VerifyClientDataResult {
  let bytes: Uint8Array<ArrayBuffer>;
  if (typeof input === "string" && input.trimStart().startsWith("{")) {
    const encoded = encoder.encode(input);
    const buf = new ArrayBuffer(encoded.byteLength);
    bytes = new Uint8Array(buf);
    bytes.set(encoded);
  } else {
    try {
      bytes = decodeWebAuthnBytes(input);
    } catch {
      return { valid: false, error: "Invalid base64url encoding for clientDataJSON" };
    }
  }

  let parsed: Partial<ClientDataJson>;
  try {
    parsed = JSON.parse(decoder.decode(bytes)) as Partial<ClientDataJson>;
  } catch {
    return { valid: false, error: "Malformed clientDataJSON payload" };
  }

  if (parsed.type !== expected.type) {
    return {
      valid: false,
      error: `clientDataJSON.type mismatch: expected "${expected.type}", got "${String(parsed.type)}"`,
    };
  }

  if (typeof parsed.challenge !== "string" || parsed.challenge.length === 0) {
    return { valid: false, error: "Missing challenge in clientDataJSON" };
  }
  if (!constantTimeEqual(encoder.encode(parsed.challenge), encoder.encode(expected.challenge))) {
    return { valid: false, error: "WebAuthn challenge mismatch" };
  }

  const allowedOrigins = Array.isArray(expected.origin) ? expected.origin : [expected.origin];
  if (typeof parsed.origin !== "string" || !allowedOrigins.includes(parsed.origin)) {
    return {
      valid: false,
      error: `WebAuthn origin "${String(parsed.origin)}" is not allowed`,
    };
  }

  if (parsed.crossOrigin === true && !expected.allowCrossOrigin) {
    return { valid: false, error: "Cross-origin WebAuthn ceremonies are disallowed" };
  }

  return {
    valid: true,
    clientData: parsed as ClientDataJson,
    clientDataBytes: bytes,
  };
}

// ============================================================================
// AuthenticatorData Parser & RP-ID Hash Verification
// ============================================================================

export interface AuthenticatorFlags {
  /** Bit 0: User Present (UP) */
  up: boolean;
  /** Bit 2: User Verified (UV) */
  uv: boolean;
  /** Bit 3: Backup Eligibility (BE) */
  be: boolean;
  /** Bit 4: Backup State (BS) */
  bs: boolean;
  /** Bit 6: Attested Credential Data Included (AT) */
  at: boolean;
  /** Bit 7: Extension Data Included (ED) */
  ed: boolean;
}

export interface AttestedCredentialData {
  aaguid: Uint8Array<ArrayBuffer>;
  credentialId: Uint8Array<ArrayBuffer>;
  credentialPublicKeyBytes: Uint8Array<ArrayBuffer>;
}

export interface ParsedAuthenticatorData {
  raw: Uint8Array<ArrayBuffer>;
  rpIdHash: Uint8Array<ArrayBuffer>;
  flagsByte: number;
  flags: AuthenticatorFlags;
  signCount: number;
  attestedCredentialData?: AttestedCredentialData;
}

function sliceCopy(bytes: Uint8Array, start: number, end: number): Uint8Array<ArrayBuffer> {
  const slice = bytes.subarray(start, end);
  const buf = new ArrayBuffer(slice.byteLength);
  const out = new Uint8Array(buf);
  out.set(slice);
  return out;
}

/**
 * Parses binary WebAuthn `authenticatorData` (RP ID hash, flags, signCount,
 * and optional attested credential data).
 */
export function parseAuthenticatorData(input: string | Uint8Array): ParsedAuthenticatorData {
  const raw = decodeWebAuthnBytes(input);
  if (raw.byteLength < 37) {
    throw new Error(`authenticatorData too short: expected >= 37 bytes, got ${raw.byteLength}`);
  }

  const rpIdHash = sliceCopy(raw, 0, 32);
  const flagsByte = raw[32] ?? 0;
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const signCount = view.getUint32(33, false);

  const flags: AuthenticatorFlags = {
    up: (flagsByte & 0x01) !== 0,
    uv: (flagsByte & 0x04) !== 0,
    be: (flagsByte & 0x08) !== 0,
    bs: (flagsByte & 0x10) !== 0,
    at: (flagsByte & 0x40) !== 0,
    ed: (flagsByte & 0x80) !== 0,
  };

  let attestedCredentialData: AttestedCredentialData | undefined;
  if (flags.at) {
    if (raw.byteLength < 55) {
      throw new Error(
        "authenticatorData has AT flag set but is truncated before credentialIdLength",
      );
    }
    const aaguid = sliceCopy(raw, 37, 53);
    const credIdLen = view.getUint16(53, false);
    const credIdEnd = 55 + credIdLen;
    if (raw.byteLength < credIdEnd) {
      throw new Error("authenticatorData truncated inside credentialId");
    }
    const credentialId = sliceCopy(raw, 55, credIdEnd);
    const credentialPublicKeyBytes = sliceCopy(raw, credIdEnd, raw.byteLength);
    attestedCredentialData = { aaguid, credentialId, credentialPublicKeyBytes };
  }

  return {
    raw,
    rpIdHash,
    flagsByte,
    flags,
    signCount,
    ...(attestedCredentialData ? { attestedCredentialData } : {}),
  };
}

/**
 * Verifies `authenticatorData.rpIdHash === SHA-256(expectedRpId)` in constant time.
 */
export async function verifyRpIdHash(
  authData: ParsedAuthenticatorData,
  expectedRpId: string,
): Promise<boolean> {
  const expectedHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(expectedRpId)),
  );
  return constantTimeEqual(authData.rpIdHash, expectedHash);
}

// ============================================================================
// ES256 Signature Format Conversion (ASN.1 DER <-> IEEE P1363) & Assertion Verify
// ============================================================================

/**
 * Converts an ASN.1 DER-encoded ECDSA P-256 signature (emitted by WebAuthn authenticators)
 * into a 64-byte IEEE P1363 `(r || s)` signature expected by Web Crypto `ECDSA`.
 */
export function derToP1363Es256(der: Uint8Array): Uint8Array<ArrayBuffer> {
  if (der.length === 64 && der[0] !== 0x30) {
    return sliceCopy(der, 0, 64);
  }
  if (der.length < 8 || der[0] !== 0x30) {
    throw new Error("Invalid DER ECDSA signature: expected SEQUENCE tag 0x30");
  }
  let offset = 1;
  let seqLen = der[offset++] ?? 0;
  if ((seqLen & 0x80) !== 0) {
    const lenBytes = seqLen & 0x7f;
    if (lenBytes !== 1 || offset >= der.length) {
      throw new Error("Invalid DER ECDSA sequence length");
    }
    seqLen = der[offset++] ?? 0;
  }
  if (offset + seqLen !== der.length) {
    throw new Error("DER ECDSA signature length mismatch");
  }

  const readInt32 = (): Uint8Array => {
    if (der[offset++] !== 0x02) {
      throw new Error("Invalid DER ECDSA signature: expected INTEGER tag 0x02");
    }
    const len = der[offset++] ?? 0;
    if (len === 0 || offset + len > der.length) {
      throw new Error("Invalid DER ECDSA integer length");
    }
    let slice = der.subarray(offset, offset + len);
    offset += len;
    // Strip single leading 0x00 padding byte used for positive sign bit
    if (slice.length > 32 && slice[0] === 0x00) {
      slice = slice.subarray(1);
    }
    if (slice.length > 32) {
      throw new Error("DER ECDSA integer exceeds 32 bytes for P-256");
    }
    const padded = new Uint8Array(32);
    padded.set(slice, 32 - slice.length);
    return padded;
  };

  const r = readInt32();
  const s = readInt32();
  if (offset !== der.length) {
    throw new Error("Trailing bytes in DER ECDSA signature");
  }

  const out = new Uint8Array(new ArrayBuffer(64));
  out.set(r, 0);
  out.set(s, 32);
  return out;
}

/**
 * Converts a 64-byte IEEE P1363 `(r || s)` ECDSA P-256 signature into ASN.1 DER.
 */
export function p1363ToDerEs256(p1363: Uint8Array): Uint8Array<ArrayBuffer> {
  if (p1363.length !== 64) {
    throw new Error("P1363 ES256 signature must be exactly 64 bytes");
  }
  const encodeInt = (bytes: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0x00) {
      start += 1;
    }
    const trimmed = bytes.subarray(start);
    const needsPad = ((trimmed[0] ?? 0) & 0x80) !== 0;
    const out = new Uint8Array(2 + trimmed.length + (needsPad ? 1 : 0));
    out[0] = 0x02;
    out[1] = trimmed.length + (needsPad ? 1 : 0);
    if (needsPad) {
      out[2] = 0x00;
      out.set(trimmed, 3);
    } else {
      out.set(trimmed, 2);
    }
    return out;
  };

  const rDer = encodeInt(p1363.subarray(0, 32));
  const sDer = encodeInt(p1363.subarray(32, 64));
  const seqLen = rDer.length + sDer.length;
  const out = new Uint8Array(new ArrayBuffer(2 + seqLen));
  out[0] = 0x30;
  out[1] = seqLen;
  out.set(rDer, 2);
  out.set(sDer, 2 + rDer.length);
  return out;
}

export type WebAuthnEs256PublicKeyInput =
  | { kty: "EC"; crv: "P-256"; x: string; y: string }
  | { format: "raw"; key: string | Uint8Array }
  | { format: "spki"; key: string | Uint8Array };

export interface WebAuthnAssertionInput {
  clientDataJSON: string | Uint8Array;
  authenticatorData: string | Uint8Array;
  signature: string | Uint8Array;
  publicKey: WebAuthnEs256PublicKeyInput;
  expectedChallenge: string;
  expectedOrigin: string | string[];
  expectedRpId: string;
  expectedSignCount?: number;
  requireUserVerification?: boolean;
  allowCrossOrigin?: boolean;
}

export type WebAuthnAssertionResult =
  | {
      valid: true;
      newSignCount: number;
      flags: AuthenticatorFlags;
      clientData: ClientDataJson;
    }
  | { valid: false; error: string };

async function importEs256PublicKey(input: WebAuthnEs256PublicKeyInput): Promise<CryptoKey> {
  if ("kty" in input) {
    return crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: input.x, y: input.y },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  }
  const bytes = decodeWebAuthnBytes(input.key);
  return crypto.subtle.importKey(
    input.format,
    bytes,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
}

/**
 * Full server-side WebAuthn ES256 authentication assertion verifier:
 * validates clientDataJSON, RP ID hash, UP/UV flags, signCount monotonicity,
 * and ES256 signature over `authenticatorData || SHA-256(clientDataJSON)`.
 */
export async function verifyWebAuthnAssertion(
  input: WebAuthnAssertionInput,
): Promise<WebAuthnAssertionResult> {
  const clientRes = verifyClientDataJson(input.clientDataJSON, {
    type: "webauthn.get",
    challenge: input.expectedChallenge,
    origin: input.expectedOrigin,
    allowCrossOrigin: input.allowCrossOrigin,
  });
  if (!clientRes.valid) {
    return { valid: false, error: clientRes.error };
  }

  let authData: ParsedAuthenticatorData;
  try {
    authData = parseAuthenticatorData(input.authenticatorData);
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : "Failed to parse authenticatorData",
    };
  }

  const rpMatches = await verifyRpIdHash(authData, input.expectedRpId);
  if (!rpMatches) {
    return { valid: false, error: "authenticatorData RP ID hash mismatch" };
  }

  if (!authData.flags.up) {
    return { valid: false, error: "Authenticator did not assert User Presence (UP)" };
  }
  if (input.requireUserVerification && !authData.flags.uv) {
    return { valid: false, error: "Authenticator did not assert User Verification (UV)" };
  }

  const prevSignCount = input.expectedSignCount ?? 0;
  if ((prevSignCount > 0 || authData.signCount > 0) && authData.signCount <= prevSignCount) {
    return {
      valid: false,
      error: `WebAuthn signCount rollback/replay detected (${authData.signCount} <= ${prevSignCount})`,
    };
  }

  let p1363Sig: Uint8Array<ArrayBuffer>;
  try {
    const rawSig = decodeWebAuthnBytes(input.signature);
    if (rawSig.byteLength === 64) {
      // A raw 64-byte IEEE P1363 signature has a 1-in-256 chance of starting
      // with 0x30 (ASN.1 SEQUENCE tag). Only decode as DER if it is structurally
      // valid DER; otherwise keep it as raw 64-byte P1363.
      if (rawSig[0] === 0x30) {
        try {
          p1363Sig = derToP1363Es256(rawSig);
        } catch {
          p1363Sig = rawSig;
        }
      } else {
        p1363Sig = rawSig;
      }
    } else {
      p1363Sig = derToP1363Es256(rawSig);
    }
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : "Invalid ES256 assertion signature format",
    };
  }

  const clientDataHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", clientRes.clientDataBytes),
  );
  const signedBuf = new ArrayBuffer(authData.raw.byteLength + clientDataHash.byteLength);
  const signedData = new Uint8Array(signedBuf);
  signedData.set(authData.raw, 0);
  signedData.set(clientDataHash, authData.raw.byteLength);

  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await importEs256PublicKey(input.publicKey);
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : "Failed to import ES256 public key",
    };
  }

  const verified = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    cryptoKey,
    p1363Sig,
    signedData,
  );
  if (!verified) {
    return { valid: false, error: "Invalid WebAuthn ES256 assertion signature" };
  }

  return {
    valid: true,
    newSignCount: authData.signCount,
    flags: authData.flags,
    clientData: clientRes.clientData,
  };
}
