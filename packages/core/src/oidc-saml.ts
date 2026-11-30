import { constantTimeEqual, fromBase64Url, randomBytes, sha256Hex, toBase64Url } from "./crypto.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

// ============================================================================
// Pure Web Crypto ES256 Keys, JWK & JWKS
// ============================================================================

export interface PublicEs256Jwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
  kid: string;
  alg: "ES256";
  use: "sig";
}

export interface PrivateEs256Jwk extends PublicEs256Jwk {
  d: string;
}

export interface Es256KeyPair {
  kid: string;
  publicJwk: PublicEs256Jwk;
  privateJwk: PrivateEs256Jwk;
}

export interface JwksDocument {
  keys: PublicEs256Jwk[];
}

/**
 * Generates an ES256 (ECDSA P-256) signing keypair with JWK/JWKS metadata
 * using pure Web Crypto.
 */
export async function generateEs256KeyPair(kid?: string): Promise<Es256KeyPair> {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ]);
  const exported = await crypto.subtle.exportKey("jwk", pair.privateKey);
  if (!exported.x || !exported.y || !exported.d) {
    throw new Error("Failed to export ES256 JWK components");
  }

  const resolvedKid =
    kid ??
    `k_${(await sha256Hex(`{"crv":"P-256","kty":"EC","x":"${exported.x}","y":"${exported.y}"}`)).slice(0, 16)}`;

  const publicJwk: PublicEs256Jwk = {
    kty: "EC",
    crv: "P-256",
    x: exported.x,
    y: exported.y,
    kid: resolvedKid,
    alg: "ES256",
    use: "sig",
  };
  const privateJwk: PrivateEs256Jwk = {
    ...publicJwk,
    d: exported.d,
  };
  return { kid: resolvedKid, publicJwk, privateJwk };
}

/**
 * Strips private scalar `d` and returns a clean public ES256 JWK for JWKS publishing.
 */
export function exportPublicJwk(
  jwk: PublicEs256Jwk | PrivateEs256Jwk,
  kidOverride?: string,
): PublicEs256Jwk {
  return {
    kty: "EC",
    crv: "P-256",
    x: jwk.x,
    y: jwk.y,
    kid: kidOverride ?? jwk.kid,
    alg: "ES256",
    use: "sig",
  };
}

export function buildJwks(keys: Array<PublicEs256Jwk | PrivateEs256Jwk>): JwksDocument {
  return {
    keys: keys.map((k) => exportPublicJwk(k)),
  };
}

// ============================================================================
// OIDC ID Token & Access Token JWT Signer / Verifier
// ============================================================================

export interface JwtHeader {
  alg: "ES256";
  typ: string;
  kid: string;
}

export interface OidcJwtClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  exp: number;
  iat: number;
  nbf?: number;
  jti?: string;
  nonce?: string;
  auth_time?: number;
  amr?: string[];
  acr?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  groups?: string[];
  roles?: string[];
  scope?: string;
  [claim: string]: unknown;
}

export interface SignOidcJwtOptions {
  typ?: "JWT" | "at+jwt";
  kid?: string;
}

export async function signOidcJwt(
  claims: OidcJwtClaims,
  privateJwk: PrivateEs256Jwk,
  options: SignOidcJwtOptions = {},
): Promise<string> {
  const header: JwtHeader = {
    alg: "ES256",
    typ: options.typ ?? "JWT",
    kid: options.kid ?? privateJwk.kid,
  };

  const key = await crypto.subtle.importKey(
    "jwk",
    {
      kty: "EC",
      crv: "P-256",
      x: privateJwk.x,
      y: privateJwk.y,
      d: privateJwk.d,
    },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );

  const encodedHeader = toBase64Url(encoder.encode(JSON.stringify(header)));
  const encodedPayload = toBase64Url(encoder.encode(JSON.stringify(claims)));
  const signingInput = `${encodedHeader}.${encodedPayload}`;

  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, encoder.encode(signingInput)),
  );

  return `${signingInput}.${toBase64Url(signature)}`;
}

export interface VerifyOidcJwtExpectations {
  issuer?: string;
  audience?: string;
  nonce?: string;
  requiredTyp?: "JWT" | "at+jwt";
  nowSeconds?: number;
  clockSkewSeconds?: number;
}

export type VerifyOidcJwtResult =
  | { valid: true; header: JwtHeader; payload: OidcJwtClaims }
  | { valid: false; error: string };

export async function verifyOidcJwt(
  token: string,
  keySource: PublicEs256Jwk | JwksDocument,
  expectations: VerifyOidcJwtExpectations = {},
): Promise<VerifyOidcJwtResult> {
  const segments = token.split(".");
  if (segments.length !== 3) {
    return { valid: false, error: "Malformed JWT structure" };
  }
  const [headerB64, payloadB64, sigB64] = segments;
  if (!headerB64 || !payloadB64 || !sigB64) {
    return { valid: false, error: "Empty JWT segment" };
  }

  let header: Partial<JwtHeader>;
  let payload: Partial<OidcJwtClaims>;
  try {
    header = JSON.parse(decoder.decode(fromBase64Url(headerB64))) as Partial<JwtHeader>;
    payload = JSON.parse(decoder.decode(fromBase64Url(payloadB64))) as Partial<OidcJwtClaims>;
  } catch {
    return { valid: false, error: "Invalid JWT JSON encoding" };
  }

  if (header.alg !== "ES256") {
    return { valid: false, error: `Unsupported or disallowed JWT alg: ${String(header.alg)}` };
  }
  if (expectations.requiredTyp && header.typ !== expectations.requiredTyp) {
    return { valid: false, error: `Unexpected JWT typ: ${String(header.typ)}` };
  }

  const candidateKeys = "keys" in keySource ? keySource.keys : [keySource];
  const matchedKey = header.kid
    ? candidateKeys.find((k) => k.kid === header.kid)
    : candidateKeys.length === 1
      ? candidateKeys[0]
      : undefined;

  if (!matchedKey) {
    return { valid: false, error: `No matching JWK found for kid "${String(header.kid ?? "")}"` };
  }

  let sigBytes: Uint8Array<ArrayBuffer>;
  try {
    sigBytes = fromBase64Url(sigB64);
  } catch {
    return { valid: false, error: "Invalid signature base64url encoding" };
  }

  const cryptoKey = await crypto.subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x: matchedKey.x, y: matchedKey.y },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );

  const signingInput = encoder.encode(`${headerB64}.${payloadB64}`);
  const sigValid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    cryptoKey,
    sigBytes,
    signingInput,
  );
  if (!sigValid) {
    return { valid: false, error: "Invalid JWT signature" };
  }

  const now = expectations.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = expectations.clockSkewSeconds ?? 60;

  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
    return { valid: false, error: "Missing or invalid exp claim" };
  }
  if (now > payload.exp + skew) {
    return { valid: false, error: "Token has expired" };
  }
  if (typeof payload.nbf === "number" && now + skew < payload.nbf) {
    return { valid: false, error: "Token is not yet valid (nbf)" };
  }
  if (typeof payload.iat !== "number" || !Number.isFinite(payload.iat)) {
    return { valid: false, error: "Missing or invalid iat claim" };
  }
  if (payload.iat > now + skew) {
    return { valid: false, error: "Token iat is in the future" };
  }

  if (expectations.issuer && payload.iss !== expectations.issuer) {
    return { valid: false, error: "Issuer mismatch" };
  }
  if (expectations.audience) {
    const audList = Array.isArray(payload.aud)
      ? payload.aud
      : typeof payload.aud === "string"
        ? [payload.aud]
        : [];
    if (!audList.includes(expectations.audience)) {
      return { valid: false, error: "Audience mismatch" };
    }
  }
  if (expectations.nonce !== undefined && payload.nonce !== expectations.nonce) {
    return { valid: false, error: "Nonce mismatch" };
  }

  if (
    typeof payload.iss !== "string" ||
    typeof payload.sub !== "string" ||
    payload.aud === undefined
  ) {
    return { valid: false, error: "Missing required OIDC claims (iss/sub/aud)" };
  }

  return {
    valid: true,
    header: header as JwtHeader,
    payload: payload as OidcJwtClaims,
  };
}

// ============================================================================
// PKCE S256 (RFC 7636)
// ============================================================================

const PKCE_VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;

export async function computePkceS256Challenge(codeVerifier: string): Promise<string> {
  if (!PKCE_VERIFIER_RE.test(codeVerifier)) {
    throw new Error("PKCE code_verifier must be 43–128 RFC 7636 unreserved characters");
  }
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(codeVerifier)),
  );
  return toBase64Url(digest);
}

export async function verifyPkceS256(
  codeVerifier: string,
  expectedChallenge: string,
): Promise<boolean> {
  if (!PKCE_VERIFIER_RE.test(codeVerifier) || expectedChallenge.length === 0) {
    return false;
  }
  const computed = await computePkceS256Challenge(codeVerifier);
  return constantTimeEqual(encoder.encode(computed), encoder.encode(expectedChallenge));
}

// ============================================================================
// SAML 2.0 Hardened XML Validation, AuthnRequest Parser, Metadata & Response
// ============================================================================

export class SamlXmlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SamlXmlError";
  }
}

export function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function unescapeXml(value: string): string {
  return value
    .replace(/&apos;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&gt;/g, ">")
    .replace(/&lt;/g, "<")
    .replace(/&amp;/g, "&");
}

const ALLOWED_XML_ENTITY_RE = /&(?:amp|lt|gt|quot|apos|#\d{1,7}|#x[0-9a-fA-F]{1,6});/g;

/**
 * Hardened SAML 2.0 XML pre-validator: rejects DOCTYPE, ENTITY, CDATA,
 * XML comments, arbitrary entity references, and oversized payloads.
 */
export function assertSafeSamlXml(xml: string, maxBytes = 256 * 1024): void {
  const bytes = encoder.encode(xml);
  if (bytes.byteLength === 0) {
    throw new SamlXmlError("Empty SAML XML payload");
  }
  if (bytes.byteLength > maxBytes) {
    throw new SamlXmlError(`SAML XML payload exceeds ${maxBytes} bytes`);
  }
  if (/<!\s*doctype\b/i.test(xml)) {
    throw new SamlXmlError("XML DOCTYPE declarations are strictly forbidden");
  }
  if (/<!\s*entity\b/i.test(xml)) {
    throw new SamlXmlError("XML ENTITY declarations are strictly forbidden");
  }
  if (/<!\s*(?:element|attlist|notation)\b/i.test(xml)) {
    throw new SamlXmlError("XML DTD declarations are strictly forbidden");
  }
  if (xml.includes("<![CDATA[")) {
    throw new SamlXmlError("XML CDATA sections are strictly forbidden");
  }
  if (xml.includes("<!--")) {
    throw new SamlXmlError("XML comments are strictly forbidden in SAML payloads");
  }
  // Reject non-xml processing instructions
  const piMatches = xml.match(/<\?([a-zA-Z0-9_-]+)/g) ?? [];
  for (const pi of piMatches) {
    if (pi.toLowerCase() !== "<?xml") {
      throw new SamlXmlError(`Forbidden XML processing instruction: ${pi}`);
    }
  }
  // Reject custom entity expansions
  const strippedBuiltins = xml.replace(ALLOWED_XML_ENTITY_RE, "");
  if (/&[a-zA-Z_][a-zA-Z0-9._-]*;/.test(strippedBuiltins)) {
    throw new SamlXmlError("Custom XML entity references are strictly forbidden");
  }
}

export interface ParsedSamlAuthnRequest {
  id: string;
  issuer: string;
  assertionConsumerServiceUrl: string | null;
  destination: string | null;
  issueInstant: string | null;
  protocolBinding: string | null;
  forceAuthn: boolean;
}

function extractXmlAttribute(tagContent: string, attrName: string): string | null {
  const regex = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, "i");
  const match = regex.exec(tagContent);
  if (!match) return null;
  return unescapeXml(match[1] ?? match[2] ?? "");
}

/**
 * Extracts key fields from a hardened SAML 2.0 `<AuthnRequest>`.
 */
export function parseSamlAuthnRequest(xml: string): ParsedSamlAuthnRequest {
  assertSafeSamlXml(xml);

  const openTagMatch = /<(?:[a-zA-Z0-9_-]+:)?AuthnRequest\b([^>]*)>/i.exec(xml);
  if (!openTagMatch?.[1]) {
    throw new SamlXmlError("Missing SAML 2.0 AuthnRequest root element");
  }
  const attrs = openTagMatch[1];

  const id = extractXmlAttribute(attrs, "ID");
  if (!id || id.trim().length === 0) {
    throw new SamlXmlError("SAML AuthnRequest missing required ID attribute");
  }

  const issuerMatch =
    /<(?:[a-zA-Z0-9_-]+:)?Issuer\b[^>]*>([^<]+)<\/(?:[a-zA-Z0-9_-]+:)?Issuer>/i.exec(xml);
  const issuer = issuerMatch?.[1] ? unescapeXml(issuerMatch[1].trim()) : "";
  if (!issuer) {
    throw new SamlXmlError("SAML AuthnRequest missing required Issuer element");
  }

  const acsUrl = extractXmlAttribute(attrs, "AssertionConsumerServiceURL");
  if (acsUrl) {
    let parsed: URL;
    try {
      parsed = new URL(acsUrl);
    } catch {
      throw new SamlXmlError("Invalid AssertionConsumerServiceURL");
    }
    const isLocalhostHttp =
      parsed.protocol === "http:" &&
      (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1");
    if (parsed.protocol !== "https:" && !isLocalhostHttp) {
      throw new SamlXmlError("AssertionConsumerServiceURL must use HTTPS");
    }
  }

  const forceAuthnRaw = extractXmlAttribute(attrs, "ForceAuthn");
  const forceAuthn = forceAuthnRaw === "true" || forceAuthnRaw === "1";

  return {
    id: id.trim(),
    issuer,
    assertionConsumerServiceUrl: acsUrl,
    destination: extractXmlAttribute(attrs, "Destination"),
    issueInstant: extractXmlAttribute(attrs, "IssueInstant"),
    protocolBinding: extractXmlAttribute(attrs, "ProtocolBinding"),
    forceAuthn,
  };
}

export interface SamlIdpMetadataConfig {
  entityId: string;
  ssoRedirectUrl: string;
  ssoPostUrl: string;
  sloUrl?: string;
  /** Base64-encoded DER X.509 certificates or PEM certificates (supports multiple for zero-downtime rollover). */
  signingCertificatesBase64: string[];
  nameIdFormats?: string[];
  wantAuthnRequestsSigned?: boolean;
}

export interface SelfSignedX509Options {
  subjectCn: string;
  validDays?: number;
  serialHex?: string;
  notBefore?: Date;
}

// ============================================================================
// Pure Web Crypto ASN.1 DER Self-Signed X.509 v3 Certificate Generator (P-256)
// ============================================================================

function concatUint8Arrays(parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const part of parts) total += part.byteLength;
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function encodeDerLength(len: number): Uint8Array<ArrayBuffer> {
  if (len < 0x80) {
    const out = new Uint8Array(new ArrayBuffer(1));
    out[0] = len;
    return out;
  }
  const bytes: number[] = [];
  let remaining = len;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining >>>= 8;
  }
  const out = new Uint8Array(new ArrayBuffer(1 + bytes.length));
  out[0] = 0x80 | bytes.length;
  for (let i = 0; i < bytes.length; i++) {
    out[1 + i] = bytes[i] ?? 0;
  }
  return out;
}

function derTlv(tag: number, content: Uint8Array): Uint8Array<ArrayBuffer> {
  const tagArr = new Uint8Array(new ArrayBuffer(1));
  tagArr[0] = tag;
  return concatUint8Arrays([tagArr, encodeDerLength(content.byteLength), content]);
}

function derSequence(items: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  return derTlv(0x30, concatUint8Arrays(items));
}

function derSet(items: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  return derTlv(0x31, concatUint8Arrays(items));
}

function derPositiveInteger(rawBytes: Uint8Array): Uint8Array<ArrayBuffer> {
  let start = 0;
  while (start < rawBytes.length - 1 && rawBytes[start] === 0) {
    start += 1;
  }
  const trimmed = rawBytes.subarray(start);
  const needsZeroPad = ((trimmed[0] ?? 0) & 0x80) !== 0;
  if (needsZeroPad) {
    const padded = new Uint8Array(new ArrayBuffer(trimmed.byteLength + 1));
    padded[0] = 0x00;
    padded.set(trimmed, 1);
    return derTlv(0x02, padded);
  }
  return derTlv(0x02, trimmed);
}

function derBitString(bytes: Uint8Array, unusedBits = 0): Uint8Array<ArrayBuffer> {
  const content = new Uint8Array(new ArrayBuffer(bytes.byteLength + 1));
  content[0] = unusedBits;
  content.set(bytes, 1);
  return derTlv(0x03, content);
}

function derOctetString(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return derTlv(0x04, bytes);
}

function derBoolean(value: boolean): Uint8Array<ArrayBuffer> {
  const b = new Uint8Array(new ArrayBuffer(1));
  b[0] = value ? 0xff : 0x00;
  return derTlv(0x01, b);
}

function derOid(oid: string): Uint8Array<ArrayBuffer> {
  const arcs = oid.split(".").map((n) => Number.parseInt(n, 10));
  if (arcs.length < 2 || arcs.some((n) => !Number.isInteger(n) || n < 0)) {
    throw new Error(`Invalid OID: ${oid}`);
  }
  const first = (arcs[0] ?? 0) * 40 + (arcs[1] ?? 0);
  const out: number[] = [first];
  for (let i = 2; i < arcs.length; i++) {
    let v = arcs[i] ?? 0;
    if (v === 0) {
      out.push(0);
      continue;
    }
    const enc: number[] = [];
    while (v > 0) {
      enc.unshift(v & 0x7f);
      v >>>= 7;
    }
    for (let j = 0; j < enc.length - 1; j++) {
      out.push((enc[j] ?? 0) | 0x80);
    }
    out.push(enc[enc.length - 1] ?? 0);
  }
  const buf = new Uint8Array(new ArrayBuffer(out.length));
  buf.set(out);
  return derTlv(0x06, buf);
}

function derUtf8String(value: string): Uint8Array<ArrayBuffer> {
  return derTlv(0x0c, encoder.encode(value));
}

function derTime(date: Date): Uint8Array<ArrayBuffer> {
  const year = date.getUTCFullYear();
  const pad2 = (n: number) => String(n).padStart(2, "0");
  const mm = pad2(date.getUTCMonth() + 1);
  const dd = pad2(date.getUTCDate());
  const hh = pad2(date.getUTCHours());
  const mi = pad2(date.getUTCMinutes());
  const ss = pad2(date.getUTCSeconds());
  if (year >= 1950 && year <= 2049) {
    const yy = pad2(year % 100);
    return derTlv(0x17, encoder.encode(`${yy}${mm}${dd}${hh}${mi}${ss}Z`));
  }
  const yyyy = String(year).padStart(4, "0");
  return derTlv(0x18, encoder.encode(`${yyyy}${mm}${dd}${hh}${mi}${ss}Z`));
}

function leftPadCoordinate32(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.byteLength > 32) {
    throw new Error(`Invalid P-256 coordinate length: ${bytes.byteLength}`);
  }
  const out = new Uint8Array(new ArrayBuffer(32));
  out.set(bytes, 32 - bytes.byteLength);
  return out;
}

function parseHexBytes(hex: string): Uint8Array<ArrayBuffer> {
  const cleaned = hex.trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]+$/.test(cleaned)) {
    throw new Error("serialHex must be a non-empty hexadecimal string");
  }
  const even = cleaned.length % 2 === 1 ? `0${cleaned}` : cleaned;
  const out = new Uint8Array(new ArrayBuffer(even.length / 2));
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(even.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Converts a 64-byte IEEE P1363 ECDSA P-256 signature (`r || s`) into
 * ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` for X.509 certificates.
 */
function p1363ToDerSignature(sig: Uint8Array): Uint8Array<ArrayBuffer> {
  if (sig.byteLength !== 64) {
    throw new Error(`Expected 64-byte P-256 signature, got ${sig.byteLength}`);
  }
  const r = sig.subarray(0, 32);
  const s = sig.subarray(32, 64);
  return derSequence([derPositiveInteger(r), derPositiveInteger(s)]);
}

function formatPemCertificate(derBytes: Uint8Array): string {
  const b64 = bytesToBase64(derBytes);
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----`;
}

/**
 * Generates a standards-compliant ASN.1 DER self-signed X.509 v3 certificate (PEM)
 * for an ES256 (ECDSA P-256) keypair using pure Web Crypto.
 */
export async function generateSelfSignedX509CertPem(
  keyPair: Es256KeyPair,
  options: SelfSignedX509Options,
): Promise<string> {
  const subjectCn = options.subjectCn.trim();
  if (!subjectCn) {
    throw new Error("subjectCn must not be empty");
  }
  const validDays = options.validDays ?? 365;
  if (!Number.isFinite(validDays) || validDays <= 0) {
    throw new Error("validDays must be a positive number");
  }

  const notBefore = options.notBefore ?? new Date();
  const notAfter = new Date(notBefore.getTime() + validDays * 86_400_000);

  // Version v3 = [0] EXPLICIT INTEGER(2)
  const version = derTlv(0xa0, derPositiveInteger(new Uint8Array([0x02])));

  // Serial number (positive non-zero integer)
  let serialBytes: Uint8Array<ArrayBuffer>;
  if (options.serialHex !== undefined) {
    serialBytes = parseHexBytes(options.serialHex);
  } else {
    serialBytes = randomBytes(16);
    serialBytes[0] = ((serialBytes[0] ?? 0) & 0x7f) | 0x01;
  }
  if (serialBytes.every((b) => b === 0)) {
    throw new Error("Certificate serialNumber must be non-zero");
  }
  const serialNumber = derPositiveInteger(serialBytes);

  // ecdsa-with-SHA256 (1.2.840.10045.4.3.2), parameters omitted per RFC 5758
  const signatureAlgorithm = derSequence([derOid("1.2.840.10045.4.3.2")]);

  // Issuer & Subject Name: CN=<subjectCn>
  const rdnName = derSequence([
    derSet([derSequence([derOid("2.5.4.3"), derUtf8String(subjectCn)])]),
  ]);

  // Validity (UTCTime / GeneralizedTime)
  const validity = derSequence([derTime(notBefore), derTime(notAfter)]);

  // SubjectPublicKeyInfo: id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
  const xBytes = leftPadCoordinate32(fromBase64Url(keyPair.publicJwk.x));
  const yBytes = leftPadCoordinate32(fromBase64Url(keyPair.publicJwk.y));
  const uncompressedPoint = concatUint8Arrays([new Uint8Array([0x04]), xBytes, yBytes]);
  const spki = derSequence([
    derSequence([derOid("1.2.840.10045.2.1"), derOid("1.2.840.10045.3.1.7")]),
    derBitString(uncompressedPoint, 0),
  ]);

  // X.509 v3 Extensions [3]: basicConstraints (CA:FALSE) + keyUsage (digitalSignature)
  const basicConstraintsExt = derSequence([
    derOid("2.5.29.19"),
    derBoolean(true),
    derOctetString(derSequence([])),
  ]);
  const keyUsageExt = derSequence([
    derOid("2.5.29.15"),
    derBoolean(true),
    derOctetString(derBitString(new Uint8Array([0x80]), 7)),
  ]);
  const extensions = derTlv(0xa3, derSequence([basicConstraintsExt, keyUsageExt]));

  const tbsCertificate = derSequence([
    version,
    serialNumber,
    signatureAlgorithm,
    rdnName,
    validity,
    rdnName,
    spki,
    extensions,
  ]);

  const privateKey = await crypto.subtle.importKey(
    "jwk",
    {
      kty: "EC",
      crv: "P-256",
      x: keyPair.privateJwk.x,
      y: keyPair.privateJwk.y,
      d: keyPair.privateJwk.d,
    },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );

  const p1363Sig = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, tbsCertificate),
  );
  const derSig = p1363ToDerSignature(p1363Sig);

  const certDer = derSequence([tbsCertificate, signatureAlgorithm, derBitString(derSig, 0)]);
  return formatPemCertificate(certDer);
}

function readDerHeader(
  bytes: Uint8Array,
  offset: number,
): { tag: number; contentStart: number; nextOffset: number } | null {
  if (offset + 2 > bytes.length) return null;
  const tag = bytes[offset] ?? 0;
  const lenByte = bytes[offset + 1] ?? 0;
  let length: number;
  let contentStart: number;
  if ((lenByte & 0x80) === 0) {
    length = lenByte;
    contentStart = offset + 2;
  } else {
    const numBytes = lenByte & 0x7f;
    if (numBytes === 0 || numBytes > 4 || offset + 2 + numBytes > bytes.length) return null;
    length = 0;
    for (let i = 0; i < numBytes; i++) {
      length = (length << 8) | (bytes[offset + 2 + i] ?? 0);
    }
    contentStart = offset + 2 + numBytes;
  }
  const nextOffset = contentStart + length;
  if (nextOffset > bytes.length) return null;
  return { tag, contentStart, nextOffset };
}

/**
 * Strips PEM boundaries/whitespace and strictly validates that the input is a
 * Base64-encoded ASN.1 DER X.509 Certificate (explicitly rejecting JWK/JSON).
 */
export function extractX509CertificateBase64(pemOrBase64: string): string {
  const cleanCert = pemOrBase64.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  if (!cleanCert || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleanCert) || cleanCert.length % 4 !== 0) {
    throw new SamlXmlError(
      "Invalid X.509 certificate: expected Base64-encoded ASN.1 DER certificate",
    );
  }
  let der: Uint8Array<ArrayBuffer>;
  try {
    der = base64ToBytes(cleanCert);
  } catch {
    throw new SamlXmlError("Invalid X.509 certificate: malformed Base64 encoding");
  }
  // Explicitly reject base64-encoded JSON/JWK payloads
  if (der.byteLength === 0 || der[0] === 0x7b || der[0] === 0x5b) {
    throw new SamlXmlError(
      "Invalid X.509 certificate: JSON/JWK is forbidden in <ds:X509Certificate>; provide ASN.1 DER X.509 certificate",
    );
  }
  const outer = readDerHeader(der, 0);
  if (outer?.tag !== 0x30 || outer.nextOffset !== der.byteLength) {
    throw new SamlXmlError("Invalid X.509 certificate: expected ASN.1 DER outer SEQUENCE (0x30)");
  }
  const tbs = readDerHeader(der, outer.contentStart);
  if (tbs?.tag !== 0x30) {
    throw new SamlXmlError("Invalid X.509 certificate: missing ASN.1 DER TBSCertificate SEQUENCE");
  }
  return cleanCert;
}

/**
 * Generates SAML 2.0 IdP Metadata XML (`<md:EntityDescriptor>`).
 * Validates that every signing certificate is a real ASN.1 DER X.509 certificate
 * (never base64-encoded JWK JSON).
 */
export function buildSamlIdpMetadataXml(config: SamlIdpMetadataConfig): string {
  const nameIdFormats = config.nameIdFormats ?? [
    "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
  ];

  const keyDescriptors = config.signingCertificatesBase64
    .map((cert) => {
      const cleanCert = extractX509CertificateBase64(cert);
      return [
        '    <md:KeyDescriptor use="signing">',
        '      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">',
        "        <ds:X509Data>",
        `          <ds:X509Certificate>${escapeXml(cleanCert)}</ds:X509Certificate>`,
        "        </ds:X509Data>",
        "      </ds:KeyInfo>",
        "    </md:KeyDescriptor>",
      ].join("\n");
    })
    .join("\n");

  const nameIdLines = nameIdFormats
    .map((fmt) => `    <md:NameIDFormat>${escapeXml(fmt)}</md:NameIDFormat>`)
    .join("\n");

  const sloLines = config.sloUrl
    ? [
        `    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${escapeXml(config.sloUrl)}"/>`,
        `    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${escapeXml(config.sloUrl)}"/>`,
      ].join("\n")
    : "";

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${escapeXml(config.entityId)}">`,
    `  <md:IDPSSODescriptor WantAuthnRequestsSigned="${config.wantAuthnRequestsSigned ? "true" : "false"}" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">`,
    keyDescriptors,
    nameIdLines,
    `    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${escapeXml(config.ssoRedirectUrl)}"/>`,
    `    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${escapeXml(config.ssoPostUrl)}"/>`,
    ...(sloLines ? [sloLines] : []),
    "  </md:IDPSSODescriptor>",
    "</md:EntityDescriptor>",
  ].join("\n");
}

// ============================================================================
// Exclusive XML Canonicalization (W3C exc-c14n 1.0)
// ============================================================================

export interface ExclusiveC14nOptions {
  inclusiveNamespacePrefixes?: readonly string[];
  inheritedNamespaces?: Readonly<Record<string, string>>;
}

interface C14nAttr {
  name: string;
  value: string;
}

interface C14nElementNode {
  kind: "element";
  name: string;
  attrs: C14nAttr[];
  children: C14nNode[];
}

interface C14nTextNode {
  kind: "text";
  value: string;
}

type C14nNode = C14nElementNode | C14nTextNode;

function decodeXmlEntities(raw: string): string {
  return raw.replace(
    /&(amp|lt|gt|quot|apos|#\d{1,7}|#x[0-9a-fA-F]{1,6});/g,
    (full, entity: string) => {
      switch (entity) {
        case "amp":
          return "&";
        case "lt":
          return "<";
        case "gt":
          return ">";
        case "quot":
          return '"';
        case "apos":
          return "'";
        default: {
          const codePoint = entity.startsWith("#x")
            ? Number.parseInt(entity.slice(2), 16)
            : Number.parseInt(entity.slice(1), 10);
          if (!Number.isFinite(codePoint) || codePoint < 0 || codePoint > 0x10ffff) {
            return full;
          }
          return String.fromCodePoint(codePoint);
        }
      }
    },
  );
}

function decodeXmlAttrValue(raw: string): string {
  // Per XML 1.0 §3.3.3: normalize literal whitespace to space BEFORE resolving char references
  const wsNormalized = raw.replace(/[\t\n\r]/g, " ");
  return decodeXmlEntities(wsNormalized);
}

function escapeC14nText(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\r/g, "&#xD;");
}

function escapeC14nAttr(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/"/g, "&quot;")
    .replace(/\t/g, "&#x9;")
    .replace(/\n/g, "&#xA;")
    .replace(/\r/g, "&#xD;");
}

function compareCodePoints(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function splitQName(qname: string): { prefix: string; localName: string } {
  const colon = qname.indexOf(":");
  if (colon === -1) return { prefix: "", localName: qname };
  return { prefix: qname.slice(0, colon), localName: qname.slice(colon + 1) };
}

function parseXmlNodesForC14n(xml: string): C14nNode[] {
  const normalized = xml.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const len = normalized.length;
  let pos = 0;

  const rootChildren: C14nNode[] = [];
  const stack: C14nElementNode[] = [];

  const appendNode = (node: C14nNode) => {
    const parent = stack[stack.length - 1];
    if (parent) {
      parent.children.push(node);
    } else {
      rootChildren.push(node);
    }
  };

  while (pos < len) {
    if (normalized[pos] === "<") {
      // XML comment: strip per C14N without comments
      if (normalized.startsWith("<!--", pos)) {
        const end = normalized.indexOf("-->", pos + 4);
        if (end === -1) throw new SamlXmlError("Unterminated XML comment");
        pos = end + 3;
        continue;
      }
      // XML prolog / processing instruction
      if (normalized.startsWith("<?", pos)) {
        const end = normalized.indexOf("?>", pos + 2);
        if (end === -1) throw new SamlXmlError("Unterminated XML processing instruction");
        pos = end + 2;
        continue;
      }
      // Closing tag
      if (normalized.startsWith("</", pos)) {
        const end = normalized.indexOf(">", pos + 2);
        if (end === -1) throw new SamlXmlError("Unterminated closing XML tag");
        const closingName = normalized.slice(pos + 2, end).trim();
        const open = stack.pop();
        if (!open || open.name !== closingName) {
          throw new SamlXmlError(
            `Mismatched XML closing tag </${closingName}> (expected </${open?.name ?? "none"}>)`,
          );
        }
        pos = end + 1;
        continue;
      }

      // Opening or self-closing tag
      pos += 1;
      const nameStart = pos;
      while (pos < len && !/[\s/>]/.test(normalized[pos] ?? "")) {
        pos += 1;
      }
      const tagName = normalized.slice(nameStart, pos);
      if (!tagName) {
        throw new SamlXmlError("Empty XML tag name");
      }

      const attrs: C14nAttr[] = [];
      let selfClosing = false;

      while (pos < len) {
        while (pos < len && /\s/.test(normalized[pos] ?? "")) pos += 1;
        if (pos >= len) throw new SamlXmlError(`Unterminated start tag <${tagName}>`);
        if (normalized.startsWith("/>", pos)) {
          selfClosing = true;
          pos += 2;
          break;
        }
        if (normalized[pos] === ">") {
          pos += 1;
          break;
        }

        const attrStart = pos;
        while (pos < len && !/[\s=/>]/.test(normalized[pos] ?? "")) pos += 1;
        const attrName = normalized.slice(attrStart, pos);
        if (!attrName) throw new SamlXmlError(`Malformed attribute in <${tagName}>`);

        while (pos < len && /\s/.test(normalized[pos] ?? "")) pos += 1;
        if (normalized[pos] !== "=") {
          throw new SamlXmlError(`Missing '=' for attribute "${attrName}" in <${tagName}>`);
        }
        pos += 1;
        while (pos < len && /\s/.test(normalized[pos] ?? "")) pos += 1;

        const quote = normalized[pos];
        if (quote !== '"' && quote !== "'") {
          throw new SamlXmlError(`Unquoted attribute "${attrName}" in <${tagName}>`);
        }
        pos += 1;
        const valStart = pos;
        const valEnd = normalized.indexOf(quote, pos);
        if (valEnd === -1) {
          throw new SamlXmlError(`Unterminated attribute value for "${attrName}" in <${tagName}>`);
        }
        const rawVal = normalized.slice(valStart, valEnd);
        attrs.push({ name: attrName, value: decodeXmlAttrValue(rawVal) });
        pos = valEnd + 1;
      }

      const element: C14nElementNode = {
        kind: "element",
        name: tagName,
        attrs,
        children: [],
      };
      appendNode(element);
      if (!selfClosing) {
        stack.push(element);
      }
    } else {
      const nextTag = normalized.indexOf("<", pos);
      const rawText = nextTag === -1 ? normalized.slice(pos) : normalized.slice(pos, nextTag);
      pos = nextTag === -1 ? len : nextTag;
      if (stack.length > 0) {
        appendNode({ kind: "text", value: decodeXmlEntities(rawText) });
      }
    }
  }

  if (stack.length > 0) {
    throw new SamlXmlError(`Unclosed XML element <${stack[stack.length - 1]?.name ?? ""}>`);
  }
  return rootChildren;
}

/**
 * Deterministic W3C Exclusive XML Canonicalization (`http://www.w3.org/2001/10/xml-exc-c14n#`).
 * - Strips XML prolog and comments
 * - Normalizes line endings to `\n`
 * - Expands self-closing tags `<tag .../>` to `<tag ...></tag>`
 * - Emits visibly utilized namespace declarations sorted lexically before attributes
 * - Sorts attributes by `(namespaceUri, localName)`
 * - Applies canonical double-quoted attribute escaping (`&amp;`, `&lt;`, `&quot;`, `&#x9;`, `&#xA;`, `&#xD;`)
 *   and text escaping (`&amp;`, `&lt;`, `&gt;`, `&#xD;`).
 */
export function canonicalizeXmlExclusive(xml: string, options: ExclusiveC14nOptions = {}): string {
  const nodes = parseXmlNodesForC14n(xml);
  const inclusivePrefixes = new Set(options.inclusiveNamespacePrefixes ?? []);

  const initialInScope = new Map<string, string>();
  if (options.inheritedNamespaces) {
    for (const [prefix, uri] of Object.entries(options.inheritedNamespaces)) {
      initialInScope.set(prefix, uri);
    }
  }
  const initialRendered = new Map<string, string>();

  const serializeElement = (
    el: C14nElementNode,
    parentInScope: ReadonlyMap<string, string>,
    parentRendered: ReadonlyMap<string, string>,
  ): string => {
    const currentInScope = new Map(parentInScope);
    const regularAttrs: C14nAttr[] = [];

    for (const attr of el.attrs) {
      if (attr.name === "xmlns") {
        currentInScope.set("", attr.value);
      } else if (attr.name.startsWith("xmlns:")) {
        currentInScope.set(attr.name.slice("xmlns:".length), attr.value);
      } else {
        regularAttrs.push(attr);
      }
    }

    // Determine visibly utilized prefixes (element prefix + prefixed attribute prefixes + inclusive list)
    const utilized = new Set<string>(inclusivePrefixes);
    const elQ = splitQName(el.name);
    utilized.add(elQ.prefix);
    for (const attr of regularAttrs) {
      const attrQ = splitQName(attr.name);
      if (attrQ.prefix) {
        utilized.add(attrQ.prefix);
      }
    }

    const nsToEmit: Array<{ prefix: string; uri: string }> = [];
    const currentRendered = new Map(parentRendered);

    for (const prefix of utilized) {
      if (prefix === "xml") continue;
      if (prefix === "") {
        const uri = currentInScope.get("") ?? "";
        const prev = parentRendered.get("") ?? "";
        if (uri !== prev) {
          nsToEmit.push({ prefix: "", uri });
          currentRendered.set("", uri);
        }
      } else {
        const uri = currentInScope.get(prefix);
        if (uri !== undefined && uri.length > 0 && parentRendered.get(prefix) !== uri) {
          nsToEmit.push({ prefix, uri });
          currentRendered.set(prefix, uri);
        }
      }
    }

    // Sort namespace declarations lexically (default `xmlns` "" first, then by prefix)
    nsToEmit.sort((a, b) => compareCodePoints(a.prefix, b.prefix));

    // Sort attributes by (namespaceUri, localName)
    const sortedAttrs = regularAttrs
      .map((attr) => {
        const q = splitQName(attr.name);
        const nsUri = q.prefix ? (currentInScope.get(q.prefix) ?? "") : "";
        return { attr, nsUri, localName: q.localName };
      })
      .sort((a, b) => {
        const nsCmp = compareCodePoints(a.nsUri, b.nsUri);
        if (nsCmp !== 0) return nsCmp;
        return compareCodePoints(a.localName, b.localName);
      });

    let out = `<${el.name}`;
    for (const ns of nsToEmit) {
      const declName = ns.prefix === "" ? "xmlns" : `xmlns:${ns.prefix}`;
      out += ` ${declName}="${escapeC14nAttr(ns.uri)}"`;
    }
    for (const { attr } of sortedAttrs) {
      out += ` ${attr.name}="${escapeC14nAttr(attr.value)}"`;
    }
    out += ">";

    for (const child of el.children) {
      if (child.kind === "text") {
        out += escapeC14nText(child.value);
      } else {
        out += serializeElement(child, currentInScope, currentRendered);
      }
    }

    out += `</${el.name}>`;
    return out;
  };

  let result = "";
  for (const node of nodes) {
    if (node.kind === "element") {
      result += serializeElement(node, initialInScope, initialRendered);
    }
  }
  return result;
}

export interface SamlResponseInput {
  issuer: string;
  audience: string;
  destination: string;
  inResponseTo?: string;
  nameId: string;
  nameIdFormat?: string;
  authnContextClassRef?: string;
  email: string;
  displayName?: string;
  groups?: string[];
  extraAttributes?: Record<string, string | string[]>;
  issueInstant?: Date;
  notOnOrAfterSeconds?: number;
  signingKey?: PrivateEs256Jwk;
  /** Optional X.509 PEM/DER signing certificate embedded in `<ds:KeyInfo><ds:X509Data>`. */
  signingCertificatePem?: string;
}

export interface BuiltSamlResponse {
  xml: string;
  responseId: string;
  assertionId: string;
  digestBase64: string | null;
  signatureBase64: string | null;
}

function randomSamlId(prefix: string): string {
  const bytes = randomBytes(16);
  let hex = "";
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, "0");
  }
  return `_${prefix}_${hex}`;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64.replace(/\s+/g, ""));
  const buf = new ArrayBuffer(bin.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

/**
 * Builds a structured (and optionally ES256-signed) SAML 2.0 Response XML with
 * `NameID`, `AuthnContextClassRef`, and `AttributeStatement` for email, name, and groups.
 */
export async function buildSamlResponseXml(input: SamlResponseInput): Promise<BuiltSamlResponse> {
  const now = input.issueInstant ?? new Date();
  const notBefore = new Date(now.getTime() - 30_000).toISOString();
  const notOnOrAfter = new Date(
    now.getTime() + (input.notOnOrAfterSeconds ?? 300) * 1000,
  ).toISOString();
  const issueInstant = now.toISOString();

  const responseId = randomSamlId("resp");
  const assertionId = randomSamlId("assert");
  const nameIdFormat =
    input.nameIdFormat ?? "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
  const authnContext =
    input.authnContextClassRef ??
    "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";

  const attributes: Array<{ name: string; values: string[] }> = [
    { name: "email", values: [input.email] },
  ];
  if (input.displayName) {
    attributes.push({ name: "name", values: [input.displayName] });
  }
  if (input.groups && input.groups.length > 0) {
    attributes.push({ name: "groups", values: input.groups });
  }
  if (input.extraAttributes) {
    for (const [k, v] of Object.entries(input.extraAttributes)) {
      attributes.push({ name: k, values: Array.isArray(v) ? v : [v] });
    }
  }

  const attrXml = attributes
    .map((attr) => {
      const vals = attr.values
        .map((v) => `        <saml:AttributeValue>${escapeXml(v)}</saml:AttributeValue>`)
        .join("\n");
      return [
        `      <saml:Attribute Name="${escapeXml(attr.name)}" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">`,
        vals,
        "      </saml:Attribute>",
      ].join("\n");
    })
    .join("\n");

  const inResponseAttr = input.inResponseTo
    ? ` InResponseTo="${escapeXml(input.inResponseTo)}"`
    : "";

  const assertionBodyLines = [
    `    <saml:Issuer>${escapeXml(input.issuer)}</saml:Issuer>`,
    "    <saml:Subject>",
    `      <saml:NameID Format="${escapeXml(nameIdFormat)}">${escapeXml(input.nameId)}</saml:NameID>`,
    '      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">',
    `        <saml:SubjectConfirmationData NotOnOrAfter="${escapeXml(notOnOrAfter)}" Recipient="${escapeXml(input.destination)}"${inResponseAttr}/>`,
    "      </saml:SubjectConfirmation>",
    "    </saml:Subject>",
    `    <saml:Conditions NotBefore="${escapeXml(notBefore)}" NotOnOrAfter="${escapeXml(notOnOrAfter)}">`,
    "      <saml:AudienceRestriction>",
    `        <saml:Audience>${escapeXml(input.audience)}</saml:Audience>`,
    "      </saml:AudienceRestriction>",
    "    </saml:Conditions>",
    `    <saml:AuthnStatement AuthnInstant="${escapeXml(issueInstant)}" SessionIndex="${escapeXml(assertionId)}">`,
    "      <saml:AuthnContext>",
    `        <saml:AuthnContextClassRef>${escapeXml(authnContext)}</saml:AuthnContextClassRef>`,
    "      </saml:AuthnContext>",
    "    </saml:AuthnStatement>",
    "    <saml:AttributeStatement>",
    attrXml,
    "    </saml:AttributeStatement>",
  ];

  const unsignedAssertion = [
    `  <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${escapeXml(assertionId)}" Version="2.0" IssueInstant="${escapeXml(issueInstant)}">`,
    ...assertionBodyLines,
    "  </saml:Assertion>",
  ].join("\n");

  let digestBase64: string | null = null;
  let signatureBase64: string | null = null;
  let finalAssertion = unsignedAssertion;

  if (input.signingKey) {
    const canonicalAssertion = canonicalizeXmlExclusive(unsignedAssertion);
    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", encoder.encode(canonicalAssertion)),
    );
    digestBase64 = bytesToBase64(digest);

    const rawSignedInfoXml = [
      '<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">',
      '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>',
      '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/>',
      `<ds:Reference URI="#${escapeXml(assertionId)}">`,
      "<ds:Transforms>",
      '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>',
      '<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>',
      "</ds:Transforms>",
      '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>',
      `<ds:DigestValue>${digestBase64}</ds:DigestValue>`,
      "</ds:Reference>",
      "</ds:SignedInfo>",
    ].join("");
    const canonicalSignedInfo = canonicalizeXmlExclusive(rawSignedInfoXml);

    const key = await crypto.subtle.importKey(
      "jwk",
      {
        kty: "EC",
        crv: "P-256",
        x: input.signingKey.x,
        y: input.signingKey.y,
        d: input.signingKey.d,
      },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
    // RFC 6931 §2.3.6 specifies raw IEEE P1363 concatenated (r || s) for XMLDSig ecdsa-sha256
    const sig = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        key,
        encoder.encode(canonicalSignedInfo),
      ),
    );
    signatureBase64 = bytesToBase64(sig);

    const keyInfoXml = input.signingCertificatePem
      ? `<ds:KeyInfo><ds:X509Data><ds:X509Certificate>${escapeXml(extractX509CertificateBase64(input.signingCertificatePem))}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`
      : `<ds:KeyInfo><ds:KeyName>${escapeXml(input.signingKey.kid)}</ds:KeyName></ds:KeyInfo>`;

    const signatureBlock = [
      '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">',
      canonicalSignedInfo,
      `<ds:SignatureValue>${signatureBase64}</ds:SignatureValue>`,
      keyInfoXml,
      "</ds:Signature>",
    ].join("");

    // Insert <ds:Signature> directly adjacent to </saml:Issuer> with zero surrounding
    // whitespace so a standards-compliant W3C Enveloped Signature Transform (which removes
    // only the <ds:Signature> element node) recovers the exact unsigned Assertion XML.
    finalAssertion = [
      `  <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${escapeXml(assertionId)}" Version="2.0" IssueInstant="${escapeXml(issueInstant)}">`,
      `${assertionBodyLines[0] ?? ""}${signatureBlock}`,
      ...assertionBodyLines.slice(1),
      "  </saml:Assertion>",
    ].join("\n");
  }

  const xml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${escapeXml(responseId)}" Version="2.0" IssueInstant="${escapeXml(issueInstant)}" Destination="${escapeXml(input.destination)}"${inResponseAttr}>`,
    `  <saml:Issuer>${escapeXml(input.issuer)}</saml:Issuer>`,
    "  <samlp:Status>",
    '    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>',
    "  </samlp:Status>",
    finalAssertion,
    "</samlp:Response>",
  ].join("\n");

  return {
    xml,
    responseId,
    assertionId,
    digestBase64,
    signatureBase64,
  };
}

/**
 * Verifies the enveloped ES256 signature produced by `buildSamlResponseXml`
 * using Exclusive XML Canonicalization (`exc-c14n`) over both the Assertion
 * and `<ds:SignedInfo>`.
 */
export async function verifySamlResponseSignature(
  xml: string,
  publicJwk: PublicEs256Jwk,
): Promise<boolean> {
  assertSafeSamlXml(xml);

  const assertionMatch = /<saml:Assertion\b[\s\S]*?<\/saml:Assertion>/.exec(xml);
  if (!assertionMatch) return false;
  const assertionXml = assertionMatch[0];

  // W3C Enveloped Signature Transform: remove ONLY the <ds:Signature> element itself
  // without altering or stripping any surrounding whitespace text nodes.
  const sigBlockMatch = /<ds:Signature\b[\s\S]*?<\/ds:Signature>/.exec(assertionXml);
  if (!sigBlockMatch) return false;
  const sigBlock = sigBlockMatch[0];

  const signedInfoMatch = /<ds:SignedInfo\b[\s\S]*?<\/ds:SignedInfo>/.exec(sigBlock);
  const sigValueMatch = /<ds:SignatureValue>([^<]+)<\/ds:SignatureValue>/.exec(sigBlock);
  const digestValueMatch = /<ds:DigestValue>([^<]+)<\/ds:DigestValue>/.exec(sigBlock);
  if (!signedInfoMatch || !sigValueMatch?.[1] || !digestValueMatch?.[1]) return false;

  const strippedAssertion = assertionXml.replace(sigBlockMatch[0], "");
  const canonicalAssertion = canonicalizeXmlExclusive(strippedAssertion, {
    inheritedNamespaces: { saml: "urn:oasis:names:tc:SAML:2.0:assertion" },
  });

  const computedDigest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(canonicalAssertion)),
  );
  const expectedDigest = base64ToBytes(digestValueMatch[1]);
  if (!constantTimeEqual(computedDigest, expectedDigest)) {
    return false;
  }

  const canonicalSignedInfo = canonicalizeXmlExclusive(signedInfoMatch[0], {
    inheritedNamespaces: { ds: "http://www.w3.org/2000/09/xmldsig#" },
  });

  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x: publicJwk.x, y: publicJwk.y },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );

  return crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    base64ToBytes(sigValueMatch[1]),
    encoder.encode(canonicalSignedInfo),
  );
}
