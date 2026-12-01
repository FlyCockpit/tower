/**
 * Clean-room Upstream Enterprise SSO (OIDC SP + SAML 2.0 SP) helpers.
 * Pure Web Crypto + standard fetch (zero Node-only runtime dependencies).
 */

import { isSafeHttpsUrl } from "@tower/contracts";
import { constantTimeEqual, fromBase64Url, randomBytes, toBase64Url } from "./crypto.ts";
import {
  assertSafeSamlXml,
  canonicalizeXmlExclusive,
  computePkceS256Challenge,
  escapeXml,
} from "./oidc-saml.ts";
import { extractSpkiFromX509Pem } from "./webhooks.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const OIDC_DISCOVERY_TIMEOUT_MS = 10_000;
const OIDC_DISCOVERY_MAX_BYTES = 256 * 1024;
const OIDC_JWKS_MAX_KEYS = 32;
const SAML_RESPONSE_MAX_BYTES = 256 * 1024;
const SAML_CLOCK_SKEW_MS = 120_000;
const SAML_MAX_XML_DEPTH = 64;
const SAML_MAX_XML_ELEMENTS = 4096;

const NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_DS = "http://www.w3.org/2000/09/xmldsig#";
const ALLOWED_XMLDSIG_TRANSFORMS = new Set<string>([
  "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
  "http://www.w3.org/2001/10/xml-exc-c14n#",
  "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
]);

export class UpstreamSsoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UpstreamSsoError";
  }
}

function toArrayBufferBytes(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
  const src = typeof input === "string" ? encoder.encode(input) : input;
  const out = new Uint8Array(new ArrayBuffer(src.byteLength));
  out.set(src);
  return out;
}

function bytesToStandardBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

function standardBase64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const cleaned = b64.replace(/\s+/g, "");
  if (!cleaned || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned) || cleaned.length % 4 !== 0) {
    throw new UpstreamSsoError("Invalid Base64 encoding");
  }
  let binary: string;
  try {
    binary = atob(cleaned);
  } catch {
    throw new UpstreamSsoError("Malformed Base64 payload");
  }
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function readBoundedText(response: Response, maxBytes: number): Promise<string> {
  const contentLength = response.headers.get("content-length");
  if (contentLength !== null) {
    const declared = Number.parseInt(contentLength, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => {});
      throw new UpstreamSsoError(`Response exceeds maximum allowed size (${maxBytes} bytes)`);
    }
  }

  if (response.body) {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new UpstreamSsoError(`Response exceeds maximum allowed size (${maxBytes} bytes)`);
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const combined = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return decoder.decode(combined);
  }

  const buf = await response.arrayBuffer();
  if (buf.byteLength > maxBytes) {
    throw new UpstreamSsoError(`Response exceeds maximum allowed size (${maxBytes} bytes)`);
  }
  return decoder.decode(buf);
}

// ============================================================================
// Clean-Room OIDC SP Helpers
// ============================================================================

export interface PkcePair {
  verifier: string;
  challenge: string;
}

/**
 * Generates an RFC 7636 PKCE S256 verifier (256 bits of entropy) and code challenge.
 */
export async function generatePkcePair(): Promise<PkcePair> {
  const verifier = toBase64Url(randomBytes(32));
  const challenge = await computePkceS256Challenge(verifier);
  return { verifier, challenge };
}

export interface UpstreamOidcAuthUrlOptions {
  authorizationEndpoint: string;
  clientId: string;
  redirectUri: string;
  state: string;
  nonce: string;
  codeChallenge: string;
  scopes?: string[];
}

/**
 * Builds an OIDC Authorization Code + PKCE (S256) authorization URL for an upstream IdP.
 */
export function buildUpstreamOidcAuthUrl(opts: UpstreamOidcAuthUrlOptions): string {
  if (!isSafeHttpsUrl(opts.authorizationEndpoint, { requirePort443: false })) {
    throw new UpstreamSsoError("authorizationEndpoint must be a safe public HTTPS URL");
  }
  if (!opts.clientId.trim()) throw new UpstreamSsoError("clientId must not be empty");
  if (!opts.redirectUri.trim()) throw new UpstreamSsoError("redirectUri must not be empty");
  if (!opts.state.trim()) throw new UpstreamSsoError("state must not be empty");
  if (!opts.nonce.trim()) throw new UpstreamSsoError("nonce must not be empty");
  if (!opts.codeChallenge.trim()) throw new UpstreamSsoError("codeChallenge must not be empty");

  const rawScopes =
    opts.scopes && opts.scopes.length > 0 ? opts.scopes : ["openid", "profile", "email"];
  const normalizedScopes = Array.from(
    new Set(rawScopes.map((s) => s.trim()).filter((s) => s.length > 0)),
  );
  if (!normalizedScopes.includes("openid")) {
    normalizedScopes.unshift("openid");
  }

  const url = new URL(opts.authorizationEndpoint);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", opts.clientId);
  url.searchParams.set("redirect_uri", opts.redirectUri);
  url.searchParams.set("scope", normalizedScopes.join(" "));
  url.searchParams.set("state", opts.state);
  url.searchParams.set("nonce", opts.nonce);
  url.searchParams.set("code_challenge", opts.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  return url.toString();
}

export interface OidcProviderDiscoveryDocument {
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  issuer: string;
}

/**
 * Discovers an upstream OIDC provider's endpoints via `/.well-known/openid-configuration`
 * with strict SSRF `isSafeHttpsUrl` validation on both the issuer and discovered endpoints.
 */
export async function discoverOidcProvider(
  issuerUrl: string,
  fetchImpl: typeof fetch = fetch,
): Promise<OidcProviderDiscoveryDocument> {
  const trimmed = issuerUrl.trim();
  if (!isSafeHttpsUrl(trimmed, { requirePort443: false })) {
    throw new UpstreamSsoError(
      "OIDC issuerUrl failed SSRF validation: must be a safe public HTTPS URL",
    );
  }

  const normalizedIssuer = trimmed.replace(/\/+$/, "");
  const discoveryUrl = `${normalizedIssuer}/.well-known/openid-configuration`;

  let response: Response;
  try {
    response = await fetchImpl(discoveryUrl, {
      method: "GET",
      headers: { Accept: "application/json" },
      // Cloudflare Workers rejects `redirect: "error"` with a TypeError; `"manual"` +
      // the explicit 3xx guard below blocks redirects identically.
      redirect: "manual",
      signal: AbortSignal.timeout(OIDC_DISCOVERY_TIMEOUT_MS),
    });
  } catch (err) {
    throw new UpstreamSsoError(
      `Failed to fetch OIDC discovery document: ${err instanceof Error ? err.message : "network error"}`,
    );
  }

  if (response.redirected || (response.status >= 300 && response.status < 400)) {
    await response.body?.cancel().catch(() => {});
    throw new UpstreamSsoError("Redirects are forbidden during OIDC discovery");
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => {});
    throw new UpstreamSsoError(`OIDC discovery failed with HTTP ${response.status}`);
  }

  const text = await readBoundedText(response, OIDC_DISCOVERY_MAX_BYTES);
  let doc: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("not an object");
    }
    doc = parsed as Record<string, unknown>;
  } catch {
    throw new UpstreamSsoError("OIDC discovery document is not valid JSON");
  }

  const issuer = typeof doc.issuer === "string" ? doc.issuer.trim() : "";
  const authorizationEndpoint =
    typeof doc.authorization_endpoint === "string" ? doc.authorization_endpoint.trim() : "";
  const tokenEndpoint = typeof doc.token_endpoint === "string" ? doc.token_endpoint.trim() : "";
  const jwksUri = typeof doc.jwks_uri === "string" ? doc.jwks_uri.trim() : "";

  if (!issuer || !authorizationEndpoint || !tokenEndpoint || !jwksUri) {
    throw new UpstreamSsoError(
      "OIDC discovery document missing required fields (issuer, authorization_endpoint, token_endpoint, jwks_uri)",
    );
  }

  if (issuer.replace(/\/+$/, "") !== normalizedIssuer) {
    throw new UpstreamSsoError(
      `OIDC discovery issuer mismatch: expected "${normalizedIssuer}", got "${issuer}"`,
    );
  }

  for (const [label, url] of [
    ["authorization_endpoint", authorizationEndpoint],
    ["token_endpoint", tokenEndpoint],
    ["jwks_uri", jwksUri],
  ] as const) {
    if (!isSafeHttpsUrl(url, { requirePort443: false })) {
      throw new UpstreamSsoError(
        `OIDC discovery ${label} failed SSRF validation: must be a safe public HTTPS URL`,
      );
    }
  }

  return {
    authorization_endpoint: authorizationEndpoint,
    token_endpoint: tokenEndpoint,
    jwks_uri: jwksUri,
    issuer,
  };
}

export interface VerifyUpstreamOidcIdTokenOptions {
  idToken: string;
  jwks: { keys: JsonWebKey[] };
  expectedIssuer: string;
  expectedAudience: string;
  expectedNonce: string;
  nowSeconds?: number;
  clockSkewSeconds?: number;
}

export interface VerifiedUpstreamOidcIdToken {
  sub: string;
  email?: string;
  emailVerified?: boolean;
  name?: string;
  amr?: string[];
  acr?: string;
}

type JwkWithKid = JsonWebKey & { kid?: string };

interface DecodedJwtHeader {
  alg?: unknown;
  kid?: unknown;
  typ?: unknown;
}

async function verifyJwtSignatureWithJwk(
  alg: "ES256" | "RS256",
  jwk: JwkWithKid,
  signingInput: Uint8Array<ArrayBuffer>,
  signature: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
  if (jwk.use && jwk.use !== "sig") return false;
  if (jwk.key_ops && !jwk.key_ops.includes("verify")) return false;

  try {
    if (alg === "ES256") {
      if (jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y) {
        return false;
      }
      const key = await crypto.subtle.importKey(
        "jwk",
        { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
      return await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        key,
        signature,
        signingInput,
      );
    }

    if (jwk.kty !== "RSA" || !jwk.n || !jwk.e) {
      return false;
    }
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: jwk.n, e: jwk.e },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, signature, signingInput);
  } catch {
    return false;
  }
}

/**
 * Verifies an upstream OIDC ID token using real Web Crypto ES256 or RS256 signature verification
 * and strict validation of `exp`, `nbf`, `iat`, `iss`, `aud`, `azp`, `nonce`, and `sub`.
 */
export async function verifyUpstreamOidcIdToken(
  opts: VerifyUpstreamOidcIdTokenOptions,
): Promise<VerifiedUpstreamOidcIdToken> {
  const segments = opts.idToken.split(".");
  if (segments.length !== 3) {
    throw new UpstreamSsoError("Malformed ID token: expected 3 JWT segments");
  }
  const [headerB64, payloadB64, sigB64] = segments;
  if (!headerB64 || !payloadB64 || !sigB64) {
    throw new UpstreamSsoError("Malformed ID token: empty JWT segment");
  }

  let header: DecodedJwtHeader;
  let payload: Record<string, unknown>;
  try {
    const parsedHeader: unknown = JSON.parse(decoder.decode(fromBase64Url(headerB64)));
    const parsedPayload: unknown = JSON.parse(decoder.decode(fromBase64Url(payloadB64)));
    if (
      !parsedHeader ||
      typeof parsedHeader !== "object" ||
      Array.isArray(parsedHeader) ||
      !parsedPayload ||
      typeof parsedPayload !== "object" ||
      Array.isArray(parsedPayload)
    ) {
      throw new Error("Invalid JSON objects");
    }
    header = parsedHeader as DecodedJwtHeader;
    payload = parsedPayload as Record<string, unknown>;
  } catch {
    throw new UpstreamSsoError("Malformed ID token: invalid base64url JSON encoding");
  }

  if (header.alg !== "ES256" && header.alg !== "RS256") {
    throw new UpstreamSsoError(`Unsupported or disallowed ID token alg: ${String(header.alg)}`);
  }
  const alg = header.alg;

  const keys = Array.isArray(opts.jwks?.keys) ? (opts.jwks.keys as JwkWithKid[]) : [];
  if (keys.length === 0) {
    throw new UpstreamSsoError("JWKS contains no verification keys");
  }
  if (keys.length > OIDC_JWKS_MAX_KEYS) {
    throw new UpstreamSsoError(`JWKS exceeds maximum allowed key count (${OIDC_JWKS_MAX_KEYS})`);
  }

  const headerKid =
    typeof header.kid === "string" && header.kid.length > 0 ? header.kid : undefined;
  const candidateKeys = headerKid ? keys.filter((k) => k.kid === headerKid) : keys;
  if (candidateKeys.length === 0) {
    throw new UpstreamSsoError(`No matching JWK found for kid "${headerKid ?? ""}"`);
  }

  let sigBytes: Uint8Array<ArrayBuffer>;
  try {
    sigBytes = fromBase64Url(sigB64);
  } catch {
    throw new UpstreamSsoError("Invalid ID token signature encoding");
  }

  const signingInput = toArrayBufferBytes(`${headerB64}.${payloadB64}`);
  let verified = false;
  for (const jwk of candidateKeys) {
    if (await verifyJwtSignatureWithJwk(alg, jwk, signingInput, sigBytes)) {
      verified = true;
      break;
    }
  }
  if (!verified) {
    throw new UpstreamSsoError("ID token signature verification failed");
  }

  const now = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = opts.clockSkewSeconds ?? 60;

  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
    throw new UpstreamSsoError("ID token missing valid exp claim");
  }
  if (now > payload.exp + skew) {
    throw new UpstreamSsoError("ID token has expired");
  }

  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf)) {
      throw new UpstreamSsoError("ID token has invalid nbf claim");
    }
    if (now + skew < payload.nbf) {
      throw new UpstreamSsoError("ID token is not yet valid (nbf)");
    }
  }

  if (payload.iat !== undefined) {
    if (typeof payload.iat !== "number" || !Number.isFinite(payload.iat)) {
      throw new UpstreamSsoError("ID token has invalid iat claim");
    }
    if (payload.iat > now + skew) {
      throw new UpstreamSsoError("ID token iat is in the future");
    }
  }

  if (typeof payload.iss !== "string" || payload.iss !== opts.expectedIssuer) {
    throw new UpstreamSsoError("ID token issuer mismatch");
  }

  const audList = Array.isArray(payload.aud)
    ? payload.aud.filter((v): v is string => typeof v === "string")
    : typeof payload.aud === "string"
      ? [payload.aud]
      : [];
  if (!audList.includes(opts.expectedAudience)) {
    throw new UpstreamSsoError("ID token audience mismatch");
  }
  if (audList.length > 1 && payload.azp !== undefined && payload.azp !== opts.expectedAudience) {
    throw new UpstreamSsoError("ID token azp mismatch");
  }

  if (typeof payload.nonce !== "string" || !opts.expectedNonce) {
    throw new UpstreamSsoError("ID token missing nonce claim");
  }
  if (!constantTimeEqual(encoder.encode(payload.nonce), encoder.encode(opts.expectedNonce))) {
    throw new UpstreamSsoError("ID token nonce mismatch");
  }

  if (typeof payload.sub !== "string" || payload.sub.trim().length === 0) {
    throw new UpstreamSsoError("ID token missing sub claim");
  }

  const amr =
    Array.isArray(payload.amr) && payload.amr.every((v): v is string => typeof v === "string")
      ? payload.amr
      : undefined;

  return {
    sub: payload.sub,
    ...(typeof payload.email === "string" ? { email: payload.email } : {}),
    ...(typeof payload.email_verified === "boolean"
      ? { emailVerified: payload.email_verified }
      : {}),
    ...(typeof payload.name === "string" ? { name: payload.name } : {}),
    ...(amr ? { amr } : {}),
    ...(typeof payload.acr === "string" ? { acr: payload.acr } : {}),
  };
}

// ============================================================================
// Clean-Room SAML 2.0 SP Helpers
// ============================================================================

export interface UpstreamSamlAuthnRequestOptions {
  id: string;
  issuer: string;
  acsUrl: string;
  destination: string;
  issueInstant?: string;
}

export interface BuiltUpstreamSamlAuthnRequest {
  xml: string;
  encoded: string;
  redirectUrl: string;
}

/**
 * Builds a SAML 2.0 `<samlp:AuthnRequest>` for an upstream IdP along with its
 * Base64-encoded payload and redirect URL.
 */
export function buildUpstreamSamlAuthnRequest(
  opts: UpstreamSamlAuthnRequestOptions,
): BuiltUpstreamSamlAuthnRequest {
  const id = opts.id.trim();
  if (!/^[A-Za-z_][A-Za-z0-9._-]{1,127}$/.test(id)) {
    throw new UpstreamSsoError("SAML AuthnRequest id must be a valid XML NCName");
  }
  const issuer = opts.issuer.trim();
  if (!issuer) {
    throw new UpstreamSsoError("SAML AuthnRequest issuer must not be empty");
  }
  if (!isSafeHttpsUrl(opts.acsUrl, { requirePort443: false })) {
    throw new UpstreamSsoError("SAML acsUrl must be a safe public HTTPS URL");
  }
  if (!isSafeHttpsUrl(opts.destination, { requirePort443: false })) {
    throw new UpstreamSsoError("SAML destination must be a safe public HTTPS URL");
  }

  const issueInstant = opts.issueInstant ?? new Date().toISOString();
  const xml = [
    `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${escapeXml(id)}" Version="2.0" IssueInstant="${escapeXml(issueInstant)}" Destination="${escapeXml(opts.destination)}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="${escapeXml(opts.acsUrl)}">`,
    `  <saml:Issuer>${escapeXml(issuer)}</saml:Issuer>`,
    '  <samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>',
    "</samlp:AuthnRequest>",
  ].join("\n");

  const encoded = bytesToStandardBase64(encoder.encode(xml));
  const redirect = new URL(opts.destination);
  redirect.searchParams.set("SAMLRequest", encoded);

  return {
    xml,
    encoded,
    redirectUrl: redirect.toString(),
  };
}

export interface VerifyUpstreamSamlResponseOptions {
  samlResponseBase64: string;
  expectedAcsUrl: string;
  expectedAudience: string;
  expectedInResponseTo?: string;
  pinnedCertsPem: string[];
  nowMs?: number;
}

export interface VerifiedUpstreamSamlResponse {
  nameId: string;
  email?: string;
  displayName?: string;
  attributes: Record<string, string[]>;
  sessionIndex?: string;
}

function unescapeXmlEntities(value: string): string {
  return value.replace(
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
          const cp = entity.startsWith("#x")
            ? Number.parseInt(entity.slice(2), 16)
            : Number.parseInt(entity.slice(1), 10);
          if (!Number.isFinite(cp) || cp < 0 || cp > 0x10ffff) return full;
          return String.fromCodePoint(cp);
        }
      }
    },
  );
}

interface SamlXmlAttr {
  name: string;
  localName: string;
  value: string;
}

interface SamlXmlElement {
  qname: string;
  prefix: string;
  localName: string;
  namespaceUri: string;
  attrs: SamlXmlAttr[];
  inheritedNamespaces: Record<string, string>;
  namespaces: Record<string, string>;
  children: SamlXmlElement[];
  textParts: string[];
  start: number;
  end: number;
}

function splitQName(qname: string): { prefix: string; localName: string } {
  const idx = qname.indexOf(":");
  if (idx < 0) return { prefix: "", localName: qname };
  return { prefix: qname.slice(0, idx), localName: qname.slice(idx + 1) };
}

function getElemAttr(elem: SamlXmlElement, attrName: string): string | null {
  for (const attr of elem.attrs) {
    if (attr.name === attrName) return attr.value;
  }
  return null;
}

function getElemText(elem: SamlXmlElement): string {
  return elem.textParts.join("");
}

function getDirectChildren(
  elem: SamlXmlElement,
  namespaceUri: string,
  localName: string,
): SamlXmlElement[] {
  return elem.children.filter(
    (child) => child.namespaceUri === namespaceUri && child.localName === localName,
  );
}

function parsePrefixList(raw: string | null): string[] {
  if (!raw) return [];
  return raw
    .split(/\s+/)
    .map((p) => (p === "#default" ? "" : p))
    .filter((p) => p.length > 0 || raw.includes("#default"));
}

/**
 * Single-pass, namespace-aware SAML XML parser with strict nesting-depth,
 * element-count, duplicate-attribute, and exact source-slice tracking.
 */
function parseSamlXmlDocument(
  xml: string,
  rootInheritedNamespaces: Readonly<Record<string, string>> = {},
): SamlXmlElement {
  const len = xml.length;
  let pos = 0;

  if (xml.charCodeAt(0) === 0xfeff) {
    pos = 1;
  }

  const skipWhitespace = () => {
    while (pos < len) {
      const ch = xml.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  };

  skipWhitespace();
  if (xml.startsWith("<?xml", pos)) {
    const declEnd = xml.indexOf("?>", pos + 5);
    if (declEnd < 0) {
      throw new UpstreamSsoError("Malformed XML declaration in SAML payload");
    }
    pos = declEnd + 2;
    skipWhitespace();
  }

  const stack: SamlXmlElement[] = [];
  let root: SamlXmlElement | null = null;
  let elementCount = 0;

  while (pos < len) {
    const ch = xml[pos];
    if (ch !== "<") {
      const nextLt = xml.indexOf("<", pos);
      const endPos = nextLt < 0 ? len : nextLt;
      const rawText = xml.slice(pos, endPos);
      pos = endPos;
      if (stack.length > 0) {
        const current = stack[stack.length - 1];
        current?.textParts.push(unescapeXmlEntities(rawText));
      } else if (rawText.trim().length > 0) {
        throw new UpstreamSsoError("Unexpected character data outside SAML root element");
      }
      continue;
    }

    // Closing tag: </qname>
    if (xml[pos + 1] === "/") {
      const closeStart = pos + 2;
      const closeEnd = xml.indexOf(">", closeStart);
      if (closeEnd < 0) {
        throw new UpstreamSsoError("Unclosed XML closing tag in SAML payload");
      }
      const closeQName = xml.slice(closeStart, closeEnd).trim();
      const top = stack.pop();
      if (!top || top.qname !== closeQName) {
        throw new UpstreamSsoError(
          `Mismatched XML closing tag </${closeQName}> (expected </${top?.qname ?? ""}>)`,
        );
      }
      top.end = closeEnd + 1;
      pos = closeEnd + 1;
      continue;
    }

    // Reject comments, CDATA, DOCTYPE, processing instructions inside document
    if (xml[pos + 1] === "!" || xml[pos + 1] === "?") {
      throw new UpstreamSsoError("Forbidden XML construct in SAML payload");
    }

    if (root !== null && stack.length === 0) {
      throw new UpstreamSsoError("SAML XML payload must contain a single root element");
    }

    const elemStart = pos;
    pos += 1; // skip '<'

    // Read element qname
    const nameStart = pos;
    while (pos < len) {
      const c = xml[pos] ?? "";
      if (c === " " || c === "\t" || c === "\n" || c === "\r" || c === "/" || c === ">") {
        break;
      }
      pos += 1;
    }
    const qname = xml.slice(nameStart, pos);
    if (!/^[A-Za-z_][A-Za-z0-9._-]*(?::[A-Za-z_][A-Za-z0-9._-]*)?$/.test(qname)) {
      throw new UpstreamSsoError(`Invalid XML element name: ${qname}`);
    }

    elementCount += 1;
    if (elementCount > SAML_MAX_XML_ELEMENTS) {
      throw new UpstreamSsoError(
        `SAML XML exceeds maximum element count (${SAML_MAX_XML_ELEMENTS})`,
      );
    }
    if (stack.length + 1 > SAML_MAX_XML_DEPTH) {
      throw new UpstreamSsoError(`SAML XML exceeds maximum nesting depth (${SAML_MAX_XML_DEPTH})`);
    }

    const parent = stack.length > 0 ? stack[stack.length - 1] : null;
    const inheritedNamespaces: Record<string, string> = parent
      ? { ...parent.namespaces }
      : { ...rootInheritedNamespaces };
    const namespaces: Record<string, string> = { ...inheritedNamespaces };
    const attrs: SamlXmlAttr[] = [];
    const seenAttrNames = new Set<string>();

    let selfClosing = false;
    while (pos < len) {
      skipWhitespace();
      if (pos >= len) {
        throw new UpstreamSsoError(`Unclosed start tag <${qname}> in SAML payload`);
      }
      if (xml[pos] === ">") {
        pos += 1;
        break;
      }
      if (xml[pos] === "/" && xml[pos + 1] === ">") {
        selfClosing = true;
        pos += 2;
        break;
      }

      const attrNameStart = pos;
      while (pos < len) {
        const c = xml[pos] ?? "";
        if (
          c === "=" ||
          c === " " ||
          c === "\t" ||
          c === "\n" ||
          c === "\r" ||
          c === ">" ||
          c === "/"
        ) {
          break;
        }
        pos += 1;
      }
      const attrName = xml.slice(attrNameStart, pos);
      if (!/^[A-Za-z_][A-Za-z0-9._-]*(?::[A-Za-z_][A-Za-z0-9._-]*)?$/.test(attrName)) {
        throw new UpstreamSsoError(`Invalid XML attribute name: ${attrName}`);
      }
      if (seenAttrNames.has(attrName)) {
        throw new UpstreamSsoError(`Duplicate XML attribute "${attrName}" on <${qname}>`);
      }
      seenAttrNames.add(attrName);

      skipWhitespace();
      if (xml[pos] !== "=") {
        throw new UpstreamSsoError(`Missing '=' after attribute "${attrName}" on <${qname}>`);
      }
      pos += 1;
      skipWhitespace();

      const quote = xml[pos];
      if (quote !== '"' && quote !== "'") {
        throw new UpstreamSsoError(`Attribute "${attrName}" value must be quoted`);
      }
      pos += 1;
      const valStart = pos;
      const valEnd = xml.indexOf(quote, valStart);
      if (valEnd < 0) {
        throw new UpstreamSsoError(`Unterminated attribute "${attrName}" value on <${qname}>`);
      }
      const attrValue = unescapeXmlEntities(xml.slice(valStart, valEnd));
      pos = valEnd + 1;

      if (attrName === "xmlns") {
        namespaces[""] = attrValue;
      } else if (attrName.startsWith("xmlns:")) {
        namespaces[attrName.slice(6)] = attrValue;
      } else {
        const { localName: attrLocal } = splitQName(attrName);
        attrs.push({ name: attrName, localName: attrLocal, value: attrValue });
      }
    }

    const { prefix, localName } = splitQName(qname);
    const namespaceUri = namespaces[prefix] ?? "";
    if (prefix && !namespaceUri) {
      throw new UpstreamSsoError(`Unbound XML namespace prefix "${prefix}" on <${qname}>`);
    }

    const elem: SamlXmlElement = {
      qname,
      prefix,
      localName,
      namespaceUri,
      attrs,
      inheritedNamespaces,
      namespaces,
      children: [],
      textParts: [],
      start: elemStart,
      end: selfClosing ? pos : elemStart,
    };

    if (parent) {
      parent.children.push(elem);
    } else {
      root = elem;
    }

    if (!selfClosing) {
      stack.push(elem);
    }
  }

  if (stack.length > 0) {
    throw new UpstreamSsoError(
      `Unclosed XML element <${stack[stack.length - 1]?.qname ?? ""}> in SAML payload`,
    );
  }
  if (!root) {
    throw new UpstreamSsoError("Missing root element in SAML payload");
  }
  return root;
}

function collectSamlTreeStats(root: SamlXmlElement): {
  idCounts: Map<string, number>;
  allAssertions: SamlXmlElement[];
} {
  const idCounts = new Map<string, number>();
  const allAssertions: SamlXmlElement[] = [];
  const visit = (node: SamlXmlElement) => {
    if (node.localName === "Assertion") {
      allAssertions.push(node);
    }
    for (const attr of node.attrs) {
      if (attr.localName.toLowerCase() === "id" && attr.value.length > 0) {
        idCounts.set(attr.value, (idCounts.get(attr.value) ?? 0) + 1);
      }
    }
    for (const child of node.children) {
      visit(child);
    }
  };
  visit(root);
  return { idCounts, allAssertions };
}

function parseDigestAlgorithm(uri: string): "SHA-256" | "SHA-384" | "SHA-512" {
  switch (uri.trim()) {
    case "http://www.w3.org/2001/04/xmlenc#sha256":
      return "SHA-256";
    case "http://www.w3.org/2001/04/xmldsig-more#sha384":
      return "SHA-384";
    case "http://www.w3.org/2001/04/xmlenc#sha512":
      return "SHA-512";
    default:
      throw new UpstreamSsoError(`Unsupported or insecure XMLDSig DigestMethod: ${uri}`);
  }
}

interface ParsedSignatureAlg {
  family: "ECDSA" | "RSASSA-PKCS1-v1_5";
  hash: "SHA-256" | "SHA-384" | "SHA-512";
  namedCurve?: "P-256" | "P-384";
}

function parseSignatureAlgorithm(uri: string): ParsedSignatureAlg {
  switch (uri.trim()) {
    case "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256":
      return { family: "ECDSA", hash: "SHA-256", namedCurve: "P-256" };
    case "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384":
      return { family: "ECDSA", hash: "SHA-384", namedCurve: "P-384" };
    case "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":
      return { family: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
    case "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384":
      return { family: "RSASSA-PKCS1-v1_5", hash: "SHA-384" };
    case "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512":
      return { family: "RSASSA-PKCS1-v1_5", hash: "SHA-512" };
    default:
      throw new UpstreamSsoError(`Unsupported or insecure XMLDSig SignatureMethod: ${uri}`);
  }
}

async function verifyXmlSignatureWithPinnedCerts(
  canonicalSignedInfo: string,
  signatureBytes: Uint8Array<ArrayBuffer>,
  sigAlg: ParsedSignatureAlg,
  pinnedSpkis: readonly Uint8Array<ArrayBuffer>[],
): Promise<boolean> {
  const data = toArrayBufferBytes(canonicalSignedInfo);

  for (const spki of pinnedSpkis) {
    try {
      if (sigAlg.family === "ECDSA") {
        const key = await crypto.subtle.importKey(
          "spki",
          spki,
          { name: "ECDSA", namedCurve: sigAlg.namedCurve ?? "P-256" },
          false,
          ["verify"],
        );
        const ok = await crypto.subtle.verify(
          { name: "ECDSA", hash: sigAlg.hash },
          key,
          signatureBytes,
          data,
        );
        if (ok) return true;
      } else {
        const key = await crypto.subtle.importKey(
          "spki",
          spki,
          { name: "RSASSA-PKCS1-v1_5", hash: sigAlg.hash },
          false,
          ["verify"],
        );
        const ok = await crypto.subtle.verify(
          { name: "RSASSA-PKCS1-v1_5" },
          key,
          signatureBytes,
          data,
        );
        if (ok) return true;
      }
    } catch {
      // Try next pinned certificate (supports key rollover and mixed RSA/EC pins)
    }
  }
  return false;
}

function countIdOccurrences(xml: string, id: string): number {
  const escapedId = id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`(?:^|\\s)ID\\s*=\\s*(?:"${escapedId}"|'${escapedId}')`, "g");
  return xml.match(re)?.length ?? 0;
}

/**
 * Parses and cryptographically verifies an upstream SAML 2.0 Response:
 * - XXE / DOCTYPE / ENTITY / comment / CDATA hardening + XML depth/element caps
 * - Single-pass namespace & structure validation
 * - StatusCode `Success` check
 * - Single-assertion & unique-ID XSW protection
 * - Mandatory XMLDSig verification (Exc-C14N + digest + signature) against `pinnedCertsPem`
 * - Claims extracted STRICTLY from the signature-stripped verified Assertion element
 * - `Destination` / `Recipient`, `InResponseTo`, `Audience`, and `NotBefore`/`NotOnOrAfter` (120s skew)
 */
export async function parseAndVerifyUpstreamSamlResponse(
  opts: VerifyUpstreamSamlResponseOptions,
): Promise<VerifiedUpstreamSamlResponse> {
  if (!Array.isArray(opts.pinnedCertsPem) || opts.pinnedCertsPem.length === 0) {
    throw new UpstreamSsoError("At least one pinned X.509 PEM certificate is required");
  }

  const pinnedSpkis: Uint8Array<ArrayBuffer>[] = [];
  for (const pem of opts.pinnedCertsPem) {
    try {
      pinnedSpkis.push(extractSpkiFromX509Pem(pem));
    } catch (err) {
      throw new UpstreamSsoError(
        `Invalid pinned X.509 certificate: ${err instanceof Error ? err.message : "malformed PEM"}`,
      );
    }
  }

  const rawBytes = standardBase64ToBytes(opts.samlResponseBase64);
  if (rawBytes.byteLength === 0 || rawBytes.byteLength > SAML_RESPONSE_MAX_BYTES) {
    throw new UpstreamSsoError(
      `SAML Response payload size must be between 1 and ${SAML_RESPONSE_MAX_BYTES} bytes`,
    );
  }

  const xml = decoder.decode(rawBytes);
  try {
    assertSafeSamlXml(xml, SAML_RESPONSE_MAX_BYTES);
  } catch (err) {
    throw new UpstreamSsoError(
      `SAML XML safety check failed: ${err instanceof Error ? err.message : "unsafe XML"}`,
    );
  }

  const responseNode = parseSamlXmlDocument(xml);
  if (responseNode.localName !== "Response" || responseNode.namespaceUri !== NS_SAMLP) {
    throw new UpstreamSsoError("Missing SAML 2.0 Response root element");
  }

  const { idCounts, allAssertions } = collectSamlTreeStats(responseNode);

  const responseId = getElemAttr(responseNode, "ID");
  const destination = getElemAttr(responseNode, "Destination");
  if (destination && destination !== opts.expectedAcsUrl) {
    throw new UpstreamSsoError("SAML Response Destination does not match expected ACS URL");
  }

  const responseInResponseTo = getElemAttr(responseNode, "InResponseTo");
  if (
    opts.expectedInResponseTo &&
    responseInResponseTo &&
    responseInResponseTo !== opts.expectedInResponseTo
  ) {
    throw new UpstreamSsoError("SAML Response InResponseTo mismatch");
  }

  // Direct child <samlp:Status>/<samlp:StatusCode Value="...Success"/>
  const statusNodes = getDirectChildren(responseNode, NS_SAMLP, "Status");
  if (statusNodes.length !== 1 || !statusNodes[0]) {
    throw new UpstreamSsoError("SAML Response missing required Status element");
  }
  const statusCodeNodes = getDirectChildren(statusNodes[0], NS_SAMLP, "StatusCode");
  const statusValue = statusCodeNodes[0] ? getElemAttr(statusCodeNodes[0], "Value") : null;
  if (statusValue !== "urn:oasis:names:tc:SAML:2.0:status:Success") {
    throw new UpstreamSsoError(`SAML Response status is not Success: ${statusValue ?? "missing"}`);
  }

  // Reject multiple or misplaced assertions anywhere in the document (XSW defense)
  if (allAssertions.length !== 1 || !allAssertions[0]) {
    throw new UpstreamSsoError(
      `Expected exactly 1 SAML Assertion element, found ${allAssertions.length}`,
    );
  }
  const directAssertions = getDirectChildren(responseNode, NS_SAML, "Assertion");
  if (directAssertions.length !== 1 || directAssertions[0] !== allAssertions[0]) {
    throw new UpstreamSsoError("SAML Assertion must be a direct child of SAML Response");
  }
  const assertionNode = directAssertions[0];
  const assertionId = getElemAttr(assertionNode, "ID");

  // Locate direct-child XMLDSig <ds:Signature> on <Assertion> or <Response>
  const assertionSigs = getDirectChildren(assertionNode, NS_DS, "Signature");
  const responseSigs = getDirectChildren(responseNode, NS_DS, "Signature");

  let sigNode: SamlXmlElement;
  let signedTargetNode: SamlXmlElement;
  let assertionSigned: boolean;

  if (assertionSigs.length > 0) {
    if (assertionSigs.length !== 1 || !assertionSigs[0]) {
      throw new UpstreamSsoError("SAML Assertion must contain at most 1 XMLDSig Signature");
    }
    sigNode = assertionSigs[0];
    signedTargetNode = assertionNode;
    assertionSigned = true;
  } else if (responseSigs.length > 0) {
    if (responseSigs.length !== 1 || !responseSigs[0]) {
      throw new UpstreamSsoError("SAML Response must contain at most 1 XMLDSig Signature");
    }
    sigNode = responseSigs[0];
    signedTargetNode = responseNode;
    assertionSigned = false;
  } else {
    throw new UpstreamSsoError("Missing required XMLDSig Signature in SAML Response");
  }

  const signedInfoNodes = getDirectChildren(sigNode, NS_DS, "SignedInfo");
  const sigValueNodes = getDirectChildren(sigNode, NS_DS, "SignatureValue");
  if (
    signedInfoNodes.length !== 1 ||
    !signedInfoNodes[0] ||
    sigValueNodes.length !== 1 ||
    !sigValueNodes[0]
  ) {
    throw new UpstreamSsoError("Malformed XMLDSig Signature structure in SAML Response");
  }
  const signedInfoNode = signedInfoNodes[0];
  const sigValueText = getElemText(sigValueNodes[0]).trim();
  if (!sigValueText) {
    throw new UpstreamSsoError("Malformed XMLDSig SignatureValue in SAML Response");
  }

  const sigMethodNodes = getDirectChildren(signedInfoNode, NS_DS, "SignatureMethod");
  const referenceNodes = getDirectChildren(signedInfoNode, NS_DS, "Reference");
  if (
    sigMethodNodes.length !== 1 ||
    !sigMethodNodes[0] ||
    referenceNodes.length !== 1 ||
    !referenceNodes[0]
  ) {
    throw new UpstreamSsoError("Malformed XMLDSig SignedInfo: expected exactly 1 Reference");
  }
  const sigMethodNode = sigMethodNodes[0];
  const referenceNode = referenceNodes[0];

  const digestMethodNodes = getDirectChildren(referenceNode, NS_DS, "DigestMethod");
  const digestValueNodes = getDirectChildren(referenceNode, NS_DS, "DigestValue");
  if (
    digestMethodNodes.length !== 1 ||
    !digestMethodNodes[0] ||
    digestValueNodes.length !== 1 ||
    !digestValueNodes[0]
  ) {
    throw new UpstreamSsoError("Malformed XMLDSig Reference structure in SAML Response");
  }
  const digestMethodNode = digestMethodNodes[0];
  const digestValueText = getElemText(digestValueNodes[0]).trim();
  if (!digestValueText) {
    throw new UpstreamSsoError("Malformed XMLDSig DigestValue in SAML Response");
  }

  // Validate Reference URI strictly matches the exact ID of the signed Assertion or Response
  const refUri = getElemAttr(referenceNode, "URI");
  if (!refUri?.startsWith("#")) {
    throw new UpstreamSsoError("XMLDSig Reference URI must target an element ID (#...)");
  }
  const targetId = refUri.slice(1);
  if (!targetId || idCounts.get(targetId) !== 1 || countIdOccurrences(xml, targetId) !== 1) {
    throw new UpstreamSsoError("XMLDSig Reference target ID must appear uniquely in SAML Response");
  }

  if (assertionSigned) {
    if (!assertionId || targetId !== assertionId) {
      throw new UpstreamSsoError(
        "XMLDSig Reference URI does not cover the SAML Assertion or Response",
      );
    }
  } else {
    if (!responseId || targetId !== responseId) {
      throw new UpstreamSsoError(
        "XMLDSig Reference URI does not cover the SAML Assertion or Response",
      );
    }
  }

  // Validate Reference Transforms (allow only enveloped-signature + exc-c14n)
  let refInclusivePrefixes: string[] = [];
  const transformsNodes = getDirectChildren(referenceNode, NS_DS, "Transforms");
  if (transformsNodes.length > 1) {
    throw new UpstreamSsoError("Malformed XMLDSig Reference Transforms");
  }
  if (transformsNodes[0]) {
    const transformNodes = getDirectChildren(transformsNodes[0], NS_DS, "Transform");
    let hasEnveloped = false;
    for (const tr of transformNodes) {
      const alg = (getElemAttr(tr, "Algorithm") ?? "").trim();
      if (!ALLOWED_XMLDSIG_TRANSFORMS.has(alg)) {
        throw new UpstreamSsoError(`Unsupported XMLDSig Transform algorithm: ${alg || "missing"}`);
      }
      if (alg === "http://www.w3.org/2000/09/xmldsig#enveloped-signature") {
        hasEnveloped = true;
      }
      for (const trChild of tr.children) {
        if (trChild.localName === "InclusiveNamespaces") {
          refInclusivePrefixes = parsePrefixList(getElemAttr(trChild, "PrefixList"));
        }
      }
    }
    if (!hasEnveloped) {
      throw new UpstreamSsoError(
        "XMLDSig Reference missing required enveloped-signature transform",
      );
    }
  }

  const digestAlg = parseDigestAlgorithm(getElemAttr(digestMethodNode, "Algorithm") ?? "");
  const sigAlg = parseSignatureAlgorithm(getElemAttr(sigMethodNode, "Algorithm") ?? "");

  // W3C Enveloped Signature Transform: remove ONLY this exact <ds:Signature> element by slice offsets
  const targetXml = xml.slice(signedTargetNode.start, signedTargetNode.end);
  const sigRelStart = sigNode.start - signedTargetNode.start;
  const sigRelEnd = sigNode.end - signedTargetNode.start;
  if (sigRelStart < 0 || sigRelEnd > targetXml.length || sigRelStart >= sigRelEnd) {
    throw new UpstreamSsoError("Malformed XMLDSig Signature offset in SAML Response");
  }
  const strippedTargetXml = targetXml.slice(0, sigRelStart) + targetXml.slice(sigRelEnd);

  const canonicalTarget = canonicalizeXmlExclusive(strippedTargetXml, {
    inheritedNamespaces: signedTargetNode.inheritedNamespaces,
    inclusiveNamespacePrefixes: refInclusivePrefixes,
  });

  const computedDigest = new Uint8Array(
    await crypto.subtle.digest(digestAlg, toArrayBufferBytes(canonicalTarget)),
  );
  const expectedDigest = standardBase64ToBytes(digestValueText);
  if (!constantTimeEqual(computedDigest, expectedDigest)) {
    throw new UpstreamSsoError("SAML XMLDSig digest verification failed (payload tampered)");
  }

  // Canonicalize <ds:SignedInfo> and verify signature against pinned X.509 certs
  let c14nInclusivePrefixes: string[] = [];
  const c14nMethodNodes = getDirectChildren(signedInfoNode, NS_DS, "CanonicalizationMethod");
  if (c14nMethodNodes[0]) {
    for (const c14nChild of c14nMethodNodes[0].children) {
      if (c14nChild.localName === "InclusiveNamespaces") {
        c14nInclusivePrefixes = parsePrefixList(getElemAttr(c14nChild, "PrefixList"));
      }
    }
  }

  const signedInfoXml = xml.slice(signedInfoNode.start, signedInfoNode.end);
  const canonicalSignedInfo = canonicalizeXmlExclusive(signedInfoXml, {
    inheritedNamespaces: signedInfoNode.inheritedNamespaces,
    inclusiveNamespacePrefixes: c14nInclusivePrefixes,
  });

  const signatureBytes = standardBase64ToBytes(sigValueText);
  const sigValid = await verifyXmlSignatureWithPinnedCerts(
    canonicalSignedInfo,
    signatureBytes,
    sigAlg,
    pinnedSpkis,
  );
  if (!sigValid) {
    throw new UpstreamSsoError(
      "SAML XMLDSig signature verification failed against pinned certificates",
    );
  }

  // Re-parse the EXACT signature-stripped verified element so NO unsigned content or anything
  // inside <ds:Signature> can ever influence identity claim extraction!
  const verifiedTargetNode = parseSamlXmlDocument(
    strippedTargetXml,
    signedTargetNode.inheritedNamespaces,
  );
  let verifiedAssertionNode: SamlXmlElement;
  if (assertionSigned) {
    if (
      verifiedTargetNode.localName !== "Assertion" ||
      verifiedTargetNode.namespaceUri !== NS_SAML
    ) {
      throw new UpstreamSsoError("Verified SAML target is not an Assertion element");
    }
    verifiedAssertionNode = verifiedTargetNode;
  } else {
    const verifiedAssertions = getDirectChildren(verifiedTargetNode, NS_SAML, "Assertion");
    if (verifiedAssertions.length !== 1 || !verifiedAssertions[0]) {
      throw new UpstreamSsoError("Verified SAML Response missing single Assertion element");
    }
    verifiedAssertionNode = verifiedAssertions[0];
  }

  // Extract Subject, NameID, and SubjectConfirmationData STRICTLY from verifiedAssertionNode
  const subjectNodes = getDirectChildren(verifiedAssertionNode, NS_SAML, "Subject");
  if (subjectNodes.length !== 1 || !subjectNodes[0]) {
    throw new UpstreamSsoError("SAML Assertion missing required Subject element");
  }
  const subjectNode = subjectNodes[0];

  const nameIdNodes = getDirectChildren(subjectNode, NS_SAML, "NameID");
  if (nameIdNodes.length !== 1 || !nameIdNodes[0]) {
    throw new UpstreamSsoError("SAML Assertion missing required NameID");
  }
  const nameId = getElemText(nameIdNodes[0]).trim();
  if (!nameId) {
    throw new UpstreamSsoError("SAML Assertion missing required NameID");
  }

  const nowMs = opts.nowMs ?? Date.now();
  const subjectConfirmations = getDirectChildren(subjectNode, NS_SAML, "SubjectConfirmation");
  const scdNodes: SamlXmlElement[] = [];
  for (const sc of subjectConfirmations) {
    scdNodes.push(...getDirectChildren(sc, NS_SAML, "SubjectConfirmationData"));
  }
  if (scdNodes.length > 0) {
    let matchedInResponseTo = !opts.expectedInResponseTo;
    for (const scd of scdNodes) {
      const recipient = getElemAttr(scd, "Recipient");
      if (recipient && recipient !== opts.expectedAcsUrl) {
        throw new UpstreamSsoError("SAML SubjectConfirmationData Recipient mismatch");
      }
      const scdInResponseTo = getElemAttr(scd, "InResponseTo");
      if (opts.expectedInResponseTo) {
        if (scdInResponseTo !== opts.expectedInResponseTo) {
          throw new UpstreamSsoError("SAML SubjectConfirmationData InResponseTo mismatch");
        }
        matchedInResponseTo = true;
      }
      const scdNotOnOrAfter = getElemAttr(scd, "NotOnOrAfter");
      if (scdNotOnOrAfter) {
        const scdExpMs = Date.parse(scdNotOnOrAfter);
        if (!Number.isFinite(scdExpMs) || nowMs - SAML_CLOCK_SKEW_MS >= scdExpMs) {
          throw new UpstreamSsoError("SAML SubjectConfirmationData has expired");
        }
      }
    }
    if (!matchedInResponseTo) {
      throw new UpstreamSsoError("SAML SubjectConfirmationData InResponseTo mismatch");
    }
  } else if (opts.expectedInResponseTo) {
    // Only trust Response/@InResponseTo when the Response itself is signed
    if (assertionSigned || responseInResponseTo !== opts.expectedInResponseTo) {
      throw new UpstreamSsoError("SAML Response missing expected InResponseTo");
    }
  }

  // Validate Conditions (NotBefore / NotOnOrAfter with 120s clock skew)
  const conditionsNodes = getDirectChildren(verifiedAssertionNode, NS_SAML, "Conditions");
  if (conditionsNodes.length !== 1 || !conditionsNodes[0]) {
    throw new UpstreamSsoError("SAML Assertion missing required Conditions element");
  }
  const conditionsNode = conditionsNodes[0];
  const notBeforeRaw = getElemAttr(conditionsNode, "NotBefore");
  const notOnOrAfterRaw = getElemAttr(conditionsNode, "NotOnOrAfter");

  if (notBeforeRaw) {
    const notBeforeMs = Date.parse(notBeforeRaw);
    if (!Number.isFinite(notBeforeMs)) {
      throw new UpstreamSsoError("Invalid SAML Conditions NotBefore timestamp");
    }
    if (nowMs + SAML_CLOCK_SKEW_MS < notBeforeMs) {
      throw new UpstreamSsoError("SAML Assertion is not yet valid (NotBefore)");
    }
  }

  if (!notOnOrAfterRaw) {
    throw new UpstreamSsoError("SAML Conditions missing required NotOnOrAfter attribute");
  }
  const notOnOrAfterMs = Date.parse(notOnOrAfterRaw);
  if (!Number.isFinite(notOnOrAfterMs)) {
    throw new UpstreamSsoError("Invalid SAML Conditions NotOnOrAfter timestamp");
  }
  if (nowMs - SAML_CLOCK_SKEW_MS >= notOnOrAfterMs) {
    throw new UpstreamSsoError("SAML Assertion has expired (NotOnOrAfter)");
  }

  // Validate Audience strictly inside <Conditions>/<AudienceRestriction>/<Audience>
  const audiences: string[] = [];
  for (const ar of getDirectChildren(conditionsNode, NS_SAML, "AudienceRestriction")) {
    for (const aud of getDirectChildren(ar, NS_SAML, "Audience")) {
      const val = getElemText(aud).trim();
      if (val) audiences.push(val);
    }
  }
  if (!audiences.includes(opts.expectedAudience)) {
    throw new UpstreamSsoError("SAML Assertion Audience mismatch");
  }

  // Extract optional SessionIndex from direct child <AuthnStatement>
  const authnStmtNodes = getDirectChildren(verifiedAssertionNode, NS_SAML, "AuthnStatement");
  const sessionIndex = authnStmtNodes[0]
    ? (getElemAttr(authnStmtNodes[0], "SessionIndex") ?? undefined)
    : undefined;

  // Extract AttributeStatement attributes strictly from verifiedAssertionNode direct children
  const attributes: Record<string, string[]> = {};
  for (const attrStmt of getDirectChildren(verifiedAssertionNode, NS_SAML, "AttributeStatement")) {
    for (const attrNode of getDirectChildren(attrStmt, NS_SAML, "Attribute")) {
      const attrName = getElemAttr(attrNode, "Name");
      if (!attrName) continue;
      const values: string[] = [];
      for (const valNode of getDirectChildren(attrNode, NS_SAML, "AttributeValue")) {
        values.push(getElemText(valNode).trim());
      }
      const existing = attributes[attrName] ?? [];
      attributes[attrName] = [...existing, ...values];
    }
  }

  const pickAttr = (...names: string[]): string | undefined => {
    for (const key of names) {
      const val = attributes[key]?.[0];
      if (val && val.trim().length > 0) return val.trim();
    }
    return undefined;
  };

  const email =
    pickAttr(
      "email",
      "mail",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
      "urn:oid:0.9.2342.19200300.100.1.3",
    ) ?? (nameId.includes("@") ? nameId : undefined);

  const displayName = pickAttr(
    "name",
    "displayName",
    "displayname",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
    "http://schemas.microsoft.com/identity/claims/displayname",
    "cn",
  );

  return {
    nameId,
    ...(email ? { email } : {}),
    ...(displayName ? { displayName } : {}),
    attributes,
    ...(sessionIndex ? { sessionIndex } : {}),
  };
}
