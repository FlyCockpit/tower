import {
  type ChunkedBackupManifest,
  computePkceS256Challenge,
  hashPassword,
  sha256Hex,
  signWebhookPayload,
} from "@tower/core";
import {
  AuthRepository,
  CalendarMeetingRepository,
  createLocalD1Database,
  IdpOpsRepository,
  MailRepository,
  MemoryR2Bucket,
  seedDemoWorkspace,
} from "@tower/db";
import { describe, expect, it } from "vitest";
import { createTowerApi } from "./index.ts";

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) throw new Error(`Missing tower_session cookie in: ${setCookie}`);
  return match[1];
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(input: string): Uint8Array<ArrayBuffer> {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const buf = new ArrayBuffer(binary.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function deflateRawBase64(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream("deflate-raw"));
  const compressed = new Uint8Array(await new Response(stream).arrayBuffer());
  let binary = "";
  for (let i = 0; i < compressed.length; i++) {
    binary += String.fromCharCode(compressed[i] ?? 0);
  }
  return btoa(binary);
}

// Minimal deterministic RFC 8949 CBOR encoder for WebAuthn EC2 P-256 COSE_Key and attestationObject
function cborUint(major: number, value: number): Uint8Array {
  const prefix = major << 5;
  if (value < 24) return new Uint8Array([prefix | value]);
  if (value < 256) return new Uint8Array([prefix | 24, value]);
  if (value < 65536) return new Uint8Array([prefix | 25, (value >> 8) & 0xff, value & 0xff]);
  throw new Error(`Unsupported CBOR length: ${value}`);
}

function cborInt(value: number): Uint8Array {
  if (value >= 0) return cborUint(0, value);
  return cborUint(1, -1 - value);
}

function cborBytes(bytes: Uint8Array): Uint8Array {
  const head = cborUint(2, bytes.byteLength);
  const out = new Uint8Array(head.byteLength + bytes.byteLength);
  out.set(head, 0);
  out.set(bytes, head.byteLength);
  return out;
}

function cborText(text: string): Uint8Array {
  const encoded = new TextEncoder().encode(text);
  const head = cborUint(3, encoded.byteLength);
  const out = new Uint8Array(head.byteLength + encoded.byteLength);
  out.set(head, 0);
  out.set(encoded, head.byteLength);
  return out;
}

function concatBytes(parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const total = parts.reduce((sum, p) => sum + p.byteLength, 0);
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function encodeCoseP256PublicKey(x: Uint8Array, y: Uint8Array): Uint8Array<ArrayBuffer> {
  // COSE_Key map with 5 entries: { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y }
  return concatBytes([
    cborUint(5, 5),
    cborInt(1),
    cborInt(2),
    cborInt(3),
    cborInt(-7),
    cborInt(-1),
    cborInt(1),
    cborInt(-2),
    cborBytes(x),
    cborInt(-3),
    cborBytes(y),
  ]);
}

function encodeNoneAttestationObject(authData: Uint8Array): Uint8Array<ArrayBuffer> {
  // { "fmt": "none", "attStmt": {}, "authData": authData }
  return concatBytes([
    cborUint(5, 3),
    cborText("fmt"),
    cborText("none"),
    cborText("attStmt"),
    cborUint(5, 0),
    cborText("authData"),
    cborBytes(authData),
  ]);
}

async function buildWebAuthnRegistrationArtifact(opts: {
  rpId: string;
  origin: string;
  challenge: string;
  credentialIdBytes: Uint8Array;
  publicKeyJwk: JsonWebKey;
  flagsByte?: number;
  signCount?: number;
}) {
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(opts.rpId)),
  );
  const flags = new Uint8Array([opts.flagsByte ?? 0x41]); // UP (0x01) | AT (0x40)
  const signCountBuf = new Uint8Array(4);
  new DataView(signCountBuf.buffer).setUint32(0, opts.signCount ?? 1, false);

  const aaguid = new Uint8Array(16);
  const credLenBuf = new Uint8Array(2);
  new DataView(credLenBuf.buffer).setUint16(0, opts.credentialIdBytes.byteLength, false);

  const xBytes = fromBase64Url(opts.publicKeyJwk.x ?? "");
  const yBytes = fromBase64Url(opts.publicKeyJwk.y ?? "");
  const coseKeyBytes = encodeCoseP256PublicKey(xBytes, yBytes);

  const includeAttested = ((opts.flagsByte ?? 0x41) & 0x40) !== 0;
  const authData = includeAttested
    ? concatBytes([
        rpIdHash,
        flags,
        signCountBuf,
        aaguid,
        credLenBuf,
        opts.credentialIdBytes,
        coseKeyBytes,
      ])
    : concatBytes([rpIdHash, flags, signCountBuf]);

  const attestationObject = encodeNoneAttestationObject(authData);
  const clientDataJSON = toBase64Url(
    new TextEncoder().encode(
      JSON.stringify({
        type: "webauthn.create",
        challenge: opts.challenge,
        origin: opts.origin,
      }),
    ),
  );

  return {
    credentialId: toBase64Url(opts.credentialIdBytes),
    clientDataJSON,
    authenticatorData: toBase64Url(authData),
    attestationObject: toBase64Url(attestationObject),
  };
}

describe("@tower/api Wave 8 Closure (Pass 4 Security & Cost Findings)", () => {
  it("SEC-02: browser Accept header on GET /oauth/authorize redirects 302 to /login when signed out and 302 to /oauth-consent when signed in without consent", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const user = await authRepo.createUser({
      email: "oidc-w8@tower.local",
      displayName: "Wave 8 OIDC User",
      passwordHash: await hashPassword("Wave8OidcPass!2026"),
      role: "user",
    });

    const app = await opsRepo.createIdpApp({
      name: "Wave 8 Browser OIDC App",
      slug: "w8-browser-oidc",
      protocol: "oidc",
      clientId: "cid_w8_browser_oidc",
      redirectUris: ["https://rp.example.org/callback"],
      allowedGrants: ["authorization_code"],
      allowedScopes: ["openid", "profile", "email"],
      mfaPolicy: "optional",
    });

    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: "w8-sec02-enc-key-material-1234",
      }),
      { db },
    );

    const browserAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
    const codeChallenge = await computePkceS256Challenge(
      "wave8-browser-pkce-verifier-with-sufficient-entropy-0123456789",
    );
    const authorizeUrl = `https://tower.example.com/oauth/authorize?response_type=code&client_id=${app.clientId}&redirect_uri=${encodeURIComponent("https://rp.example.org/callback")}&scope=openid%20profile&code_challenge=${codeChallenge}&code_challenge_method=S256&state=st_w8`;

    // 1. Signed-out browser navigation -> 302 /login?next=...
    const signedOutRes = await api.request(authorizeUrl, {
      method: "GET",
      headers: { Accept: browserAccept },
    });
    expect(signedOutRes.status).toBe(302);
    const loginLocation = signedOutRes.headers.get("location") ?? "";
    expect(loginLocation).toMatch(/^\/login\?next=/);
    expect(decodeURIComponent(loginLocation.slice("/login?next=".length))).toContain(
      "/oauth/authorize?",
    );

    // 2. Signed-in browser navigation without prior consent -> 302 /oauth-consent?...
    const loginRes = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: user.email, password: "Wave8OidcPass!2026" }),
    });
    expect(loginRes.status).toBe(200);
    const sessionCookie = extractSessionCookie(loginRes);

    const noConsentRes = await api.request(authorizeUrl, {
      method: "GET",
      headers: {
        Accept: browserAccept,
        Cookie: sessionCookie,
      },
    });
    expect(noConsentRes.status).toBe(302);
    const consentLocation = noConsentRes.headers.get("location") ?? "";
    expect(consentLocation).toMatch(/^\/oauth-consent\?/);
    expect(consentLocation).toContain(`client_id=${app.clientId}`);
    expect(consentLocation).toContain("state=st_w8");
  });

  it("SEC-15: browser Accept header on GET /saml/sso redirects to /login and /login?reauth=1 on stale ForceAuthn; cross-origin POST /saml/sso is allowed while /scim/v2/Users enforces CSRF", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const admin = await authRepo.createUser({
      email: "saml-w8@tower.local",
      displayName: "Wave 8 SAML Admin",
      passwordHash: await hashPassword("Wave8SamlPass!2026"),
      role: "super_admin",
    });

    await opsRepo.createIdpApp({
      name: "Wave 8 SAML SP",
      slug: "w8-saml-sp",
      protocol: "saml2",
      samlEntityId: "https://sp.example.org/metadata",
      samlAcsUrl: "https://sp.example.org/saml/acs",
      mfaPolicy: "optional",
    });

    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: "w8-sec15-enc-key-material-1234",
      }),
      { db },
    );

    const browserAccept = "text/html,application/xhtml+xml,application/xml;q=0.9";
    const normalAuthnXml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req_w8_1" Version="2.0" IssueInstant="2026-11-29T12:00:00Z" AssertionConsumerServiceURL="https://sp.example.org/saml/acs"><saml:Issuer>https://sp.example.org/metadata</saml:Issuer></samlp:AuthnRequest>`;
    const forceAuthnXml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req_w8_2" Version="2.0" IssueInstant="2026-11-29T12:00:00Z" ForceAuthn="true" AssertionConsumerServiceURL="https://sp.example.org/saml/acs"><saml:Issuer>https://sp.example.org/metadata</saml:Issuer></samlp:AuthnRequest>`;

    const deflatedNormal = await deflateRawBase64(normalAuthnXml);
    const deflatedForce = await deflateRawBase64(forceAuthnXml);

    // 1. Signed-out browser GET /saml/sso -> 302 /login?next=...
    const signedOutSso = await api.request(
      `https://tower.example.com/saml/sso?SAMLRequest=${encodeURIComponent(deflatedNormal)}&RelayState=rs_1`,
      {
        method: "GET",
        headers: { Accept: browserAccept },
      },
    );
    expect(signedOutSso.status).toBe(302);
    const ssoLoginLoc = signedOutSso.headers.get("location") ?? "";
    expect(ssoLoginLoc).toMatch(/^\/login\?next=/);
    expect(decodeURIComponent(ssoLoginLoc.slice("/login?next=".length))).toContain("/saml/sso?");

    // Sign in
    const loginRes = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: admin.email, password: "Wave8SamlPass!2026" }),
    });
    expect(loginRes.status).toBe(200);
    const sessionCookie = extractSessionCookie(loginRes);

    // 2. SP-initiated cross-origin HTTP-POST binding to /saml/sso is NOT blocked by CSRF
    const formBody = new URLSearchParams({
      SAMLRequest: btoa(normalAuthnXml),
      RelayState: "https://sp.example.org/app",
    });
    const crossOriginSamlPost = await api.request("https://tower.example.com/saml/sso", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: browserAccept,
        Cookie: sessionCookie,
        Origin: "https://sp.example.org",
        "Sec-Fetch-Site": "cross-site",
      },
      body: formBody.toString(),
    });
    expect(crossOriginSamlPost.status).toBe(200);
    const samlPostText = await crossOriginSamlPost.text();
    expect(samlPostText).toContain("SAMLResponse");
    expect(samlPostText).toContain("https://sp.example.org/saml/acs");

    // 3. Cross-origin cookie POST to /scim/v2/Users STILL enforces CSRF -> 403 CSRF_ORIGIN_MISMATCH
    const scimCsrfRes = await api.request("https://tower.example.com/scim/v2/Users", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: sessionCookie,
        Origin: "https://evil.attacker.example",
        "Sec-Fetch-Site": "cross-site",
      },
      body: JSON.stringify({
        userName: "csrf-blocked@tower.local",
        displayName: "Blocked User",
        emails: [{ value: "csrf-blocked@tower.local", primary: true }],
      }),
    });
    expect(scimCsrfRes.status).toBe(403);
    const scimCsrfJson = (await scimCsrfRes.json()) as { code?: string };
    expect(scimCsrfJson.code).toBe("CSRF_ORIGIN_MISMATCH");

    // 4. Stale session + ForceAuthn="true" on browser GET /saml/sso -> 302 /login?reauth=1&next=...
    const staleCreatedAt = new Date(Date.now() - 5 * 60 * 1000).toISOString();
    await db
      .prepare("UPDATE sessions SET created_at = ? WHERE user_id = ?")
      .bind(staleCreatedAt, admin.id)
      .run();

    const forceAuthnRes = await api.request(
      `https://tower.example.com/saml/sso?SAMLRequest=${encodeURIComponent(deflatedForce)}&RelayState=rs_2`,
      {
        method: "GET",
        headers: {
          Accept: browserAccept,
          Cookie: sessionCookie,
        },
      },
    );
    expect(forceAuthnRes.status).toBe(302);
    const reauthLoc = forceAuthnRes.headers.get("location") ?? "";
    expect(reauthLoc).toMatch(/^\/login\?reauth=1&next=/);
    expect(decodeURIComponent(reauthLoc.slice("/login?reauth=1&next=".length))).toContain(
      "/saml/sso?",
    );
  });

  it("SEC-09: WebAuthn register/finish cryptographically verifies attestationObject RP ID hash, AT flag & attested COSE P-256 key, and email-otp/send fails closed with 503 when no enabled outbound transport exists", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const user = await authRepo.createUser({
      email: "webauthn-w8@tower.local",
      displayName: "Wave 8 WebAuthn User",
      passwordHash: await hashPassword("Wave8WebAuthn!2026"),
      role: "super_admin",
    });
    await db
      .prepare("UPDATE users SET recovery_email = ?, recovery_email_verified = 1 WHERE id = ?")
      .bind("recovery-w8@external.example", user.id)
      .run();

    const sentOtpPayloads: unknown[] = [];
    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: "w8-sec09-enc-key-material-1234",
        OUTBOUND_MAIL_QUEUE: {
          async send(msg: unknown) {
            sentOtpPayloads.push(msg);
          },
        },
        SEND_EMAIL: {
          async send() {},
        },
      }),
      { db },
    );

    const loginRes = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: user.email, password: "Wave8WebAuthn!2026" }),
    });
    expect(loginRes.status).toBe(200);
    const sessionCookie = extractSessionCookie(loginRes);

    // Begin registration challenge
    const beginRes = await api.request(
      "https://tower.example.com/api/v1/auth/passkeys/register/begin",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: sessionCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({}),
      },
    );
    expect(beginRes.status).toBe(200);
    const beginJson = (await beginRes.json()) as {
      challengeId: string;
      options: { challenge: string; rp: { id: string } };
    };
    const regChallenge = beginJson.options.challenge;
    const regRpId = beginJson.options.rp.id;

    const realKeyPair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const spoofedKeyPair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const realJwk = await crypto.subtle.exportKey("jwk", realKeyPair.publicKey);
    const spoofedJwk = await crypto.subtle.exportKey("jwk", spoofedKeyPair.publicKey);

    const credIdBytes = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);

    // 1. Reject spoofed/unbound caller publicKeyJwk that doesn't match attested COSE key
    const validArtifact = await buildWebAuthnRegistrationArtifact({
      rpId: regRpId,
      origin: "https://tower.example.com",
      challenge: regChallenge,
      credentialIdBytes: credIdBytes,
      publicKeyJwk: realJwk,
    });
    const spoofedRes = await api.request(
      "https://tower.example.com/api/v1/auth/passkeys/register/finish",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: sessionCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({
          challengeId: beginJson.challengeId,
          label: "Spoofed Key",
          credentialId: validArtifact.credentialId,
          clientDataJSON: validArtifact.clientDataJSON,
          attestationObject: validArtifact.attestationObject,
          publicKeyJwk: spoofedJwk,
        }),
      },
    );
    expect(spoofedRes.status).toBe(400);
    expect(((await spoofedRes.json()) as { code?: string }).code).toBe(
      "WEBAUTHN_VERIFICATION_FAILED",
    );

    // 2. Reject wrong RP ID hash in attestationObject
    const wrongRpArtifact = await buildWebAuthnRegistrationArtifact({
      rpId: "evil.example.com",
      origin: "https://tower.example.com",
      challenge: regChallenge,
      credentialIdBytes: credIdBytes,
      publicKeyJwk: realJwk,
    });
    const wrongRpRes = await api.request(
      "https://tower.example.com/api/v1/auth/passkeys/register/finish",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: sessionCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({
          challengeId: beginJson.challengeId,
          label: "Wrong RP Key",
          credentialId: wrongRpArtifact.credentialId,
          clientDataJSON: wrongRpArtifact.clientDataJSON,
          attestationObject: wrongRpArtifact.attestationObject,
        }),
      },
    );
    expect(wrongRpRes.status).toBe(400);
    expect(((await wrongRpRes.json()) as { code?: string }).code).toBe(
      "WEBAUTHN_VERIFICATION_FAILED",
    );

    // 3. Reject missing AT flag (flags = 0x01 only UP, no AT)
    const noAtArtifact = await buildWebAuthnRegistrationArtifact({
      rpId: regRpId,
      origin: "https://tower.example.com",
      challenge: regChallenge,
      credentialIdBytes: credIdBytes,
      publicKeyJwk: realJwk,
      flagsByte: 0x01,
    });
    const noAtRes = await api.request(
      "https://tower.example.com/api/v1/auth/passkeys/register/finish",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: sessionCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({
          challengeId: beginJson.challengeId,
          label: "Missing AT Key",
          credentialId: noAtArtifact.credentialId,
          clientDataJSON: noAtArtifact.clientDataJSON,
          attestationObject: noAtArtifact.attestationObject,
        }),
      },
    );
    expect(noAtRes.status).toBe(400);
    expect(((await noAtRes.json()) as { code?: string }).code).toBe("WEBAUTHN_VERIFICATION_FAILED");

    // 4. Valid attestationObject + matching attested COSE P-256 key -> 201
    const okRes = await api.request(
      "https://tower.example.com/api/v1/auth/passkeys/register/finish",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: sessionCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({
          challengeId: beginJson.challengeId,
          label: "Verified Hardware Key",
          credentialId: validArtifact.credentialId,
          clientDataJSON: validArtifact.clientDataJSON,
          attestationObject: validArtifact.attestationObject,
        }),
      },
    );
    expect(okRes.status).toBe(201);
    const okJson = (await okRes.json()) as { passkey: { credentialId: string } };
    expect(okJson.passkey.credentialId).toBe(validArtifact.credentialId);

    // 5. Email OTP send fails closed with 503 EMAIL_OTP_TRANSPORT_UNAVAILABLE when queue exists
    // but ZERO enabled outbound transports exist in D1
    await db.prepare("UPDATE outbound_transports SET enabled = 0").run();

    const otpBlockedRes = await api.request(
      "https://tower.example.com/api/v1/auth/mfa/email-otp/send",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: sessionCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ purpose: "mfa" }),
      },
    );
    expect(otpBlockedRes.status).toBe(503);
    const otpBlockedJson = (await otpBlockedRes.json()) as { code?: string };
    expect(otpBlockedJson.code).toBe("EMAIL_OTP_TRANSPORT_UNAVAILABLE");
    expect(sentOtpPayloads).toHaveLength(0);

    // Once an enabled outbound transport exists, email-otp/send succeeds and enqueues
    await opsRepo.createOutboundTransport({
      name: "Wave 8 Edge Transport",
      kind: "edge_email",
      config: { fromDomain: "tower.local" },
      isDefault: true,
    });
    const otpOkRes = await api.request("https://tower.example.com/api/v1/auth/mfa/email-otp/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: sessionCookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({ purpose: "mfa" }),
    });
    expect(otpOkRes.status).toBe(200);
    expect(sentOtpPayloads).toHaveLength(1);
  });

  it("SEC-03: SCIM DELETE /scim/v2/Users/:id returns 204 gracefully when FK history prevents hard row removal, with user disabled and all credentials revoked", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);
    const calRepo = new CalendarMeetingRepository(db);

    const admin = await authRepo.createUser({
      email: "scim-admin-w8@tower.local",
      displayName: "SCIM Admin W8",
      passwordHash: await hashPassword("ScimAdminW8!2026"),
      role: "super_admin",
    });

    const target = await authRepo.createUser({
      email: "scim-fk-user@tower.local",
      displayName: "User With FK History",
      passwordHash: await hashPassword("ScimTargetW8!2026"),
      role: "user",
    });

    // Attach credentials (session + API key + OAuth token + passkey) to target user
    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: "w8-sec03-enc-key-material-1234",
      }),
      { db },
    );

    const adminLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: admin.email, password: "ScimAdminW8!2026" }),
    });
    const adminCookie = extractSessionCookie(adminLogin);

    const targetLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: target.email, password: "ScimTargetW8!2026" }),
    });
    const targetCookie = extractSessionCookie(targetLogin);

    const rawApiKey = "twr_w8_scim_delete_key_0123456789abcdef";
    await authRepo.createApiKey({
      userId: target.id,
      kind: "agent_api_key",
      name: "Target API Key",
      prefix: rawApiKey.slice(0, 12),
      secretHash: await sha256Hex(rawApiKey),
      scopes: ["mail:read"],
    });

    // Create FK history referencing users(id) WITHOUT ON DELETE CASCADE (e.g. meeting_rooms.host_user_id & dlp_reviews.submitted_by_user_id)
    await calRepo.createMeetingRoom({
      title: "FK Retaining Room",
      hostUserId: target.id,
    });
    await opsRepo.createDlpReview({
      submittedByUserId: target.id,
      matchedRules: ["policy:rule"],
      contentHash: await sha256Hex("fk-retaining-content"),
    });

    const delRes = await api.request(`https://tower.example.com/scim/v2/Users/${target.id}`, {
      method: "DELETE",
      headers: {
        Cookie: adminCookie,
        Origin: "https://tower.example.com",
      },
    });
    expect(delRes.status).toBe(204);

    // User row remains for FK integrity, disabled = 1, and all credentials revoked
    const userRow = await db
      .prepare("SELECT disabled FROM users WHERE id = ?")
      .bind(target.id)
      .first<{ disabled: number }>();
    expect(userRow?.disabled).toBe(1);

    const activeSessions = await authRepo.listActiveSessions(target.id);
    expect(activeSessions).toHaveLength(0);

    const activeKeys = await authRepo.listApiKeys(target.id);
    expect(activeKeys.filter((k) => !k.revokedAt)).toHaveLength(0);

    // Former target session cookie is immediately rejected
    const meRes = await api.request("https://tower.example.com/api/v1/auth/me", {
      method: "GET",
      headers: { Cookie: targetCookie },
    });
    expect(meRes.status).toBe(401);
  });

  it("SEC-07: atomic feedback dedup + suppression for hard bounces/complaints and threshold soft-bounce suppression with idempotent replay handling", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const opsRepo = new IdpOpsRepository(db);
    const webhookSecret = "w8-feedback-hmac-secret-1234567890";

    const api = createTowerApi(
      () => ({
        TOWER_WEBHOOK_SECRET: webhookSecret,
        TOWER_KEK_PRIMARY: "w8-sec07-enc-key-material-1234",
      }),
      { db },
    );

    const postSignedFeedback = async (payload: Record<string, unknown>) => {
      const body = JSON.stringify(payload);
      const sig = await signWebhookPayload(body, webhookSecret);
      return api.request("https://tower.example.com/webhooks/provider/resend", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-tower-signature": sig.headerValue,
        },
        body,
      });
    };

    // 1. Hard bounce atomically records dedup + suppression; replay deduplicates cleanly
    const hardPayload = {
      type: "email.bounced",
      id: "evt_w8_hard_1",
      created_at: new Date().toISOString(),
      data: {
        email_id: "evt_w8_hard_1",
        to: ["hard-w8@recipient.example"],
        bounce: { type: "Permanent" },
      },
    };
    const hard1 = await postSignedFeedback(hardPayload);
    expect(hard1.status).toBe(200);
    const hard1Json = (await hard1.json()) as {
      processed: number;
      suppressed: number;
      deduplicated: number;
    };
    expect(hard1Json.processed).toBe(1);
    expect(hard1Json.suppressed).toBe(1);
    expect(hard1Json.deduplicated).toBe(0);
    expect(await opsRepo.isEmailSuppressed("hard-w8@recipient.example")).toBe(true);

    const hardReplay = await postSignedFeedback(hardPayload);
    expect(hardReplay.status).toBe(200);
    const hardReplayJson = (await hardReplay.json()) as {
      processed: number;
      suppressed: number;
      deduplicated: number;
    };
    expect(hardReplayJson.processed).toBe(0);
    expect(hardReplayJson.suppressed).toBe(0);
    expect(hardReplayJson.deduplicated).toBe(1);

    // 2. Manual/admin suppression is preserved when a complaint arrives
    await opsRepo.upsertSuppression({
      email: "manual-w8@recipient.example",
      reason: "manual",
      source: "admin",
    });
    const manualRes = await postSignedFeedback({
      type: "email.complained",
      id: "evt_w8_complaint_manual",
      created_at: new Date().toISOString(),
      data: {
        email_id: "evt_w8_complaint_manual",
        to: ["manual-w8@recipient.example"],
      },
    });
    expect(manualRes.status).toBe(200);
    const manualJson = (await manualRes.json()) as { processed: number; suppressed: number };
    expect(manualJson.processed).toBe(1);
    expect(manualJson.suppressed).toBe(0);
    const preservedRow = await db
      .prepare("SELECT reason, source FROM suppression_list WHERE email = ?")
      .bind("manual-w8@recipient.example")
      .first<{ reason: string; source: string }>();
    expect(preservedRow).toEqual({ reason: "manual", source: "admin" });

    // 3. Soft bounces: 4 distinct events do NOT suppress; replay does not increment count; 5th atomically suppresses
    const softRecipient = "soft-w8@recipient.example";
    for (let i = 1; i <= 4; i++) {
      const res = await postSignedFeedback({
        type: "email.bounced",
        id: `evt_w8_soft_${i}`,
        created_at: new Date().toISOString(),
        data: {
          email_id: `evt_w8_soft_${i}`,
          to: [softRecipient],
          bounce: { type: "Transient" },
        },
      });
      expect(res.status).toBe(200);
      const json = (await res.json()) as {
        processed: number;
        suppressed: number;
        deduplicated: number;
      };
      expect(json.processed).toBe(1);
      expect(json.suppressed).toBe(0);
    }
    expect(await opsRepo.isEmailSuppressed(softRecipient)).toBe(false);

    // Replay event #2 -> deduplicated, still only 4 rows, still NOT suppressed
    const softReplay = await postSignedFeedback({
      type: "email.bounced",
      id: "evt_w8_soft_2",
      created_at: new Date().toISOString(),
      data: {
        email_id: "evt_w8_soft_2",
        to: [softRecipient],
        bounce: { type: "Transient" },
      },
    });
    expect(softReplay.status).toBe(200);
    const softReplayJson = (await softReplay.json()) as {
      processed: number;
      suppressed: number;
      deduplicated: number;
    };
    expect(softReplayJson.deduplicated).toBe(1);
    expect(softReplayJson.suppressed).toBe(0);
    expect(await opsRepo.isEmailSuppressed(softRecipient)).toBe(false);

    // 5th distinct soft bounce -> atomically suppresses in the same D1 batch
    const soft5 = await postSignedFeedback({
      type: "email.bounced",
      id: "evt_w8_soft_5",
      created_at: new Date().toISOString(),
      data: {
        email_id: "evt_w8_soft_5",
        to: [softRecipient],
        bounce: { type: "Transient" },
      },
    });
    expect(soft5.status).toBe(200);
    const soft5Json = (await soft5.json()) as { processed: number; suppressed: number };
    expect(soft5Json.processed).toBe(1);
    expect(soft5Json.suppressed).toBe(1);
    expect(await opsRepo.isEmailSuppressed(softRecipient)).toBe(true);
  });

  it("SEC-08: post-lease getParticipantById re-check blocks RealtimeKit media token when host denies or demotes participant during room provisioning (both /token and /guest-join)", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const calRepo = new CalendarMeetingRepository(db);

    const attendee = await authRepo.createUser({
      email: "attendee-w8@tower.local",
      displayName: "Attendee W8",
      passwordHash: await hashPassword("AttendeeW8!2026"),
      role: "user",
    });

    let mintCalls = 0;
    let onCreateMeetingHook: (() => Promise<void>) | null = null;

    const mockRealtimeFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "POST" && url.endsWith("/meetings")) {
        if (onCreateMeetingHook) {
          await onCreateMeetingHook();
        }
        return new Response(
          JSON.stringify({ success: true, data: { id: `rtk_room_${Date.now()}` } }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (method === "POST" && url.includes("/participants")) {
        mintCalls += 1;
        return new Response(
          JSON.stringify({
            success: true,
            data: { id: "rtk_part_1", token: "rtk_jwt_should_not_mint" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ success: true, data: { iceServers: [] } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        CF_REALTIME_APP_ID: "org_w8_rtk",
        CF_REALTIME_API_TOKEN: "tok_w8_rtk",
      }),
      { db, realtimeFetch: mockRealtimeFetch },
    );

    const attendeeLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: attendee.email, password: "AttendeeW8!2026" }),
    });
    const attendeeCookie = extractSessionCookie(attendeeLogin);

    // 1. Authenticated /meetings/:id/token: participant is denied mid-provisioning -> 403, zero mintParticipantToken calls
    const roomAuth = await calRepo.createMeetingRoom({
      title: "Wave 8 Auth Denial Room",
      hostUserId: "usr_demo_admin",
      waitingRoomEnabled: false,
      allowGuests: true,
    });
    onCreateMeetingHook = async () => {
      await db
        .prepare(
          "UPDATE meeting_participants SET admission_state = 'denied' WHERE meeting_id = ? AND user_id = ?",
        )
        .bind(roomAuth.id, attendee.id)
        .run();
    };

    const authTokenRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomAuth.id}/token`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: attendeeCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ displayName: "Attendee W8" }),
      },
    );
    expect(authTokenRes.status).toBe(403);
    expect(mintCalls).toBe(0);

    // 2. Guest /meetings/:id/guest-join: guest is denied mid-provisioning -> 403, zero mintParticipantToken calls
    const roomGuestDeny = await calRepo.createMeetingRoom({
      title: "Wave 8 Guest Denial Room",
      hostUserId: "usr_demo_admin",
      waitingRoomEnabled: false,
      allowGuests: true,
    });
    onCreateMeetingHook = async () => {
      await db
        .prepare(
          "UPDATE meeting_participants SET admission_state = 'denied' WHERE meeting_id = ? AND role = 'guest'",
        )
        .bind(roomGuestDeny.id)
        .run();
    };

    const guestDenyRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomGuestDeny.id}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "Guest Denied Mid-Lease" }),
      },
    );
    expect(guestDenyRes.status).toBe(403);
    expect(mintCalls).toBe(0);

    // 3. Guest /meetings/:id/guest-join: guest moved to 'waiting' mid-provisioning -> { status: "waiting", token: null }, zero mint calls
    const roomGuestWait = await calRepo.createMeetingRoom({
      title: "Wave 8 Guest Wait Room",
      hostUserId: "usr_demo_admin",
      waitingRoomEnabled: false,
      allowGuests: true,
    });
    onCreateMeetingHook = async () => {
      await db
        .prepare(
          "UPDATE meeting_participants SET admission_state = 'waiting' WHERE meeting_id = ? AND role = 'guest'",
        )
        .bind(roomGuestWait.id)
        .run();
    };

    const guestWaitRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${roomGuestWait.id}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "Guest Demoted To Lobby" }),
      },
    );
    expect(guestWaitRes.status).toBe(200);
    const guestWaitJson = (await guestWaitRes.json()) as {
      status: string;
      token: string | null;
      joinToken: string | null;
    };
    expect(guestWaitJson.status).toBe("waiting");
    expect(guestWaitJson.token).toBeNull();
    expect(guestWaitJson.joinToken).toBeNull();
    expect(mintCalls).toBe(0);
  });

  it("SEC-11 & COST-04: atomic createHeldDlpSendAtomic, atomic decideDlpReviewAndUpdateLinkedAtomic, and atomic createQueuedSendAtomic with UTC-normalized scheduledAt and honest queued status", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const reviewer = await authRepo.createUser({
      email: "dlp-reviewer-w8@tower.local",
      displayName: "DLP Reviewer W8",
      passwordHash: await hashPassword("ReviewerW8!2026"),
      role: "dlp_reviewer",
    });

    await opsRepo.createDlpPolicy({
      name: "Wave 8 Approval Policy",
      verdict: "require-approval",
      rules: [{ id: "w8_secret_code", type: "literal", pattern: "PROJECT-ORION-SECRET" }],
    });

    const queuedMessages: Array<{ jobId: string; messageId: string }> = [];
    const api = createTowerApi(
      () => ({
        TOWER_KEK_PRIMARY: "w8-sec11-enc-key-material-1234",
        OUTBOUND_MAIL_QUEUE: {
          async send(msg: { jobId: string; messageId: string }) {
            queuedMessages.push(msg);
          },
        },
      }),
      { db },
    );

    const reviewerLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: reviewer.email, password: "ReviewerW8!2026" }),
    });
    const reviewerCookie = extractSessionCookie(reviewerLogin);

    // 1. Atomic DLP-held send (createHeldDlpSendAtomic) + idempotent replay
    const heldPayload = {
      mailboxId: "mbx_demo_admin",
      to: ["partner@external.example"],
      subject: "Wave 8 Held Subject",
      text: "Confidential PROJECT-ORION-SECRET brief",
    };
    const held1 = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": "idem-w8-dlp-held-1",
      },
      body: JSON.stringify(heldPayload),
    });
    expect(held1.status).toBe(202);
    const held1Json = (await held1.json()) as {
      replayed: boolean;
      status: string;
      messageId: string;
      sendJobId: string;
      reviewId: string;
    };
    expect(held1Json.replayed).toBe(false);
    expect(held1Json.status).toBe("awaiting_dlp");
    expect(held1Json.reviewId).toBeTruthy();

    // Verify all 3 rows were atomically persisted as awaiting_dlp / pending
    const heldMsgRow = await db
      .prepare("SELECT status FROM mail_messages WHERE id = ?")
      .bind(held1Json.messageId)
      .first<{ status: string }>();
    const heldJobRow = await db
      .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
      .bind(held1Json.sendJobId)
      .first<{ status: string }>();
    const heldReviewRow = await db
      .prepare("SELECT status FROM dlp_reviews WHERE id = ?")
      .bind(held1Json.reviewId)
      .first<{ status: string }>();
    expect(heldMsgRow?.status).toBe("awaiting_dlp");
    expect(heldJobRow?.status).toBe("awaiting_dlp");
    expect(heldReviewRow?.status).toBe("pending");

    // Replay same Idempotency-Key -> 202 replayed=true, zero duplicate reviews/jobs
    const held2 = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": "idem-w8-dlp-held-1",
      },
      body: JSON.stringify(heldPayload),
    });
    expect(held2.status).toBe(202);
    const held2Json = (await held2.json()) as { replayed: boolean; reviewId: string };
    expect(held2Json.replayed).toBe(true);
    expect(held2Json.reviewId).toBe(held1Json.reviewId);

    const reviewCount = await db
      .prepare("SELECT COUNT(*) AS count FROM dlp_reviews WHERE send_job_id = ?")
      .bind(held1Json.sendJobId)
      .first<{ count: number }>();
    expect(reviewCount?.count).toBe(1);

    // 2. Atomic DLP review decision (decideDlpReviewAndUpdateLinkedAtomic) -> approved updates all 3 tables to approved/queued/queued
    const approveRes = await api.request(
      `https://tower.example.com/api/v1/compliance/dlp/reviews/${held1Json.reviewId}/decide`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: reviewerCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ decision: "approve", note: "Approved in Wave 8" }),
      },
    );
    expect(approveRes.status).toBe(200);
    const approveJson = (await approveRes.json()) as {
      queued: boolean;
      deliveryState: string;
      enqueued: boolean;
    };
    expect(approveJson.queued).toBe(true);
    expect(approveJson.deliveryState).toBe("queued");
    expect(approveJson.enqueued).toBe(true);

    const afterApproveMsg = await db
      .prepare("SELECT status FROM mail_messages WHERE id = ?")
      .bind(held1Json.messageId)
      .first<{ status: string }>();
    const afterApproveJob = await db
      .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
      .bind(held1Json.sendJobId)
      .first<{ status: string }>();
    expect(afterApproveMsg?.status).toBe("queued");
    expect(afterApproveJob?.status).toBe("queued");

    // Second decision on the same review -> 409 Conflict with zero side effects
    const repeatReject = await api.request(
      `https://tower.example.com/api/v1/compliance/dlp/reviews/${held1Json.reviewId}/decide`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: reviewerCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ decision: "reject", note: "Late conflict" }),
      },
    );
    expect(repeatReject.status).toBe(409);
    const stillQueuedJob = await db
      .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
      .bind(held1Json.sendJobId)
      .first<{ status: string }>();
    expect(stillQueuedJob?.status).toBe("queued");

    // 3. Atomic queued send with offset scheduledAt -> normalized to canonical UTC ISO & honest 'queued' status
    const scheduledRes = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": "idem-w8-scheduled-utc-1",
      },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["colleague@external.example"],
        subject: "Wave 8 Offset Scheduled",
        text: "Hello from timezone offset",
        scheduledAt: "2027-06-15T14:30:00+02:00",
      }),
    });
    expect(scheduledRes.status).toBe(201);
    const scheduledJson = (await scheduledRes.json()) as {
      status: string;
      deliveryState: string;
      scheduledAt: string | null;
      messageId: string;
      sendJobId: string;
    };
    expect(scheduledJson.status).toBe("queued");
    expect(scheduledJson.deliveryState).toBe("queued");
    expect(scheduledJson.scheduledAt).toBe("2027-06-15T12:30:00.000Z");

    const scheduledJobRow = await db
      .prepare("SELECT status, scheduled_at FROM mail_send_jobs WHERE id = ?")
      .bind(scheduledJson.sendJobId)
      .first<{ status: string; scheduled_at: string | null }>();
    expect(scheduledJobRow).toEqual({
      status: "queued",
      scheduled_at: "2027-06-15T12:30:00.000Z",
    });

    // 4. Immediate normal send NEVER marks message or job as 'sent' prematurely
    const immediateRes = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": "idem-w8-immediate-1",
      },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["colleague@external.example"],
        subject: "Wave 8 Immediate Queued",
        text: "Must remain queued until worker confirms transport acceptance",
      }),
    });
    expect(immediateRes.status).toBe(201);
    const immediateJson = (await immediateRes.json()) as {
      status: string;
      deliveryState: string;
      messageId: string;
      sendJobId: string;
    };
    expect(immediateJson.status).toBe("queued");
    expect(immediateJson.deliveryState).toBe("queued");
    expect(immediateJson.status).not.toBe("sent");

    const immMsgRow = await db
      .prepare("SELECT status FROM mail_messages WHERE id = ?")
      .bind(immediateJson.messageId)
      .first<{ status: string }>();
    const immJobRow = await db
      .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
      .bind(immediateJson.sendJobId)
      .first<{ status: string }>();
    expect(immMsgRow?.status).toBe("queued");
    expect(immJobRow?.status).toBe("queued");
    expect(queuedMessages.some((m) => m.jobId === immediateJson.sendJobId)).toBe(true);
  });

  it("COST-07: backup creation uses bounded 25-row pages on mail_messages and verifies cleanly", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const mailRepo = new MailRepository(db);
    for (let i = 0; i < 35; i++) {
      await mailRepo.insertMessage({
        mailboxId: "mbx_demo_admin",
        direction: "inbound",
        status: "received",
        fromName: `Sender ${i}`,
        fromAddress: `sender${i}@example.org`,
        to: ["admin@tower.local"],
        subject: `Wave 8 Backup Pagination Msg #${i}`,
        textBody: `Body payload ${i} `.repeat(20),
      });
    }

    const totalMailCountRow = await db
      .prepare("SELECT COUNT(*) AS count FROM mail_messages")
      .first<{ count: number }>();
    const totalMailRows = Number(totalMailCountRow?.count ?? 0);
    expect(totalMailRows).toBeGreaterThanOrEqual(35);

    const backupBucket = new MemoryR2Bucket();
    const api = createTowerApi(
      () => ({
        BACKUP_BUCKET: backupBucket,
        TOWER_KEK_PRIMARY: "w8-cost07-backup-key-material-1234",
      }),
      { db },
    );

    const createRes = await api.request("https://tower.example.com/api/v1/backups/create", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
    });
    expect(createRes.status).toBe(201);
    const createJson = (await createRes.json()) as {
      backupId: string;
      key: string;
      manifest: ChunkedBackupManifest;
    };

    const mailChunks = createJson.manifest.chunks.filter((c) => c.tableName === "mail_messages");
    expect(mailChunks.length).toBeGreaterThanOrEqual(2);
    for (const chunk of mailChunks) {
      expect(chunk.rowCount).toBeLessThanOrEqual(25);
    }
    const exportedMailRows = mailChunks.reduce((sum, c) => sum + c.rowCount, 0);
    expect(exportedMailRows).toBe(totalMailRows);

    const verifyRes = await api.request("https://tower.example.com/api/v1/backups/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ backupId: createJson.backupId }),
    });
    expect(verifyRes.status).toBe(200);
    const verifyJson = (await verifyRes.json()) as {
      verified: boolean;
      tableCounts: Record<string, number>;
    };
    expect(verifyJson.verified).toBe(true);
    expect(verifyJson.tableCounts.mail_messages).toBe(totalMailRows);
  });
});
