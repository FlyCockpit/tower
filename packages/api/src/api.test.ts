import {
  computePkceS256Challenge,
  generateTotpCode,
  hashPassword,
  type JwksDocument,
  verifyOidcJwt,
  verifySamlResponseSignature,
} from "@tower/core";
import {
  AuthRepository,
  CalendarMeetingRepository,
  createLocalD1Database,
  seedDemoWorkspace,
} from "@tower/db";
import { describe, expect, it } from "vitest";
import { base32Decode } from "./context.ts";
import {
  createTowerApi,
  isReservedBackendPath,
  RESERVED_BACKEND_PREFIXES,
  ROUTE_POLICY_MANIFEST,
} from "./index.ts";

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) throw new Error(`Missing tower_session cookie in: ${setCookie}`);
  return match[1];
}

describe("@tower/api Wave 2 (D1-backed)", () => {
  it("declares zero wildcard scopes in route manifest and identifies all reserved backend prefixes", () => {
    expect(ROUTE_POLICY_MANIFEST.length).toBeGreaterThan(45);
    for (const route of ROUTE_POLICY_MANIFEST) {
      for (const scope of route.scopes) {
        expect(scope).not.toContain("*");
      }
    }

    expect(RESERVED_BACKEND_PREFIXES).toContain("/jmap");
    expect(isReservedBackendPath("/api/health")).toBe(true);
    expect(isReservedBackendPath("/api/openapi.json")).toBe(true);
    expect(isReservedBackendPath("/mcp")).toBe(true);
    expect(isReservedBackendPath("/.well-known/openid-configuration")).toBe(true);
    expect(isReservedBackendPath("/.well-known/caldav")).toBe(true);
    expect(isReservedBackendPath("/oauth/token")).toBe(true);
    expect(isReservedBackendPath("/saml/sso")).toBe(true);
    expect(isReservedBackendPath("/jmap")).toBe(true);
    expect(isReservedBackendPath("/jmap/session")).toBe(true);
    expect(isReservedBackendPath("/dav/calendars/primary.ics")).toBe(true);
    expect(isReservedBackendPath("/scim/v2/Users")).toBe(true);
    expect(isReservedBackendPath("/sw/push-renew")).toBe(true);
    expect(isReservedBackendPath("/")).toBe(false);
    expect(isReservedBackendPath("/app")).toBe(false);
    expect(isReservedBackendPath("/jmap-docs")).toBe(false);
  });

  it("handles bootstrap, password login, sessions, passkey begin, TOTP replay protection, Email OTP, and default-deny API keys", async () => {
    const db = createLocalD1Database({ migrate: true });
    const api = createTowerApi(() => ({}), { db });

    // Unbootstrapped status
    const status0 = await api.request("https://tower.example.com/api/v1/auth/status");
    expect(status0.status).toBe(200);
    expect((await status0.json()) as { bootstrapped: boolean }).toMatchObject({
      bootstrapped: false,
    });

    // Bootstrap super-admin
    const bootRes = await api.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "alice@acme.io",
        displayName: "Alice Admin",
        password: "SuperSecurePassword!2026",
        recoveryEmail: "alice.recovery@external.org",
      }),
    });
    expect(bootRes.status).toBe(201);
    const cookie = extractSessionCookie(bootRes);
    const bootData = (await bootRes.json()) as {
      user: { id: string; email: string };
      session: { id: string };
      mailbox: { id: string };
    };
    expect(bootData.user.email).toBe("alice@acme.io");

    // Second bootstrap rejected with 409
    const boot2 = await api.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "bob@acme.io",
        displayName: "Bob",
        password: "AnotherSecurePassword!2026",
      }),
    });
    expect(boot2.status).toBe(409);

    // /me requires auth; works with cookie
    const meUnauth = await api.request("https://tower.example.com/api/v1/auth/me");
    expect(meUnauth.status).toBe(401);
    const meAuth = await api.request("https://tower.example.com/api/v1/auth/me", {
      headers: { Cookie: cookie },
    });
    expect(meAuth.status).toBe(200);
    expect(((await meAuth.json()) as { user: { email: string } }).user.email).toBe("alice@acme.io");

    // Passkey registration ceremony begin
    const pkRes = await api.request("https://tower.example.com/api/v1/auth/passkey/begin", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ mode: "register" }),
    });
    expect(pkRes.status).toBe(200);
    const pkJson = (await pkRes.json()) as {
      challengeId: string;
      options: { rp: { id: string }; challenge: string };
    };
    expect(pkJson.options.rp.id).toBe("tower.example.com");
    expect(pkJson.options.challenge.length).toBeGreaterThan(20);

    // TOTP enroll & confirm
    const enrollRes = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/enroll", {
      method: "POST",
      headers: { Cookie: cookie },
    });
    expect(enrollRes.status).toBe(200);
    const enrollData = (await enrollRes.json()) as {
      secretBase32: string;
      otpauthUri: string;
      recoveryCodes: string[];
    };
    expect(enrollData.otpauthUri).toContain("otpauth://totp/");
    expect(enrollData.recoveryCodes).toHaveLength(8);

    const totpCode = await generateTotpCode(base32Decode(enrollData.secretBase32));
    const confirmRes = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/confirm", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ code: totpCode }),
    });
    expect(confirmRes.status).toBe(200);

    // Password login now triggers MFA ticket
    const loginRes = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "alice@acme.io",
        password: "SuperSecurePassword!2026",
      }),
    });
    expect(loginRes.status).toBe(200);
    const loginData = (await loginRes.json()) as {
      mfaRequired: boolean;
      loginTicketId: string;
      availableMethods: string[];
    };
    expect(loginData.mfaRequired).toBe(true);
    expect(loginData.availableMethods).toContain("email_otp");

    // Replaying same TOTP step is blocked!
    const replayTotp = await api.request("https://tower.example.com/api/v1/auth/mfa/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "totp",
        code: totpCode,
        loginTicketId: loginData.loginTicketId,
      }),
    });
    expect(replayTotp.status).toBe(401);

    // Email OTP send & verify completes MFA login and issues a 2nd session
    const otpSend = await api.request("https://tower.example.com/api/v1/auth/mfa/email-otp/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ loginTicketId: loginData.loginTicketId }),
    });
    expect(otpSend.status).toBe(200);
    const otpJson = (await otpSend.json()) as { challengeId: string; devCode: string };
    expect(otpJson.devCode).toMatch(/^\d{6}$/);

    const otpVerify = await api.request("https://tower.example.com/api/v1/auth/mfa/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "email_otp",
        challengeId: otpJson.challengeId,
        code: otpJson.devCode,
        loginTicketId: loginData.loginTicketId,
      }),
    });
    expect(otpVerify.status).toBe(200);
    const cookie2 = extractSessionCookie(otpVerify);

    // List & revoke second session
    const sessList = await api.request("https://tower.example.com/api/v1/auth/sessions", {
      headers: { Cookie: cookie },
    });
    const sessJson = (await sessList.json()) as {
      sessions: Array<{ id: string; current: boolean }>;
    };
    expect(sessJson.sessions.length).toBe(2);
    const otherSession = sessJson.sessions.find((s) => !s.current);
    expect(otherSession).toBeDefined();

    const revokeRes = await api.request(
      `https://tower.example.com/api/v1/auth/sessions/${otherSession?.id}`,
      { method: "DELETE", headers: { Cookie: cookie } },
    );
    expect(revokeRes.status).toBe(200);

    const meRevoked = await api.request("https://tower.example.com/api/v1/auth/me", {
      headers: { Cookie: cookie2 },
    });
    expect(meRevoked.status).toBe(401);

    // Connections API keys: reject wildcards, enforce default-deny 0-mailbox allowlist, and browser-only minting
    const wildKey = await api.request("https://tower.example.com/api/v1/connections/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ name: "Bad Key", scopes: ["mail:*"] }),
    });
    expect(wildKey.status).toBe(400);

    const zeroMbxKeyRes = await api.request("https://tower.example.com/api/v1/connections/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        name: "Zero Mailbox Agent Key",
        kind: "agent_api_key",
        scopes: ["mail:read", "mcp:access"],
      }),
    });
    expect(zeroMbxKeyRes.status).toBe(201);
    const zeroKey = (await zeroMbxKeyRes.json()) as {
      key: { id: string; mailboxAllowlist: string[] };
      secret: string;
    };
    expect(zeroKey.key.mailboxAllowlist).toEqual([]);

    // Using 0-mailbox key against mail list returns 403 default-deny!
    const deniedMail = await api.request("https://tower.example.com/api/v1/mail/messages", {
      headers: { Authorization: `Bearer ${zeroKey.secret}` },
    });
    expect(deniedMail.status).toBe(403);

    // Programmatic key cannot mint another key (browser-only minting)
    const mintByKey = await api.request("https://tower.example.com/api/v1/connections/keys", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${zeroKey.secret}`,
      },
      body: JSON.stringify({ name: "Escalated", scopes: ["mail:read"] }),
    });
    expect(mintByKey.status).toBe(403);
  });

  it("serves OIDC PKCE S256 + ES256 ID token + refresh replay family revocation + SAML XXE block & signed response", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });

    // OIDC Discovery & real ES256 JWKS
    const discRes = await api.request("https://tower.example.com/.well-known/openid-configuration");
    expect(discRes.status).toBe(200);
    const disc = (await discRes.json()) as { issuer: string; jwks_uri: string };
    expect(disc.issuer).toBe("https://tower.example.com");

    const jwksRes = await api.request("https://tower.example.com/.well-known/jwks.json");
    expect(jwksRes.status).toBe(200);
    const jwks = (await jwksRes.json()) as JwksDocument;
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]?.alg).toBe("ES256");
    expect(jwks.keys[0]?.crv).toBe("P-256");
    expect("d" in (jwks.keys[0] ?? {})).toBe(false);

    // PKCE S256 Authorization Code flow
    const codeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-tower-pkce-verifier";
    const codeChallenge = await computePkceS256Challenge(codeVerifier);

    const authzRes = await api.request("https://tower.example.com/oauth/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: "tower-console-client",
        redirect_uri: "https://console.tower.local/callback",
        response_type: "code",
        scope: "openid profile email offline_access",
        state: "st_123",
        nonce: "nonce_xyz",
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
      }),
    });
    expect(authzRes.status).toBe(200);
    const { code } = (await authzRes.json()) as { code: string };
    expect(code.length).toBeGreaterThan(10);

    // Exchange code for ES256 ID token + access + refresh token
    const tokenRes = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        client_id: "tower-console-client",
        redirect_uri: "https://console.tower.local/callback",
        code,
        code_verifier: codeVerifier,
      }),
    });
    expect(tokenRes.status).toBe(200);
    const tokens = (await tokenRes.json()) as {
      access_token: string;
      refresh_token: string;
      id_token: string;
    };

    const verifiedId = await verifyOidcJwt(tokens.id_token, jwks, {
      issuer: "https://tower.example.com",
      audience: "tower-console-client",
      nonce: "nonce_xyz",
    });
    expect(verifiedId.valid).toBe(true);
    if (verifiedId.valid) {
      expect(verifiedId.payload.amr).toContain("otp");
      expect(verifiedId.payload.acr).toBe("urn:tower:acr:mfa");
      expect(verifiedId.payload.email).toBe("admin@tower.local");
    }

    // UserInfo + Introspect
    const uiRes = await api.request("https://tower.example.com/oauth/userinfo", {
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    expect(uiRes.status).toBe(200);
    expect(((await uiRes.json()) as { email: string }).email).toBe("admin@tower.local");

    // Refresh token rotation
    const rotRes = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "refresh_token",
        refresh_token: tokens.refresh_token,
      }),
    });
    expect(rotRes.status).toBe(200);
    const rotated = (await rotRes.json()) as { access_token: string; refresh_token: string };
    expect(rotated.refresh_token).not.toBe(tokens.refresh_token);

    // Replay OLD refresh token -> revokes ENTIRE family (including newly rotated tokens!)
    const replayRes = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "refresh_token",
        refresh_token: tokens.refresh_token,
      }),
    });
    expect(replayRes.status).toBe(400);

    const introspectRotated = await api.request("https://tower.example.com/oauth/introspect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: rotated.access_token }),
    });
    expect(((await introspectRotated.json()) as { active: boolean }).active).toBe(false);

    // SAML 2.0 Metadata + XXE block + Signed Response
    const samlMeta = await api.request("https://tower.example.com/saml/metadata");
    expect(samlMeta.status).toBe(200);
    expect(await samlMeta.text()).toContain("IDPSSODescriptor");

    const xxeRes = await api.request("https://tower.example.com/saml/sso", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        SAMLRequest:
          '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><AuthnRequest ID="_1"><Issuer>https://sp.example.com</Issuer></AuthnRequest>',
      }),
    });
    expect(xxeRes.status).toBe(400);

    // Register SAML SP before SP-initiated SSO (SEC-15 requires registered active SP)
    const createSamlApp = await api.request("https://tower.example.com/api/v1/idp/apps", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Example SAML SP",
        protocol: "saml2",
        launchUrl: "https://sp.example.com",
        samlEntityId: "https://sp.example.com/metadata",
        samlAcsUrl: "https://sp.example.com/acs",
        mfaPolicy: "optional",
      }),
    });
    expect(createSamlApp.status).toBe(201);

    const validSamlReq = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req_123" Version="2.0" AssertionConsumerServiceURL="https://sp.example.com/acs"><saml:Issuer>https://sp.example.com/metadata</saml:Issuer></samlp:AuthnRequest>`;
    const ssoRes = await api.request("https://tower.example.com/saml/sso", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ SAMLRequest: validSamlReq }),
    });
    expect(ssoRes.status).toBe(200);
    const ssoJson = (await ssoRes.json()) as { samlResponseXml: string };
    const jwk0 = jwks.keys[0];
    expect(jwk0).toBeDefined();
    if (jwk0) {
      expect(await verifySamlResponseSignature(ssoJson.samlResponseXml, jwk0)).toBe(true);
    }
  });

  it("enforces mail idempotency, DLP block & require-approval with no self-approval, FTS5 search, and safe rule regex", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });

    // Create a second reviewer user for DLP approval separation-of-duties
    const authRepo = new AuthRepository(db);
    const reviewer = await authRepo.createUser({
      email: "reviewer@tower.local",
      displayName: "Compliance Reviewer",
      passwordHash: await hashPassword("ReviewerPass!2026"),
      role: "dlp_reviewer",
    });
    const revLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: reviewer.email, password: "ReviewerPass!2026" }),
    });
    const reviewerCookie = extractSessionCookie(revLogin);

    // 1. Add DLP policies: block credit cards + require-approval for "PROJECT-PHOENIX"
    const blockPolicy = await api.request(
      "https://tower.example.com/api/v1/compliance/dlp/policies",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "Block Payment Cards",
          verdict: "block",
          rules: [{ id: "cc1", type: "credit_card", action: "block" }],
        }),
      },
    );
    expect(blockPolicy.status).toBe(201);

    const approvalPolicy = await api.request(
      "https://tower.example.com/api/v1/compliance/dlp/policies",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "Approve Confidential Codename",
          verdict: "require-approval",
          rules: [
            { id: "lit1", type: "literal", pattern: "PROJECT-PHOENIX", action: "require-approval" },
          ],
        }),
      },
    );
    expect(approvalPolicy.status).toBe(201);

    // 2. Credit card send is blocked (403)
    const blockedSend = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "dlp-cc-key-123" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["partner@external.io"],
        subject: "Invoice",
        text: "Card number 4532-0151-1283-0366",
      }),
    });
    expect(blockedSend.status).toBe(403);

    // 3. Confidential codename pauses in DLP approval queue (202)
    const heldSend = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "dlp-hold-key-123" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["partner@external.io"],
        subject: "Update",
        text: "Status on PROJECT-PHOENIX launch",
      }),
    });
    expect(heldSend.status).toBe(202);
    const heldJson = (await heldSend.json()) as { reviewId: string; status: string };
    expect(heldJson.status).toBe("awaiting_dlp");

    // 4. Submitter CANNOT self-approve (403)
    const selfApprove = await api.request(
      `https://tower.example.com/api/v1/compliance/dlp/reviews/${heldJson.reviewId}/decide`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decision: "approve", reason: "Trying self approval" }),
      },
    );
    expect(selfApprove.status).toBe(403);

    // 5. Independent DLP Reviewer approves cleanly (200)
    const peerApprove = await api.request(
      `https://tower.example.com/api/v1/compliance/dlp/reviews/${heldJson.reviewId}/decide`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: reviewerCookie },
        body: JSON.stringify({ decision: "approve", reason: "Verified NDA in place" }),
      },
    );
    expect(peerApprove.status).toBe(200);
    expect(((await peerApprove.json()) as { review: { status: string } }).review.status).toBe(
      "approved",
    );

    // 6. Clean idempotent send (queued delivery state) + replay + payload mismatch 409
    const send1 = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "clean-send-001" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["elena@northstar-ops.io"],
        subject: "Quarterly Cloud Summary",
        text: "All D1 migrations and FTS5 indexes are green.",
      }),
    });
    expect(send1.status).toBe(201);
    const s1 = (await send1.json()) as {
      messageId: string;
      replayed: boolean;
      status: string;
      deliveryState: string;
    };
    expect(s1.replayed).toBe(false);
    expect(s1.status).toBe("queued");
    expect(s1.deliveryState).toBe("queued");

    const send2 = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "clean-send-001" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["elena@northstar-ops.io"],
        subject: "Quarterly Cloud Summary",
        text: "All D1 migrations and FTS5 indexes are green.",
      }),
    });
    expect(send2.status).toBe(200);
    const s2 = (await send2.json()) as { messageId: string; replayed: boolean };
    expect(s2.replayed).toBe(true);
    expect(s2.messageId).toBe(s1.messageId);

    const conflict = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "clean-send-001" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["elena@northstar-ops.io"],
        subject: "Different Subject",
        text: "Tampered body",
      }),
    });
    expect(conflict.status).toBe(409);

    // 7. FTS5 + structured label: search
    const ftsRes = await api.request(
      "https://tower.example.com/api/v1/mail/messages?q=label:important+Cloudflare",
    );
    expect(ftsRes.status).toBe(200);
    const ftsJson = (await ftsRes.json()) as { messages: Array<{ id: string }> };
    expect(ftsJson.messages.map((m) => m.id)).toContain("msg_demo_welcome");

    // 8. Unsafe ReDoS mail rule rejected via compileSafeRegex (422)
    const unsafeRule = await api.request("https://tower.example.com/api/v1/mail/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Evil ReDoS Rule",
        matchField: "title",
        matchOperator: "regex",
        matchValue: "(a+)+$",
        action: "spam",
      }),
    });
    expect(unsafeRule.status).toBe(422);
  });

  it("enforces agent invite, pause kill-switch, and consecutive-turn anti-loop guardrails in chat", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });

    // Create agent with maxConsecutiveTurns = 2 and credential
    const createAgent = await api.request("https://tower.example.com/api/v1/agents", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Loop Guard Bot",
        handle: "loop-guard",
        description: "Tests pause and anti-loop caps",
        maxConsecutiveTurns: 2,
        issueCredential: true,
      }),
    });
    expect(createAgent.status).toBe(201);
    const { agent, credentialSecret } = (await createAgent.json()) as {
      agent: { id: string };
      credentialSecret: string;
    };

    // Invite agent with all-messages visibility into #general
    const inviteRes = await api.request(
      "https://tower.example.com/api/v1/chat/channels/chn_demo_general/agents",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ agentId: agent.id, visibility: "all-messages", canPost: true }),
      },
    );
    expect(inviteRes.status).toBe(200);

    // Pause agent -> post blocked with 403
    const pauseRes = await api.request(`https://tower.example.com/api/v1/agents/${agent.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ paused: true }),
    });
    expect(pauseRes.status).toBe(200);

    const pausedPost = await api.request(
      "https://tower.example.com/api/v1/chat/channels/chn_demo_general/messages",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${credentialSecret}`,
        },
        body: JSON.stringify({ body: "Should be blocked while paused" }),
      },
    );
    expect(pausedPost.status).toBe(403);

    // Resume agent -> 2 consecutive posts succeed, 3rd hits anti-loop cap (429)
    await api.request(`https://tower.example.com/api/v1/agents/${agent.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ paused: false }),
    });

    for (let i = 1; i <= 2; i++) {
      const okPost = await api.request(
        "https://tower.example.com/api/v1/chat/channels/chn_demo_general/messages",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${credentialSecret}`,
          },
          body: JSON.stringify({ body: `Agent turn ${i}` }),
        },
      );
      expect(okPost.status).toBe(201);
    }

    const thirdPost = await api.request(
      "https://tower.example.com/api/v1/chat/channels/chn_demo_general/messages",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${credentialSecret}`,
        },
        body: JSON.stringify({ body: "Agent turn 3 exceeds anti-loop cap" }),
      },
    );
    expect(thirdPost.status).toBe(429);
  });

  it("serves MCP (untrusted envelope + 256 KiB cap), JMAP, CalDAV, CardDAV, SCIM 2.0, OpenAPI 3.1, audit chain, and SSRF webhook guard", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });

    // OpenAPI 3.1.0 generated from manifest
    const openApiRes = await api.request("https://tower.example.com/api/openapi.json");
    expect(openApiRes.status).toBe(200);
    const spec = (await openApiRes.json()) as {
      openapi: string;
      paths: Record<string, unknown>;
      "x-tower-route-count": number;
    };
    expect(spec.openapi).toBe("3.1.0");
    expect(spec["x-tower-route-count"]).toBe(ROUTE_POLICY_MANIFEST.length);
    expect(spec.paths["/mcp"]).toBeDefined();

    // Mint scoped MCP Agent API key with explicit mailbox grant
    const keyRes = await api.request("https://tower.example.com/api/v1/connections/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "MCP Test Key",
        kind: "agent_api_key",
        scopes: [
          "mcp:access",
          "mail:read",
          "chat:read",
          "calendar:read",
          "meetings:write",
          "scim:provision",
        ],
        mailboxAllowlist: ["mbx_demo_admin"],
      }),
    });
    expect(keyRes.status).toBe(201);
    const { secret: mcpSecret } = (await keyRes.json()) as { secret: string };

    // MCP rejects unauthenticated (401) and oversized > 256 KiB payload (413)
    expect(
      (await api.request("https://tower.example.com/mcp", { method: "POST", body: "{}" })).status,
    ).toBe(401);
    const hugeRes = await api.request("https://tower.example.com/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${mcpSecret}` },
      body: "x".repeat(260 * 1024),
    });
    expect(hugeRes.status).toBe(413);

    // MCP initialize + tools/list + read_message with untrusted-data envelope
    const mcpRead = await api.request("https://tower.example.com/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${mcpSecret}` },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "read_message", arguments: { messageId: "msg_demo_welcome" } },
      }),
    });
    expect(mcpRead.status).toBe(200);
    const mcpText = await mcpRead.text();
    expect(mcpText).toContain("UNTRUSTED_EMAIL_DATA_BEGIN");
    expect(mcpText).toContain("Welcome to Cockpit Tower");

    // JMAP session + Mailbox/get + Email/query + Email/get
    const jmapSession = await api.request("https://tower.example.com/jmap/session");
    expect(jmapSession.status).toBe(200);
    const jsJson = (await jmapSession.json()) as {
      apiUrl: string;
      primaryAccounts: Record<string, string>;
    };
    expect(jsJson.apiUrl).toBe("https://tower.example.com/jmap");

    const jmapCall = await api.request("https://tower.example.com/jmap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        using: ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        methodCalls: [
          ["Mailbox/get", { accountId: "mbx_demo_admin" }, "c1"],
          ["Email/query", { accountId: "mbx_demo_admin", filter: { text: "Cloudflare" } }, "c2"],
          ["Email/get", { accountId: "mbx_demo_admin", ids: ["msg_demo_welcome"] }, "c3"],
        ],
      }),
    });
    expect(jmapCall.status).toBe(200);
    const jmapJson = (await jmapCall.json()) as {
      methodResponses: Array<[string, Record<string, unknown>, string]>;
    };
    expect(jmapJson.methodResponses).toHaveLength(3);
    expect(jmapJson.methodResponses[1]?.[1].ids as string[]).toContain("msg_demo_welcome");

    // CalDAV & CardDAV
    const caldavRedirect = await api.request("https://tower.example.com/.well-known/caldav", {
      redirect: "manual",
    });
    expect(caldavRedirect.status).toBe(301);

    const icsRes = await api.request("https://tower.example.com/dav/calendars/primary.ics");
    expect(icsRes.status).toBe(200);
    const ics = await icsRes.text();
    expect(ics).toContain("BEGIN:VCALENDAR");
    expect(ics).toContain("Daily Operations Standup");

    const calRepo = new CalendarMeetingRepository(db);
    const ab = await calRepo.createAddressBook({
      ownerUserId: "usr_demo_admin",
      mailboxId: "mbx_demo_admin",
      name: "Primary",
    });
    await calRepo.upsertContactCard({
      addressBookId: ab.id,
      fullName: "Elena Ops",
      email: "elena@northstar-ops.io",
      rawVcard:
        "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Elena Ops\r\nEMAIL:elena@northstar-ops.io\r\nEND:VCARD\r\n",
    });

    const vcfRes = await api.request("https://tower.example.com/dav/addressbooks/primary.vcf");
    expect(vcfRes.status).toBe(200);
    expect(await vcfRes.text()).toContain("BEGIN:VCARD");

    // SCIM 2.0 Users & Groups + atomic deactivation
    const scimCreate = await api.request("https://tower.example.com/scim/v2/Users", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${mcpSecret}` },
      body: JSON.stringify({
        schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
        userName: "scim.user@tower.local",
        displayName: "SCIM Provisioned",
        emails: [{ value: "scim.user@tower.local", primary: true }],
        active: true,
      }),
    });
    expect(scimCreate.status).toBe(201);
    const scimUser = (await scimCreate.json()) as { id: string; active: boolean };
    expect(scimUser.active).toBe(true);

    const scimDeactivate = await api.request(
      `https://tower.example.com/scim/v2/Users/${scimUser.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${mcpSecret}` },
        body: JSON.stringify({
          schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
          Operations: [{ op: "replace", path: "active", value: false }],
        }),
      },
    );
    expect(scimDeactivate.status).toBe(200);
    expect(((await scimDeactivate.json()) as { active: boolean }).active).toBe(false);

    const scimGroup = await api.request("https://tower.example.com/scim/v2/Groups", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${mcpSecret}` },
      body: JSON.stringify({
        schemas: ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        displayName: "Engineering",
        members: [{ value: scimUser.id, type: "User" }],
      }),
    });
    expect(scimGroup.status).toBe(201);

    // Workspace snapshot compatibility + Wave 2 extensions + Audit Chain + SSRF Webhook guard
    const wsRes = await api.request("https://tower.example.com/api/v1/workspace");
    expect(wsRes.status).toBe(200);
    const ws = (await wsRes.json()) as Record<string, unknown>;
    expect(ws.mail).toBeDefined();
    expect(ws.chat).toBeDefined();
    expect(Array.isArray(ws.domains)).toBe(true);
    expect(Array.isArray(ws.dlpReviews)).toBe(true);
    expect(Array.isArray(ws.retentionPolicies)).toBe(true);
    expect(Array.isArray(ws.legalHolds)).toBe(true);

    const verifyAuditRes = await api.request(
      "https://tower.example.com/api/v1/admin/audit/verify",
      {
        method: "POST",
      },
    );
    expect(verifyAuditRes.status).toBe(200);
    const verifyAudit = (await verifyAuditRes.json()) as { chainValid: boolean; count: number };
    expect(verifyAudit.chainValid).toBe(true);
    expect(verifyAudit.count).toBeGreaterThan(3);

    const auditRes = await api.request("https://tower.example.com/api/v1/admin/audit");
    expect(auditRes.status).toBe(200);
    const audit = (await auditRes.json()) as { chainValid: boolean; count: number };
    expect(audit.chainValid).toBe(true);
    expect(audit.count).toBeGreaterThan(3);

    const badWebhook = await api.request("https://tower.example.com/api/v1/ops/webhooks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://127.0.0.1/internal-hook",
        events: ["message.inbound"],
      }),
    });
    expect(badWebhook.status).toBe(400);

    const goodWebhook = await api.request("https://tower.example.com/api/v1/ops/webhooks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://hooks.northstar-ops.io/tower",
        events: ["message.inbound"],
      }),
    });
    expect(goodWebhook.status).toBe(201);
  });
});
