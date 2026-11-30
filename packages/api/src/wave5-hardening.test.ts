import {
  computePkceS256Challenge,
  generateTotpCode,
  hashPassword,
  signWebhookPayload,
} from "@tower/core";
import {
  AuthRepository,
  CalendarMeetingRepository,
  ChatAgentRepository,
  createLocalD1Database,
  IdpOpsRepository,
  MailRepository,
  MemoryR2Bucket,
  seedDemoWorkspace,
} from "@tower/db";
import { describe, expect, it, vi } from "vitest";
import { base32Decode } from "./context.ts";
import { createTowerApi } from "./index.ts";

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) throw new Error(`Missing tower_session cookie in: ${setCookie}`);
  return match[1];
}

function toBase64(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

describe("@tower/api Wave 5 Security & Cost Hardening", () => {
  it("SEC-01 & SEC-16: enforces bootstrap secret, bound-D1 prod fail-closed mode, and HTTPS Secure cookie", async () => {
    const db = createLocalD1Database({ migrate: true });

    // Bound-D1 production mode without TOWER_DEV_DEMO=true and without TOWER_BOOTSTRAP_SECRET -> 503
    const prodNoSecretApi = createTowerApi(() => ({ TOWER_DB: db }));
    const bootUnconfigured = await prodNoSecretApi.request(
      "https://tower.example.com/api/v1/auth/bootstrap",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "founder@acme.io",
          displayName: "Founder",
          password: "SuperSecurePassword!2026",
        }),
      },
    );
    expect(bootUnconfigured.status).toBe(503);

    // Bound-D1 production mode fails closed (401) on protected routes without demo fallback
    const unauthWs = await prodNoSecretApi.request("https://tower.example.com/api/v1/workspace");
    expect(unauthWs.status).toBe(401);

    // Configured TOWER_BOOTSTRAP_SECRET: wrong/missing secret -> 403; matching secret -> 201 + Secure cookie
    const prodApi = createTowerApi(
      () =>
        ({
          TOWER_DB: db,
          TOWER_BOOTSTRAP_SECRET: "boot-secret-very-strong-2026",
        }) as Record<string, unknown>,
    );

    const wrongSecret = await prodApi.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "founder@acme.io",
        displayName: "Founder",
        password: "SuperSecurePassword!2026",
        bootstrapSecret: "wrong-secret",
      }),
    });
    expect(wrongSecret.status).toBe(403);

    const okBoot = await prodApi.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "founder@acme.io",
        displayName: "Founder",
        password: "SuperSecurePassword!2026",
        bootstrapSecret: "boot-secret-very-strong-2026",
      }),
    });
    expect(okBoot.status).toBe(201);
    const setCookie = okBoot.headers.get("set-cookie") ?? "";
    expect(setCookie).toContain("Secure");
    expect(setCookie).toContain("HttpOnly");
    expect(setCookie).toContain("__Host-tower_session=");
  });

  it("SEC-02 & SEC-15: rejects unauthenticated client_credentials, restricts OAuth tokens, blocks member IdP creation, and enforces registered SAML SP + X.509 cert", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const member = await authRepo.createUser({
      email: "member@tower.local",
      displayName: "Regular Member",
      passwordHash: await hashPassword("MemberPass!2026"),
      role: "user",
    });

    const api = createTowerApi(() => ({}), { db });
    const memberLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: member.email, password: "MemberPass!2026" }),
    });
    expect(memberLogin.status).toBe(200);
    const memberCookie = extractSessionCookie(memberLogin);

    // Regular member CANNOT create IdP applications (403)
    const memberCreateApp = await api.request("https://tower.example.com/api/v1/idp/apps", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: memberCookie },
      body: JSON.stringify({
        name: "Unauthorized App",
        protocol: "oidc",
        redirectUris: ["https://evil.example.com/cb"],
      }),
    });
    expect(memberCreateApp.status).toBe(403);

    // Unauthenticated client_credentials grant is rejected (401/400)
    const unauthClientCreds = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "client_credentials",
        client_id: "tower-console-client",
        scope: "mail:read",
      }),
    });
    expect([400, 401]).toContain(unauthClientCreds.status);

    // Downstream RP OIDC token (audience != tower API) cannot read Tower mail API
    const verifier = "wave5-pkce-verifier-string-with-sufficient-entropy-0123456789";
    const challenge = await computePkceS256Challenge(verifier);
    const authzRes = await api.request("https://tower.example.com/oauth/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: "tower-console-client",
        redirect_uri: "https://console.tower.local/callback",
        response_type: "code",
        scope: "openid profile email",
        code_challenge: challenge,
        code_challenge_method: "S256",
      }),
    });
    expect(authzRes.status).toBe(200);
    const { code } = (await authzRes.json()) as { code: string };
    const tokenRes = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        client_id: "tower-console-client",
        redirect_uri: "https://console.tower.local/callback",
        code,
        code_verifier: verifier,
      }),
    });
    expect(tokenRes.status).toBe(200);
    const { access_token: rpAccessToken } = (await tokenRes.json()) as { access_token: string };

    const rpMailAttempt = await api.request("https://tower.example.com/api/v1/mail/messages", {
      headers: { Authorization: `Bearer ${rpAccessToken}` },
    });
    expect([401, 403]).toContain(rpMailAttempt.status);

    // SAML metadata emits a real X.509 DER certificate (ASN.1 SEQUENCE starts with 0x30)
    const metaRes = await api.request("https://tower.example.com/saml/metadata");
    expect(metaRes.status).toBe(200);
    const metaXml = await metaRes.text();
    const certMatch = /<ds:X509Certificate>([^<]+)<\/ds:X509Certificate>/.exec(metaXml);
    expect(certMatch?.[1]).toBeTruthy();
    const certDer = atob((certMatch?.[1] ?? "").replace(/\s+/g, ""));
    expect(certDer.charCodeAt(0)).toBe(0x30);

    // SAML SSO rejects unknown SP (400/403)
    const unknownSpReq = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req_unk" Version="2.0" AssertionConsumerServiceURL="https://rogue.example.com/acs"><saml:Issuer>https://rogue.example.com/sp</saml:Issuer></samlp:AuthnRequest>`;
    const unknownSpRes = await api.request("https://tower.example.com/saml/sso", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ SAMLRequest: unknownSpReq }),
    });
    expect([400, 403]).toContain(unknownSpRes.status);

    // SAML SSO rejects disabled SP (403)
    const opsRepo = new IdpOpsRepository(db);
    const disabledSp = await opsRepo.createIdpApp({
      name: "Disabled SP",
      slug: "disabled-sp",
      protocol: "saml2",
      samlEntityId: "https://disabled-sp.example.com/meta",
      samlAcsUrl: "https://disabled-sp.example.com/acs",
      mfaPolicy: "optional",
    });
    await db
      .prepare("UPDATE idp_applications SET disabled = 1 WHERE id = ?")
      .bind(disabledSp.id)
      .run();

    const disabledSpReq = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req_dis" Version="2.0" AssertionConsumerServiceURL="https://disabled-sp.example.com/acs"><saml:Issuer>https://disabled-sp.example.com/meta</saml:Issuer></samlp:AuthnRequest>`;
    const disabledSpRes = await api.request("https://tower.example.com/saml/sso", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ SAMLRequest: disabledSpReq }),
    });
    expect(disabledSpRes.status).toBe(403);
  });

  it("SEC-03 & SEC-05: blocks member from admin/SCIM/DLP/backups/transports/admin-key minting, and blocks API keys/agents on /workspace and /admin/overview", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);
    const member = await authRepo.createUser({
      email: "regular.member@tower.local",
      displayName: "Regular Member",
      passwordHash: await hashPassword("RegularMember!2026"),
      role: "user",
    });
    const review = await opsRepo.createDlpReview({
      mailboxId: "mbx_demo_admin",
      submittedByUserId: "usr_demo_admin",
      matchedRules: ["test:rule"],
      contentHash: "abc123",
    });

    const api = createTowerApi(() => ({}), { db });
    const loginRes = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: member.email, password: "RegularMember!2026" }),
    });
    const memberCookie = extractSessionCookie(loginRes);

    // Regular member blocked (403) from admin overview, audit, DLP decide, backups, transports, SCIM, and minting admin-scoped API keys
    expect(
      (
        await api.request("https://tower.example.com/api/v1/admin/overview", {
          headers: { Cookie: memberCookie },
        })
      ).status,
    ).toBe(403);

    expect(
      (
        await api.request("https://tower.example.com/api/v1/admin/audit", {
          headers: { Cookie: memberCookie },
        })
      ).status,
    ).toBe(403);

    expect(
      (
        await api.request("https://tower.example.com/api/v1/admin/audit/verify", {
          method: "POST",
          headers: { Cookie: memberCookie },
        })
      ).status,
    ).toBe(403);

    expect(
      (
        await api.request(
          `https://tower.example.com/api/v1/compliance/dlp/reviews/${review.id}/decide`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json", Cookie: memberCookie },
            body: JSON.stringify({ decision: "approve" }),
          },
        )
      ).status,
    ).toBe(403);

    expect(
      (
        await api.request("https://tower.example.com/api/v1/backups/create", {
          method: "POST",
          headers: { Cookie: memberCookie },
        })
      ).status,
    ).toBe(403);

    expect(
      (
        await api.request("https://tower.example.com/api/v1/ops/transports", {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: memberCookie },
          body: JSON.stringify({ name: "Rogue Transport", kind: "edge_email" }),
        })
      ).status,
    ).toBe(403);

    expect(
      (
        await api.request("https://tower.example.com/scim/v2/Users", {
          headers: { Cookie: memberCookie },
        })
      ).status,
    ).toBe(403);

    const escalateKey = await api.request("https://tower.example.com/api/v1/connections/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: memberCookie },
      body: JSON.stringify({
        name: "Escalated Key",
        kind: "agent_api_key",
        scopes: ["idp:admin", "backups:manage"],
      }),
    });
    expect(escalateKey.status).toBe(403);

    // Member /workspace omits admin-only audit/DLP/holds/retention data
    const memberWs = await api.request("https://tower.example.com/api/v1/workspace", {
      headers: { Cookie: memberCookie },
    });
    expect(memberWs.status).toBe(200);
    const memberWsJson = (await memberWs.json()) as {
      auditLog: unknown[];
      dlpReviews: unknown[];
      retentionPolicies: unknown[];
      legalHolds: unknown[];
    };
    expect(memberWsJson.auditLog).toEqual([]);
    expect(memberWsJson.dlpReviews).toEqual([]);
    expect(memberWsJson.retentionPolicies).toEqual([]);
    expect(memberWsJson.legalHolds).toEqual([]);

    // API key & Agent credential rejected (403) on /api/v1/workspace and /api/v1/admin/overview
    const adminKeyRes = await api.request("https://tower.example.com/api/v1/connections/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Admin Programmatic Key",
        kind: "agent_api_key",
        scopes: ["mail:read", "chat:read", "compliance:read"],
        mailboxAllowlist: ["mbx_demo_admin"],
      }),
    });
    expect(adminKeyRes.status).toBe(201);
    const { secret: apiKeySecret } = (await adminKeyRes.json()) as { secret: string };

    expect(
      (
        await api.request("https://tower.example.com/api/v1/workspace", {
          headers: { Authorization: `Bearer ${apiKeySecret}` },
        })
      ).status,
    ).toBe(403);
    expect(
      (
        await api.request("https://tower.example.com/api/v1/admin/overview", {
          headers: { Authorization: `Bearer ${apiKeySecret}` },
        })
      ).status,
    ).toBe(403);

    const agentRes = await api.request("https://tower.example.com/api/v1/agents", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Workspace Blocker Bot",
        handle: "ws-blocker",
        description: "Test agent",
        issueCredential: true,
      }),
    });
    expect(agentRes.status).toBe(201);
    const { credentialSecret: agentSecret } = (await agentRes.json()) as {
      credentialSecret: string;
    };

    expect(
      (
        await api.request("https://tower.example.com/api/v1/workspace", {
          headers: { Authorization: `Bearer ${agentSecret}` },
        })
      ).status,
    ).toBe(403);
    expect(
      (
        await api.request("https://tower.example.com/api/v1/admin/overview", {
          headers: { Authorization: `Bearer ${agentSecret}` },
        })
      ).status,
    ).toBe(403);
  });

  it("SEC-04: blocks reading/sending another user's explicit mailboxId without delegation, allows after grantMailboxDelegation", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const mailRepo = new MailRepository(db);
    const bob = await authRepo.createUser({
      email: "bob@tower.local",
      displayName: "Bob User",
      passwordHash: await hashPassword("BobPassword!2026"),
      role: "user",
    });

    const api = createTowerApi(() => ({}), { db });
    const bobLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: bob.email, password: "BobPassword!2026" }),
    });
    const bobCookie = extractSessionCookie(bobLogin);

    // Without delegation: Bob cannot read or send from admin's mailbox (403)
    const deniedRead = await api.request(
      "https://tower.example.com/api/v1/mail/messages?mailboxId=mbx_demo_admin",
      { headers: { Cookie: bobCookie } },
    );
    expect(deniedRead.status).toBe(403);

    const deniedSend = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: bobCookie,
        "Idempotency-Key": "bob-unauth-send-001",
      },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["partner@example.org"],
        subject: "Unauthorized",
        text: "Should fail",
      }),
    });
    expect(deniedSend.status).toBe(403);

    // Grant read-only delegation -> read succeeds (200), send still denied (403)
    await mailRepo.grantMailboxDelegation({
      mailboxId: "mbx_demo_admin",
      granteeType: "user",
      granteeId: bob.id,
      permission: "read",
      grantedByUserId: "usr_demo_admin",
    });

    const allowedRead = await api.request(
      "https://tower.example.com/api/v1/mail/messages?mailboxId=mbx_demo_admin",
      { headers: { Cookie: bobCookie } },
    );
    expect(allowedRead.status).toBe(200);

    const stillDeniedSend = await api.request(
      "https://tower.example.com/api/v1/mail/messages/send",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: bobCookie,
          "Idempotency-Key": "bob-readonly-send-002",
        },
        body: JSON.stringify({
          mailboxId: "mbx_demo_admin",
          to: ["partner@example.org"],
          subject: "Read-only delegate cannot send",
          text: "Should still fail",
        }),
      },
    );
    expect(stillDeniedSend.status).toBe(403);

    // Grant send_as delegation -> send now succeeds (201) with queued state
    await mailRepo.grantMailboxDelegation({
      mailboxId: "mbx_demo_admin",
      granteeType: "user",
      granteeId: bob.id,
      permission: "send_as",
      grantedByUserId: "usr_demo_admin",
    });

    const allowedSend = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: bobCookie,
        "Idempotency-Key": "bob-delegated-send-003",
      },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["partner@example.org"],
        subject: "Delegated Update",
        text: "Sent with send_as delegation",
      }),
    });
    expect(allowedSend.status).toBe(201);
    expect(await allowedSend.json()).toMatchObject({ status: "queued", deliveryState: "queued" });
  });

  it("SEC-06: blocks non-members from private channel read/post/react/pin, ignores spoofed authorship, and blocks paused agent on MCP chat.post", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const outsider = await authRepo.createUser({
      email: "outsider@tower.local",
      displayName: "Outsider User",
      passwordHash: await hashPassword("OutsiderPass!2026"),
      role: "user",
    });

    const api = createTowerApi(() => ({}), { db });
    const loginRes = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: outsider.email, password: "OutsiderPass!2026" }),
    });
    const outsiderCookie = extractSessionCookie(loginRes);

    // chn_demo_ops is a private channel with message cmsg_demo_2 owned by usr_demo_admin
    expect(
      (
        await api.request("https://tower.example.com/api/v1/chat/channels/chn_demo_ops/messages", {
          headers: { Cookie: outsiderCookie },
        })
      ).status,
    ).toBe(403);

    expect(
      (
        await api.request("https://tower.example.com/api/v1/chat/channels/chn_demo_ops/messages", {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: outsiderCookie },
          body: JSON.stringify({ body: "Sneaking into private room" }),
        })
      ).status,
    ).toBe(403);

    expect(
      (
        await api.request("https://tower.example.com/api/v1/chat/messages/cmsg_demo_2/reactions", {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: outsiderCookie },
          body: JSON.stringify({ emoji: "👀" }),
        })
      ).status,
    ).toBe(403);

    expect(
      (
        await api.request("https://tower.example.com/api/v1/chat/messages/cmsg_demo_2/pin", {
          method: "PATCH",
          headers: { "Content-Type": "application/json", Cookie: outsiderCookie },
          body: JSON.stringify({ pinned: true }),
        })
      ).status,
    ).toBe(403);

    // Spoofed authorId/authorType/asAgentId on public channel is strictly ignored
    const spoofPost = await api.request(
      "https://tower.example.com/api/v1/chat/channels/chn_demo_general/messages",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: outsiderCookie },
        body: JSON.stringify({
          body: "Trying to impersonate admin",
          authorId: "usr_demo_admin",
          authorType: "agent",
          asAgentId: "agt_demo_triage",
          mentionedAgentIds: ["agt_demo_triage"],
        }),
      },
    );
    expect(spoofPost.status).toBe(201);
    const spoofJson = (await spoofPost.json()) as {
      message: { authorId: string; authorType: string };
      mentionedAgentIds: string[];
    };
    expect(spoofJson.message.authorId).toBe(outsider.id);
    expect(spoofJson.message.authorType).toBe("human");
    expect(spoofJson.mentionedAgentIds).toEqual([]);

    // Paused agent blocked on MCP chat.post
    const createAgent = await api.request("https://tower.example.com/api/v1/agents", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "MCP Guard Bot",
        handle: "mcp-guard",
        description: "MCP pause check",
        issueCredential: true,
      }),
    });
    expect(createAgent.status).toBe(201);
    const { agent, credentialSecret } = (await createAgent.json()) as {
      agent: { id: string };
      credentialSecret: string;
    };

    const chatRepo = new ChatAgentRepository(db);
    await chatRepo.inviteAgentToChannel({
      agentId: agent.id,
      channelId: "chn_demo_general",
      visibility: "all-messages",
      canPost: true,
      addedByUserId: "usr_demo_admin",
    });
    await chatRepo.setAgentPaused(agent.id, true);

    const mcpPausedPost = await api.request("https://tower.example.com/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${credentialSecret}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "chat.post",
          arguments: { channelId: "chn_demo_general", body: "Blocked while paused" },
        },
      }),
    });
    const mcpJson = (await mcpPausedPost.json()) as {
      error?: { message?: string };
      result?: { isError?: boolean };
    };
    expect(
      mcpPausedPost.status === 403 || Boolean(mcpJson.error) || mcpJson.result?.isError === true,
    ).toBe(true);
  });

  it("SEC-07: rejects unsigned provider feedback webhooks without mutating suppression, deduplicates signed events, and preserves manual suppressions", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const opsRepo = new IdpOpsRepository(db);

    const secret = "wave5-webhook-hmac-secret-32-chars!";
    const api = createTowerApi(
      () => ({ TOWER_WEBHOOK_SECRET: secret }) as Record<string, unknown>,
      { db },
    );

    const payload = JSON.stringify({
      notificationType: "Bounce",
      bounce: {
        feedbackId: "fb-sec07-1",
        bounceType: "Permanent",
        timestamp: new Date().toISOString(),
        bouncedRecipients: [{ emailAddress: "victim@example.org" }],
      },
    });

    // Unsigned request on /api/v1/webhooks/feedback/ses rejected (401) with zero DB mutation
    const unsigned = await api.request("https://tower.example.com/api/v1/webhooks/feedback/ses", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: payload,
    });
    expect(unsigned.status).toBe(401);
    expect(await opsRepo.isEmailSuppressed("victim@example.org")).toBe(false);

    // Pre-existing manual suppression is preserved when webhook fires
    await opsRepo.addSuppression({
      email: "manual-block@example.org",
      reason: "manual",
      source: "admin_api",
    });

    const manualTargetPayload = JSON.stringify({
      notificationType: "Bounce",
      bounce: {
        feedbackId: "fb-sec07-manual-1",
        bounceType: "Permanent",
        timestamp: new Date().toISOString(),
        bouncedRecipients: [{ emailAddress: "manual-block@example.org" }],
      },
    });
    const signedManual = await signWebhookPayload(manualTargetPayload, secret);
    const manualRes = await api.request("https://tower.example.com/api/v1/webhooks/feedback/ses", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-tower-signature": signedManual.headerValue,
      },
      body: manualTargetPayload,
    });
    expect(manualRes.status).toBe(200);
    const row = await db
      .prepare("SELECT reason, source FROM suppression_list WHERE email = ?")
      .bind("manual-block@example.org")
      .first<{ reason: string; source: string }>();
    expect(row).toEqual({ reason: "manual", source: "admin_api" });

    // Validly signed event accepted, second delivery deduplicated
    const signed = await signWebhookPayload(payload, secret);
    const first = await api.request("https://tower.example.com/api/v1/webhooks/feedback/ses", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-tower-signature": signed.headerValue,
      },
      body: payload,
    });
    expect(first.status).toBe(200);
    expect(await first.json()).toMatchObject({ processed: 1, suppressed: 1, deduplicated: 0 });
    expect(await opsRepo.isEmailSuppressed("victim@example.org")).toBe(true);

    const second = await api.request("https://tower.example.com/api/v1/webhooks/feedback/ses", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-tower-signature": signed.headerValue,
      },
      body: payload,
    });
    expect(second.status).toBe(200);
    expect(await second.json()).toMatchObject({ processed: 0, suppressed: 0, deduplicated: 1 });
  });

  it("SEC-08 & COST-08: withholds RealtimeKit token on /token for locked/waiting-room meetings and converges concurrent room claims", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const calRepo = new CalendarMeetingRepository(db);
    const attendee = await authRepo.createUser({
      email: "attendee@tower.local",
      displayName: "Attendee User",
      passwordHash: await hashPassword("AttendeePass!2026"),
      role: "user",
    });

    let createdMeetingSeq = 0;
    const mintCalls: string[] = [];
    const mockRealtimeFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith("/meetings")) {
        createdMeetingSeq += 1;
        return new Response(
          JSON.stringify({
            success: true,
            data: { id: `rtk-room-${createdMeetingSeq}`, title: "Room", status: "ACTIVE" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/participants")) {
        mintCalls.push(url);
        return new Response(
          JSON.stringify({
            success: true,
            data: { id: "rtk-part-1", token: "rtk_live_media_token_secret" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("Not found", { status: 404 });
    };

    const api = createTowerApi(
      () => ({
        CF_REALTIME_APP_ID: "org_rtk_1",
        CF_REALTIME_API_TOKEN: "tok_rtk_1",
      }),
      { db, realtimeFetch: mockRealtimeFetch },
    );

    const loginRes = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: attendee.email, password: "AttendeePass!2026" }),
    });
    const attendeeCookie = extractSessionCookie(loginRes);

    // 1. Waiting-room meeting: non-host authenticated user gets waiting status and NO authToken!
    const waitingRoom = await calRepo.createMeetingRoom({
      title: "Waiting Room Call",
      hostUserId: "usr_demo_admin",
      waitingRoomEnabled: true,
      allowGuests: true,
    });
    const waitRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${waitingRoom.id}/token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: attendeeCookie },
        body: JSON.stringify({}),
      },
    );
    expect(waitRes.status).toBe(200);
    const waitJson = (await waitRes.json()) as {
      status: string;
      authToken: string | null;
      lobbyToken?: string;
    };
    expect(waitJson.status).toBe("waiting");
    expect(waitJson.authToken).toBeNull();
    expect(waitJson.lobbyToken).toMatch(/^lby_/);
    expect(mintCalls).toHaveLength(0);

    // 2. Locked meeting: non-host authenticated user rejected with 403
    await db.prepare("UPDATE meeting_rooms SET locked = 1 WHERE id = ?").bind(waitingRoom.id).run();
    const lockedRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${waitingRoom.id}/token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: attendeeCookie },
        body: JSON.stringify({}),
      },
    );
    expect(lockedRes.status).toBe(403);

    // 3. Open room concurrent joins converge on one providerMeetingId via claimRealtimeRoomId
    const openRoom = await calRepo.createMeetingRoom({
      title: "Concurrent Open Call",
      hostUserId: "usr_demo_admin",
      waitingRoomEnabled: false,
      allowGuests: true,
    });
    const [join1, join2] = await Promise.all([
      api.request(`https://tower.example.com/api/v1/meetings/${openRoom.id}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      }),
      api.request(`https://tower.example.com/api/v1/meetings/${openRoom.id}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: attendeeCookie },
        body: JSON.stringify({}),
      }),
    ]);
    expect(join1.status).toBe(200);
    expect(join2.status).toBe(200);
    const j1 = (await join1.json()) as { providerMeetingId: string; authToken: string };
    const j2 = (await join2.json()) as { providerMeetingId: string; authToken: string };
    expect(j1.providerMeetingId).toBe(j2.providerMeetingId);
    expect(j1.authToken).toBeTruthy();
    expect(j2.authToken).toBeTruthy();
  });

  it("SEC-09 & SEC-12: enforces currentPassword on password change, preserves active TOTP on re-enroll, and blocks API key IP mismatch", async () => {
    const db = createLocalD1Database({ migrate: true });
    const api = createTowerApi(() => ({}), { db });

    const bootRes = await api.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "sec09@acme.io",
        displayName: "Sec09 Admin",
        password: "InitialPassword!2026",
      }),
    });
    expect(bootRes.status).toBe(201);
    const cookie = extractSessionCookie(bootRes);
    const bootJson = (await bootRes.json()) as { mailbox: { id: string } };

    // Password change with omitted currentPassword -> 400
    const omittedCurrent = await api.request(
      "https://tower.example.com/api/v1/auth/password/change",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ newPassword: "NewStrongPassword!2026" }),
      },
    );
    expect(omittedCurrent.status).toBe(400);

    // Password change with wrong currentPassword -> 401
    const wrongCurrent = await api.request(
      "https://tower.example.com/api/v1/auth/password/change",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          currentPassword: "WrongPassword!2026",
          newPassword: "NewStrongPassword!2026",
        }),
      },
    );
    expect(wrongCurrent.status).toBe(401);

    // Enroll and confirm TOTP, then start a second re-enrollment -> active TOTP stays enabled!
    const enroll1 = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/enroll", {
      method: "POST",
      headers: { Cookie: cookie },
    });
    expect(enroll1.status).toBe(200);
    const { secretBase32 } = (await enroll1.json()) as { secretBase32: string };
    const code1 = await generateTotpCode(base32Decode(secretBase32));
    const confirm1 = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/confirm", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ code: code1 }),
    });
    expect(confirm1.status).toBe(200);

    // Re-enrolling active TOTP without currentPassword is blocked (403)
    const enrollNoReauth = await api.request(
      "https://tower.example.com/api/v1/auth/mfa/totp/enroll",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({}),
      },
    );
    expect(enrollNoReauth.status).toBe(403);

    // Re-enrolling active TOTP with currentPassword stages pending secret WITHOUT disabling active TOTP
    const enroll2 = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/enroll", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ currentPassword: "InitialPassword!2026" }),
    });
    expect(enroll2.status).toBe(200);

    // Active TOTP is STILL required on login even before enroll2 is confirmed
    const loginCheck = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "sec09@acme.io", password: "InitialPassword!2026" }),
    });
    expect(loginCheck.status).toBe(200);
    expect(await loginCheck.json()).toMatchObject({ mfaRequired: true });

    // SEC-12: API key with ipAllowlist rejects mismatched client IP with 403
    const ipKeyRes = await api.request("https://tower.example.com/api/v1/connections/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        name: "IP Restricted Key",
        kind: "agent_api_key",
        scopes: ["mail:read"],
        mailboxAllowlist: [bootJson.mailbox.id],
        ipAllowlist: ["203.0.113.10"],
      }),
    });
    expect(ipKeyRes.status).toBe(201);
    const { secret: ipSecret } = (await ipKeyRes.json()) as { secret: string };

    const deniedIp = await api.request("https://tower.example.com/api/v1/mail/messages", {
      headers: {
        Authorization: `Bearer ${ipSecret}`,
        "CF-Connecting-IP": "198.51.100.77",
      },
    });
    expect(deniedIp.status).toBe(403);

    const allowedIp = await api.request("https://tower.example.com/api/v1/mail/messages", {
      headers: {
        Authorization: `Bearer ${ipSecret}`,
        "CF-Connecting-IP": "203.0.113.10",
      },
    });
    expect(allowedIp.status).toBe(200);
  });

  it("SEC-11, SEC-14, COST-01, COST-02, COST-04, COST-06 & COST-07: atomic DLP 409, image allowlist, checkpoint overview, lazy mail bodies, queued delivery, single-GET attachment, and chunked backups", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const reviewer = await authRepo.createUser({
      email: "rev-w5@tower.local",
      displayName: "Wave 5 Reviewer",
      passwordHash: await hashPassword("ReviewerW5!2026"),
      role: "dlp_reviewer",
    });

    const queuedMessages: unknown[] = [];
    const mailBucket = new MemoryR2Bucket();
    const headSpy = vi.spyOn(mailBucket, "head");
    const backupBucket = new MemoryR2Bucket();

    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01]);
    const imageFetch: typeof fetch = async () =>
      new Response(pngBytes, { status: 200, headers: { "Content-Type": "image/png" } });

    const api = createTowerApi(
      () =>
        ({
          MAIL_BUCKET: mailBucket,
          ARCHIVE_BUCKET: new MemoryR2Bucket(),
          BACKUP_BUCKET: backupBucket,
          TOWER_IMAGE_PROXY_ALLOWED_ORIGINS: "https://trusted-cdn.example.com",
          OUTBOUND_MAIL_QUEUE: {
            async send(msg: unknown) {
              queuedMessages.push(msg);
            },
          },
        }) as Record<string, unknown>,
      { db, imageFetch },
    );

    const revLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: reviewer.email, password: "ReviewerW5!2026" }),
    });
    const revCookie = extractSessionCookie(revLogin);

    // SEC-11: Repeat contradictory DLP review returns 409 Conflict without mutating message/job
    await api.request("https://tower.example.com/api/v1/compliance/dlp/policies", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Review Secret",
        verdict: "require-approval",
        rules: [{ id: "r1", type: "literal", pattern: "SECRET-W5", action: "require-approval" }],
      }),
    });

    const heldRes = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "dlp-conflict-w5" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["partner@example.org"],
        subject: "Secret",
        text: "Contains SECRET-W5 payload",
      }),
    });
    expect(heldRes.status).toBe(202);
    const { reviewId, messageId } = (await heldRes.json()) as {
      reviewId: string;
      messageId: string;
    };

    const approveRes = await api.request(
      `https://tower.example.com/api/v1/compliance/dlp/reviews/${reviewId}/decide`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: revCookie },
        body: JSON.stringify({ decision: "approve", note: "Approved once" }),
      },
    );
    expect(approveRes.status).toBe(200);
    expect(await approveRes.json()).toMatchObject({ deliveryState: "queued", enqueued: true });

    const contradictRes = await api.request(
      `https://tower.example.com/api/v1/compliance/dlp/reviews/${reviewId}/decide`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: revCookie },
        body: JSON.stringify({ decision: "reject", note: "Contradictory second decision" }),
      },
    );
    expect(contradictRes.status).toBe(409);

    const msgRow = await db
      .prepare("SELECT status FROM mail_messages WHERE id = ?")
      .bind(messageId)
      .first<{ status: string }>();
    expect(msgRow?.status).toBe("queued");

    // COST-04: Normal mail send writes `queued` (not `sent`) and enqueues onto OUTBOUND_MAIL_QUEUE
    const sendRes = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "cost04-send-w5" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["recipient@example.org"],
        subject: "Queued Delivery Test",
        text: "Clean outbound mail",
      }),
    });
    expect(sendRes.status).toBe(201);
    const sendJson = (await sendRes.json()) as {
      status: string;
      deliveryState: string;
      enqueued: boolean;
      messageId: string;
    };
    expect(sendJson.status).toBe("queued");
    expect(sendJson.deliveryState).toBe("queued");
    expect(sendJson.enqueued).toBe(true);
    expect(queuedMessages.length).toBeGreaterThanOrEqual(2);

    // SEC-14: Remote-image proxy enforces TOWER_IMAGE_PROXY_ALLOWED_ORIGINS (403 for untrusted, 200 for trusted)
    const blockedOrigin = await api.request(
      `https://tower.example.com/api/v1/mail/remote-image?url=${encodeURIComponent("https://other-cdn.example.com/pic.png")}`,
    );
    expect(blockedOrigin.status).toBe(403);

    const allowedOrigin = await api.request(
      `https://tower.example.com/api/v1/mail/remote-image?url=${encodeURIComponent("https://trusted-cdn.example.com/pic.png")}`,
    );
    expect(allowedOrigin.status).toBe(200);

    // COST-06: Pre-validate messageId before R2 write (invalid messageId -> 404, zero objects stored)
    const countBefore = mailBucket.objectCount;
    const badAttach = await api.request("https://tower.example.com/api/v1/mail/attachments", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        messageId: "msg_does_not_exist",
        filename: "orphan.txt",
        mimeType: "text/plain",
        contentBase64: toBase64("should not touch R2"),
      }),
    });
    expect(badAttach.status).toBe(404);
    expect(mailBucket.objectCount).toBe(countBefore);

    // Single-GET attachment download: zero bucket.head() calls!
    const okAttach = await api.request("https://tower.example.com/api/v1/mail/attachments", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        messageId: "msg_demo_welcome",
        filename: "notes.txt",
        mimeType: "text/plain",
        contentBase64: toBase64("single get attachment"),
      }),
    });
    expect(okAttach.status).toBe(201);
    const { key: attKey } = (await okAttach.json()) as { key: string };

    headSpy.mockClear();
    const dlAttach = await api.request(
      `https://tower.example.com/api/v1/mail/attachments/${encodeURIComponent(attKey)}`,
    );
    expect(dlAttach.status).toBe(200);
    expect(dlAttach.headers.get("content-disposition")).toBe('inline; filename="notes.txt"');
    expect(await dlAttach.text()).toBe("single get attachment");
    expect(headSpy).not.toHaveBeenCalled();

    // COST-01: /admin/overview reads checkpoint (does NOT call verifyAuditChain on routine read)
    const checkpointBefore = await db
      .prepare("SELECT * FROM audit_verification_checkpoints WHERE id = 1")
      .first();
    expect(checkpointBefore).toBeNull();

    const overviewRes = await api.request("https://tower.example.com/api/v1/admin/overview");
    expect(overviewRes.status).toBe(200);
    const checkpointAfterOverview = await db
      .prepare("SELECT * FROM audit_verification_checkpoints WHERE id = 1")
      .first();
    // Proof that /admin/overview did NOT run O(N) verifyAuditChain() (which writes a checkpoint row)
    expect(checkpointAfterOverview).toBeNull();

    const explicitVerify = await api.request(
      "https://tower.example.com/api/v1/admin/audit/verify",
      {
        method: "POST",
      },
    );
    expect(explicitVerify.status).toBe(200);
    const checkpointAfterVerify = await db
      .prepare("SELECT * FROM audit_verification_checkpoints WHERE id = 1")
      .first<{ chain_valid: number; entry_count: number }>();
    expect(checkpointAfterVerify?.chain_valid).toBe(1);
    expect(checkpointAfterVerify?.entry_count).toBeGreaterThan(0);

    // COST-02: /workspace omits mail bodies (includeBody: false) & hydrates only first channel; GET /mail/messages/:id loads full body lazily
    const wsRes = await api.request("https://tower.example.com/api/v1/workspace");
    expect(wsRes.status).toBe(200);
    const wsJson = (await wsRes.json()) as {
      mail: { messages: Array<{ id: string; textBody: string; snippet: string }> };
      chat: { channels: Array<{ id: string }>; messagesByChannel: Record<string, unknown[]> };
    };
    const welcomeInWs = wsJson.mail.messages.find((m) => m.id === "msg_demo_welcome");
    expect(welcomeInWs).toBeDefined();
    expect(welcomeInWs?.textBody).toBe("");
    expect(welcomeInWs?.snippet.length).toBeGreaterThan(0);
    expect(Object.keys(wsJson.chat.messagesByChannel).length).toBeLessThanOrEqual(1);

    const lazyMsgRes = await api.request(
      "https://tower.example.com/api/v1/mail/messages/msg_demo_welcome",
    );
    expect(lazyMsgRes.status).toBe(200);
    const lazyMsgJson = (await lazyMsgRes.json()) as { message: { textBody: string } };
    expect(lazyMsgJson.message.textBody).toContain("clean-room Cloudflare workspace");

    // COST-07: Single-pass v2 chunked backup writes directly to BACKUP_BUCKET and verifies cleanly
    const bkpRes = await api.request("https://tower.example.com/api/v1/backups", {
      method: "POST",
    });
    expect(bkpRes.status).toBe(201);
    const bkpJson = (await bkpRes.json()) as {
      backupId: string;
      key: string;
      manifest: { version: number; chunkCount: number };
    };
    expect(bkpJson.manifest.version).toBe(2);
    expect(bkpJson.manifest.chunkCount).toBeGreaterThan(0);
    expect(backupBucket.objectCount).toBe(bkpJson.manifest.chunkCount + 1);

    const verifyBkp = await api.request("https://tower.example.com/api/v1/backups/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ backupId: bkpJson.backupId }),
    });
    expect(verifyBkp.status).toBe(200);
    expect(await verifyBkp.json()).toMatchObject({ verified: true, backupId: bkpJson.backupId });
  });
});
