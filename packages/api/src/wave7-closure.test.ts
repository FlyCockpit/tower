import {
  type ChunkedBackupManifest,
  computePkceS256Challenge,
  hashPassword,
  MAX_BACKUP_CHUNK_PLAINTEXT_BYTES,
  type SealedBackupChunk,
  sha256Hex,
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
import { afterEach, describe, expect, it, vi } from "vitest";
import { createTowerApi } from "./index.ts";

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) throw new Error(`Missing tower_session cookie in: ${setCookie}`);
  return match[1];
}

function decodeJwtPayload(jwt: string): Record<string, unknown> {
  const parts = jwt.split(".");
  if (parts.length !== 3 || !parts[1]) {
    throw new Error("Invalid JWT structure");
  }
  const normalized = parts[1].replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  return JSON.parse(atob(padded)) as Record<string, unknown>;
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

const VALID_PNG_BYTES = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
]);

afterEach(() => {
  vi.useRealTimers();
});

describe("@tower/api Wave 7 Closure (Pass 3 Security & Cost Findings)", () => {
  it("SEC-02: atomic refresh rotation prevents orphaned tokens on concurrent replay and ID token auth_time matches real session created_at", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const user = await authRepo.createUser({
      email: "oidc-w7@tower.local",
      displayName: "Wave 7 OIDC User",
      passwordHash: await hashPassword("Wave7OidcPass!2026"),
      role: "user",
    });

    const api = createTowerApi(() => ({ TOWER_KEK_PRIMARY: "w7-sec02-enc-key-material-1234" }), {
      db,
    });

    const loginRes = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: user.email, password: "Wave7OidcPass!2026" }),
    });
    expect(loginRes.status).toBe(200);
    const sessionCookie = extractSessionCookie(loginRes);

    // Backdate the persisted session created_at by 12 minutes so auth_time is distinct from current wall clock
    const realAuthDate = new Date(Date.now() - 12 * 60 * 1000);
    const realAuthIso = realAuthDate.toISOString();
    const expectedAuthTime = Math.floor(Date.parse(realAuthIso) / 1000);
    await db
      .prepare("UPDATE sessions SET created_at = ? WHERE user_id = ?")
      .bind(realAuthIso, user.id)
      .run();

    const app = await opsRepo.createIdpApp({
      name: "Wave 7 OIDC App",
      slug: "w7-oidc-app",
      protocol: "oidc",
      clientId: "cid_w7_oidc",
      redirectUris: ["https://rp.example.org/callback"],
      allowedGrants: ["authorization_code", "refresh_token"],
      allowedScopes: ["openid", "profile", "email", "offline_access"],
      mfaPolicy: "optional",
    });

    // Grant explicit consent
    const consentRes = await api.request("https://tower.example.com/api/v1/oauth/consent", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: sessionCookie },
      body: JSON.stringify({
        clientId: app.clientId,
        scopes: ["openid", "profile", "email", "offline_access"],
      }),
    });
    expect(consentRes.status).toBe(201);

    const codeVerifier = "wave7-pkce-verifier-with-sufficient-entropy-0123456789abcdef";
    const codeChallenge = await computePkceS256Challenge(codeVerifier);

    const authzRes = await api.request("https://tower.example.com/oauth/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: sessionCookie },
      body: JSON.stringify({
        response_type: "code",
        client_id: app.clientId,
        redirect_uri: "https://rp.example.org/callback",
        scope: "openid profile email offline_access",
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
        nonce: "nonce-w7-auth-time",
      }),
    });
    expect(authzRes.status).toBe(200);
    const authzJson = (await authzRes.json()) as { code: string };
    expect(authzJson.code).toBeTruthy();

    // Exchange auth code -> inspect id_token auth_time
    const tokenRes = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        client_id: app.clientId,
        redirect_uri: "https://rp.example.org/callback",
        code: authzJson.code,
        code_verifier: codeVerifier,
      }),
    });
    expect(tokenRes.status).toBe(200);
    const tokenJson = (await tokenRes.json()) as {
      access_token: string;
      refresh_token: string;
      id_token: string;
    };
    expect(tokenJson.refresh_token).toBeTruthy();
    expect(tokenJson.id_token).toBeTruthy();

    const idClaims = decodeJwtPayload(tokenJson.id_token);
    expect(idClaims.auth_time).toBe(expectedAuthTime);

    // Concurrent refresh token replay: fire two simultaneous refresh requests with the SAME refresh token
    const refreshReq = () =>
      api.request("https://tower.example.com/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          grant_type: "refresh_token",
          client_id: app.clientId,
          refresh_token: tokenJson.refresh_token,
        }),
      });

    const [r1, r2] = await Promise.all([refreshReq(), refreshReq()]);
    const statuses = [r1.status, r2.status].sort((a, b) => a - b);
    expect(statuses).toEqual([200, 400]);

    // Replay detection MUST revoke the entire family leaving ZERO unrevoked replacement tokens orphaned
    const { results: activeFamilyTokens } = await db
      .prepare(
        "SELECT id, token_type, revoked_at FROM idp_tokens WHERE user_id = ? AND revoked_at IS NULL",
      )
      .bind(user.id)
      .all<{ id: string; token_type: string; revoked_at: string | null }>();
    expect(activeFamilyTokens).toHaveLength(0);
  });

  it("SEC-03 & SEC-16: rejects cross-origin cookie POST to /scim/v2/Users with 403 CSRF_ORIGIN_MISMATCH and atomically revokes all credentials on SCIM deactivation", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const chatRepo = new ChatAgentRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const admin = await authRepo.createUser({
      email: "scim-admin-w7@tower.local",
      displayName: "Wave 7 Admin",
      passwordHash: await hashPassword("AdminW7Secret!2026"),
      role: "super_admin",
    });

    const api = createTowerApi(() => ({ TOWER_KEK_PRIMARY: "w7-sec03-enc-key-material-1234" }), {
      db,
    });

    const adminLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: admin.email, password: "AdminW7Secret!2026" }),
    });
    expect(adminLogin.status).toBe(200);
    const adminCookie = extractSessionCookie(adminLogin);

    // 1. SEC-16: Cookie-authenticated cross-origin POST to /scim/v2/Users MUST be rejected with 403 CSRF_ORIGIN_MISMATCH
    const csrfBlocked = await api.request("https://tower.example.com/scim/v2/Users", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        Origin: "https://evil.attacker.example",
      },
      body: JSON.stringify({
        userName: "csrf-victim@tower.local",
        displayName: "CSRF Victim",
        emails: [{ value: "csrf-victim@tower.local", primary: true }],
      }),
    });
    expect(csrfBlocked.status).toBe(403);
    expect(await csrfBlocked.json()).toMatchObject({ code: "CSRF_ORIGIN_MISMATCH" });

    // 2. Provision SCIM user cleanly with same-origin header
    const createRes = await api.request("https://tower.example.com/scim/v2/Users", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({
        schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
        userName: "scim-deact-w7@tower.local",
        displayName: "SCIM Target User",
        emails: [{ value: "scim-deact-w7@tower.local", primary: true }],
      }),
    });
    expect(createRes.status).toBe(201);
    const createdUser = (await createRes.json()) as { id: string };

    // Attach ALL credential classes to this user: session, API key, OAuth token, auth code, and sponsored agent credential
    const rawSession = "ses_scim_w7_target_token_123456";
    const futureExp = new Date(Date.now() + 3600_000).toISOString();
    await authRepo.createSession({
      userId: createdUser.id,
      tokenHash: await sha256Hex(rawSession),
      authGeneration: 1,
      mfaMethods: ["pwd"],
      expiresAt: futureExp,
    });

    const rawApiKey = "twr_key_scim_w7_target_123456";
    await authRepo.createApiKey({
      userId: createdUser.id,
      name: "Target Key",
      kind: "agent_api_key",
      prefix: rawApiKey.slice(0, 12),
      secretHash: await sha256Hex(rawApiKey),
      scopes: ["mail:read"],
    });

    const idpApp = await opsRepo.createIdpApp({
      name: "SCIM Test OIDC App",
      slug: "scim-w7-app",
      protocol: "oidc",
      clientId: "cid_scim_w7",
      redirectUris: ["https://rp.example.org/cb"],
    });
    const rawOauthToken = "at_scim_w7_oauth_token_123456";
    await opsRepo.createToken({
      appId: idpApp.id,
      userId: createdUser.id,
      tokenType: "access",
      tokenHash: await sha256Hex(rawOauthToken),
      audience: "tower:api",
      scopes: ["openid"],
      expiresAt: futureExp,
    });

    const rawAuthCode = "code_scim_w7_pending_123456";
    await opsRepo.createAuthCode({
      appId: idpApp.id,
      userId: createdUser.id,
      codeHash: await sha256Hex(rawAuthCode),
      redirectUri: "https://rp.example.org/cb",
      scopes: ["openid"],
      codeChallenge: await computePkceS256Challenge(
        "wave7-scim-pkce-verifier-with-43-plus-chars-0123456789",
      ),
      authTime: Math.floor(Date.now() / 1000),
      expiresAt: futureExp,
    });

    const sponsoredAgent = await chatRepo.createAgentIdentity({
      handle: "scim-w7-bot",
      displayName: "SCIM W7 Bot",
      sponsorUserId: createdUser.id,
    });
    const rawAgentCred = "twr_agt_scim_w7_cred_123456";
    await chatRepo.createAgentCredential({
      agentId: sponsoredAgent.id,
      name: "Sponsored Agent Cred",
      prefix: rawAgentCred.slice(0, 14),
      secretHash: await sha256Hex(rawAgentCred),
      scopes: ["chat:read"],
    });

    // Deactivate user via SCIM PATCH active=false
    const patchRes = await api.request(
      `https://tower.example.com/scim/v2/Users/${createdUser.id}`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Cookie: adminCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({
          schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
          Operations: [{ op: "replace", path: "active", value: false }],
        }),
      },
    );
    expect(patchRes.status).toBe(200);
    expect(await patchRes.json()).toMatchObject({ active: false });

    // Verify user is disabled and EVERY credential table is atomically revoked/consumed
    const reloadedUser = await authRepo.getUserById(createdUser.id);
    expect(reloadedUser?.disabled).toBe(true);
    expect((reloadedUser?.authGeneration ?? 0) > 1).toBe(true);

    const activeSessions = await db
      .prepare("SELECT COUNT(*) AS cnt FROM sessions WHERE user_id = ? AND revoked_at IS NULL")
      .bind(createdUser.id)
      .first<{ cnt: number }>();
    const activeKeys = await db
      .prepare("SELECT COUNT(*) AS cnt FROM api_keys WHERE user_id = ? AND revoked_at IS NULL")
      .bind(createdUser.id)
      .first<{ cnt: number }>();
    const activeOauth = await db
      .prepare("SELECT COUNT(*) AS cnt FROM idp_tokens WHERE user_id = ? AND revoked_at IS NULL")
      .bind(createdUser.id)
      .first<{ cnt: number }>();
    const activeCodes = await db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM idp_auth_codes WHERE user_id = ? AND consumed_at IS NULL",
      )
      .bind(createdUser.id)
      .first<{ cnt: number }>();
    const activeAgentCreds = await db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM agent_credentials WHERE agent_id = ? AND revoked_at IS NULL",
      )
      .bind(sponsoredAgent.id)
      .first<{ cnt: number }>();

    expect(activeSessions?.cnt).toBe(0);
    expect(activeKeys?.cnt).toBe(0);
    expect(activeOauth?.cnt).toBe(0);
    expect(activeCodes?.cnt).toBe(0);
    expect(activeAgentCreds?.cnt).toBe(0);
  });

  it("SEC-06: paused agent cannot unpause itself (403) and invite response redacts private channels not visible to caller", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const chatRepo = new ChatAgentRepository(db);

    // Create a second admin user (caller) who is NOT in usr_demo_admin's private channel
    const callerAdmin = await authRepo.createUser({
      email: "caller-admin-w7@tower.local",
      displayName: "Caller Admin W7",
      passwordHash: await hashPassword("CallerAdminW7!2026"),
      role: "super_admin",
    });

    // Sponsor (usr_demo_admin) creates a secret private channel and a public channel
    const secretPrivateCh = await chatRepo.createChannel({
      slug: "exec-secret-w7",
      name: "exec-secret-w7",
      kind: "private",
      createdBy: "usr_demo_admin",
    });
    const sharedPublicCh = await chatRepo.createChannel({
      slug: "public-collab-w7",
      name: "public-collab-w7",
      kind: "public",
      createdBy: "usr_demo_admin",
    });

    // Create an agent sponsored by usr_demo_admin, already in the secret private channel, with agents:manage scope
    const bot = await chatRepo.createAgentIdentity({
      handle: "w7-self-unpause-bot",
      displayName: "Wave 7 Bot",
      sponsorUserId: "usr_demo_admin",
    });
    await chatRepo.inviteAgentToChannel({
      agentId: bot.id,
      channelId: secretPrivateCh.id,
      visibility: "all-messages",
      addedByUserId: "usr_demo_admin",
    });
    await chatRepo.setAgentPaused(bot.id, true);

    const rawAgentToken = "twr_agt_w7_self_unpause_secret_token_999";
    await chatRepo.createAgentCredential({
      agentId: bot.id,
      name: "Bot Cred With Manage",
      prefix: rawAgentToken.slice(0, 14),
      secretHash: await sha256Hex(rawAgentToken),
      scopes: ["chat:read", "chat:write", "agents:manage"],
    });

    const api = createTowerApi(() => ({}), { db });

    // 1. Paused agent attempting to unpause itself MUST be rejected with 403 AGENT_SELF_UNPAUSE_FORBIDDEN
    const selfUnpauseRes = await api.request(`https://tower.example.com/api/v1/agents/${bot.id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${rawAgentToken}`,
      },
      body: JSON.stringify({ paused: false }),
    });
    expect(selfUnpauseRes.status).toBe(403);
    expect(await selfUnpauseRes.json()).toMatchObject({
      code: "AGENT_SELF_UNPAUSE_FORBIDDEN",
    });
    expect((await chatRepo.getAgentById(bot.id))?.paused).toBe(true);

    // 2. Human callerAdmin invites bot to public channel -> response MUST redact sponsor's secretPrivateCh!
    const callerLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: callerAdmin.email, password: "CallerAdminW7!2026" }),
    });
    expect(callerLogin.status).toBe(200);
    const callerCookie = extractSessionCookie(callerLogin);

    const inviteRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${sharedPublicCh.id}/agents`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: callerCookie },
        body: JSON.stringify({ agentId: bot.id, visibility: "mention-only" }),
      },
    );
    expect(inviteRes.status).toBe(200);
    const inviteJson = (await inviteRes.json()) as {
      agent: { joinedChannels: Array<{ channelId: string; channelName: string }> };
    };
    const returnedChannelIds = inviteJson.agent.joinedChannels.map((c) => c.channelId);
    expect(returnedChannelIds).toContain(sharedPublicCh.id);
    expect(returnedChannelIds).not.toContain(secretPrivateCh.id);

    // 3. Human admin CAN unpause the agent
    const humanUnpauseRes = await api.request(`https://tower.example.com/api/v1/agents/${bot.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: callerCookie },
      body: JSON.stringify({ paused: false }),
    });
    expect(humanUnpauseRes.status).toBe(200);
    expect((await chatRepo.getAgentById(bot.id))?.paused).toBe(false);
  });

  it("SEC-07 & NEW-COST-03: rejects oversized chunked webhook bodies without Content-Length (413) and deduplicates overlapping soft/hard bounce webhooks atomically", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const webhookSecret = "tower_whsec_w7_atomic_feedback_secret";
    const api = createTowerApi(() => ({ TOWER_WEBHOOK_SECRET: webhookSecret }) as never, { db });

    // 1. Oversized chunked stream (> 262,144 bytes) with NO Content-Length header MUST return 413
    const chunk = new TextEncoder().encode("x".repeat(65_536));
    const oversizedStream = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let i = 0; i < 6; i++) {
          controller.enqueue(chunk);
        }
        controller.close();
      },
    });
    const oversizedReq = new Request("https://tower.example.com/webhooks/provider/resend", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Tower-Signature": `t=1700000000,v1=${"a".repeat(64)}`,
      },
      body: oversizedStream,
      // @ts-expect-error Node/undici requires duplex for ReadableStream Request bodies
      duplex: "half",
    });
    const oversizedRes = await api.fetch(oversizedReq);
    expect(oversizedRes.status).toBe(413);

    // 2. Overlapping concurrent soft-bounce webhooks with identical signed eventId MUST only count ONCE
    const softPayload = JSON.stringify({
      type: "email.delivery_delayed",
      id: "evt_soft_race_w7_1",
      created_at: new Date().toISOString(),
      data: { to: ["soft-race@example.org"] },
    });
    const signedSoft = await signWebhookPayload(
      softPayload,
      webhookSecret,
      Math.floor(Date.now() / 1000),
      {
        eventId: "evt_soft_race_w7_1",
      },
    );

    const fireSoft = () =>
      api.request("https://tower.example.com/api/v1/webhooks/feedback/resend", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Tower-Signature": signedSoft.headerValue,
        },
        body: softPayload,
      });

    const [softRes1, softRes2, softRes3] = await Promise.all([fireSoft(), fireSoft(), fireSoft()]);
    expect(softRes1.status).toBe(200);
    expect(softRes2.status).toBe(200);
    expect(softRes3.status).toBe(200);

    const softBodies = (await Promise.all([
      softRes1.json(),
      softRes2.json(),
      softRes3.json(),
    ])) as Array<{ processed: number; deduplicated: number }>;
    const totalProcessed = softBodies.reduce((sum, b) => sum + b.processed, 0);
    const totalDedup = softBodies.reduce((sum, b) => sum + b.deduplicated, 0);
    expect(totalProcessed).toBe(1);
    expect(totalDedup).toBe(2);

    const softRowCount = await db
      .prepare("SELECT COUNT(*) AS cnt FROM mail_soft_bounces WHERE recipient_email = ?")
      .bind("soft-race@example.org")
      .first<{ cnt: number }>();
    expect(softRowCount?.cnt).toBe(1);
  });

  it("SEC-08 & COST-08: concurrent join cannot overwrite host denied verdict and ambiguous RealtimeKit create failure preserves lease", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const calRepo = new CalendarMeetingRepository(db);

    const attendee = await authRepo.createUser({
      email: "attendee-w7@tower.local",
      displayName: "Wave 7 Attendee",
      passwordHash: await hashPassword("AttendeeW7!2026"),
      role: "user",
    });

    let tokenMintCalls = 0;
    let createMode: "ok" | "timeout" | "bad_request" = "ok";
    const mockRealtimeFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/meetings")) {
        if (createMode === "timeout") {
          throw new DOMException("Upstream timed out", "TimeoutError");
        }
        if (createMode === "bad_request") {
          return new Response(JSON.stringify({ error: "invalid_request" }), { status: 400 });
        }
        return new Response(
          JSON.stringify({ data: { id: "rtk-w7-room-1", title: "W7", status: "ACTIVE" } }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/participants")) {
        tokenMintCalls += 1;
        return new Response(
          JSON.stringify({ data: { id: "rtk-p-1", token: "rtk_jwt_w7_secret" } }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("not found", { status: 404 });
    };

    const api = createTowerApi(
      () => ({
        CF_REALTIME_APP_ID: "org_w7_rtk",
        CF_REALTIME_API_TOKEN: "tok_w7_rtk",
      }),
      { db, realtimeFetch: mockRealtimeFetch },
    );

    const room = await calRepo.createMeetingRoom({
      title: "Wave 7 Denial Race Room",
      hostUserId: "usr_demo_admin",
      waitingRoomEnabled: true,
      allowGuests: true,
    });

    const attendeeLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: attendee.email, password: "AttendeeW7!2026" }),
    });
    const attendeeCookie = extractSessionCookie(attendeeLogin);

    // Attendee joins waiting room
    const waitRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${room.id}/token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: attendeeCookie },
        body: JSON.stringify({ displayName: "Wave 7 Attendee" }),
      },
    );
    expect(waitRes.status).toBe(200);
    const waitJson = (await waitRes.json()) as { participantId: string; admissionState: string };
    expect(waitJson.admissionState).toBe("waiting");
    expect(tokenMintCalls).toBe(0);

    // Host denies the participant
    const denyRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${room.id}/participants/${waitJson.participantId}/deny`,
      { method: "POST" },
    );
    expect(denyRes.status).toBe(200);

    // Simulate a concurrent/stale upsert trying to flip admission_state back to 'admitted'
    const upserted = await calRepo.upsertMeetingParticipantRespectingDenial({
      id: waitJson.participantId,
      meetingId: room.id,
      userId: attendee.id,
      displayName: "Wave 7 Attendee",
      admissionState: "admitted",
    });
    expect(upserted.admissionState).toBe("denied");

    // Subsequent /token request MUST fail 403 and NEVER mint a RealtimeKit token
    const retryTokenRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${room.id}/token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: attendeeCookie },
        body: JSON.stringify({ displayName: "Wave 7 Attendee" }),
      },
    );
    expect(retryTokenRes.status).toBe(403);
    expect(tokenMintCalls).toBe(0);

    // COST-08: Ambiguous timeout on createMeeting keeps the lease in D1 (does NOT release immediately)
    const ambigRoom = await calRepo.createMeetingRoom({
      title: "Ambiguous Timeout Room",
      hostUserId: "usr_demo_admin",
      waitingRoomEnabled: false,
      allowGuests: true,
    });
    createMode = "timeout";
    const ambigRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${ambigRoom.id}/token`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({}) },
    );
    expect(ambigRes.status).toBe(503);
    expect(await ambigRes.json()).toMatchObject({ code: "REALTIME_ROOM_CLAIM_AMBIGUOUS" });
    const ambigRow = await calRepo.getMeetingRoomRowOnly(ambigRoom.id);
    expect(ambigRow?.providerMeetingId).toMatch(/^claiming:/);

    // Definite 4xx rejection DOES release the lease cleanly
    const badReqRoom = await calRepo.createMeetingRoom({
      title: "Definite 4xx Room",
      hostUserId: "usr_demo_admin",
      waitingRoomEnabled: false,
      allowGuests: true,
    });
    createMode = "bad_request";
    const badReqRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${badReqRoom.id}/token`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({}) },
    );
    expect(badReqRes.status).toBe(500);
    const badReqRow = await calRepo.getMeetingRoomRowOnly(badReqRoom.id);
    expect(badReqRow?.providerMeetingId).toBeNull();
  });

  it("SEC-09: rejects placeholder passkey POST outside demo mode and enforces login rate limit cleanly", async () => {
    const db = createLocalD1Database({ migrate: true });
    const authRepo = new AuthRepository(db);

    const user = await authRepo.createUser({
      email: "strict-w7@tower.local",
      displayName: "Strict W7 User",
      passwordHash: await hashPassword("StrictPassW7!2026"),
      role: "user",
    });

    // Strict production-like API (seedDemo: false, TOWER_STRICT_AUTH: "true")
    const strictApi = createTowerApi(() => ({ TOWER_STRICT_AUTH: "true" }) as never, {
      db,
      seedDemo: false,
    });

    const loginRes = await strictApi.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: user.email, password: "StrictPassW7!2026" }),
    });
    expect(loginRes.status).toBe(200);
    const cookie = extractSessionCookie(loginRes);

    // 1. Placeholder passkey POST (label only, no WebAuthn attestation/challenge/publicKey) MUST fail 400 outside demo mode
    const placeholderRes = await strictApi.request(
      "https://tower.example.com/api/v1/auth/passkeys",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ label: "Fake Placeholder Passkey" }),
      },
    );
    expect(placeholderRes.status).toBe(400);
    expect(await placeholderRes.json()).toMatchObject({ code: "WEBAUTHN_VERIFICATION_REQUIRED" });
    expect(await authRepo.listPasskeys(user.id)).toHaveLength(0);

    // 2. Login rate limit triggers cleanly at attempt 11 (429 RATE_LIMITED)
    const rateTarget = "ratelimit-w7@tower.local";
    for (let i = 0; i < 10; i++) {
      const failRes = await strictApi.request("https://tower.example.com/api/v1/auth/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.42",
        },
        body: JSON.stringify({ email: rateTarget, password: "WrongPassword!999" }),
      });
      expect(failRes.status).toBe(401);
    }

    const throttledRes = await strictApi.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.42",
      },
      body: JSON.stringify({ email: rateTarget, password: "WrongPassword!999" }),
    });
    expect(throttledRes.status).toBe(429);
    expect(await throttledRes.json()).toMatchObject({ code: "RATE_LIMITED" });
  });

  it("SEC-11 & COST-04: DLP catches secrets in arbitrary HTML attributes, deduplicates held-send retries via Idempotency-Key, and degrades gracefully when OUTBOUND_MAIL_QUEUE.send fails", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const reviewer = await authRepo.createUser({
      email: "dlp-rev-w7@tower.local",
      displayName: "Wave 7 DLP Reviewer",
      passwordHash: await hashPassword("ReviewerW7!2026"),
      role: "dlp_reviewer",
    });

    let shouldFailQueue = false;
    const api = createTowerApi(
      () =>
        ({
          OUTBOUND_MAIL_QUEUE: {
            async send() {
              if (shouldFailQueue) {
                throw new Error("Transient Cloudflare Queue outage");
              }
            },
          },
        }) as Record<string, unknown>,
      { db },
    );

    // Create a require-approval DLP policy matching a sensitive marker
    const polRes = await api.request("https://tower.example.com/api/v1/compliance/dlp/policies", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Wave 7 HTML Attribute DLP",
        verdict: "require-approval",
        rules: [
          {
            id: "attr-secret",
            type: "literal",
            pattern: "PROJECT-ORION-SECRET-W7",
            action: "require-approval",
          },
        ],
      }),
    });
    expect(polRes.status).toBe(201);

    // 1. Secret hidden inside a non-href/alt/title HTML attribute (data-payload) MUST be caught & held (202)
    const heldPayload = {
      mailboxId: "mbx_demo_admin",
      to: ["external@example.org"],
      subject: "Quarterly Update",
      text: "Normal visible text only",
      html: '<p><span data-payload="PROJECT-ORION-SECRET-W7">Hello</span></p>',
    };
    const heldRes1 = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": "w7-dlp-held-idem-key-1",
      },
      body: JSON.stringify(heldPayload),
    });
    expect(heldRes1.status).toBe(202);
    const heldJson1 = (await heldRes1.json()) as {
      status: string;
      messageId: string;
      sendJobId: string;
      reviewId: string;
      replayed: boolean;
    };
    expect(heldJson1.status).toBe("awaiting_dlp");
    expect(heldJson1.replayed).toBe(false);

    // 2. Retrying the held submission with the SAME Idempotency-Key MUST return the existing held review (zero duplicates!)
    const heldRes2 = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": "w7-dlp-held-idem-key-1",
      },
      body: JSON.stringify(heldPayload),
    });
    expect(heldRes2.status).toBe(202);
    const heldJson2 = (await heldRes2.json()) as {
      status: string;
      messageId: string;
      sendJobId: string;
      reviewId: string;
      replayed: boolean;
    };
    expect(heldJson2.replayed).toBe(true);
    expect(heldJson2.messageId).toBe(heldJson1.messageId);
    expect(heldJson2.sendJobId).toBe(heldJson1.sendJobId);
    expect(heldJson2.reviewId).toBe(heldJson1.reviewId);

    const reviewCount = await db
      .prepare("SELECT COUNT(*) AS cnt FROM dlp_reviews WHERE send_job_id = ?")
      .bind(heldJson1.sendJobId)
      .first<{ cnt: number }>();
    expect(reviewCount?.cnt).toBe(1);

    // Same Idempotency-Key with a DIFFERENT payload MUST return 409 Conflict
    const conflictRes = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": "w7-dlp-held-idem-key-1",
      },
      body: JSON.stringify({ ...heldPayload, subject: "Mutated Subject" }),
    });
    expect(conflictRes.status).toBe(409);

    // 3. COST-04: Transient OUTBOUND_MAIL_QUEUE.send() failure on normal send keeps queued row & signals recovery
    shouldFailQueue = true;
    const degradedSendRes = await api.request(
      "https://tower.example.com/api/v1/mail/messages/send",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": "w7-queue-outage-normal-1",
        },
        body: JSON.stringify({
          mailboxId: "mbx_demo_admin",
          to: ["partner@example.org"],
          subject: "Durable Queue Recovery",
          text: "Clean text during transient queue failure",
        }),
      },
    );
    expect(degradedSendRes.status).toBe(201);
    const degradedSendJson = (await degradedSendRes.json()) as {
      queued: boolean;
      enqueued: boolean;
      enqueuePendingRecovery: boolean;
      sendJobId: string;
    };
    expect(degradedSendJson.queued).toBe(true);
    expect(degradedSendJson.enqueued).toBe(false);
    expect(degradedSendJson.enqueuePendingRecovery).toBe(true);

    const jobRow = await db
      .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
      .bind(degradedSendJson.sendJobId)
      .first<{ status: string }>();
    expect(jobRow?.status).toBe("queued");

    // 4. COST-04: Transient OUTBOUND_MAIL_QUEUE.send() failure on DLP approval also keeps queued row & signals recovery
    const revLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: reviewer.email, password: "ReviewerW7!2026" }),
    });
    const revCookie = extractSessionCookie(revLogin);
    const approveRes = await api.request(
      `https://tower.example.com/api/v1/compliance/dlp/reviews/${heldJson1.reviewId}/decide`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: revCookie },
        body: JSON.stringify({ decision: "approve", note: "Approved during queue outage" }),
      },
    );
    expect(approveRes.status).toBe(200);
    const approveJson = (await approveRes.json()) as {
      queued: boolean;
      enqueued: boolean;
      enqueuePendingRecovery: boolean;
    };
    expect(approveJson.queued).toBe(true);
    expect(approveJson.enqueued).toBe(false);
    expect(approveJson.enqueuePendingRecovery).toBe(true);
  });

  it("SEC-14: remote-image proxy enforces ONE shared 5s deadline across all redirect hops", async () => {
    vi.useFakeTimers();
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const seenSignals: Array<AbortSignal | undefined> = [];
    let hopCount = 0;

    const slowRedirectFetch: typeof fetch = (input, init) => {
      seenSignals.push(init?.signal ?? undefined);
      hopCount += 1;
      const currentHop = hopCount;
      const url = String(input);

      return new Promise<Response>((resolve, reject) => {
        const signal = init?.signal;
        if (signal?.aborted) {
          reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
          return;
        }
        const onAbort = () => {
          clearTimeout(timer);
          reject(signal?.reason ?? new DOMException("Aborted", "AbortError"));
        };
        signal?.addEventListener("abort", onAbort, { once: true });

        // Each hop takes 3000ms -> 2 hops = 6000ms > 5000ms shared budget (would succeed if per-hop 5s were used!)
        const timer = setTimeout(() => {
          signal?.removeEventListener("abort", onAbort);
          if (currentHop === 1 && url.includes("hop1")) {
            resolve(
              new Response(null, {
                status: 302,
                headers: { Location: "https://cdn.public-example.org/hop2.png" },
              }),
            );
          } else {
            resolve(
              new Response(VALID_PNG_BYTES, {
                status: 200,
                headers: { "Content-Type": "image/png" },
              }),
            );
          }
        }, 3000);
      });
    };

    const api = createTowerApi(() => ({}), { db, imageFetch: slowRedirectFetch });

    const reqPromise = api.request(
      `https://tower.example.com/api/v1/mail/remote-image?url=${encodeURIComponent("https://cdn.public-example.org/hop1")}`,
    );

    // Advance 3s -> hop 1 resolves with redirect to hop 2; advance 2.1s (5.1s total) -> shared 5s deadline aborts hop 2!
    await vi.advanceTimersByTimeAsync(3000);
    await vi.advanceTimersByTimeAsync(2100);

    const res = await reqPromise;
    expect(res.status).toBe(504);
    expect(await res.json()).toMatchObject({ code: "REMOTE_IMAGE_TIMEOUT" });
    expect(seenSignals.length).toBe(2);
    expect(seenSignals[0]).toBeDefined();
    // Exact SAME AbortSignal instance shared across every redirect hop!
    expect(seenSignals[1]).toBe(seenSignals[0]);
    expect(seenSignals[0]?.aborted).toBe(true);
  });

  it("SEC-15: browser Accept: text/html on /saml/sso returns auto-submitting HTML POST form and HTTP-Redirect DEFLATE SAMLRequest decodes cleanly", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const opsRepo = new IdpOpsRepository(db);
    await opsRepo.createIdpApp({
      name: "Wave 7 SAML SP",
      slug: "w7-saml-sp",
      protocol: "saml2",
      samlEntityId: "https://sp.w7.example.org/metadata",
      samlAcsUrl: "https://sp.w7.example.org/saml/acs",
      mfaPolicy: "optional",
    });

    const api = createTowerApi(() => ({ TOWER_KEK_PRIMARY: "w7-sec15-enc-key-material-1234" }), {
      db,
    });

    const authnXml = [
      '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"',
      ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"',
      ' ID="_req_w7_deflate_1"',
      ' Version="2.0"',
      ' IssueInstant="2026-11-29T00:00:00Z"',
      ' AssertionConsumerServiceURL="https://sp.w7.example.org/saml/acs">',
      "<saml:Issuer>https://sp.w7.example.org/metadata</saml:Issuer>",
      "</samlp:AuthnRequest>",
    ].join("");

    const deflatedB64 = await deflateRawBase64(authnXml);
    const ssoUrl = `https://tower.example.com/saml/sso?SAMLRequest=${encodeURIComponent(deflatedB64)}&RelayState=${encodeURIComponent("https://sp.w7.example.org/home")}`;

    const browserRes = await api.request(ssoUrl, {
      method: "GET",
      headers: {
        Accept: "text/html",
      },
    });
    expect(browserRes.status).toBe(200);
    expect(browserRes.headers.get("content-type")).toContain("text/html");
    const html = await browserRes.text();
    expect(html).toContain("<form");
    expect(html).toContain('action="https://sp.w7.example.org/saml/acs"');
    expect(html).toContain('name="SAMLResponse"');
    expect(html).toContain('name="RelayState"');
    expect(html).toContain("https://sp.w7.example.org/home");
  });

  it("NEW-SEC-03: seals apiToken and sessionToken in secret_envelope_json and redacts them from GET /api/v1/transports", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const api = createTowerApi(() => ({ TOWER_KEK_PRIMARY: "w7-newsec03-enc-key-12345678" }), {
      db,
    });

    // 1. Cloudflare Edge Email transport with apiToken
    const cfRes = await api.request("https://tower.example.com/api/v1/transports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "CF Edge Email W7",
        kind: "edge_email",
        config: {
          accountId: "cf_acct_12345",
          apiToken: "cf_super_secret_api_token_999",
        },
      }),
    });
    expect(cfRes.status).toBe(201);
    const cfJson = (await cfRes.json()) as {
      transport: {
        id: string;
        config: Record<string, unknown>;
        hasCredentials: boolean;
      };
    };
    expect(cfJson.transport.hasCredentials).toBe(true);
    expect(cfJson.transport.config).toEqual({ accountId: "cf_acct_12345" });
    expect(JSON.stringify(cfJson)).not.toContain("cf_super_secret_api_token_999");

    // 2. AWS SES transport with sessionToken (and lowercase apitoken variant)
    const sesRes = await api.request("https://tower.example.com/api/v1/ops/transports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "AWS SES STS W7",
        kind: "aws_ses",
        config: {
          region: "us-east-1",
          accessKeyId: "ASIA_PUBLIC_KEY_ID",
          secretAccessKey: "aws_secret_key_xyz",
          sessionToken: "aws_sts_session_token_secret_777",
        },
      }),
    });
    expect(sesRes.status).toBe(201);
    const sesJson = (await sesRes.json()) as {
      transport: {
        id: string;
        config: Record<string, unknown>;
        hasCredentials: boolean;
      };
    };
    expect(sesJson.transport.hasCredentials).toBe(true);
    expect(sesJson.transport.config).toEqual({
      region: "us-east-1",
      accessKeyId: "ASIA_PUBLIC_KEY_ID",
    });
    expect(JSON.stringify(sesJson)).not.toContain("aws_sts_session_token_secret_777");
    expect(JSON.stringify(sesJson)).not.toContain("aws_secret_key_xyz");

    // Verify D1 raw rows have NO plaintext apiToken/sessionToken in config_json and DO have sealed secret_envelope_json
    const cfRow = await db
      .prepare("SELECT config_json, secret_envelope_json FROM outbound_transports WHERE id = ?")
      .bind(cfJson.transport.id)
      .first<{ config_json: string; secret_envelope_json: string | null }>();
    expect(cfRow?.config_json).not.toContain("cf_super_secret_api_token_999");
    expect(cfRow?.secret_envelope_json).toBeTruthy();

    const sesRow = await db
      .prepare("SELECT config_json, secret_envelope_json FROM outbound_transports WHERE id = ?")
      .bind(sesJson.transport.id)
      .first<{ config_json: string; secret_envelope_json: string | null }>();
    expect(sesRow?.config_json).not.toContain("aws_sts_session_token_secret_777");
    expect(sesRow?.secret_envelope_json).toBeTruthy();

    // Verify ALL three transport listing aliases redact apiToken & sessionToken
    for (const path of [
      "/api/v1/transports",
      "/api/v1/ops/transports",
      "/api/v1/admin/transports",
    ]) {
      const listRes = await api.request(`https://tower.example.com${path}`);
      expect(listRes.status).toBe(200);
      const listText = await listRes.text();
      expect(listText).not.toContain("cf_super_secret_api_token_999");
      expect(listText).not.toContain("aws_sts_session_token_secret_777");
      expect(listText).not.toContain("aws_secret_key_xyz");
    }
  });

  it("COST-07: byte-bounded backup chunking splits oversized mail rows under MAX_BACKUP_CHUNK_PLAINTEXT_BYTES and verifies via O(1) inline lookup", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const mailRepo = new MailRepository(db);
    // Insert 5 large messages. Inline text/html bodies are each capped at
    // 256 KiB when stored, so pass an oversized body for both parts: each row
    // legitimately stores ~512 KiB and 5 rows total ~2.5 MiB, still above the
    // 2 MiB MAX_BACKUP_CHUNK_PLAINTEXT_BYTES bound the chunker must enforce.
    const largeBody = "A".repeat(600 * 1024);
    for (let i = 0; i < 5; i++) {
      await mailRepo.insertMessage({
        mailboxId: "mbx_demo_admin",
        direction: "inbound",
        status: "received",
        fromName: "Bulk Sender",
        fromAddress: `bulk-${i}@example.org`,
        to: ["admin@tower.local"],
        subject: `Oversized Backup Row ${i}`,
        textBody: largeBody,
        htmlBody: largeBody,
      });
    }

    const backupBucket = new MemoryR2Bucket();
    const api = createTowerApi(
      () => ({
        TOWER_ENCRYPTION_KEY: "w7-cost07-backup-key-material-1234",
        BACKUP_BUCKET: backupBucket,
      }),
      { db, buckets: { BACKUP_BUCKET: backupBucket } },
    );

    const createRes = await api.request("https://tower.example.com/api/v1/backups/create", {
      method: "POST",
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      backupId: string;
      key: string;
      manifest: ChunkedBackupManifest;
    };

    // mail_messages MUST have been split across multiple chunks, each strictly <= MAX_BACKUP_CHUNK_PLAINTEXT_BYTES
    const mailChunks = created.manifest.chunks.filter((c) => c.tableName === "mail_messages");
    expect(mailChunks.length).toBeGreaterThanOrEqual(2);
    for (const chunkMeta of mailChunks) {
      expect(chunkMeta.plaintextBytes).toBeLessThanOrEqual(MAX_BACKUP_CHUNK_PLAINTEXT_BYTES);
    }

    // 1. Verify from R2 bucket
    const verifyR2Res = await api.request("https://tower.example.com/api/v1/backups/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ backupId: created.backupId }),
    });
    expect(verifyR2Res.status).toBe(200);
    expect(await verifyR2Res.json()).toMatchObject({ verified: true, backupId: created.backupId });

    // 2. Verify inline bundle (uses indexBackupChunkEnvelopes O(1) lookup)
    const decoder = new TextDecoder();
    const inlineChunks: SealedBackupChunk[] = [];
    for (const chunkMeta of created.manifest.chunks) {
      const obj = await backupBucket.get(
        `backups/${created.backupId}/chunk-${String(chunkMeta.chunkIndex).padStart(6, "0")}.json`,
      );
      expect(obj).not.toBeNull();
      if (!obj) throw new Error("Expected backup chunk object in R2");
      inlineChunks.push(JSON.parse(decoder.decode(await obj.arrayBuffer())) as SealedBackupChunk);
    }

    const verifyInlineRes = await api.request("https://tower.example.com/api/v1/backups/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        bundle: {
          manifest: created.manifest,
          chunks: inlineChunks,
        },
      }),
    });
    expect(verifyInlineRes.status).toBe(200);
    const verifyInlineJson = (await verifyInlineRes.json()) as {
      verified: boolean;
      tableCounts: Record<string, number>;
    };
    expect(verifyInlineJson.verified).toBe(true);
    expect(verifyInlineJson.tableCounts.mail_messages).toBeGreaterThanOrEqual(5);
  });
});
