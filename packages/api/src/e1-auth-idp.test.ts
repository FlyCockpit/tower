import {
  computePkceS256Challenge,
  generateTotpCode,
  hashPassword,
  openAesGcmText,
  resolveKekRing,
  type SealedEnvelope,
  sha256Hex,
  toBase64Url,
} from "@tower/core";
import {
  AuthRepository,
  CalendarMeetingRepository,
  createId,
  createLocalD1Database,
  IdpOpsRepository,
  nowIso,
  seedDemoWorkspace,
  type TowerEnvBindings,
} from "@tower/db";
import { describe, expect, it } from "vitest";
import {
  base32Decode,
  canViewPrivateBcc,
  isDavAudience,
  mapAgentToView,
  mapChatMessageToView,
  mapEventToView,
  mapMeetingToView,
  resolveAuthorizedMailbox,
  TowerRuntime,
} from "./context.ts";
import { createTowerApi } from "./index.ts";

function extractCookie(res: Response): string {
  const raw = res.headers.get("set-cookie") ?? "";
  return raw.split(";")[0] ?? "";
}

async function createSignedWebAuthnAssertion(input: {
  privateKey: CryptoKey;
  challenge: string;
  origin: string;
  rpId: string;
  signCount: number;
}): Promise<{ clientDataJSON: string; authenticatorData: string; signature: string }> {
  const encoder = new TextEncoder();
  const clientDataBytes = encoder.encode(
    JSON.stringify({
      type: "webauthn.get",
      challenge: input.challenge,
      origin: input.origin,
    }),
  );
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(input.rpId)),
  );
  const authData = new Uint8Array(37);
  authData.set(rpIdHash, 0);
  authData[32] = 0x05; // UP (0x01) + UV (0x04)
  new DataView(authData.buffer).setUint32(33, input.signCount, false);

  const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
  const signedPayload = new Uint8Array(authData.byteLength + clientDataHash.byteLength);
  signedPayload.set(authData, 0);
  signedPayload.set(clientDataHash, authData.byteLength);

  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, input.privateKey, signedPayload),
  );
  return {
    clientDataJSON: toBase64Url(clientDataBytes),
    authenticatorData: toBase64Url(authData),
    signature: toBase64Url(rawSig),
  };
}

type TestTowerEnv = TowerEnvBindings & {
  TOWER_BOOTSTRAP_SECRET?: string;
  TOWER_KEK_PREVIOUS?: string;
  TOWER_STRICT_AUTH?: string;
  RESEND_API_KEY?: string;
  SEND_EMAIL?: { send(message: unknown): Promise<void> };
  AWS_SES_ACCESS_KEY_ID?: string;
  AWS_SES_SECRET_ACCESS_KEY?: string;
  AWS_SES_REGION?: string;
  OUTBOUND_MAIL_QUEUE?: { send(message: unknown): Promise<void> };
};

describe("Lane E1: Auth, RBAC, Step-Up, IdP, Upstream SSO, SCIM & Context Hardening", () => {
  it("protects bootstrap admin, enforces RBAC rank ladder, idpManaged locks, mfaRequired login, and effective-capabilities", async () => {
    const db = createLocalD1Database({ migrate: true });
    const env: TestTowerEnv = {
      TOWER_BOOTSTRAP_SECRET: "e1-bootstrap-secret-1234567890",
      TOWER_KEK_PRIMARY: "e1-primary-kek-material-0001",
      TOWER_STRICT_AUTH: "true",
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });

    // 1. Bootstrap creates isBootstrapAdmin = true super_admin
    const bootRes = await api.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "founder@example.com",
        displayName: "Founder Admin",
        password: "FounderPassword!2026",
        primaryDomain: "example.com",
        bootstrapSecret: "e1-bootstrap-secret-1234567890",
      }),
    });
    expect(bootRes.status).toBe(201);
    const bootCookie = extractCookie(bootRes);
    const bootJson = (await bootRes.json()) as {
      user: { id: string; isBootstrapAdmin: boolean; role: string };
    };
    expect(bootJson.user.isBootstrapAdmin).toBe(true);
    expect(bootJson.user.role).toBe("super_admin");

    const authRepo = new AuthRepository(db);
    // Create second super_admin, mail_admin, helpdesk, regular user, and idpManaged user
    const secondSuper = await authRepo.createUser({
      email: "super2@example.com",
      displayName: "Second Super",
      passwordHash: await hashPassword("Super2Pass!2026"),
      role: "super_admin",
    });
    const mailAdmin = await authRepo.createUser({
      email: "mailadmin@example.com",
      displayName: "Mail Admin",
      passwordHash: await hashPassword("MailAdminPass!2026"),
      role: "mail_admin",
    });
    const helpdesk = await authRepo.createUser({
      email: "helpdesk@example.com",
      displayName: "Helpdesk Agent",
      passwordHash: await hashPassword("HelpdeskPass!2026"),
      role: "helpdesk",
    });
    const member = await authRepo.createUser({
      email: "member@example.com",
      displayName: "Member User",
      passwordHash: await hashPassword("MemberPass!2026"),
      role: "user",
    });
    const idpUser = await authRepo.createUser({
      email: "sso-user@example.com",
      displayName: "SSO Managed User",
      passwordHash: await hashPassword("IdpUserPass!2026"),
      role: "user",
      idpManaged: true,
    });

    // Helper to sign in as a given user
    const loginAs = async (email: string, password: string) => {
      const res = await api.request("https://tower.example.com/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      return { res, cookie: extractCookie(res) };
    };

    // 2. idpManaged user cannot change password locally -> 403
    const { cookie: idpCookie } = await loginAs(idpUser.email, "IdpUserPass!2026");
    const idpPwdChange = await api.request(
      "https://tower.example.com/api/v1/auth/password/change",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: idpCookie },
        body: JSON.stringify({
          currentPassword: "IdpUserPass!2026",
          newPassword: "NewLocalPassword!2026",
        }),
      },
    );
    expect(idpPwdChange.status).toBe(403);
    expect(((await idpPwdChange.json()) as { code: string }).code).toBe(
      "IDP_MANAGED_PASSWORD_FORBIDDEN",
    );

    // 3. Unknown user login executes cleanly and returns 401
    const unknownLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "nonexistent@example.com", password: "SomePassword!2026" }),
    });
    expect(unknownLogin.status).toBe(401);

    // 4. Rank ladder: mail_admin (80) can promote user (10) to helpdesk (40)
    const { cookie: mailAdminCookie } = await loginAs(mailAdmin.email, "MailAdminPass!2026");
    const okPromote = await api.request(
      `https://tower.example.com/api/v1/admin/users/${member.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: mailAdminCookie },
        body: JSON.stringify({ role: "helpdesk" }),
      },
    );
    expect(okPromote.status).toBe(200);

    // mail_admin (80) CANNOT assign mail_admin (80) or super_admin (100)
    const badPromoteSelfRank = await api.request(
      `https://tower.example.com/api/v1/admin/users/${member.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: mailAdminCookie },
        body: JSON.stringify({ role: "mail_admin" }),
      },
    );
    expect(badPromoteSelfRank.status).toBe(403);

    // mail_admin (80) CANNOT touch super_admin (100)
    const badTouchSuper = await api.request(
      `https://tower.example.com/api/v1/admin/users/${secondSuper.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: mailAdminCookie },
        body: JSON.stringify({ disabled: true }),
      },
    );
    expect(badTouchSuper.status).toBe(403);

    // helpdesk (40) CANNOT touch another helpdesk (40)
    const { cookie: helpdeskCookie } = await loginAs(helpdesk.email, "HelpdeskPass!2026");
    const badTouchPeer = await api.request(
      `https://tower.example.com/api/v1/admin/users/${member.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: helpdeskCookie },
        body: JSON.stringify({ disabled: true }),
      },
    );
    expect(badTouchPeer.status).toBe(403);

    // 5. Bootstrap admin protection: even second super_admin CANNOT demote or disable bootstrap admin
    const { cookie: super2Cookie } = await loginAs(secondSuper.email, "Super2Pass!2026");
    const demoteBootstrap = await api.request(
      `https://tower.example.com/api/v1/admin/users/${bootJson.user.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: super2Cookie },
        body: JSON.stringify({ role: "user" }),
      },
    );
    expect(demoteBootstrap.status).toBe(403);
    expect(((await demoteBootstrap.json()) as { code: string }).code).toBe(
      "BOOTSTRAP_ADMIN_PROTECTED",
    );

    const disableBootstrap = await api.request(
      `https://tower.example.com/api/v1/admin/users/${bootJson.user.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: super2Cookie },
        body: JSON.stringify({ disabled: true }),
      },
    );
    expect(disableBootstrap.status).toBe(403);

    // 6. Last active super_admin protection: demote secondSuper first (succeeds), then check non-bootstrap last super
    const demoteSuper2 = await api.request(
      `https://tower.example.com/api/v1/admin/users/${secondSuper.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: bootCookie },
        body: JSON.stringify({ role: "mail_admin" }),
      },
    );
    expect(demoteSuper2.status).toBe(200);

    // 7. idpManaged user displayName/email protection unless localOverride=true
    const lockedIdpEdit = await api.request(
      `https://tower.example.com/api/v1/admin/users/${idpUser.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: bootCookie },
        body: JSON.stringify({ displayName: "Conflicting Edit" }),
      },
    );
    expect(lockedIdpEdit.status).toBe(403);
    expect(((await lockedIdpEdit.json()) as { code: string }).code).toBe(
      "IDP_MANAGED_FIELD_PROTECTED",
    );

    const overrideIdpEdit = await api.request(
      `https://tower.example.com/api/v1/admin/users/${idpUser.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: bootCookie },
        body: JSON.stringify({ displayName: "Overridden Name", localOverride: true }),
      },
    );
    expect(overrideIdpEdit.status).toBe(200);

    // 8. Admin sets mfaRequired=true on member -> login returns nextStep: "mfa_enroll"
    const setMfaReq = await api.request(
      `https://tower.example.com/api/v1/admin/users/${member.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: bootCookie },
        body: JSON.stringify({ mfaRequired: true }),
      },
    );
    expect(setMfaReq.status).toBe(200);

    const memberLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: member.email, password: "MemberPass!2026" }),
    });
    expect(memberLogin.status).toBe(200);
    const memberLoginJson = (await memberLogin.json()) as {
      mfaRequired: boolean;
      nextStep?: string;
    };
    expect(memberLoginJson.mfaRequired).toBe(true);
    expect(memberLoginJson.nextStep).toBe("mfa_enroll");

    // 9. Effective capabilities endpoint
    const capsRes = await api.request(
      `https://tower.example.com/api/v1/admin/users/${bootJson.user.id}/effective-capabilities`,
      { headers: { Cookie: bootCookie } },
    );
    expect(capsRes.status).toBe(200);
    const caps = (await capsRes.json()) as {
      role: string;
      rank: number;
      isBootstrapAdmin: boolean;
      scopes: string[];
      managedDomains: unknown[];
      managedMailboxes: unknown[];
      mfa: { required: boolean; enrolled: boolean };
    };
    expect(caps.role).toBe("super_admin");
    expect(caps.rank).toBe(100);
    expect(caps.isBootstrapAdmin).toBe(true);
    expect(caps.scopes).toContain("idp:admin");
    expect(caps.managedDomains.length).toBeGreaterThanOrEqual(1);
    expect(caps.managedMailboxes.length).toBeGreaterThanOrEqual(1);

    // 10. Invite blocks GDPR erased reserved email -> 409 ADDRESS_ERASED_RESERVED
    const erasedEmail = "erased-person@example.com";
    const erasedSha = await sha256Hex(erasedEmail);
    const dsarId = createId("dsar");
    await db
      .prepare(
        `INSERT INTO dsar_requests (id, kind, subject_email, status, requested_by_user_id, created_at, updated_at)
         VALUES (?, 'erasure', ?, 'completed', ?, ?, ?)`,
      )
      .bind(dsarId, erasedEmail, bootJson.user.id, nowIso(), nowIso())
      .run();
    await db
      .prepare(
        `INSERT INTO erased_address_reservations (address_hmac, dsar_request_id, created_at)
         VALUES (?, ?, ?)`,
      )
      .bind(erasedSha, dsarId, nowIso())
      .run();

    const blockedInvite = await api.request("https://tower.example.com/api/v1/admin/invites", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: bootCookie },
      body: JSON.stringify({
        email: erasedEmail,
        displayName: "Erased User",
        roles: ["user"],
      }),
    });
    expect(blockedInvite.status).toBe(409);
    expect(((await blockedInvite.json()) as { code: string }).code).toBe("ADDRESS_ERASED_RESERVED");

    const firstInviteResponse = await api.request(
      "https://tower.example.com/api/v1/admin/invites",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: bootCookie },
        body: JSON.stringify({
          email: "invitee@example.com",
          displayName: "Invitee",
          roles: ["mail_admin"],
        }),
      },
    );
    expect(firstInviteResponse.status).toBe(201);
    const firstInvite = (await firstInviteResponse.json()) as {
      invite: { id: string };
      token: string;
    };
    const secondInviteResponse = await api.request(
      "https://tower.example.com/api/v1/admin/invites",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: bootCookie },
        body: JSON.stringify({
          email: "INVITEE@EXAMPLE.COM",
          displayName: "Invitee",
          roles: ["user"],
        }),
      },
    );
    expect(secondInviteResponse.status).toBe(201);
    const secondInvite = (await secondInviteResponse.json()) as {
      invite: { id: string };
      token: string;
    };

    expect(
      (
        await api.request(
          `https://tower.example.com/api/v1/auth/invite/${encodeURIComponent(firstInvite.token)}`,
        )
      ).status,
    ).toBe(404);
    const newestInviteLookup = await api.request(
      `https://tower.example.com/api/v1/auth/invite/${encodeURIComponent(secondInvite.token)}`,
    );
    expect(newestInviteLookup.status).toBe(200);
    expect(((await newestInviteLookup.json()) as { role: string }).role).toBe("user");

    const acceptOldInvite = await api.request(
      "https://tower.example.com/api/v1/auth/invite/accept",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          token: firstInvite.token,
          password: "test-password",
          recoveryEmail: "invitee-recovery@example.com",
        }),
      },
    );
    expect(acceptOldInvite.status).toBe(404);
    const acceptNewInvite = await api.request(
      "https://tower.example.com/api/v1/auth/invite/accept",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          token: secondInvite.token,
          password: "test-password",
          recoveryEmail: "invitee-recovery@example.com",
        }),
      },
    );
    expect(acceptNewInvite.status).toBe(201);
    expect(((await acceptNewInvite.json()) as { user: { role: string } }).user.role).toBe("user");

    const listedInvites = await api.request("https://tower.example.com/api/v1/admin/invites", {
      headers: { Cookie: bootCookie },
    });
    expect(listedInvites.status).toBe(200);
    const listedIds = (
      (await listedInvites.json()) as { invites: Array<{ id: string }> }
    ).invites.map((invite) => invite.id);
    expect(listedIds).toContain(secondInvite.invite.id);
    expect(listedIds).not.toContain(firstInvite.invite.id);
  });

  it("executes emergency revoke-all kill switch and break-glass IP allowlist reset", async () => {
    const db = createLocalD1Database({ migrate: true });
    const env: TestTowerEnv = {
      TOWER_BOOTSTRAP_SECRET: "break-glass-secret-abcdef123456",
      TOWER_KEK_PRIMARY: "e1-primary-kek-material-0002",
      TOWER_STRICT_AUTH: "true",
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });

    const bootRes = await api.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "boss@example.com",
        displayName: "Boss Admin",
        password: "BossPassword!2026",
        primaryDomain: "example.com",
        bootstrapSecret: "break-glass-secret-abcdef123456",
      }),
    });
    expect(bootRes.status).toBe(201);
    const bossCookie = extractCookie(bootRes);
    const bossId = ((await bootRes.json()) as { user: { id: string } }).user.id;

    // Mint an API key, a SCIM token, and a second session for a second user
    const keyRes = await api.request("https://tower.example.com/api/v1/connections/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: bossCookie },
      body: JSON.stringify({
        name: "Boss Key",
        kind: "agent_api_key",
        scopes: ["mail:read"],
      }),
    });
    expect(keyRes.status).toBe(201);
    const { secret: bossApiKey } = (await keyRes.json()) as { secret: string };

    const scimTokRes = await api.request("https://tower.example.com/api/v1/admin/scim/tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: bossCookie },
      body: JSON.stringify({ name: "SCIM Sync" }),
    });
    expect(scimTokRes.status).toBe(201);
    const { token: scimToken } = (await scimTokRes.json()) as { token: string };

    const authRepo = new AuthRepository(db);
    const otherUser = await authRepo.createUser({
      email: "worker@example.com",
      displayName: "Worker",
      passwordHash: await hashPassword("WorkerPass!2026"),
      role: "mail_admin",
    });
    const otherLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: otherUser.email, password: "WorkerPass!2026" }),
    });
    const otherCookie = extractCookie(otherLogin);

    // Non-super_admin rejected
    const deniedKill = await api.request(
      "https://tower.example.com/api/v1/admin/emergency/revoke-all",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: otherCookie },
        body: JSON.stringify({ confirmPhrase: "REVOKE ALL", password: "WorkerPass!2026" }),
      },
    );
    expect(deniedKill.status).toBe(403);

    // Interactive super_admin executes emergency revoke-all keeping current session
    const killRes = await api.request(
      "https://tower.example.com/api/v1/admin/emergency/revoke-all",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: bossCookie },
        body: JSON.stringify({
          confirmPhrase: "REVOKE ALL",
          password: "BossPassword!2026",
          keepCurrentSession: true,
        }),
      },
    );
    expect(killRes.status).toBe(200);
    const killJson = (await killRes.json()) as {
      ok: boolean;
      keptCurrentSession: boolean;
      sessionsRevoked: number;
      apiKeysRevoked: number;
      scimTokensRevoked: number;
    };
    expect(killJson.ok).toBe(true);
    expect(killJson.keptCurrentSession).toBe(true);
    expect(killJson.sessionsRevoked).toBeGreaterThanOrEqual(1);
    expect(killJson.apiKeysRevoked).toBe(1);
    expect(killJson.scimTokensRevoked).toBe(1);

    // Other user's session, API key, and SCIM token are now invalid; boss session still works
    expect(
      (
        await api.request("https://tower.example.com/api/v1/auth/me", {
          headers: { Cookie: otherCookie },
        })
      ).status,
    ).toBe(401);
    expect(
      (
        await api.request("https://tower.example.com/api/v1/auth/me", {
          headers: { Authorization: `Bearer ${bossApiKey}` },
        })
      ).status,
    ).toBe(401);
    expect(
      (
        await api.request("https://tower.example.com/scim/v2/Users", {
          headers: { Authorization: `Bearer ${scimToken}` },
        })
      ).status,
    ).toBe(401);
    expect(
      (
        await api.request("https://tower.example.com/api/v1/auth/me", {
          headers: { Cookie: bossCookie },
        })
      ).status,
    ).toBe(200);

    // Break-glass IP allowlist reset: insert restrictive org IP allowlist locking out 198.51.100.5
    await authRepo.createIpAllowlist({
      scopeType: "org",
      scopeId: "",
      cidr: "203.0.113.0/24",
      description: "Office VPN",
      enabled: true,
      createdByUserId: bossId,
    });
    const lockedOut = await api.request("https://tower.example.com/api/v1/auth/me", {
      headers: { Cookie: bossCookie, "CF-Connecting-IP": "198.51.100.5" },
    });
    expect(lockedOut.status).toBe(403);

    // Wrong bootstrapSecret rejected
    const badBreakGlass = await api.request(
      "https://tower.example.com/api/v1/admin/break-glass/ip-reset",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.5" },
        body: JSON.stringify({
          bootstrapSecret: "wrong-secret-0000000000",
          email: "boss@example.com",
          password: "BossPassword!2026",
        }),
      },
    );
    expect(badBreakGlass.status).toBe(403);

    // Valid break-glass recovers access and adds recovery CIDR
    const okBreakGlass = await api.request(
      "https://tower.example.com/api/v1/admin/break-glass/ip-reset",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.5" },
        body: JSON.stringify({
          bootstrapSecret: "break-glass-secret-abcdef123456",
          email: "boss@example.com",
          password: "BossPassword!2026",
          allowCidr: "198.51.100.0/24",
        }),
      },
    );
    expect(okBreakGlass.status).toBe(200);
    const bgJson = (await okBreakGlass.json()) as {
      ok: boolean;
      clearedCount: number;
      addedCidr: string | null;
    };
    expect(bgJson.ok).toBe(true);
    expect(bgJson.clearedCount).toBe(1);
    expect(bgJson.addedCidr).toBe("198.51.100.0/24");

    // Boss can now reach /api/v1/auth/me from 198.51.100.5
    const recovered = await api.request("https://tower.example.com/api/v1/auth/me", {
      headers: { Cookie: bossCookie, "CF-Connecting-IP": "198.51.100.5" },
    });
    expect(recovered.status).toBe(200);
  });

  it("supports TOTP disable/recovery regeneration, passkey step-up, self-service profile, and KEK rotation ring", async () => {
    const db = createLocalD1Database({ migrate: true });
    let env: TestTowerEnv = {
      TOWER_KEK_PRIMARY: "kek-v1-secret-material-11111111",
      TOWER_STRICT_AUTH: "true",
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });
    const authRepo = new AuthRepository(db);

    const user = await authRepo.createUser({
      email: "mfa-user@example.com",
      displayName: "MFA User",
      passwordHash: await hashPassword("MfaUserPass!2026"),
      role: "user",
      mfaRequired: true,
    });
    const loginRes = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: user.email, password: "MfaUserPass!2026" }),
    });
    const cookie = extractCookie(loginRes);

    // Self-service profile update
    const profileRes = await api.request("https://tower.example.com/api/v1/auth/profile", {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        displayName: "MFA User Updated",
        directoryVisible: true,
        department: "Security",
        title: "Staff Engineer",
      }),
    });
    expect(profileRes.status).toBe(200);
    const profJson = (await profileRes.json()) as {
      user: {
        displayName: string;
        directoryOptIn: boolean;
        directoryFields: Record<string, string>;
      };
    };
    expect(profJson.user.displayName).toBe("MFA User Updated");
    expect(profJson.user.directoryOptIn).toBe(true);
    expect(profJson.user.directoryFields.department).toBe("Security");
    expect(profJson.user.directoryFields.title).toBe("Staff Engineer");

    // Enroll & confirm TOTP under KEK v1
    const enrollRes = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/enroll", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({}),
    });
    expect(enrollRes.status).toBe(200);
    const { secretBase32, recoveryCodes: initialCodes } = (await enrollRes.json()) as {
      secretBase32: string;
      recoveryCodes: string[];
    };
    const secretBytes = base32Decode(secretBase32);
    const confirmCode = await generateTotpCode(secretBytes, Date.now());
    const confirmRes = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/confirm", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ code: confirmCode }),
    });
    expect(confirmRes.status).toBe(200);

    // Rotate KEK: move v1 to TOWER_KEK_PREVIOUS and set new TOWER_KEK_PRIMARY
    env = {
      TOWER_KEK_PRIMARY: "kek-v2-secret-material-22222222",
      TOWER_KEK_PREVIOUS: "kek-v1-secret-material-11111111",
      TOWER_STRICT_AUTH: "true",
    };

    // Regenerate recovery codes (using password)
    const regenRes = await api.request(
      "https://tower.example.com/api/v1/auth/mfa/totp/recovery-codes/regenerate",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ currentPassword: "MfaUserPass!2026" }),
      },
    );
    expect(regenRes.status).toBe(200);
    const { codes: freshCodes } = (await regenRes.json()) as { codes: string[] };
    expect(freshCodes).toHaveLength(8);
    expect(freshCodes[0]).not.toBe(initialCodes[0]);

    // TOTP disable blocked while mfaRequired=true and 0 passkeys remain (using fresh recovery code)
    const blockedDisable = await api.request(
      "https://tower.example.com/api/v1/auth/mfa/totp/disable",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({
          currentPassword: "MfaUserPass!2026",
          recoveryCode: freshCodes[0],
        }),
      },
    );
    expect(blockedDisable.status).toBe(403);
    expect(((await blockedDisable.json()) as { code: string }).code).toBe(
      "MFA_REQUIRED_LAST_FACTOR",
    );

    // Register a real P-256 passkey and verify step-up with method="passkey"
    const pkKeyPair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const pkJwk = await crypto.subtle.exportKey("jwk", pkKeyPair.publicKey);
    const credId = "passkey_cred_e1_test_0001";
    await authRepo.createPasskey({
      userId: user.id,
      credentialId: credId,
      publicKeyCose: JSON.stringify({ kty: "EC", crv: "P-256", x: pkJwk.x, y: pkJwk.y }),
      signCount: 1,
      transports: ["internal"],
      label: "Test Passkey",
    });

    const stepUpBegin = await api.request("https://tower.example.com/api/v1/auth/step-up/begin", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ action: "sensitive_op", requirePhishingResistant: true }),
    });
    expect(stepUpBegin.status).toBe(201);
    const { challengeId: stepUpChallengeId } = (await stepUpBegin.json()) as {
      challengeId: string;
    };

    const pkBegin = await api.request(
      "https://tower.example.com/api/v1/auth/passkeys/authenticate/begin",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({}),
      },
    );
    expect(pkBegin.status).toBe(200);
    const {
      challengeId: pkChallengeId,
      options: { challenge: pkChallenge },
    } = (await pkBegin.json()) as { challengeId: string; options: { challenge: string } };

    const assertion = await createSignedWebAuthnAssertion({
      privateKey: pkKeyPair.privateKey,
      challenge: pkChallenge,
      origin: "https://tower.example.com",
      rpId: "tower.example.com",
      signCount: 2,
    });

    const stepUpVerify = await api.request("https://tower.example.com/api/v1/auth/step-up/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        challengeId: stepUpChallengeId,
        method: "passkey",
        passkeyAssertion: {
          challengeId: pkChallengeId,
          credentialId: credId,
          ...assertion,
        },
      }),
    });
    expect(stepUpVerify.status).toBe(200);
    const stepUpJson = (await stepUpVerify.json()) as {
      verifiedMethod: string;
      phishingResistant: boolean;
    };
    expect(stepUpJson.verifiedMethod).toBe("passkey");
    expect(stepUpJson.phishingResistant).toBe(true);

    // Now that a passkey is enrolled, disabling TOTP succeeds (using recoveryCode[1])
    const okDisable = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/disable", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        currentPassword: "MfaUserPass!2026",
        recoveryCode: freshCodes[1],
      }),
    });
    expect(okDisable.status).toBe(200);
    expect(((await okDisable.json()) as { enabled: boolean }).enabled).toBe(false);
  });

  it("supports confidential OAuth apps, secret rotation, collectionGrants, disable revocation, DAV/APIv1 audiences, SAML X509+groups, and Upstream SSO bindings", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });
    const authRepo = new AuthRepository(db);
    const calRepo = new CalendarMeetingRepository(db);

    const adminCalendars = await calRepo.listCalendarsForUser("usr_demo_admin");
    const primaryCalId = adminCalendars[0]?.id ?? "";
    expect(primaryCalId).toBeTruthy();

    // Add demo admin to a real SCIM group for OIDC userinfo & SAML assertions
    await authRepo.createScimGroup({
      displayName: "Platform Engineering",
      members: ["usr_demo_admin"],
    });

    // 1. Protected resource metadata for /dav and /api/v1 + isDavAudience
    expect(isDavAudience("https://tower.example.com/dav", "https://tower.example.com")).toBe(true);
    expect(isDavAudience("https://tower.example.com/api/v1", "https://tower.example.com")).toBe(
      true,
    );
    expect(isDavAudience("https://tower.example.com/mcp", "https://tower.example.com")).toBe(false);

    const davMeta = await api.request(
      "https://tower.example.com/.well-known/oauth-protected-resource/dav",
    );
    expect(davMeta.status).toBe(200);
    expect(((await davMeta.json()) as { resource: string }).resource).toBe(
      "https://tower.example.com/dav",
    );

    const apiMeta = await api.request(
      "https://tower.example.com/.well-known/oauth-protected-resource/api/v1",
    );
    expect(apiMeta.status).toBe(200);
    expect(((await apiMeta.json()) as { resource: string }).resource).toBe(
      "https://tower.example.com/api/v1",
    );

    // 2. Create confidential OAuth app -> returns clientSecret once
    const appRes = await api.request("https://tower.example.com/api/v1/idp/apps", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Confidential DAV App",
        protocol: "oidc",
        clientType: "confidential",
        clientId: "e1-conf-app",
        redirectUris: ["https://client.example.org/cb"],
        allowedGrants: ["authorization_code", "refresh_token"],
        allowedScopes: [
          "openid",
          "profile",
          "email",
          "groups",
          "dav:access",
          "calendar:read",
          "offline_access",
        ],
        mfaPolicy: "optional",
      }),
    });
    expect(appRes.status).toBe(201);
    const createdApp = (await appRes.json()) as {
      app: { id: string; clientType: string };
      clientSecret: string;
    };
    expect(createdApp.app.clientType).toBe("confidential");
    expect(createdApp.clientSecret).toMatch(/^cs_/);

    // 3. Authorize with collectionGrants and audience https://tower.example.com/api/v1
    const verifier = "e1-pkce-verifier-with-plenty-of-entropy-0123456789abcdef";
    const challenge = await computePkceS256Challenge(verifier);
    const authzRes = await api.request("https://tower.example.com/oauth/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: "e1-conf-app",
        redirect_uri: "https://client.example.org/cb",
        response_type: "code",
        scope: "openid profile email groups dav:access calendar:read offline_access",
        audience: "https://tower.example.com/api/v1",
        collectionGrants: { [primaryCalId]: "write" },
        consentApproved: true,
        code_challenge: challenge,
        code_challenge_method: "S256",
      }),
    });
    expect(authzRes.status).toBe(200);
    const { code } = (await authzRes.json()) as { code: string };

    // Token exchange WITHOUT client_secret fails 401
    const noSecretTok = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        client_id: "e1-conf-app",
        redirect_uri: "https://client.example.org/cb",
        code,
        code_verifier: verifier,
      }),
    });
    expect(noSecretTok.status).toBe(401);

    // Token exchange WITH client_secret succeeds and persists collection_grants_json
    const okTok = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        client_id: "e1-conf-app",
        client_secret: createdApp.clientSecret,
        redirect_uri: "https://client.example.org/cb",
        code,
        code_verifier: verifier,
      }),
    });
    expect(okTok.status).toBe(200);
    const tokens = (await okTok.json()) as { access_token: string; refresh_token: string };

    // Verify collection_grants_json was hydrated on ActorContext via TowerRuntime
    const runtime = new TowerRuntime(() => ({}), { db });
    const repos = await runtime.getRepos();
    expect(repos).not.toBeNull();
    if (repos) {
      const tokHash = await sha256Hex(tokens.access_token);
      const tokRow = await db
        .prepare("SELECT id, collection_grants_json FROM idp_tokens WHERE token_hash = ?")
        .bind(tokHash)
        .first<{ id: string; collection_grants_json: string }>();
      expect(JSON.parse(tokRow?.collection_grants_json ?? "{}")).toEqual({
        [primaryCalId]: "write",
      });
    }

    // /oauth/userinfo includes real SCIM groups
    const uiRes = await api.request("https://tower.example.com/oauth/userinfo", {
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    expect(uiRes.status).toBe(200);
    const uiJson = (await uiRes.json()) as { groups?: string[] };
    expect(uiJson.groups).toContain("Platform Engineering");

    // 4. Rotate client secret -> old secret fails on refresh, new secret works
    const rotSecretRes = await api.request(
      `https://tower.example.com/api/v1/idp/apps/${createdApp.app.id}/rotate-secret`,
      { method: "POST" },
    );
    expect(rotSecretRes.status).toBe(200);
    const { clientSecret: rotatedSecret } = (await rotSecretRes.json()) as {
      clientSecret: string;
    };
    expect(rotatedSecret).not.toBe(createdApp.clientSecret);

    const badRefresh = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "refresh_token",
        client_id: "e1-conf-app",
        client_secret: createdApp.clientSecret,
        refresh_token: tokens.refresh_token,
      }),
    });
    expect(badRefresh.status).toBe(401);

    const goodRefresh = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "refresh_token",
        client_id: "e1-conf-app",
        client_secret: rotatedSecret,
        refresh_token: tokens.refresh_token,
      }),
    });
    expect(goodRefresh.status).toBe(200);
    const refreshed = (await goodRefresh.json()) as { access_token: string };

    // 5. Disabling app via enabled:false atomically revokes active idp_tokens and idp_auth_codes
    const disableAppRes = await api.request(
      `https://tower.example.com/api/v1/idp/apps/${createdApp.app.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: false }),
      },
    );
    expect(disableAppRes.status).toBe(200);
    const disableAppJson = (await disableAppRes.json()) as { revokedTokens: number };
    expect(disableAppJson.revokedTokens).toBeGreaterThanOrEqual(1);

    const revokedTokRow = await db
      .prepare("SELECT revoked_at FROM idp_tokens WHERE token_hash = ?")
      .bind(await sha256Hex(refreshed.access_token))
      .first<{ revoked_at: string | null }>();
    expect(revokedTokRow?.revoked_at).not.toBeNull();

    // 6. SAML IdP assertion embeds real <ds:X509Certificate> and real SCIM group names
    const createSamlApp = await api.request("https://tower.example.com/api/v1/idp/apps", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "SAML Cert SP",
        protocol: "saml2",
        launchUrl: "https://sp.cert.example.com",
        samlEntityId: "https://sp.cert.example.com/metadata",
        samlAcsUrl: "https://sp.cert.example.com/acs",
        mfaPolicy: "optional",
      }),
    });
    expect(createSamlApp.status).toBe(201);
    const samlReq = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req_e1_1" Version="2.0" AssertionConsumerServiceURL="https://sp.cert.example.com/acs"><saml:Issuer>https://sp.cert.example.com/metadata</saml:Issuer></samlp:AuthnRequest>`;
    const samlRes = await api.request("https://tower.example.com/saml/sso", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ SAMLRequest: samlReq }),
    });
    expect(samlRes.status).toBe(200);
    const { samlResponseXml } = (await samlRes.json()) as { samlResponseXml: string };
    expect(samlResponseXml).toContain("<ds:X509Certificate>");
    expect(samlResponseXml).toContain("Platform Engineering");

    // 7. SAML SP metadata + Upstream SSO bindings CRUD
    const spMetaRes = await api.request("https://tower.example.com/saml/sp/metadata");
    expect(spMetaRes.status).toBe(200);
    const spMetaXml = await spMetaRes.text();
    expect(spMetaXml).toContain('entityID="https://tower.example.com/saml/metadata"');
    expect(spMetaXml).toContain('Location="https://tower.example.com/saml/sso/{providerId}/acs"');

    const provRes = await api.request("https://tower.example.com/api/v1/admin/upstream-sso", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Okta Corp",
        protocol: "oidc",
        issuerUrl: "https://idp.okta.example.com",
        clientId: "okta-cid-1",
      }),
    });
    expect(provRes.status).toBe(201);
    const { provider } = (await provRes.json()) as { provider: { id: string } };

    const bindCreate = await api.request(
      `https://tower.example.com/api/v1/admin/upstream-sso/${provider.id}/bindings`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          externalGroup: "okta-mail-admins",
          targetType: "role",
          targetId: "mail_admin",
          accessLevel: "admin",
        }),
      },
    );
    expect(bindCreate.status).toBe(201);
    const { binding } = (await bindCreate.json()) as { binding: { id: string } };

    const bindList = await api.request(
      `https://tower.example.com/api/v1/admin/upstream-sso/${provider.id}/bindings`,
    );
    expect(bindList.status).toBe(200);
    expect(((await bindList.json()) as { bindings: unknown[] }).bindings).toHaveLength(1);

    const bindDel = await api.request(
      `https://tower.example.com/api/v1/admin/upstream-sso/${provider.id}/bindings/${binding.id}`,
      { method: "DELETE" },
    );
    expect(bindDel.status).toBe(200);
  });

  it("enforces SCIM erased-address block and reconciles role, mailbox, calendar, and address_book mappings while protecting bootstrap admin", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });
    const authRepo = new AuthRepository(db);
    const calRepo = new CalendarMeetingRepository(db);

    // Mint a SCIM token for authenticated /scim/v2/* requests
    const scimTokRes = await api.request("https://tower.example.com/api/v1/admin/scim/tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "E1 SCIM Sync" }),
    });
    expect(scimTokRes.status).toBe(201);
    const { token: scimToken } = (await scimTokRes.json()) as { token: string };
    const scimHeaders = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${scimToken}`,
    };

    // Mark demo admin as bootstrap admin so SCIM role reconciliation never demotes them
    await db.prepare("UPDATE users SET is_bootstrap_admin = 1 WHERE id = 'usr_demo_admin'").run();

    // 1. Erased address reservation blocks POST /scim/v2/Users with 409
    const erasedEmail = "scim-erased@example.com";
    const dsarId = createId("dsar");
    await db
      .prepare(
        `INSERT INTO dsar_requests (id, kind, subject_email, status, requested_by_user_id, created_at, updated_at)
         VALUES (?, 'erasure', ?, 'completed', 'usr_demo_admin', ?, ?)`,
      )
      .bind(dsarId, erasedEmail, nowIso(), nowIso())
      .run();
    await db
      .prepare(
        `INSERT INTO erased_address_reservations (address_hmac, dsar_request_id, created_at)
         VALUES (?, ?, ?)`,
      )
      .bind(await sha256Hex(erasedEmail), dsarId, nowIso())
      .run();

    const scimBlocked = await api.request("https://tower.example.com/scim/v2/Users", {
      method: "POST",
      headers: scimHeaders,
      body: JSON.stringify({
        schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
        userName: erasedEmail,
        emails: [{ value: erasedEmail, primary: true }],
      }),
    });
    expect(scimBlocked.status).toBe(409);

    // 2. Multi-target SCIM group mappings (role + mailbox + calendar + address_book)
    const targetUser = await authRepo.createUser({
      email: "scim-member@example.com",
      displayName: "SCIM Member",
      role: "user",
      idpManaged: true,
    });
    const adminCals = await calRepo.listCalendarsForUser("usr_demo_admin");
    const adminBooks = await calRepo.listAddressBooksForUser("usr_demo_admin");
    const calId =
      adminCals[0]?.id ??
      (
        await calRepo.createCalendar({
          mailboxId: "mbx_demo_admin",
          ownerUserId: "usr_demo_admin",
          name: "Ops Calendar",
          timezone: "UTC",
        })
      ).id;
    const abId =
      adminBooks[0]?.id ??
      (
        await calRepo.createAddressBook({
          mailboxId: "mbx_demo_admin",
          ownerUserId: "usr_demo_admin",
          name: "Ops Contacts",
        })
      ).id;

    const grpRes = await api.request("https://tower.example.com/scim/v2/Groups", {
      method: "POST",
      headers: scimHeaders,
      body: JSON.stringify({
        schemas: ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        displayName: "Ops Team",
        members: [{ value: targetUser.id }, { value: "usr_demo_admin" }],
      }),
    });
    expect(grpRes.status).toBe(201);
    const { id: groupId } = (await grpRes.json()) as { id: string };

    // Map group -> role: helpdesk, mailbox: mbx_demo_admin, calendar: calId, address_book: abId
    for (const mapping of [
      { scimGroupId: groupId, targetType: "role", targetId: "helpdesk", permission: "assign" },
      {
        scimGroupId: groupId,
        targetType: "mailbox",
        targetId: "mbx_demo_admin",
        permission: "read",
      },
      { scimGroupId: groupId, targetType: "calendar", targetId: calId, permission: "write" },
      { scimGroupId: groupId, targetType: "address_book", targetId: abId, permission: "write" },
    ]) {
      const mRes = await api.request("https://tower.example.com/api/v1/admin/scim/mappings", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(mapping),
      });
      expect(mRes.status).toBe(201);
    }

    // Verify all 4 target grants were applied, and bootstrap admin kept super_admin
    expect((await authRepo.getUserById(targetUser.id))?.role).toBe("helpdesk");
    expect((await authRepo.getUserById("usr_demo_admin"))?.role).toBe("super_admin");
    expect(
      await db
        .prepare(
          "SELECT permission FROM mailbox_grants WHERE mailbox_id = 'mbx_demo_admin' AND grantee_id = ?",
        )
        .bind(targetUser.id)
        .first<{ permission: string }>(),
    ).toEqual({ permission: "read" });
    expect(
      await db
        .prepare("SELECT permission FROM calendar_grants WHERE calendar_id = ? AND grantee_id = ?")
        .bind(calId, targetUser.id)
        .first<{ permission: string }>(),
    ).toEqual({ permission: "write" });
    expect(
      await db
        .prepare(
          "SELECT permission FROM address_book_grants WHERE address_book_id = ? AND grantee_id = ?",
        )
        .bind(abId, targetUser.id)
        .first<{ permission: string }>(),
    ).toEqual({ permission: "write" });

    // Remove targetUser via PATCH -> grants revoked and role demoted back to user; bootstrap admin unaffected
    const patchRes = await api.request(`https://tower.example.com/scim/v2/Groups/${groupId}`, {
      method: "PATCH",
      headers: scimHeaders,
      body: JSON.stringify({
        schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        Operations: [{ op: "remove", path: `members[value eq "${targetUser.id}"]` }],
      }),
    });
    expect(patchRes.status).toBe(200);
    expect((await authRepo.getUserById(targetUser.id))?.role).toBe("user");
    expect(
      await db
        .prepare("SELECT id FROM calendar_grants WHERE calendar_id = ? AND grantee_id = ?")
        .bind(calId, targetUser.id)
        .first(),
    ).toBeNull();
    expect(
      await db
        .prepare("SELECT id FROM address_book_grants WHERE address_book_id = ? AND grantee_id = ?")
        .bind(abId, targetUser.id)
        .first(),
    ).toBeNull();

    // Deleting group leaves bootstrap admin as super_admin
    const delGrpRes = await api.request(`https://tower.example.com/scim/v2/Groups/${groupId}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${scimToken}` },
    });
    expect(delGrpRes.status).toBe(204);
    expect((await authRepo.getUserById("usr_demo_admin"))?.role).toBe("super_admin");
  });

  it("enforces device_password Bearer rejection, disabled mailbox rejection, canViewPrivateBcc hardening, agent collectionGrants, KEK ring DEK unwrap, and view mappers", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    let env: TestTowerEnv = {
      TOWER_KEK_PRIMARY: "dek-kek-v1-secret-material-999999",
    };
    const api = createTowerApi(() => env, { db });
    const runtime = new TowerRuntime(() => env, { db });
    const repos = await runtime.getRepos();
    expect(repos).not.toBeNull();
    if (!repos) return;

    // 1. device_password rejected as Bearer on /api/v1/*, accepted as Basic on /jmap/session
    const devKeyRes = await api.request("https://tower.example.com/api/v1/connections/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Mail Client Device Password",
        kind: "device_password",
        scopes: ["jmap:access", "mail:read"],
        mailboxAllowlist: ["mbx_demo_admin"],
      }),
    });
    expect(devKeyRes.status).toBe(201);
    const { secret: devSecret } = (await devKeyRes.json()) as { secret: string };

    const bearerAttempt = await api.request("https://tower.example.com/api/v1/auth/me", {
      headers: { Authorization: `Bearer ${devSecret}` },
    });
    expect(bearerAttempt.status).toBe(401);

    const basicJmap = await api.request("https://tower.example.com/jmap/session", {
      headers: { Authorization: `Basic ${btoa(`admin@tower.local:${devSecret}`)}` },
    });
    expect(basicJmap.status).toBe(200);

    // 2. Disabled mailbox rejected by resolveAuthorizedMailbox unless allowDisabledAdminOverride=true
    const adminUser = await repos.auth.getUserById("usr_demo_admin");
    expect(adminUser).not.toBeNull();
    if (!adminUser) return;
    const adminActor = {
      kind: "session" as const,
      user: adminUser,
      scopes: new Set(["mail:read", "mail:write", "compliance:read"]),
      mailboxAllowlist: null,
      collectionGrants: null,
      mfaMethods: ["pwd"],
    };

    await db.prepare("UPDATE mailboxes SET disabled = 1 WHERE id = 'mbx_demo_admin'").run();
    const disabledCheck = await resolveAuthorizedMailbox(
      repos,
      adminActor,
      "mbx_demo_admin",
      "read",
    );
    expect(disabledCheck.status).toBe(403);
    const overrideCheck = await resolveAuthorizedMailbox(
      repos,
      adminActor,
      "mbx_demo_admin",
      "read",
      {
        allowDisabledAdminOverride: true,
      },
    );
    expect(overrideCheck.mailbox?.id).toBe("mbx_demo_admin");
    await db.prepare("UPDATE mailboxes SET disabled = 0 WHERE id = 'mbx_demo_admin'").run();

    // 3. canViewPrivateBcc removes ambient admin bypass on normal reads
    const secondUser = await repos.auth.createUser({
      email: "alice-bcc@tower.local",
      displayName: "Alice BCC",
      role: "user",
    });
    const domains = await repos.mail.listDomains();
    const aliceMbx = await repos.mail.createMailbox({
      ownerUserId: secondUser.id,
      domainId: domains[0]?.id ?? "dom_demo",
      domainHostname: domains[0]?.hostname ?? "tower.local",
      localPart: "alice-bcc",
      displayName: "Alice BCC",
      kind: "personal",
    });
    expect(await canViewPrivateBcc(repos, adminActor, aliceMbx.id, false)).toBe(false);
    expect(
      await canViewPrivateBcc(repos, adminActor, aliceMbx.id, false, { complianceContext: true }),
    ).toBe(true);

    // 4. KEK ring unwraps mailbox DEK sealed under TOWER_KEK_PREVIOUS after rotation
    const dekV1 = await runtime.getOrCreateMailboxDek(repos, aliceMbx.id);
    env = {
      TOWER_KEK_PRIMARY: "dek-kek-v2-secret-material-888888",
      TOWER_KEK_PREVIOUS: "dek-kek-v1-secret-material-999999",
    };
    const rotatedRuntime = new TowerRuntime(() => env, { db });
    const rotatedRepos = await rotatedRuntime.getRepos();
    expect(rotatedRepos).not.toBeNull();
    if (rotatedRepos) {
      const unwrappedAfterRotation = await rotatedRuntime.getOrCreateMailboxDek(
        rotatedRepos,
        aliceMbx.id,
      );
      expect(unwrappedAfterRotation).toBe(dekV1);
    }

    // 5. Agent credential collection_grants_json hydration
    const agent = await repos.chat.createAgentIdentity({
      handle: "cal-bot",
      displayName: "Cal Bot",
      description: "Calendar assistant",
      sponsorUserId: "usr_demo_admin",
    });
    const agentSecret = "agk_e1_test_secret_token_0123456789";
    await db
      .prepare(
        `INSERT INTO agent_credentials (
           id, agent_id, name, prefix, secret_hash, scopes_json, collection_grants_json, created_at
         ) VALUES (?, ?, 'Cal Key', 'agk_e1', ?, ?, ?, ?)`,
      )
      .bind(
        createId("agc"),
        agent.id,
        await sha256Hex(agentSecret),
        JSON.stringify(["calendar:read"]),
        JSON.stringify({ cal_custom_1: "read" }),
        nowIso(),
      )
      .run();
    const fakeCtx = {
      req: {
        url: "https://tower.example.com/api/v1/auth/me",
        method: "GET",
        header: (name: string) =>
          name.toLowerCase() === "authorization" ? `Bearer ${agentSecret}` : undefined,
      },
    } as Parameters<TowerRuntime["resolveActor"]>[0];
    const agentActor = await runtime.resolveActor(fakeCtx, repos);
    expect(agentActor?.kind).toBe("agent");
    expect(agentActor?.collectionGrants).toEqual({ cal_custom_1: "read" });

    // 6. View mappers include all new fields
    const mappedEvent = mapEventToView({
      id: "evt_1",
      calendarId: "cal_1",
      ownerUserId: "usr_1",
      uid: "uid-1",
      title: "Standup",
      startsAt: "2026-12-01T10:00:00.000Z",
      endsAt: "2026-12-01T10:30:00.000Z",
      allDay: false,
      timezone: "America/Chicago",
      rrule: "FREQ=DAILY",
      exdates: ["2026-12-02T10:00:00.000Z"],
      location: "Room A",
      description: "Daily sync",
      privacy: "private",
      hideGuestList: true,
      attendees: [],
      meetingId: null,
      etag: '"e1"',
      createdAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    expect(mappedEvent.calendarId).toBe("cal_1");
    expect(mappedEvent.allDay).toBe(false);
    expect(mappedEvent.timezone).toBe("America/Chicago");
    expect(mappedEvent.rrule).toBe("FREQ=DAILY");
    expect(mappedEvent.exdates).toEqual(["2026-12-02T10:00:00.000Z"]);
    expect(mappedEvent.privacy).toBe("private");
    expect(mappedEvent.hideGuestList).toBe(true);

    const mappedChat = mapChatMessageToView(
      {
        id: "msg_1",
        channelId: "ch_1",
        threadRootId: null,
        authorId: "usr_1",
        authorName: "Alice",
        authorHandle: "alice",
        authorType: "human",
        body: "edited hello",
        attachments: [],
        pinned: false,
        alsoSendToChannel: false,
        editedAt: "2026-12-01T10:05:00.000Z",
        deletedAt: null,
        createdAt: "2026-12-01T10:00:00.000Z",
        reactions: [],
        replyCount: 0,
      },
      "usr_1",
    );
    expect(mappedChat.editedAt).toBe("2026-12-01T10:05:00.000Z");

    const mappedAgent = mapAgentToView(
      {
        ...agent,
        webhookUrl: "https://hooks.example.com/agent",
        joinedChannels: [],
      },
      "Admin",
    );
    expect(mappedAgent.webhookUrl).toBe("https://hooks.example.com/agent");

    const mappedMeeting = mapMeetingToView({
      id: "mtg_1",
      title: "Board",
      hostUserId: "usr_1",
      channelId: null,
      calendarEventId: null,
      provider: "cloudflare-sfu-turn",
      providerMeetingId: null,
      providerClaimExpiresAt: null,
      status: "live",
      waitingRoomEnabled: true,
      allowGuests: false,
      recordingEnabled: false,
      // Carried onto MeetingRoomView so a joiner can seed the "AI transcription
      // is active" consent notice straight from the room row.
      transcriptionEnabled: true,
      locked: true,
      passcodeHash: "abc123",
      createdAt: "2026-12-01T10:00:00.000Z",
      endedAt: null,
      participants: [],
    } as Parameters<typeof mapMeetingToView>[0]);
    expect(mappedMeeting.locked).toBe(true);
    expect(mappedMeeting.hasPasscode).toBe(true);
    expect(mappedMeeting.transcriptionEnabled).toBe(true);
  });

  it("Pass 7 G1: enforces SCIM super_admin/mail_admin ceiling at API and repository layers", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });
    const authRepo = new AuthRepository(db);

    const regularUser = await authRepo.createUser({
      email: "scim-regular@example.com",
      displayName: "Regular User",
      role: "user",
      idpManaged: true,
    });
    const mailAdminUser = await authRepo.createUser({
      email: "scim-mail-admin@example.com",
      displayName: "Mail Admin User",
      role: "mail_admin",
      idpManaged: true,
    });
    const nonBootstrapSuperAdmin = await authRepo.createUser({
      email: "scim-super-admin@example.com",
      displayName: "Non-Bootstrap Super Admin",
      role: "super_admin",
      idpManaged: true,
    });

    const grp = await authRepo.createScimGroup({
      displayName: "Privileged Test Group",
      members: [regularUser.id, mailAdminUser.id, nonBootstrapSuperAdmin.id],
    });

    // 1. API rejects super_admin and mail_admin role mappings with 403 PRIVILEGED_ROLE_SCIM_FORBIDDEN
    for (const forbiddenRole of ["super_admin", "mail_admin"]) {
      const res = await api.request("https://tower.example.com/api/v1/admin/scim/mappings", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scimGroupId: grp.id,
          targetType: "role",
          targetId: forbiddenRole,
          permission: "assign",
        }),
      });
      expect(res.status).toBe(403);
      const body = (await res.json()) as { code?: string };
      expect(body.code).toBe("PRIVILEGED_ROLE_SCIM_FORBIDDEN");
    }

    // 2. Repository createScimGroupMapping also rejects super_admin/mail_admin directly
    await expect(
      authRepo.createScimGroupMapping({
        scimGroupId: grp.id,
        targetType: "role",
        targetId: "super_admin",
        permission: "assign",
      }),
    ).rejects.toThrow(/PRIVILEGED_ROLE_SCIM_FORBIDDEN/);

    // 3. Even if a super_admin or mail_admin mapping row exists in DB, reconcileScimRolesForUsers ignores it
    //    and NEVER modifies existing super_admin, mail_admin, or is_bootstrap_admin users
    await db
      .prepare(
        `INSERT INTO scim_group_mappings (id, scim_group_id, target_type, target_id, permission, created_at)
         VALUES ('sgm_injected_sa', ?, 'role', 'super_admin', 'assign', ?),
                ('sgm_injected_ma', ?, 'role', 'mail_admin', 'assign', ?)`,
      )
      .bind(grp.id, nowIso(), grp.id, nowIso())
      .run();

    await authRepo.reconcileScimGrantsForGroup(grp.id, "usr_demo_admin");
    await authRepo.reconcileScimRolesForUsers(
      [regularUser.id, mailAdminUser.id, nonBootstrapSuperAdmin.id],
      true,
    );

    expect((await authRepo.getUserById(regularUser.id))?.role).toBe("user");
    expect((await authRepo.getUserById(mailAdminUser.id))?.role).toBe("mail_admin");
    expect((await authRepo.getUserById(nonBootstrapSuperAdmin.id))?.role).toBe("super_admin");

    // 4. Adding a permitted helpdesk mapping upgrades regularUser ONLY, leaving mail_admin and super_admin untouched
    await authRepo.createScimGroupMapping({
      scimGroupId: grp.id,
      targetType: "role",
      targetId: "helpdesk",
      permission: "assign",
    });
    await authRepo.reconcileScimGrantsForGroup(grp.id, "usr_demo_admin");
    expect((await authRepo.getUserById(regularUser.id))?.role).toBe("helpdesk");
    expect((await authRepo.getUserById(mailAdminUser.id))?.role).toBe("mail_admin");
    expect((await authRepo.getUserById(nonBootstrapSuperAdmin.id))?.role).toBe("super_admin");
  });

  it("Pass 7 G1: binds step-up allowedMethods/session/action and kills backup_download_tickets on emergency revoke-all", async () => {
    const db = createLocalD1Database({ migrate: true });
    const env: TestTowerEnv = {
      TOWER_BOOTSTRAP_SECRET: "g1-stepup-bootstrap-secret-123456",
      TOWER_KEK_PRIMARY: "g1-stepup-kek-primary-material-01",
      TOWER_STRICT_AUTH: "true",
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });
    const authRepo = new AuthRepository(db);

    // Bootstrap super_admin and enroll TOTP
    const bootRes = await api.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "stepup-admin@example.com",
        displayName: "StepUp Admin",
        password: "AdminPassword!2026",
        bootstrapSecret: env.TOWER_BOOTSTRAP_SECRET,
      }),
    });
    expect(bootRes.status).toBe(201);
    const session1Cookie = extractCookie(bootRes);
    const { user: adminUser } = (await bootRes.json()) as { user: { id: string } };

    // Enroll and activate TOTP
    const enrollRes = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/enroll", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: session1Cookie },
      body: JSON.stringify({}),
    });
    expect(enrollRes.status).toBe(200);
    const { secretBase32 } = (await enrollRes.json()) as { secretBase32: string };
    const totpSecretBytes = base32Decode(secretBase32);
    const baseNowMs = Date.now();
    const enrollCode = await generateTotpCode(totpSecretBytes, baseNowMs - 30_000);
    const activateRes = await api.request(
      "https://tower.example.com/api/v1/auth/mfa/totp/confirm",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: session1Cookie },
        body: JSON.stringify({ code: enrollCode }),
      },
    );
    expect(activateRes.status).toBe(200);

    // Second independent session for the same admin
    const login2 = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "stepup-admin@example.com", password: "AdminPassword!2026" }),
    });
    expect(login2.status).toBe(200);
    const { loginTicketId } = (await login2.json()) as { loginTicketId: string };
    const mfaLoginRes = await api.request("https://tower.example.com/api/v1/auth/login/mfa", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        loginTicketId,
        method: "totp",
        code: await generateTotpCode(totpSecretBytes, baseNowMs),
      }),
    });
    expect(mfaLoginRes.status).toBe(200);
    const session2Cookie = extractCookie(mfaLoginRes);

    // 1. step-up/begin for emergency_revoke_all with TOTP enrolled disallows "password"
    const beginRes = await api.request("https://tower.example.com/api/v1/auth/step-up/begin", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: session1Cookie },
      body: JSON.stringify({ action: "emergency_revoke_all" }),
    });
    expect(beginRes.status).toBe(201);
    const beginJson = (await beginRes.json()) as {
      challengeId: string;
      allowedMethods: string[];
    };
    expect(beginJson.allowedMethods).toEqual(["totp"]);
    expect(beginJson.allowedMethods).not.toContain("password");

    // 2. step-up/verify rejects disallowed "password" method with 403 STEP_UP_METHOD_NOT_ALLOWED
    const badMethodRes = await api.request("https://tower.example.com/api/v1/auth/step-up/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: session1Cookie },
      body: JSON.stringify({
        challengeId: beginJson.challengeId,
        method: "password",
        password: "AdminPassword!2026",
      }),
    });
    expect(badMethodRes.status).toBe(403);
    expect(((await badMethodRes.json()) as { code?: string }).code).toBe(
      "STEP_UP_METHOD_NOT_ALLOWED",
    );

    // 3. Verify step-up with TOTP on session1
    const totpVerifyRes = await api.request(
      "https://tower.example.com/api/v1/auth/step-up/verify",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: session1Cookie },
        body: JSON.stringify({
          challengeId: beginJson.challengeId,
          method: "totp",
          code: await generateTotpCode(totpSecretBytes, baseNowMs + 30_000),
        }),
      },
    );
    expect(totpVerifyRes.status).toBe(200);

    // 4. Cross-session proof replay on session2 is rejected (403 INVALID_STEP_UP_PROOF)
    const crossSessionKill = await api.request(
      "https://tower.example.com/api/v1/admin/emergency/revoke-all",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: session2Cookie },
        body: JSON.stringify({
          stepUpProofId: beginJson.challengeId,
          keepCurrentSession: true,
        }),
      },
    );
    expect(crossSessionKill.status).toBe(403);

    // 5. Synthesized password-verified proof for MFA-enrolled admin is rejected by both API and consumeStepUpProof
    const s1 = await db
      .prepare(
        "SELECT id FROM sessions WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at ASC LIMIT 1",
      )
      .bind(adminUser.id)
      .first<{ id: string }>();
    expect(s1).toBeTruthy();
    if (s1) {
      const pwdProof = await authRepo.createStepUpChallenge(
        adminUser.id,
        s1.id,
        "emergency_revoke_all",
        300,
      );
      await authRepo.markStepUpVerified(pwdProof.id, adminUser.id, "password");
      const pwdProofKill = await api.request(
        "https://tower.example.com/api/v1/admin/emergency/revoke-all",
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: session1Cookie },
          body: JSON.stringify({
            stepUpProofId: pwdProof.id,
            keepCurrentSession: true,
          }),
        },
      );
      expect(pwdProofKill.status).toBe(403);
      expect(
        await authRepo.consumeStepUpProof(pwdProof.id, adminUser.id, "emergency_revoke_all", {
          sessionId: s1.id,
          allowedMethods: ["passkey", "totp"],
        }),
      ).toBe(false);
    }

    // 6. Seed an active backup_download_ticket, execute valid session1 emergency revoke-all, verify ticket is killed
    const ticketId = createId("bdt");
    await db
      .prepare(
        `INSERT INTO backup_download_tickets (id, backup_id, user_id, token_hash, expires_at, consumed_at, created_at)
         VALUES (?, 'bkp_1', ?, ?, ?, NULL, ?)`,
      )
      .bind(
        ticketId,
        adminUser.id,
        await sha256Hex("raw-backup-ticket-secret-01"),
        new Date(Date.now() + 300_000).toISOString(),
        nowIso(),
      )
      .run();

    const validKill = await api.request(
      "https://tower.example.com/api/v1/admin/emergency/revoke-all",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: session1Cookie },
        body: JSON.stringify({
          stepUpProofId: beginJson.challengeId,
          keepCurrentSession: true,
        }),
      },
    );
    expect(validKill.status).toBe(200);
    const validKillJson = (await validKill.json()) as {
      ok: boolean;
      backupDownloadTicketsRevoked: number;
    };
    expect(validKillJson.ok).toBe(true);
    expect(validKillJson.backupDownloadTicketsRevoked).toBe(1);

    const killedTicket = await db
      .prepare("SELECT consumed_at FROM backup_download_tickets WHERE id = ?")
      .bind(ticketId)
      .first<{ consumed_at: string | null }>();
    expect(killedTicket?.consumed_at).not.toBeNull();
  });

  it("Pass 7 G1: hardens break-glass IP reset with D1 rate limiting, header fallback, passkey-only fail-closed, and atomic reset", async () => {
    const db = createLocalD1Database({ migrate: true });
    const env: TestTowerEnv = {
      TOWER_BOOTSTRAP_SECRET: "g1-break-glass-secret-0123456789",
      TOWER_KEK_PRIMARY: "g1-break-glass-kek-material-0001",
      TOWER_STRICT_AUTH: "true",
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });
    const authRepo = new AuthRepository(db);

    const pwdAdmin = await authRepo.createUser({
      email: "bg-admin@example.com",
      displayName: "BG Admin",
      passwordHash: await hashPassword("BreakGlassPass!2026"),
      role: "super_admin",
      isBootstrapAdmin: true,
    });
    const passkeyOnlyAdmin = await authRepo.createUser({
      email: "bg-passkey@example.com",
      displayName: "Passkey Only Admin",
      passwordHash: null,
      role: "super_admin",
      isBootstrapAdmin: true,
    });

    await authRepo.createIpAllowlist({
      scopeType: "org",
      scopeId: "",
      cidr: "203.0.113.0/24",
      description: "Old Office",
      enabled: true,
      createdByUserId: pwdAdmin.id,
    });
    await authRepo.createIpAllowlist({
      scopeType: "admin",
      scopeId: "",
      cidr: "203.0.113.10/32",
      description: "Old Admin",
      enabled: true,
      createdByUserId: pwdAdmin.id,
    });

    // 1. Passkey-only bootstrap admin fails closed with 403 BREAK_GLASS_PASSWORD_REQUIRED
    const pkOnlyRes = await api.request(
      "https://tower.example.com/api/v1/admin/break-glass/ip-reset",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.10",
        },
        body: JSON.stringify({
          bootstrapSecret: env.TOWER_BOOTSTRAP_SECRET,
          email: passkeyOnlyAdmin.email,
        }),
      },
    );
    expect(pkOnlyRes.status).toBe(403);
    expect(((await pkOnlyRes.json()) as { code?: string }).code).toBe(
      "BREAK_GLASS_PASSWORD_REQUIRED",
    );

    // 2. X-Tower-Bootstrap-Secret header does NOT override a wrong JSON bootstrapSecret
    const jsonWinsRes = await api.request(
      "https://tower.example.com/api/v1/admin/break-glass/ip-reset",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.11",
          "X-Tower-Bootstrap-Secret": env.TOWER_BOOTSTRAP_SECRET ?? "",
        },
        body: JSON.stringify({
          bootstrapSecret: "wrong-json-secret",
          email: pwdAdmin.email,
          password: "BreakGlassPass!2026",
        }),
      },
    );
    expect(jsonWinsRes.status).toBe(403);

    // 3. X-Tower-Bootstrap-Secret header works as fallback when JSON bootstrapSecret is omitted,
    //    and atomically clears old org/admin rules + inserts replacement CIDR
    const headerFallbackRes = await api.request(
      "https://tower.example.com/api/v1/admin/break-glass/ip-reset",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.12",
          "X-Tower-Bootstrap-Secret": env.TOWER_BOOTSTRAP_SECRET ?? "",
        },
        body: JSON.stringify({
          email: pwdAdmin.email,
          password: "BreakGlassPass!2026",
          allowCidr: "198.51.100.0/24",
        }),
      },
    );
    expect(headerFallbackRes.status).toBe(200);
    const resetBody = (await headerFallbackRes.json()) as {
      ok: boolean;
      clearedCount: number;
      addedCidr: string | null;
    };
    expect(resetBody.ok).toBe(true);
    expect(resetBody.clearedCount).toBe(2);
    expect(resetBody.addedCidr).toBe("198.51.100.0/24");

    const rulesAfter = await authRepo.listIpAllowlists();
    expect(rulesAfter).toHaveLength(1);
    expect(rulesAfter[0]?.cidr).toBe("198.51.100.0/24");
    expect(rulesAfter[0]?.scopeType).toBe("org");

    // 4. Rate limit by IP triggers 429 with Retry-After after 5 attempts
    for (let i = 0; i < 5; i++) {
      const r = await api.request("https://tower.example.com/api/v1/admin/break-glass/ip-reset", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.99",
        },
        body: JSON.stringify({
          bootstrapSecret: "wrong-secret",
          email: `spray-${i}@example.com`,
          password: "wrong",
        }),
      });
      expect(r.status).toBe(403);
    }
    const rateLimitedIp = await api.request(
      "https://tower.example.com/api/v1/admin/break-glass/ip-reset",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.99",
        },
        body: JSON.stringify({
          bootstrapSecret: env.TOWER_BOOTSTRAP_SECRET,
          email: pwdAdmin.email,
          password: "BreakGlassPass!2026",
        }),
      },
    );
    expect(rateLimitedIp.status).toBe(429);
    expect(Number(rateLimitedIp.headers.get("retry-after") ?? "0")).toBeGreaterThan(0);

    // 5. Rate limit by account email across rotating IPs triggers 429 with Retry-After
    for (let i = 0; i < 3; i++) {
      // pwdAdmin already had 2 attempts above (jsonWinsRes + headerFallbackRes); 3 more hits 5
      await api.request("https://tower.example.com/api/v1/admin/break-glass/ip-reset", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": `198.51.100.${200 + i}`,
        },
        body: JSON.stringify({
          bootstrapSecret: "wrong-secret",
          email: pwdAdmin.email,
          password: "wrong",
        }),
      });
    }
    const rateLimitedEmail = await api.request(
      "https://tower.example.com/api/v1/admin/break-glass/ip-reset",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "CF-Connecting-IP": "198.51.100.250",
        },
        body: JSON.stringify({
          bootstrapSecret: env.TOWER_BOOTSTRAP_SECRET,
          email: pwdAdmin.email,
          password: "BreakGlassPass!2026",
        }),
      },
    );
    expect(rateLimitedEmail.status).toBe(429);
    expect(Number(rateLimitedEmail.headers.get("retry-after") ?? "0")).toBeGreaterThan(0);
  });

  it("Pass 7 G1: enforces confidential OAuth client secret provisioning on PATCH upgrade and fail-closed token exchange", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });

    // 1. Create a public OIDC app (no secret)
    const createRes = await api.request("https://tower.example.com/api/v1/idp/apps", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Upgradable OAuth App",
        protocol: "oidc",
        clientType: "public",
        redirectUris: ["https://upgrade.example.com/cb"],
        allowedGrants: ["authorization_code", "refresh_token"],
        allowedScopes: ["openid", "profile", "email", "offline_access"],
        mfaPolicy: "optional",
      }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      app: { id: string };
      clientId: string;
      clientSecret?: string;
    };
    expect(created.clientSecret).toBeUndefined();

    // 2. Upgrade public -> confidential via PATCH auto-provisions & returns clientSecret once
    const patchRes = await api.request(
      `https://tower.example.com/api/v1/idp/apps/${created.app.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ clientType: "confidential" }),
      },
    );
    expect(patchRes.status).toBe(200);
    const patched = (await patchRes.json()) as { clientSecret?: string };
    expect(patched.clientSecret).toMatch(/^cs_/);
    const provisionedSecret = patched.clientSecret ?? "";

    // Subsequent PATCH keeping confidential does NOT re-expose or overwrite clientSecret
    const patch2Res = await api.request(
      `https://tower.example.com/api/v1/idp/apps/${created.app.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ description: "Updated desc" }),
      },
    );
    expect(patch2Res.status).toBe(200);
    expect(((await patch2Res.json()) as { clientSecret?: string }).clientSecret).toBeUndefined();

    // 3. Exchange auth code without secret -> 401 invalid_client; with provisioned secret -> 200
    const verifier = "g1-confidential-pkce-verifier-0123456789abcdef0123456789";
    const challenge = await computePkceS256Challenge(verifier);
    const authzRes = await api.request("https://tower.example.com/oauth/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: created.clientId,
        redirect_uri: "https://upgrade.example.com/cb",
        response_type: "code",
        scope: "openid profile offline_access",
        code_challenge: challenge,
        code_challenge_method: "S256",
        consentApproved: true,
      }),
    });
    expect(authzRes.status).toBe(200);
    const { code } = (await authzRes.json()) as { code: string };

    const missingSecretCode = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        client_id: created.clientId,
        redirect_uri: "https://upgrade.example.com/cb",
        code,
        code_verifier: verifier,
      }),
    });
    expect(missingSecretCode.status).toBe(401);

    const okCode = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        client_id: created.clientId,
        client_secret: provisionedSecret,
        redirect_uri: "https://upgrade.example.com/cb",
        code,
        code_verifier: verifier,
      }),
    });
    expect(okCode.status).toBe(200);
    const { refresh_token: refreshToken } = (await okCode.json()) as { refresh_token: string };
    expect(refreshToken).toBeTruthy();

    // 4. Refresh token without secret -> 401; with valid secret -> 200
    const missingSecretRefresh = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "refresh_token",
        client_id: created.clientId,
        refresh_token: refreshToken,
      }),
    });
    expect(missingSecretRefresh.status).toBe(401);

    // 5. Even if DB row for confidential client has NULL client_secret_envelope_json, fail closed with 401!
    await db
      .prepare("UPDATE idp_applications SET client_secret_envelope_json = NULL WHERE id = ?")
      .bind(created.app.id)
      .run();
    const nullSecretRefresh = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "refresh_token",
        client_id: created.clientId,
        client_secret: provisionedSecret,
        refresh_token: refreshToken,
      }),
    });
    expect(nullSecretRefresh.status).toBe(401);
  });

  it("Pass 7 G1: supports DAV audience in resolveActor with IP allowlist and live consent collectionGrants, and aligns SAML SP metadata", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });
    const runtime = new TowerRuntime(() => ({}), { db });
    const repos = await runtime.getRepos();
    expect(repos).not.toBeNull();
    if (!repos) return;

    // 1. SAML SP metadata matches exact entityID and ACS URL emitted by /saml/sso/:providerId/start
    const samlProvRes = await api.request("https://tower.example.com/api/v1/admin/upstream-sso", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Okta SAML SP Align",
        protocol: "saml2",
        issuerUrl: "https://idp.okta.example.com/app/saml",
        samlCerts: [
          "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END CERTIFICATE-----",
        ],
      }),
    });
    expect(samlProvRes.status).toBe(201);
    const { provider } = (await samlProvRes.json()) as { provider: { id: string } };
    const expectedAcs = `https://tower.example.com/saml/sso/${provider.id}/acs`;
    const expectedEntityId = "https://tower.example.com/saml/metadata";

    for (const metaUrl of [
      "https://tower.example.com/saml/sp/metadata",
      `https://tower.example.com/saml/sp/metadata?providerId=${provider.id}`,
      `https://tower.example.com/saml/sp/metadata/${provider.id}`,
    ]) {
      const metaRes = await api.request(metaUrl);
      expect(metaRes.status).toBe(200);
      const xml = await metaRes.text();
      expect(xml).toContain(`entityID="${expectedEntityId}"`);
      expect(xml).toContain(`Location="${expectedAcs}"`);
    }

    const startRes = await api.request(`https://tower.example.com/saml/sso/${provider.id}/start`, {
      redirect: "manual",
    });
    expect(startRes.status).toBe(302);
    const locUrl = new URL(startRes.headers.get("location") ?? "");
    expect(locUrl.searchParams.get("SAMLRequest")).toBeTruthy();

    // 2. resolveActor with allowedAudience: "dav" enforces DAV audience, IP allowlist, and live consent collectionGrants
    const davApp = await repos.ops.createIdpApp({
      name: "DAV OAuth Client",
      slug: "dav-oauth-client",
      protocol: "oidc",
      clientId: "cid_dav_test",
      redirectUris: ["https://dav.example.com/cb"],
      allowedGrants: ["authorization_code"],
      allowedScopes: ["dav:access", "calendar:read", "calendar:write"],
      mfaPolicy: "optional",
    });
    const rawDavToken = "at_g1_dav_token_0123456789abcdef";
    const rawMcpToken = "at_g1_mcp_token_0123456789abcdef";
    const futureExp = new Date(Date.now() + 3600_000).toISOString();

    await repos.auth.recordIdpConsent({
      appId: davApp.id,
      userId: "usr_demo_admin",
      scopes: ["dav:access", "calendar:read", "calendar:write"],
      audience: "https://tower.example.com/dav",
      mailboxAllowlist: [],
      collectionGrants: { cal_1: "read" },
    });
    await repos.auth.createIdpToken({
      appId: davApp.id,
      userId: "usr_demo_admin",
      tokenType: "access",
      tokenHash: await sha256Hex(rawDavToken),
      familyId: createId("fam"),
      audience: "https://tower.example.com/dav",
      scopes: ["dav:access", "calendar:read", "calendar:write"],
      mailboxAllowlist: [],
      collectionGrants: { cal_1: "write", cal_2: "write" },
      expiresAt: futureExp,
    });
    await repos.auth.createIdpToken({
      appId: davApp.id,
      userId: "usr_demo_admin",
      tokenType: "access",
      tokenHash: await sha256Hex(rawMcpToken),
      familyId: createId("fam"),
      audience: "https://tower.example.com/mcp",
      scopes: ["dav:access", "calendar:read"],
      mailboxAllowlist: [],
      collectionGrants: { cal_1: "read" },
      expiresAt: futureExp,
    });

    const makeCtx = (token: string, ip = "203.0.113.5") =>
      ({
        req: {
          url: "https://tower.example.com/dav/calendars/",
          method: "PROPFIND",
          header: (name: string) => {
            const lower = name.toLowerCase();
            if (lower === "authorization") return `Bearer ${token}`;
            if (lower === "cf-connecting-ip") return ip;
            return undefined;
          },
        },
      }) as Parameters<TowerRuntime["resolveActor"]>[0];

    const davActor = await runtime.resolveActor(makeCtx(rawDavToken), repos, {
      allowedAudience: "dav",
    });
    expect(davActor?.kind).toBe("oauth");
    // Live consent narrows cal_1 from write->read and drops cal_2!
    expect(davActor?.collectionGrants).toEqual({ cal_1: "read" });

    // MCP token rejected on DAV audience with INVALID_AUDIENCE
    await expect(
      runtime.resolveActor(makeCtx(rawMcpToken), repos, { allowedAudience: "dav" }),
    ).rejects.toMatchObject({ status: 401, code: "INVALID_AUDIENCE" });

    // Global org IP allowlist blocks DAV OAuth actor from untrusted IP
    await repos.auth.createIpAllowlist({
      scopeType: "org",
      scopeId: "",
      cidr: "203.0.113.0/24",
      description: "Corp VPN",
      enabled: true,
      createdByUserId: "usr_demo_admin",
    });
    await expect(
      runtime.resolveActor(makeCtx(rawDavToken, "198.51.100.77"), repos, {
        allowedAudience: "dav",
      }),
    ).rejects.toMatchObject({ status: 403, code: "IP_ALLOWLIST_DENIED" });
  });

  it("auto-wires default resend transport on bootstrap when RESEND_API_KEY is bound and dispatches recovery-email OTP", async () => {
    const db = createLocalD1Database({ migrate: true });
    const queuedMessages: unknown[] = [];
    const env: TestTowerEnv = {
      TOWER_BOOTSTRAP_SECRET: "r2-bootstrap-secret-resend-1234",
      TOWER_KEK_PRIMARY: "r2-primary-kek-material-0001",
      TOWER_STRICT_AUTH: "true",
      RESEND_API_KEY: "re_test_bootstrap_key_123456",
      OUTBOUND_MAIL_QUEUE: {
        async send(message: unknown) {
          queuedMessages.push(message);
        },
      },
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });

    const bootRes = await api.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "founder@example.com",
        displayName: "Founder Admin",
        password: "FounderPassword!2026",
        primaryDomain: "example.com",
        bootstrapSecret: "r2-bootstrap-secret-resend-1234",
      }),
    });
    expect(bootRes.status).toBe(201);
    const bootCookie = extractCookie(bootRes);
    const bootJson = (await bootRes.json()) as {
      mailSetup: { primaryDomain: string; hasReadyOutboundTransport: boolean };
    };
    expect(bootJson.mailSetup).toEqual({
      primaryDomain: "example.com",
      hasReadyOutboundTransport: true,
    });

    const opsRepo = new IdpOpsRepository(db);
    const transports = await opsRepo.listOutboundTransports();
    expect(transports).toHaveLength(1);
    const trn = transports[0];
    expect(trn).toBeDefined();
    expect(trn?.name).toBe("Resend (Env)");
    expect(trn?.kind).toBe("resend");
    expect(trn?.secretRef).toBe("env:RESEND_API_KEY");
    expect(trn?.isDefault).toBe(true);
    expect(trn?.enabled).toBe(true);
    expect(trn?.dataResidencyAccepted).toBe(true);
    expect(trn?.secretEnvelopeJson).toBeTruthy();

    // Verify Worker-compatible secret envelope unwraps cleanly with `transport:<id>` AAD
    const kekRing = await resolveKekRing({ TOWER_KEK_PRIMARY: env.TOWER_KEK_PRIMARY });
    expect(kekRing.primary).toBeTruthy();
    const unwrapped = JSON.parse(
      await openAesGcmText(
        kekRing.primary ?? "",
        JSON.parse(trn?.secretEnvelopeJson ?? "{}") as SealedEnvelope,
        `transport:${trn?.id}`,
      ),
    ) as { apiKey?: string };
    expect(unwrapped.apiKey).toBe("re_test_bootstrap_key_123456");

    // Recovery email OTP dispatches via OUTBOUND_MAIL_QUEUE
    const recRes = await api.request("https://tower.example.com/api/v1/auth/recovery-email", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: bootCookie },
      body: JSON.stringify({ recoveryEmail: "backup@personal.org" }),
    });
    expect(recRes.status).toBe(200);
    const recJson = (await recRes.json()) as { ok: boolean; dispatched: boolean };
    expect(recJson.ok).toBe(true);
    expect(recJson.dispatched).toBe(true);
    expect(queuedMessages).toHaveLength(1);
    expect(queuedMessages[0]).toMatchObject({
      type: "email_otp",
      to: "backup@personal.org",
      purpose: "recovery_verify",
    });
  });

  it("leaves hasReadyOutboundTransport=false and recovery-email dispatched=false when bootstrapping without outbound providers", async () => {
    const db = createLocalD1Database({ migrate: true });
    const queuedMessages: unknown[] = [];
    const env: TestTowerEnv = {
      TOWER_BOOTSTRAP_SECRET: "r2-bootstrap-secret-none-1234",
      TOWER_KEK_PRIMARY: "r2-primary-kek-material-0002",
      TOWER_STRICT_AUTH: "true",
      OUTBOUND_MAIL_QUEUE: {
        async send(message: unknown) {
          queuedMessages.push(message);
        },
      },
    };
    const api = createTowerApi(() => env, { db, seedDemo: false });

    const bootRes = await api.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "founder@example.com",
        displayName: "Founder Admin",
        password: "FounderPassword!2026",
        primaryDomain: "example.com",
        bootstrapSecret: "r2-bootstrap-secret-none-1234",
      }),
    });
    expect(bootRes.status).toBe(201);
    const bootCookie = extractCookie(bootRes);
    const bootJson = (await bootRes.json()) as {
      mailSetup: { primaryDomain: string; hasReadyOutboundTransport: boolean };
    };
    expect(bootJson.mailSetup).toEqual({
      primaryDomain: "example.com",
      hasReadyOutboundTransport: false,
    });

    const opsRepo = new IdpOpsRepository(db);
    expect(await opsRepo.listOutboundTransports()).toHaveLength(0);

    const recRes = await api.request("https://tower.example.com/api/v1/auth/recovery-email", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: bootCookie },
      body: JSON.stringify({ recoveryEmail: "backup@personal.org" }),
    });
    expect(recRes.status).toBe(200);
    const recJson = (await recRes.json()) as { ok: boolean; dispatched: boolean };
    expect(recJson.ok).toBe(true);
    expect(recJson.dispatched).toBe(false);
    expect(queuedMessages).toHaveLength(0);
  });

  it("auto-wires edge_email (SEND_EMAIL) or aws_ses (AWS_SES_*) default transport on bootstrap", async () => {
    // 1. SEND_EMAIL binding -> edge_email
    const edgeDb = createLocalD1Database({ migrate: true });
    const edgeEnv: TestTowerEnv = {
      TOWER_BOOTSTRAP_SECRET: "r2-bootstrap-secret-edge-1234",
      TOWER_KEK_PRIMARY: "r2-primary-kek-material-0003",
      TOWER_STRICT_AUTH: "true",
      SEND_EMAIL: {
        async send() {},
      },
    };
    const edgeApi = createTowerApi(() => edgeEnv, { db: edgeDb, seedDemo: false });
    const edgeBoot = await edgeApi.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "ops@edge.example",
        displayName: "Edge Admin",
        password: "EdgePassword!2026",
        primaryDomain: "edge.example",
        bootstrapSecret: "r2-bootstrap-secret-edge-1234",
      }),
    });
    expect(edgeBoot.status).toBe(201);
    expect(
      ((await edgeBoot.json()) as { mailSetup: { hasReadyOutboundTransport: boolean } }).mailSetup
        .hasReadyOutboundTransport,
    ).toBe(true);
    const edgeTransports = await new IdpOpsRepository(edgeDb).listOutboundTransports();
    expect(edgeTransports).toHaveLength(1);
    expect(edgeTransports[0]).toMatchObject({
      name: "Cloudflare Email Service",
      kind: "edge_email",
      isDefault: true,
      enabled: true,
      dataResidencyAccepted: true,
    });

    // 2. AWS_SES_* -> aws_ses
    const sesDb = createLocalD1Database({ migrate: true });
    const sesEnv: TestTowerEnv = {
      TOWER_BOOTSTRAP_SECRET: "r2-bootstrap-secret-ses-1234",
      TOWER_KEK_PRIMARY: "r2-primary-kek-material-0004",
      TOWER_STRICT_AUTH: "true",
      AWS_SES_ACCESS_KEY_ID: "AKIA_TEST_BOOTSTRAP",
      AWS_SES_SECRET_ACCESS_KEY: "ses_secret_test_bootstrap",
      AWS_SES_REGION: "eu-west-1",
    };
    const sesApi = createTowerApi(() => sesEnv, { db: sesDb, seedDemo: false });
    const sesBoot = await sesApi.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "ops@ses.example",
        displayName: "SES Admin",
        password: "SesPassword!2026",
        primaryDomain: "ses.example",
        bootstrapSecret: "r2-bootstrap-secret-ses-1234",
      }),
    });
    expect(sesBoot.status).toBe(201);
    expect(
      ((await sesBoot.json()) as { mailSetup: { hasReadyOutboundTransport: boolean } }).mailSetup
        .hasReadyOutboundTransport,
    ).toBe(true);
    const sesTransports = await new IdpOpsRepository(sesDb).listOutboundTransports();
    expect(sesTransports).toHaveLength(1);
    const sesTrn = sesTransports[0];
    expect(sesTrn).toMatchObject({
      name: "AWS SES (Env)",
      kind: "aws_ses",
      config: { region: "eu-west-1" },
      secretRef: "env:AWS_SES",
      isDefault: true,
      enabled: true,
      dataResidencyAccepted: true,
    });
    const sesRing = await resolveKekRing({ TOWER_KEK_PRIMARY: sesEnv.TOWER_KEK_PRIMARY });
    const sesUnwrapped = JSON.parse(
      await openAesGcmText(
        sesRing.primary ?? "",
        JSON.parse(sesTrn?.secretEnvelopeJson ?? "{}") as SealedEnvelope,
        `transport:${sesTrn?.id}`,
      ),
    ) as { accessKeyId?: string; secretAccessKey?: string };
    expect(sesUnwrapped).toEqual({
      accessKeyId: "AKIA_TEST_BOOTSTRAP",
      secretAccessKey: "ses_secret_test_bootstrap",
    });
  });
});
