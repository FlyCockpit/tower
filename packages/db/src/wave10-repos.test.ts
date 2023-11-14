import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  AuthRepository,
  applyInitialMigration,
  createLocalD1Database,
  IdpOpsRepository,
  type LocalD1Database,
  MailRepository,
  sha256Hex,
} from "./index.ts";

describe("@tower/db — Wave 10 Auth, IdP, Compliance & Ops Repositories", () => {
  let db: LocalD1Database;
  let authRepo: AuthRepository;
  let mailRepo: MailRepository;
  let opsRepo: IdpOpsRepository;

  beforeEach(async () => {
    db = createLocalD1Database();
    await applyInitialMigration(db);
    authRepo = new AuthRepository(db);
    mailRepo = new MailRepository(db);
    opsRepo = new IdpOpsRepository(db);
  });

  afterEach(() => {
    db.close();
  });

  it("manages admin users, auth_generation bump on disable, and org directory filtering", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "admin@tower.local",
      displayName: "Alice Admin",
      passwordHash: "hash1",
    });
    const bob = await authRepo.createUser({
      email: "bob@tower.local",
      displayName: "Bob Builder",
      passwordHash: "hash2",
    });
    const carol = await authRepo.createUser({
      email: "carol@tower.local",
      displayName: "Carol Ops",
      passwordHash: "hash3",
    });

    expect(await authRepo.listUsers()).toHaveLength(3);
    expect(await authRepo.listUsers(2)).toHaveLength(2);

    // Update directory fields & opt-in without bumping auth_generation
    const bobUpdated = await authRepo.updateUserAdmin(bob.id, {
      displayName: "Robert Builder",
      role: "mail_admin",
      directoryOptIn: true,
      directoryFieldsJson: JSON.stringify({ department: "Engineering", title: "Staff SRE" }),
    });
    expect(bobUpdated?.displayName).toBe("Robert Builder");
    expect(bobUpdated?.role).toBe("mail_admin");
    expect(bobUpdated?.directoryOptIn).toBe(true);
    expect(bobUpdated?.directoryFields).toEqual({ department: "Engineering", title: "Staff SRE" });
    expect(bobUpdated?.authGeneration).toBe(1);

    await authRepo.updateUserAdmin(carol.id, {
      directoryOptIn: true,
      directoryFieldsJson: JSON.stringify({ department: "Security" }),
    });

    // Directory includes only non-disabled opted-in users
    expect((await authRepo.listDirectoryUsers()).map((u) => u.id)).toEqual([carol.id, bob.id]);
    expect((await authRepo.listDirectoryUsers("engineering")).map((u) => u.id)).toEqual([bob.id]);
    expect((await authRepo.listDirectoryUsers("carol")).map((u) => u.id)).toEqual([carol.id]);

    // Disabling Carol transitions disabled 0 -> 1 and bumps auth_generation + removes from directory
    const carolDisabled = await authRepo.updateUserAdmin(carol.id, { disabled: true });
    expect(carolDisabled?.disabled).toBe(true);
    expect(carolDisabled?.authGeneration).toBe(2);
    expect((await authRepo.listDirectoryUsers()).map((u) => u.id)).toEqual([bob.id]);

    // Re-updating already-disabled Carol does NOT bump auth_generation again
    const carolStillDisabled = await authRepo.updateUserAdmin(carol.id, {
      disabled: true,
      displayName: "Carol Disabled",
    });
    expect(carolStillDisabled?.authGeneration).toBe(2);
    expect(admin.authGeneration).toBe(1);
  });

  it("handles atomic invite acceptance, expiry/replay guards, and invite revocation", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "admin@tower.local",
      displayName: "Admin",
      passwordHash: "hash",
    });
    const future = new Date(Date.now() + 3600_000).toISOString();
    const past = new Date(Date.now() - 3600_000).toISOString();

    const tokenHash = await sha256Hex("invite-token-1");
    const invite = await authRepo.createInvite({
      email: "newbie@tower.local",
      displayName: "Newbie",
      role: "compliance_manager",
      tokenHash,
      invitedByUserId: admin.id,
      expiresAt: future,
    });
    expect(await authRepo.listInvites()).toHaveLength(1);
    expect((await authRepo.getInviteByTokenHash(tokenHash))?.id).toBe(invite.id);

    const acceptedUser = await authRepo.acceptInviteAtomic({
      tokenHash,
      passwordHash: "scrypt:newbie",
      recoveryEmail: "newbie-rec@example.org",
    });
    expect(acceptedUser).not.toBeNull();
    expect(acceptedUser?.email).toBe("newbie@tower.local");
    expect(acceptedUser?.role).toBe("compliance_manager");
    expect(acceptedUser?.passwordHash).toBe("scrypt:newbie");

    // Second acceptance of the same invite MUST fail atomically
    expect(
      await authRepo.acceptInviteAtomic({
        tokenHash,
        passwordHash: "scrypt:replay",
      }),
    ).toBeNull();

    // Cannot revoke an already-accepted invite
    expect(await authRepo.revokeInvite(invite.id)).toBe(false);

    // Expired invite cannot be accepted
    const expiredHash = await sha256Hex("invite-expired");
    const expiredInvite = await authRepo.createInvite({
      email: "late@tower.local",
      tokenHash: expiredHash,
      invitedByUserId: admin.id,
      expiresAt: past,
    });
    expect(await authRepo.acceptInviteAtomic({ tokenHash: expiredHash })).toBeNull();
    expect(await authRepo.revokeInvite(expiredInvite.id)).toBe(true);
    expect(await authRepo.getInviteByTokenHash(expiredHash)).toBeNull();
  });

  it("atomically supersedes pending invites for the same normalized email", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "admin@tower.local",
      displayName: "Admin",
      passwordHash: "hash",
    });
    const future = new Date(Date.now() + 3600_000).toISOString();
    const oldHash = await sha256Hex("superseded-invite-token");
    const newHash = await sha256Hex("replacement-invite-token");
    const otherHash = await sha256Hex("other-person-invite-token");

    const oldInvite = await authRepo.createInvite({
      email: "person@example.com",
      displayName: "Person",
      role: "mail_admin",
      tokenHash: oldHash,
      invitedByUserId: admin.id,
      expiresAt: future,
    });
    const otherInvite = await authRepo.createInvite({
      email: "other@example.com",
      tokenHash: otherHash,
      invitedByUserId: admin.id,
      expiresAt: future,
    });

    const replacement = await authRepo.createInvite({
      email: "  PERSON@EXAMPLE.COM  ",
      displayName: "Person Reinvited",
      role: "user",
      tokenHash: newHash,
      invitedByUserId: admin.id,
      expiresAt: future,
    });
    expect(replacement.email).toBe("person@example.com");
    const inviteIds = (await authRepo.listInvites()).map((invite) => invite.id);
    expect(inviteIds).not.toContain(oldInvite.id);
    expect(inviteIds).toContain(replacement.id);
    expect(inviteIds).toContain(otherInvite.id);
    expect(await authRepo.getInviteByTokenHash(oldHash)).toBeNull();
    expect(await authRepo.acceptInviteAtomic({ tokenHash: oldHash })).toBeNull();
    expect(await authRepo.getUserByEmail("person@example.com")).toBeNull();
    expect((await authRepo.getInviteByTokenHash(newHash))?.id).toBe(replacement.id);
    expect((await authRepo.getInviteByTokenHash(otherHash))?.id).toBe(otherInvite.id);

    const acceptedUser = await authRepo.acceptInviteAtomic({ tokenHash: newHash });
    expect(acceptedUser?.role).toBe("user");
    const acceptedInvite = await authRepo.getInviteByTokenHash(newHash);
    expect(acceptedInvite?.acceptedAt).not.toBeNull();

    // A later invitation must leave accepted invite rows intact for the audit trail.
    const laterHash = await sha256Hex("later-invite-token");
    await authRepo.createInvite({
      email: "person@example.com",
      tokenHash: laterHash,
      invitedByUserId: admin.id,
      expiresAt: future,
    });
    expect((await authRepo.getInviteByTokenHash(newHash))?.id).toBe(replacement.id);
    expect((await authRepo.getInviteByTokenHash(laterHash))?.id).toBeDefined();

    // A failed INSERT rolls back the preceding DELETE, preserving the pending link.
    await expect(
      authRepo.createInvite({
        email: "person@example.com",
        tokenHash: otherHash,
        invitedByUserId: admin.id,
        expiresAt: future,
      }),
    ).rejects.toThrow();
    expect((await authRepo.getInviteByTokenHash(laterHash))?.email).toBe("person@example.com");
    expect((await authRepo.getInviteByTokenHash(newHash))?.acceptedAt).not.toBeNull();
  });

  it("atomically consumes password reset tokens, bumps auth_generation, and revokes active sessions", async () => {
    const user = await authRepo.bootstrapAdmin({
      email: "reset@tower.local",
      displayName: "Reset User",
      passwordHash: "old-hash",
    });
    const future = new Date(Date.now() + 3600_000).toISOString();
    const past = new Date(Date.now() - 3600_000).toISOString();

    const sesHash = await sha256Hex("active-session-token");
    await authRepo.createSession({
      userId: user.id,
      tokenHash: sesHash,
      authGeneration: user.authGeneration,
      expiresAt: future,
    });
    expect(await authRepo.listActiveSessions(user.id)).toHaveLength(1);

    // Expired token is rejected without mutating user or sessions
    const expiredTokenHash = await sha256Hex("reset-expired");
    await authRepo.createPasswordResetToken(user.id, expiredTokenHash, past);
    expect(await authRepo.consumePasswordResetTokenAtomic(expiredTokenHash, "nope")).toBeNull();
    expect(await authRepo.listActiveSessions(user.id)).toHaveLength(1);

    // Valid token updates password, bumps auth_generation, and revokes sessions
    const validTokenHash = await sha256Hex("reset-valid");
    const createdToken = await authRepo.createPasswordResetToken(user.id, validTokenHash, future);
    expect(createdToken.consumedAt).toBeNull();

    const updatedUser = await authRepo.consumePasswordResetTokenAtomic(validTokenHash, "new-hash");
    expect(updatedUser?.passwordHash).toBe("new-hash");
    expect(updatedUser?.authGeneration).toBe(2);
    expect(await authRepo.listActiveSessions(user.id)).toHaveLength(0);
    expect(await authRepo.getActiveSessionByTokenHash(sesHash)).toBeNull();

    // Replay is rejected
    expect(
      await authRepo.consumePasswordResetTokenAtomic(validTokenHash, "replay-hash"),
    ).toBeNull();
  });

  it("enforces step-up challenge verification, action binding, expiry, and single-use proof consumption", async () => {
    const user = await authRepo.bootstrapAdmin({
      email: "stepup@tower.local",
      displayName: "StepUp",
      passwordHash: "hash",
    });
    const other = await authRepo.createUser({
      email: "other@tower.local",
      displayName: "Other",
    });
    const future = new Date(Date.now() + 3600_000).toISOString();
    const session = await authRepo.createSession({
      userId: user.id,
      tokenHash: await sha256Hex("ses-stepup"),
      authGeneration: user.authGeneration,
      expiresAt: future,
    });

    const ch = await authRepo.createStepUpChallenge(user.id, session.id, "legal_hold.release", 300);
    expect(ch.verifiedAt).toBeNull();
    expect(ch.consumedAt).toBeNull();

    // Cannot consume before verification
    expect(await authRepo.consumeStepUpProof(ch.id, user.id, "legal_hold.release")).toBe(false);

    // Wrong user cannot verify
    expect(await authRepo.markStepUpVerified(ch.id, other.id, "totp")).toBeNull();

    // Verify with TOTP
    const verified = await authRepo.markStepUpVerified(ch.id, user.id, "totp");
    expect(verified?.verifiedMethod).toBe("totp");
    expect(verified?.verifiedAt).not.toBeNull();

    // Wrong action cannot consume
    expect(await authRepo.consumeStepUpProof(ch.id, user.id, "kek.rotate")).toBe(false);

    // Matching user + action consumes once
    expect(await authRepo.consumeStepUpProof(ch.id, user.id, "legal_hold.release")).toBe(true);
    // Replay rejected
    expect(await authRepo.consumeStepUpProof(ch.id, user.id, "legal_hold.release")).toBe(false);
  });

  it("manages upstream SSO providers, single-use states, bindings, and IP allowlists", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "sso@tower.local",
      displayName: "SSO Admin",
      passwordHash: "hash",
    });
    const future = new Date(Date.now() + 600_000).toISOString();
    const past = new Date(Date.now() - 600_000).toISOString();

    const p1 = await authRepo.createUpstreamProvider({
      name: "Okta Corp",
      protocol: "oidc",
      issuerUrl: "https://corp.okta.com",
      clientId: "okta-client-1",
      enabled: true,
      autoProvision: true,
    });
    const p2 = await authRepo.createUpstreamProvider({
      name: "Legacy SAML",
      protocol: "saml2",
      issuerUrl: "https://idp.legacy.example",
      samlCerts: ["CERT-PEM-1"],
      enabled: false,
    });

    expect(await authRepo.listUpstreamProviders()).toHaveLength(2);
    expect((await authRepo.listUpstreamProviders(true)).map((p) => p.id)).toEqual([p1.id]);

    const p1Updated = await authRepo.updateUpstreamProvider(p1.id, {
      name: "Okta Production",
      autoProvision: false,
    });
    expect(p1Updated?.name).toBe("Okta Production");
    expect(p1Updated?.autoProvision).toBe(false);

    // Upstream SSO state lifecycle
    const stateHash = await sha256Hex("state-nonce-1");
    await authRepo.createUpstreamSsoState({
      providerId: p1.id,
      protocol: "oidc",
      stateHash,
      nonce: "n123",
      codeVerifier: "pkce-verifier",
      redirectAfter: "/mail",
      expiresAt: future,
    });
    const consumed = await authRepo.consumeUpstreamSsoState(stateHash);
    expect(consumed?.codeVerifier).toBe("pkce-verifier");
    expect(consumed?.consumedAt).not.toBeNull();
    expect(await authRepo.consumeUpstreamSsoState(stateHash)).toBeNull();

    // Expired state fails
    const expStateHash = await sha256Hex("state-expired");
    await authRepo.createUpstreamSsoState({
      providerId: p1.id,
      protocol: "oidc",
      stateHash: expStateHash,
      expiresAt: past,
    });
    expect(await authRepo.consumeUpstreamSsoState(expStateHash)).toBeNull();

    // Upsert & find upstream binding
    const b1 = await authRepo.upsertUpstreamBinding({
      providerId: p1.id,
      userId: admin.id,
      externalSubject: "okta-sub-42",
      externalEmail: "SSO@Tower.Local",
    });
    expect(b1.externalEmail).toBe("sso@tower.local");
    const found = await authRepo.findUpstreamBinding(p1.id, "okta-sub-42");
    expect(found?.userId).toBe(admin.id);

    expect(await authRepo.deleteUpstreamProvider(p2.id)).toBe(true);
    expect(await authRepo.getUpstreamProvider(p2.id)).toBeNull();

    // IP allowlists
    const ip1 = await authRepo.createIpAllowlist({
      scopeType: "admin",
      scopeId: "",
      cidr: "203.0.113.0/24",
      description: "Corp VPN",
      createdByUserId: admin.id,
    });
    const ip2 = await authRepo.createIpAllowlist({
      scopeType: "credential",
      scopeId: "key_123",
      cidr: "198.51.100.10/32",
      createdByUserId: admin.id,
    });
    expect(await authRepo.listIpAllowlists()).toHaveLength(2);
    expect((await authRepo.listIpAllowlists("admin")).map((r) => r.id)).toEqual([ip1.id]);
    expect((await authRepo.listIpAllowlists("credential", "key_123")).map((r) => r.id)).toEqual([
      ip2.id,
    ]);
    expect(await authRepo.deleteIpAllowlist(ip1.id)).toBe(true);
    expect(await authRepo.listIpAllowlists("admin")).toHaveLength(0);
  });

  it("manages user OAuth consents and atomically revokes matching IdP tokens on consent revocation", async () => {
    const user = await authRepo.bootstrapAdmin({
      email: "consent@tower.local",
      displayName: "Consent User",
      passwordHash: "hash",
    });
    const app1 = await opsRepo.createIdpApp({
      name: "Tower CLI",
      slug: "tower-cli",
      protocol: "oidc",
      clientId: "cli_client_1",
    });
    const app2 = await opsRepo.createIdpApp({
      name: "Other App",
      slug: "other-app",
      protocol: "oidc",
      clientId: "other_client_2",
    });
    const future = new Date(Date.now() + 3600_000).toISOString();

    const consent = await authRepo.recordIdpConsent({
      appId: app1.id,
      userId: user.id,
      scopes: ["mail:read", "mail:send"],
      audience: "mcp",
      mailboxAllowlist: ["mbx_1", "mbx_2"],
    });
    const app1TokHash = await sha256Hex("tok-app1");
    await opsRepo.createToken({
      appId: app1.id,
      userId: user.id,
      tokenType: "access",
      tokenHash: app1TokHash,
      audience: "mcp",
      scopes: ["mail:read", "mail:send"],
      expiresAt: future,
    });
    const app2TokHash = await sha256Hex("tok-app2");
    await opsRepo.createToken({
      appId: app2.id,
      userId: user.id,
      tokenType: "access",
      tokenHash: app2TokHash,
      audience: "mcp",
      scopes: ["mail:read"],
      expiresAt: future,
    });

    const consents = await authRepo.listConsentsForUser(user.id);
    expect(consents).toHaveLength(1);
    expect(consents[0]?.appName).toBe("Tower CLI");
    expect(consents[0]?.clientId).toBe("cli_client_1");

    const narrowed = await authRepo.updateConsentForUser(user.id, consent.id, {
      scopes: ["mail:read"],
      mailboxAllowlist: ["mbx_1"],
    });
    expect(narrowed?.scopes).toEqual(["mail:read"]);
    expect(narrowed?.mailboxAllowlist).toEqual(["mbx_1"]);

    expect(await authRepo.revokeConsentForUser(user.id, consent.id)).toBe(true);
    expect(await authRepo.revokeConsentForUser(user.id, consent.id)).toBe(false);

    // Token for app1 is revoked; token for app2 remains active
    expect((await opsRepo.getTokenByHash(app1TokHash))?.revokedAt).not.toBeNull();
    expect((await opsRepo.getTokenByHash(app2TokHash))?.revokedAt).toBeNull();
  });

  it("handles SCIM tokens, full SCIM group CRUD with member replace/add/remove, and group mappings", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "scim-admin@tower.local",
      displayName: "SCIM Admin",
      passwordHash: "hash",
    });
    const u1 = await authRepo.createUser({ email: "u1@tower.local", displayName: "U1" });
    const u2 = await authRepo.createUser({ email: "u2@tower.local", displayName: "U2" });
    const u3 = await authRepo.createUser({ email: "u3@tower.local", displayName: "U3" });

    const tok = await authRepo.createScimToken({
      name: "Okta Provisioner",
      tokenHash: await sha256Hex("scim-secret"),
      createdByUserId: admin.id,
    });
    expect(await authRepo.listScimTokens()).toHaveLength(1);
    expect(await authRepo.revokeScimToken(tok.id)).toBe(true);
    expect((await authRepo.listScimTokens())[0]?.revokedAt).not.toBeNull();

    const grp = await authRepo.createScimGroup({
      displayName: "Engineering",
      externalId: "ext-eng",
      members: [u1.id],
    });
    expect(grp.members).toEqual([u1.id]);

    // Add member
    const added = await authRepo.updateScimGroup(grp.id, { addMembers: [u2.id] });
    expect(added?.members.sort()).toEqual([u1.id, u2.id].sort());
    expect(added?.etag).not.toBe(grp.etag);

    // Remove member
    const removed = await authRepo.updateScimGroup(grp.id, { removeMembers: [u1.id] });
    expect(removed?.members).toEqual([u2.id]);

    // Replace members + rename
    const replaced = await authRepo.updateScimGroup(grp.id, {
      displayName: "Platform Engineering",
      members: [u1.id, u3.id],
    });
    expect(replaced?.displayName).toBe("Platform Engineering");
    expect(replaced?.members.sort()).toEqual([u1.id, u3.id].sort());

    // Group mappings
    const mapping = await authRepo.createScimGroupMapping({
      scimGroupId: grp.id,
      targetType: "mailbox",
      targetId: "mbx_shared",
      permission: "send_as",
    });
    expect(await authRepo.listScimGroupMappings()).toHaveLength(1);
    expect(await authRepo.deleteScimGroupMapping(mapping.id)).toBe(true);
    expect(await authRepo.listScimGroupMappings()).toHaveLength(0);

    expect(await authRepo.deleteScimGroup(grp.id)).toBe(true);
    expect(await authRepo.getScimGroupById(grp.id)).toBeNull();
  });

  it("manages workspace settings, transactional accounts, unknown sends, suppressions, DMARC quarantine, and webhooks", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "ops@tower.local",
      displayName: "Ops Admin",
      passwordHash: "hash",
    });
    const domain = await mailRepo.createDomain({
      hostname: "tower.local",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const mailbox = await mailRepo.createMailbox({
      ownerUserId: admin.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "ops",
      displayName: "Ops",
    });

    // Workspace settings singleton
    const initialSettings = await opsRepo.getWorkspaceSettings();
    expect(initialSettings.appName).toBe("Cockpit Tower");
    const updatedSettings = await opsRepo.updateWorkspaceSettings({
      appName: "Acme Mail",
      primaryDomain: "acme.example",
      wormJournalingEnabled: true,
      sendingLimitPerMinute: 25,
      gdprDsarEnabled: true,
    });
    expect(updatedSettings.appName).toBe("Acme Mail");
    expect(updatedSettings.wormJournalingEnabled).toBe(true);
    expect(updatedSettings.sendingLimitPerMinute).toBe(25);
    expect(updatedSettings.gdprDsarEnabled).toBe(true);

    // Transactional accounts CRUD
    const tx = await opsRepo.createTransactionalAccount({
      name: "Billing Mailer",
      ownerUserId: admin.id,
      approvedFrom: ["Billing@Tower.Local"],
      rateLimitPerMinute: 120,
      dailyQuota: 50000,
    });
    expect(tx.approvedFrom).toEqual(["billing@tower.local"]);
    expect(await opsRepo.listTransactionalAccounts()).toHaveLength(1);
    const txUpdated = await opsRepo.updateTransactionalAccount(tx.id, {
      dailyQuota: 75000,
      disabled: true,
    });
    expect(txUpdated?.dailyQuota).toBe(75000);
    expect(txUpdated?.disabled).toBe(true);
    expect(await opsRepo.deleteTransactionalAccount(tx.id)).toBe(true);
    expect(await opsRepo.getTransactionalAccount(tx.id)).toBeNull();

    // Unknown send resolution atomic
    const sendRes = await mailRepo.sendWithIdempotency({
      mailboxId: mailbox.id,
      idempotencyKey: "unknown-send-1",
      fromName: "Ops",
      fromAddress: "ops@tower.local",
      to: ["partner@example.org"],
      subject: "Ambiguous Timeout",
      textBody: "Did provider accept this?",
    });
    await db
      .prepare("UPDATE mail_send_jobs SET status = 'unknown' WHERE id = ?")
      .bind(sendRes.sendJob.id)
      .run();
    expect((await opsRepo.listUnknownSendJobs()).map((j) => j.id)).toEqual([sendRes.sendJob.id]);

    const resolved = await opsRepo.resolveUnknownSendJobAtomic(
      sendRes.sendJob.id,
      "sent",
      "Confirmed delivered in SES console",
      admin.id,
    );
    expect(resolved.resolved).toBe(true);
    expect(resolved.resolutionRecord?.resolution).toBe("sent");
    expect(await opsRepo.listUnknownSendJobs()).toHaveLength(0);

    const msgAfter = await mailRepo.getMessageById(mailbox.id, sendRes.message.id);
    expect(msgAfter?.status).toBe("sent");

    // Re-resolving returns false
    const repeat = await opsRepo.resolveUnknownSendJobAtomic(
      sendRes.sendJob.id,
      "failed",
      "Duplicate attempt",
      admin.id,
    );
    expect(repeat.resolved).toBe(false);

    // Release suppression by ID (as well as email backwards-compatibility)
    const sup = await opsRepo.upsertSuppression({
      email: "bounced@example.org",
      reason: "hard_bounce",
    });
    expect(await opsRepo.isEmailSuppressed("bounced@example.org")).toBe(true);
    expect(await opsRepo.releaseSuppression(sup.id, admin.id)).toBe(true);
    expect(await opsRepo.isEmailSuppressed("bounced@example.org")).toBe(false);

    // DMARC quarantine
    const q1 = await opsRepo.addDmarcQuarantine({
      domainHostname: "spoof.example",
      rawR2Key: "quarantine/msg1.eml",
      reason: "DMARC p=quarantine fail",
    });
    expect(await opsRepo.listDmarcQuarantine()).toHaveLength(1);
    const reviewed = await opsRepo.reviewDmarcQuarantine(q1.id, "rejected", admin.id);
    expect(reviewed?.status).toBe("rejected");
    expect(reviewed?.reviewedByUserId).toBe(admin.id);
    expect(await opsRepo.reviewDmarcQuarantine(q1.id, "accepted", admin.id)).toBeNull();

    // Webhooks management & deliveries
    const wh1 = await opsRepo.createWebhookSubscription({
      ownerUserId: admin.id,
      url: "https://hooks.example.com/tower",
      events: ["message.inbound", "message.outbound"],
      secretEnvelopeJson: '{"v":1}',
      mailboxId: mailbox.id,
    });
    const whGlobal = await opsRepo.createWebhookSubscription({
      ownerUserId: admin.id,
      url: "https://hooks.example.com/global",
      events: ["message.inbound"],
      secretEnvelopeJson: '{"v":1}',
    });
    expect(
      (await opsRepo.listEnabledWebhooksForEvent("message.inbound", mailbox.id)).map((w) => w.id),
    ).toEqual([wh1.id, whGlobal.id]);
    expect(
      (await opsRepo.listEnabledWebhooksForEvent("message.outbound", mailbox.id)).map((w) => w.id),
    ).toEqual([wh1.id]);

    const whUpdated = await opsRepo.updateWebhookSubscription(wh1.id, { enabled: false });
    expect(whUpdated?.enabled).toBe(false);
    expect(
      (await opsRepo.listEnabledWebhooksForEvent("message.inbound", mailbox.id)).map((w) => w.id),
    ).toEqual([whGlobal.id]);

    const deliv = await opsRepo.createWebhookDelivery({
      subscriptionId: whGlobal.id,
      eventType: "message.inbound",
      payloadJson: '{"id":"msg_1"}',
    });
    const delivDone = await opsRepo.updateWebhookDelivery(deliv.id, {
      status: "delivered",
      attempts: 1,
      httpStatus: 200,
      deliveredAt: new Date().toISOString(),
    });
    expect(delivDone?.status).toBe("delivered");
    expect(await opsRepo.listWebhookDeliveries(whGlobal.id)).toHaveLength(1);
    expect(await opsRepo.deleteWebhookSubscription(wh1.id)).toBe(true);
  });

  it("chains WORM journal entries from GENESIS and tracks local KEK versions & rotation jobs", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "crypto@tower.local",
      displayName: "Crypto Admin",
      passwordHash: "hash",
    });

    const w1 = await opsRepo.appendWormJournalEntry({
      direction: "inbound",
      mailboxId: "mbx_1",
      messageId: "msg_1",
      r2Key: "worm/2026/11/msg_1.eml",
      contentSha256: await sha256Hex("raw-eml-1"),
      sizeBytes: 1024,
    });
    const w2 = await opsRepo.appendWormJournalEntry({
      direction: "outbound",
      mailboxId: "mbx_1",
      messageId: "msg_2",
      r2Key: "worm/2026/11/msg_2.eml",
      contentSha256: await sha256Hex("raw-eml-2"),
      sizeBytes: 2048,
    });
    expect(w1.prevManifestHash).toBe("GENESIS");
    expect(w2.prevManifestHash).toBe(w1.manifestHash);
    expect(await opsRepo.listWormJournalEntries(10)).toHaveLength(2);

    await opsRepo.upsertKekVersion({ versionId: "v1", status: "active" });
    await opsRepo.upsertKekVersion({ versionId: "v2", status: "active" });
    await opsRepo.upsertKekVersion({ versionId: "v1", status: "decrypt_only" });
    const versions = await opsRepo.listKekVersions();
    expect(versions).toHaveLength(2);
    expect(versions.find((v) => v.versionId === "v1")?.status).toBe("decrypt_only");

    const job = await opsRepo.startKekRotationJob({
      fromVersion: "v1",
      toVersion: "v2",
      totalMailboxes: 5,
      startedByUserId: admin.id,
    });
    expect(job.status).toBe("running");
    const done = await opsRepo.updateKekRotationJob(job.id, {
      status: "completed",
      rotatedMailboxes: 5,
    });
    expect(done?.status).toBe("completed");
    expect(done?.rotatedMailboxes).toBe(5);
    expect(done?.completedAt).not.toBeNull();
    expect(await opsRepo.listKekRotationJobs()).toHaveLength(1);
  });

  it("enforces retention dry-run & purge fencing against active legal holds and supports eDiscovery cases, snapshots, and exports", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "legal@tower.local",
      displayName: "Legal Admin",
      passwordHash: "hash",
    });
    const domain = await mailRepo.createDomain({
      hostname: "tower.local",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const mbxA = await mailRepo.createMailbox({
      ownerUserId: admin.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "alice",
      displayName: "Alice",
    });
    const mbxB = await mailRepo.createMailbox({
      ownerUserId: admin.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "bob",
      displayName: "Bob",
    });

    const oldDate = new Date(Date.now() - 90 * 86_400_000).toISOString();
    const freshDate = new Date(Date.now() - 2 * 86_400_000).toISOString();

    const oldHeldMsg = await mailRepo.insertMessage({
      mailboxId: mbxA.id,
      direction: "inbound",
      status: "received",
      fromName: "Vendor",
      fromAddress: "vendor@example.com",
      to: ["alice@tower.local"],
      subject: "Project Falcon Contract",
      textBody: "Confidential merger terms for Falcon",
    });
    const oldFreeMsg = await mailRepo.insertMessage({
      mailboxId: mbxB.id,
      direction: "inbound",
      status: "received",
      fromName: "Newsletter",
      fromAddress: "news@example.com",
      to: ["bob@tower.local"],
      subject: "Weekly Digest",
      textBody: "General updates",
    });
    const freshMsg = await mailRepo.insertMessage({
      mailboxId: mbxB.id,
      direction: "inbound",
      status: "received",
      fromName: "Recent",
      fromAddress: "recent@example.com",
      to: ["bob@tower.local"],
      subject: "Recent Note",
      textBody: "Fresh email",
    });

    await db
      .prepare("UPDATE mail_messages SET received_at = ? WHERE id IN (?, ?)")
      .bind(oldDate, oldHeldMsg.id, oldFreeMsg.id)
      .run();
    await db
      .prepare("UPDATE mail_messages SET received_at = ? WHERE id = ?")
      .bind(freshDate, freshMsg.id)
      .run();

    // eDiscovery case + snapshot with linked legal hold
    const edCase = await opsRepo.createEdiscoveryCase({
      name: "Falcon Investigation",
      description: "Merger inquiry",
      custodianMailboxIds: [mbxA.id, mbxB.id],
      investigatorUserIds: [admin.id],
      createdByUserId: admin.id,
    });
    expect(await opsRepo.listEdiscoveryCases()).toHaveLength(1);
    const snap = await opsRepo.createEdiscoverySnapshot({
      caseId: edCase.id,
      queryText: "Falcon",
      createHold: true,
      createdByUserId: admin.id,
    });
    expect(snap.messageCount).toBe(1);
    expect(snap.messageIds).toEqual([oldHeldMsg.id]);
    expect(snap.legalHoldId).not.toBeNull();
    expect(await opsRepo.listEdiscoverySnapshots(edCase.id)).toHaveLength(1);

    const exp = await opsRepo.createEdiscoveryExport({
      caseId: edCase.id,
      snapshotId: snap.id,
      format: "ndjson",
      r2Key: "ediscovery/exp1.ndjson",
      manifestSha256: await sha256Hex("manifest-1"),
      messageCount: 1,
      sizeBytes: 512,
      expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
      createdByUserId: admin.id,
    });
    expect(await opsRepo.listEdiscoveryExports(edCase.id)).toHaveLength(1);
    expect(await opsRepo.destroyEdiscoveryExport(exp.id)).toBe(true);
    expect((await opsRepo.listEdiscoveryExports(edCase.id))[0]?.status).toBe("destroyed");

    const sealed = await opsRepo.updateEdiscoveryCaseStatus(edCase.id, "sealed");
    expect(sealed?.status).toBe("sealed");
    expect(sealed?.sealedAt).not.toBeNull();

    // Retention policy: 30 days org-wide
    const policy = await opsRepo.createRetentionPolicy({
      name: "30-day org retention",
      scopeType: "org",
      targetKind: "general",
      retainDays: 30,
      enabled: true,
    });

    // Dry-run preview must report 1 eligible (oldFreeMsg) and 1 protected by hold (oldHeldMsg)
    const preview = await opsRepo.previewRetentionImpact(policy.id);
    expect(preview.matchingCount).toBe(2);
    expect(preview.eligibleForPurgeCount).toBe(1);
    expect(preview.protectedByHoldCount).toBe(1);

    // Execute purge: oldFreeMsg deleted, oldHeldMsg preserved, freshMsg untouched
    const purge1 = await opsRepo.executeRetentionPurgeRespectingHolds();
    expect(purge1).toEqual({ purgedCount: 1, protectedByHoldCount: 1 });
    expect(await mailRepo.getMessageById(mbxA.id, oldHeldMsg.id)).not.toBeNull();
    expect(await mailRepo.getMessageById(mbxB.id, oldFreeMsg.id)).toBeNull();
    expect(await mailRepo.getMessageById(mbxB.id, freshMsg.id)).not.toBeNull();

    // Release hold -> subsequent purge removes oldHeldMsg
    if (!snap.legalHoldId) throw new Error("Expected snapshot legal hold id");
    expect(await opsRepo.releaseLegalHold(snap.legalHoldId, admin.id, "apply_retention")).toBe(
      true,
    );
    const purge2 = await opsRepo.executeRetentionPurgeRespectingHolds();
    expect(purge2).toEqual({ purgedCount: 1, protectedByHoldCount: 0 });
    expect(await mailRepo.getMessageById(mbxA.id, oldHeldMsg.id)).toBeNull();
  });

  it("executes GDPR DSAR access & atomic erasure with legal-hold exemptions, deletion ledger, and address reservation", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "dpo@tower.local",
      displayName: "DPO",
      passwordHash: "hash",
    });
    const subject = await authRepo.createUser({
      email: "subject@tower.local",
      displayName: "Jane Subject",
      passwordHash: "secret-hash",
    });
    const future = new Date(Date.now() + 3600_000).toISOString();
    const sessionHash = await sha256Hex("subject-ses");
    await authRepo.createSession({
      userId: subject.id,
      tokenHash: sessionHash,
      authGeneration: subject.authGeneration,
      expiresAt: future,
    });
    const keyHash = await sha256Hex("subject-key");
    await authRepo.createApiKey({
      userId: subject.id,
      kind: "agent_api_key",
      name: "Personal Key",
      prefix: "twr_",
      secretHash: keyHash,
      scopes: ["mail:read"],
    });

    const domain = await mailRepo.createDomain({
      hostname: "tower.local",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const personalMbx = await mailRepo.createMailbox({
      ownerUserId: subject.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "subject",
      displayName: "Jane",
      kind: "personal",
    });

    const deletableMsg = await mailRepo.insertMessage({
      mailboxId: personalMbx.id,
      direction: "inbound",
      status: "received",
      fromName: "Friend",
      fromAddress: "friend@example.com",
      to: ["subject@tower.local"],
      subject: "Hello Jane",
      textBody: "Regular personal email",
    });
    const heldMsg = await mailRepo.insertMessage({
      mailboxId: personalMbx.id,
      direction: "inbound",
      status: "received",
      fromName: "Audit",
      fromAddress: "audit@example.com",
      to: ["subject@tower.local"],
      subject: "Regulatory Notice",
      textBody: "Must be retained under hold",
    });

    await opsRepo.createLegalHold({
      name: "Message Hold",
      scopeType: "message",
      scopeId: heldMsg.id,
      reason: "Litigation",
      createdByUserId: admin.id,
    });

    // DSAR access request lifecycle
    const accessReq = await opsRepo.createDsarRequest({
      kind: "access",
      subjectEmail: "subject@tower.local",
      requestedByUserId: admin.id,
    });
    const completedAccess = await opsRepo.completeDsarAccess(
      accessReq.id,
      "dsar/access-1.zip",
      await sha256Hex("zip-bytes"),
    );
    expect(completedAccess?.status).toBe("completed");
    expect(completedAccess?.exportR2Key).toBe("dsar/access-1.zip");

    // DSAR erasure request atomic execution
    const erasureReq = await opsRepo.createDsarRequest({
      kind: "erasure",
      subjectEmail: "subject@tower.local",
      requestedByUserId: admin.id,
    });
    const addrHmac = await sha256Hex("hmac:subject@tower.local");
    const erasureRes = await opsRepo.executeDsarErasureAtomic({
      dsarRequestId: erasureReq.id,
      addressHmac: addrHmac,
    });

    expect(erasureRes.dsar.status).toBe("completed");
    expect(erasureRes.scrubbedMessageCount).toBe(1);
    expect(erasureRes.exemptMessageCount).toBe(1);
    expect(erasureRes.dsar.exemptions).toEqual([
      { entityType: "mail_message", entityId: heldMsg.id, reason: "active_legal_hold" },
    ]);
    expect(erasureRes.ledgerEntries.length).toBeGreaterThanOrEqual(2);

    // Subject user is disabled, PII scrubbed, session & API key revoked
    const erasedUser = await authRepo.getUserById(subject.id);
    expect(erasedUser?.disabled).toBe(true);
    expect(erasedUser?.passwordHash).toBeNull();
    expect(await authRepo.getActiveSessionByTokenHash(sessionHash)).toBeNull();
    expect(await authRepo.getActiveApiKeyBySecretHash(keyHash)).toBeNull();

    // Unprotected message scrubbed, held message preserved
    expect(await mailRepo.getMessageById(personalMbx.id, deletableMsg.id)).toBeNull();
    expect(await mailRepo.getMessageById(personalMbx.id, heldMsg.id)).not.toBeNull();

    // Deletion ledger & erased address reservation
    expect((await opsRepo.listDeletionLedger(10)).length).toBeGreaterThanOrEqual(2);
    expect(await opsRepo.isAddressErasedReserved(addrHmac)).toBe(true);
    expect(await opsRepo.listErasedReservations()).toHaveLength(1);
    expect(await opsRepo.releaseErasedReservation(addrHmac, admin.id)).toBe(true);
    expect(await opsRepo.isAddressErasedReserved(addrHmac)).toBe(false);
    expect(await opsRepo.listDsarRequests()).toHaveLength(2);
  });

  it("handles SIEM streaming, anomaly rules & alerts, dead-letter jobs, and backup runs/schedule", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "secops@tower.local",
      displayName: "SecOps",
      passwordHash: "hash",
    });

    // Audit cursor & SIEM
    const a1 = await opsRepo.appendAuditLog({
      actorPseudonym: "actor:1",
      action: "auth.login",
      target: "session",
      outcome: "success",
    });
    const a2 = await opsRepo.appendAuditLog({
      actorPseudonym: "actor:1",
      action: "mail.send",
      target: "msg_1",
      outcome: "success",
    });
    expect((await opsRepo.getAuditEntriesAfterSeq(a1.seq, 50)).map((a) => a.seq)).toEqual([a2.seq]);

    const dest = await opsRepo.createSiemDestination({
      name: "Datadog SIEM",
      url: "https://siem.example.com/ingest",
      secretEnvelopeJson: '{"v":1}',
      createdByUserId: admin.id,
    });
    expect(await opsRepo.listSiemDestinations()).toHaveLength(1);
    await opsRepo.recordSiemDelivery({
      destinationId: dest.id,
      fromSeq: a1.seq,
      toSeq: a2.seq,
      status: "delivered",
      httpStatus: 202,
    });
    expect((await opsRepo.listSiemDestinations())[0]?.lastSeqDelivered).toBe(a2.seq);
    expect(await opsRepo.listSiemDeliveries(dest.id)).toHaveLength(1);
    expect(await opsRepo.deleteSiemDestination(dest.id)).toBe(true);

    // Anomaly rules & alerts
    const initialRules = await opsRepo.listAnomalyRules();
    const rule = await opsRepo.createAnomalyRule({
      name: "Brute Force IP",
      metric: "failed_logins_ip",
      threshold: 10,
      windowMinutes: 5,
      severity: "critical",
    });
    const updatedRules = await opsRepo.listAnomalyRules();
    expect(updatedRules).toHaveLength(initialRules.length + 1);
    expect(updatedRules.some((r) => r.id === rule.id)).toBe(true);
    const alert = await opsRepo.createSecurityAlert({
      ruleId: rule.id,
      severity: "critical",
      title: "15 failed logins from 203.0.113.9",
      details: { ip: "203.0.113.9", count: 15 },
    });
    expect(await opsRepo.listSecurityAlerts("open")).toHaveLength(1);
    const acked = await opsRepo.updateSecurityAlertStatus(alert.id, "acknowledged", admin.id);
    expect(acked?.acknowledgedByUserId).toBe(admin.id);
    const resolved = await opsRepo.updateSecurityAlertStatus(alert.id, "resolved", admin.id);
    expect(resolved?.resolvedByUserId).toBe(admin.id);
    expect(resolved?.resolvedAt).not.toBeNull();
    expect(await opsRepo.deleteAnomalyRule(rule.id)).toBe(true);

    // Dead-letter jobs
    const dlq = await opsRepo.recordDeadLetterJob({
      queueName: "mail-outbound",
      payloadJson: '{"jobId":"j1"}',
      errorMessage: "SMTP 550 permanent error",
    });
    expect(await opsRepo.listDeadLetterJobs("pending")).toHaveLength(1);
    const redriven = await opsRepo.resolveDeadLetterJob(dlq.id, "redriven", admin.id);
    expect(redriven?.status).toBe("redriven");
    expect(redriven?.resolvedByUserId).toBe(admin.id);
    expect(await opsRepo.resolveDeadLetterJob(dlq.id, "cancelled", admin.id)).toBeNull();

    // Backup runs & schedule
    const run = await opsRepo.recordBackupRun({
      kind: "manual",
      status: "completed",
      r2Prefix: "backups/2026-11-30/",
      manifestKey: "backups/2026-11-30/manifest.json",
      manifestSha256: await sha256Hex("backup-manifest"),
      chunkCount: 3,
      rowCount: 150,
      totalBytes: 65536,
      createdByUserId: admin.id,
    });
    expect(await opsRepo.listBackupRuns(10)).toHaveLength(1);
    const verifiedRun = await opsRepo.markBackupRunVerified(run.id);
    expect(verifiedRun?.status).toBe("verified");
    expect(verifiedRun?.verifiedAt).not.toBeNull();

    const sched = await opsRepo.getBackupSchedule();
    expect(sched.enabled).toBe(false);
    const updatedSched = await opsRepo.updateBackupSchedule({
      enabled: true,
      cadence: "weekly",
      hourUtc: 4,
      retentionCount: 30,
    });
    expect(updatedSched.enabled).toBe(true);
    expect(updatedSched.cadence).toBe("weekly");
    expect(updatedSched.hourUtc).toBe(4);
    expect(updatedSched.retentionCount).toBe(30);
  });
});
