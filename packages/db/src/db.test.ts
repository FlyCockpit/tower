import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  AuthRepository,
  applyInitialMigration,
  CalendarMeetingRepository,
  ChatAgentRepository,
  createLocalD1Database,
  DlpSelfApprovalError,
  IdempotencyConflictError,
  IdpOpsRepository,
  INITIAL_MIGRATION_SQL,
  INITIAL_SCHEMA_SQL,
  type LocalD1Database,
  MailRepository,
  PushEndpointOwnershipError,
  SendRateLimitExceededError,
  seedDemoWorkspace,
  sha256Hex,
} from "./index.ts";
import { DraftRevisionConflictError } from "./repositories/mail-repo.ts";

describe("@tower/db — D1 Schema, Local SQLite Adapter & Repositories", () => {
  let db: LocalD1Database;
  let authRepo: AuthRepository;
  let mailRepo: MailRepository;
  let chatRepo: ChatAgentRepository;
  let calRepo: CalendarMeetingRepository;
  let opsRepo: IdpOpsRepository;

  beforeEach(async () => {
    db = createLocalD1Database();
    await applyInitialMigration(db);
    authRepo = new AuthRepository(db);
    mailRepo = new MailRepository(db);
    chatRepo = new ChatAgentRepository(db);
    calRepo = new CalendarMeetingRepository(db);
    opsRepo = new IdpOpsRepository(db);
  });

  afterEach(() => {
    db.close();
  });

  it("keeps embedded INITIAL_SCHEMA_SQL byte-for-byte identical to migrations/core/0001_init.sql and creates all required tables", async () => {
    const migrationPath = resolve(import.meta.dirname, "../migrations/core/0001_init.sql");
    const fileSql = readFileSync(migrationPath, "utf8");
    expect(INITIAL_SCHEMA_SQL).toBe(fileSql);
    expect(INITIAL_MIGRATION_SQL).toBe(INITIAL_SCHEMA_SQL);

    const { results } = await db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name ASC")
      .all<{ name: string }>();
    const tableNames = new Set(results.map((r) => r.name));

    const expectedTables = [
      // Two-track migration ledger
      "_tower_migrations",
      // Auth & MFA
      "users",
      "sessions",
      "user_passkeys",
      "user_totp",
      "email_otp_challenges",
      "login_tickets",
      "passkey_challenges",
      "account_invites",
      "ip_allowlists",
      // OIDC/SAML IdP + Upstream SSO + SCIM 2.0
      "idp_applications",
      "idp_auth_codes",
      "idp_tokens",
      "idp_consents",
      "idp_signing_keys",
      "saml_pending_requests",
      "upstream_sso_providers",
      "upstream_sso_bindings",
      "scim_tokens",
      "scim_groups",
      "scim_group_members",
      "scim_group_mappings",
      // Credentials
      "api_keys",
      // Mail
      "domains",
      "domain_rules",
      "mailboxes",
      "mailbox_aliases",
      "mailbox_grants",
      "mail_folders",
      "mail_labels",
      "mail_messages",
      "mail_message_labels",
      "mail_attachments",
      "mail_rules",
      "mail_templates",
      "mail_send_jobs",
      "mail_idempotency_keys",
      "mail_fts_a",
      "mail_fts_b",
      "mail_fts_meta",
      "mail_fts_map",
      "spam_reputation",
      "spam_bayes_tokens",
      "personal_contacts",
      "distribution_lists",
      "distribution_list_members",
      // Team Messaging & Agent Identities
      "chat_channels",
      "chat_channel_members",
      "chat_messages",
      "chat_reactions",
      "agent_identities",
      "agent_credentials",
      "agent_channel_memberships",
      // Calendar, Address Books & Video
      "calendars",
      "calendar_events",
      "calendar_rsvps",
      "address_books",
      "contact_cards",
      "meeting_rooms",
      "meeting_participants",
      // Deliverability, Push & Compliance
      "outbound_transports",
      "transactional_accounts",
      "suppression_list",
      "dmarc_reports",
      "webhook_subscriptions",
      "webhook_deliveries",
      "push_subscriptions",
      "dlp_policies",
      "dlp_reviews",
      "retention_policies",
      "legal_holds",
      "audit_log",
      "audit_verification_checkpoints",
      "provider_feedback_events",
      "mail_soft_bounces",
    ];

    for (const table of expectedTables) {
      expect(tableNames.has(table), `Missing table: ${table}`).toBe(true);
    }

    // Verify client extension columns & Wave 4/5/6A columns + indexes
    for (const table of ["users", "mailboxes", "agent_identities", "personal_contacts"]) {
      const cols = await db.prepare(`PRAGMA table_info(${table})`).all<{ name: string }>();
      expect(cols.results.some((c) => c.name === "custom_metadata_json")).toBe(true);
    }
    const userCols = await db.prepare("PRAGMA table_info(users)").all<{ name: string }>();
    expect(userCols.results.some((c) => c.name === "recovery_email_verified")).toBe(true);
    const mailboxCols = await db.prepare("PRAGMA table_info(mailboxes)").all<{ name: string }>();
    expect(mailboxCols.results.some((c) => c.name === "mailbox_preferences_json")).toBe(true);
    const chatCols = await db.prepare("PRAGMA table_info(chat_messages)").all<{ name: string }>();
    expect(chatCols.results.some((c) => c.name === "pinned")).toBe(true);
    const totpCols = await db.prepare("PRAGMA table_info(user_totp)").all<{ name: string }>();
    expect(totpCols.results.some((c) => c.name === "pending_secret_envelope_json")).toBe(true);
    const otpCols = await db
      .prepare("PRAGMA table_info(email_otp_challenges)")
      .all<{ name: string }>();
    expect(otpCols.results.some((c) => c.name === "login_ticket_id")).toBe(true);
    const authCodeCols = await db
      .prepare("PRAGMA table_info(idp_auth_codes)")
      .all<{ name: string }>();
    expect(authCodeCols.results.some((c) => c.name === "audience")).toBe(true);
    expect(authCodeCols.results.some((c) => c.name === "mailbox_allowlist_json")).toBe(true);
    expect(authCodeCols.results.some((c) => c.name === "consent_id")).toBe(true);
    const idpTokenCols = await db.prepare("PRAGMA table_info(idp_tokens)").all<{ name: string }>();
    expect(idpTokenCols.results.some((c) => c.name === "mailbox_allowlist_json")).toBe(true);
    const meetingRoomCols = await db
      .prepare("PRAGMA table_info(meeting_rooms)")
      .all<{ name: string }>();
    expect(meetingRoomCols.results.some((c) => c.name === "provider_claim_expires_at")).toBe(true);
    const participantCols = await db
      .prepare("PRAGMA table_info(meeting_participants)")
      .all<{ name: string }>();
    expect(participantCols.results.some((c) => c.name === "guest_token_hash")).toBe(true);
    const transportCols = await db
      .prepare("PRAGMA table_info(outbound_transports)")
      .all<{ name: string }>();
    expect(transportCols.results.some((c) => c.name === "secret_envelope_json")).toBe(true);
    const dlpReviewCols = await db
      .prepare("PRAGMA table_info(dlp_reviews)")
      .all<{ name: string; notnull: number }>();
    const policyCol = dlpReviewCols.results.find((c) => c.name === "policy_id");
    expect(policyCol).toBeDefined();
    expect(policyCol?.notnull).toBe(0);

    const { results: indexRows } = await db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
      .all<{ name: string }>();
    const indexNames = new Set(indexRows.map((r) => r.name));
    for (const idx of [
      "idx_sessions_expires",
      "idx_email_otp_challenges_expires",
      "idx_login_tickets_expires",
      "idx_passkey_challenges_expires",
      "idx_idp_auth_codes_expires",
      "idx_idp_tokens_session",
      "idx_idp_consents_app_user",
      "idx_saml_pending_requests_expires",
      "idx_mail_messages_mailbox_folder",
      "idx_mail_messages_mailbox_rfc_id",
      "idx_mail_attachments_r2_key",
      "idx_mail_send_jobs_status_due",
      "idx_mail_send_jobs_status_updated",
      "idx_mail_idempotency_expires",
      "idx_mail_fts_map_slot_rowid",
      "idx_meeting_participants_guest_token",
      "idx_meeting_participants_active_user",
      "idx_mail_soft_bounces_recipient_time",
      "idx_audit_log_prev_hash_unique",
    ]) {
      expect(indexNames.has(idx), `Missing index: ${idx}`).toBe(true);
    }
  });

  it("supports transactional D1 batch() and rolls back atomically on error", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "batch@tower.local",
      displayName: "Batch Admin",
      passwordHash: "hash1",
    });

    await expect(
      db.batch([
        db
          .prepare(
            "INSERT INTO ip_allowlists (id, scope_type, scope_id, cidr, created_by_user_id, created_at) VALUES (?, 'org', '', '10.0.0.0/8', ?, ?)",
          )
          .bind("ipa_1", admin.id, new Date().toISOString()),
        // Duplicate primary key forces rollback of the first statement
        db
          .prepare(
            "INSERT INTO ip_allowlists (id, scope_type, scope_id, cidr, created_by_user_id, created_at) VALUES (?, 'org', '', '10.0.0.0/8', ?, ?)",
          )
          .bind("ipa_1", admin.id, new Date().toISOString()),
      ]),
    ).rejects.toThrow();

    const count = await db
      .prepare("SELECT COUNT(*) AS count FROM ip_allowlists")
      .first<number>("count");
    expect(count).toBe(0);
  });

  it("enforces audit_log immutability triggers (UPDATE and DELETE must fail) and verifies hash chain", async () => {
    const entry1 = await opsRepo.appendAuditLog({
      actorPseudonym: "actor:hash1",
      action: "auth.bootstrap",
      target: "workspace",
      outcome: "success",
      metadata: { role: "super_admin" },
    });
    const entry2 = await opsRepo.appendAuditLog({
      actorPseudonym: "actor:hash1",
      agentId: "agt_1",
      sponsorUserId: "usr_1",
      action: "chat.post",
      target: "chn_1",
      outcome: "success",
    });

    expect(entry1.prevHash).toBe("GENESIS");
    expect(entry2.prevHash).toBe(entry1.chainHash);

    const check = await opsRepo.verifyAuditChain();
    expect(check).toEqual({ valid: true, count: 2 });

    await expect(
      db.prepare("UPDATE audit_log SET outcome = 'tampered' WHERE seq = ?").bind(entry1.seq).run(),
    ).rejects.toThrow(/audit_log is append-only/);

    await expect(
      db.prepare("DELETE FROM audit_log WHERE seq = ?").bind(entry1.seq).run(),
    ).rejects.toThrow(/audit_log is append-only/);
  });

  it("handles full Auth, Session generation revocation, Passkeys, TOTP replay protection, Email OTP, and Invite lifecycle", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "Admin@Tower.Local",
      displayName: "Operator",
      passwordHash: "scrypt:abc",
      recoveryEmail: "ops-recovery@example.org",
    });
    expect(admin.email).toBe("admin@tower.local");
    expect(admin.role).toBe("super_admin");

    // Second bootstrap must fail
    await expect(
      authRepo.bootstrapAdmin({
        email: "other@tower.local",
        displayName: "Other",
        passwordHash: "hash",
      }),
    ).rejects.toThrow(/already bootstrapped/);

    // Session lifecycle & auth_generation invalidation
    const future = new Date(Date.now() + 60 * 60 * 1000).toISOString();
    const tokenHash1 = await sha256Hex("session-token-1");
    const session1 = await authRepo.createSession({
      userId: admin.id,
      tokenHash: tokenHash1,
      authGeneration: admin.authGeneration,
      mfaMethods: ["pwd", "totp"],
      userAgent: "TowerTest/1.0",
      expiresAt: future,
    });

    const active = await authRepo.getActiveSessionByTokenHash(tokenHash1);
    expect(active?.session.id).toBe(session1.id);
    expect(active?.user.id).toBe(admin.id);
    expect(await authRepo.listActiveSessions(admin.id)).toHaveLength(1);

    // Revoking individual session
    expect(await authRepo.revokeSession(session1.id, admin.id)).toBe(true);
    expect(await authRepo.getActiveSessionByTokenHash(tokenHash1)).toBeNull();

    // Auth generation bump invalidates existing session
    const tokenHash2 = await sha256Hex("session-token-2");
    await authRepo.createSession({
      userId: admin.id,
      tokenHash: tokenHash2,
      authGeneration: admin.authGeneration,
      expiresAt: future,
    });
    expect(await authRepo.getActiveSessionByTokenHash(tokenHash2)).not.toBeNull();
    const newGen = await authRepo.bumpAuthGeneration(admin.id);
    expect(newGen).toBe(2);
    expect(await authRepo.getActiveSessionByTokenHash(tokenHash2)).toBeNull();

    // Passkeys CRUD
    const passkey = await authRepo.createPasskey({
      userId: admin.id,
      credentialId: "cred_webauthn_1",
      publicKeyCose: "cose_base64url",
      label: "MacBook Touch ID",
      transports: ["internal"],
    });
    expect(await authRepo.listPasskeys(admin.id)).toHaveLength(1);
    await authRepo.updatePasskeyUsage(passkey.id, 42);
    const loadedPk = await authRepo.getPasskeyByCredentialId("cred_webauthn_1");
    expect(loadedPk?.signCount).toBe(42);
    expect(loadedPk?.lastUsedAt).not.toBeNull();
    expect(await authRepo.deletePasskey(passkey.id, admin.id)).toBe(true);
    expect(await authRepo.listPasskeys(admin.id)).toHaveLength(0);

    // TOTP enrollment, step replay protection, and single-use recovery codes
    const recHash1 = await sha256Hex("RECOVER-1111");
    const recHash2 = await sha256Hex("RECOVER-2222");
    await authRepo.upsertTotp({
      userId: admin.id,
      secretEnvelopeJson: '{"alg":"AES-256-GCM"}',
      enabled: false,
      recoveryCodes: [recHash1, recHash2],
    });
    expect(await authRepo.enableTotp(admin.id, 500)).toBe(true);
    expect(await authRepo.recordTotpStep(admin.id, 500)).toBe(false); // replay blocked
    expect(await authRepo.recordTotpStep(admin.id, 501)).toBe(true);
    expect(await authRepo.consumeRecoveryCode(admin.id, recHash1)).toBe(true);
    expect(await authRepo.consumeRecoveryCode(admin.id, recHash1)).toBe(false); // single-use

    // Email OTP create, mismatch increment, verify & consume, replay rejection
    const otpHash = await sha256Hex("482910");
    const challenge = await authRepo.createEmailOtpChallenge({
      userId: admin.id,
      targetEmail: "ops-recovery@example.org",
      codeHash: otpHash,
      maxAttempts: 3,
      expiresAt: future,
    });
    const wrong = await authRepo.verifyAndConsumeEmailOtp(challenge.id, await sha256Hex("000000"));
    expect(wrong).toEqual({ ok: false, reason: "mismatch" });
    const right = await authRepo.verifyAndConsumeEmailOtp(challenge.id, otpHash);
    expect(right).toEqual({ ok: true });
    const replay = await authRepo.verifyAndConsumeEmailOtp(challenge.id, otpHash);
    expect(replay).toEqual({ ok: false, reason: "consumed" });

    // Account invite lifecycle
    const invTokenHash = await sha256Hex("invite-secret");
    const invite = await authRepo.createInvite({
      email: "teammate@tower.local",
      displayName: "Teammate",
      role: "user",
      tokenHash: invTokenHash,
      invitedByUserId: admin.id,
      expiresAt: future,
    });
    expect((await authRepo.getInviteByTokenHash(invTokenHash))?.id).toBe(invite.id);
    const teammate = await authRepo.createUser({
      email: "teammate@tower.local",
      displayName: "Teammate",
    });
    expect(await authRepo.consumeInvite(invite.id, teammate.id)).toBe(true);
    expect(await authRepo.consumeInvite(invite.id, teammate.id)).toBe(false);
  });

  it("supports Mail FTS5 search, label: queries, status/folder updates, and send idempotency replay/conflict", async () => {
    const user = await authRepo.bootstrapAdmin({
      email: "mail@tower.local",
      displayName: "Mail User",
      passwordHash: "hash",
    });
    const domain = await mailRepo.createDomain({
      hostname: "tower.local",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const mailbox = await mailRepo.createMailbox({
      ownerUserId: user.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "a.d.m.i.n+tag",
      displayName: "Mail User",
    });
    expect(mailbox.collisionKey).toBe("admin@tower.local");

    const folder = await mailRepo.createFolder({ mailboxId: mailbox.id, name: "Billing" });

    const msg1 = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "inbound",
      status: "received",
      fromName: "Cloudflare Billing",
      fromAddress: "billing@cloudflare.com",
      to: ["admin@tower.local"],
      subject: "October Invoice for Workers",
      textBody: "Your Cloudflare D1 and R2 invoice is attached for review.",
      labels: ["finance", "urgent"],
    });

    await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "inbound",
      status: "received",
      fromName: "Security Alerts",
      fromAddress: "security@example.com",
      to: ["admin@tower.local"],
      subject: "Quarterly Security Audit",
      textBody: "Zero critical issues found during the Cloudflare Workers review.",
      labels: ["security"],
    });

    // FTS5 full-text search
    const invoiceMatches = await mailRepo.searchMessages(mailbox.id, "invoice");
    expect(invoiceMatches.map((m) => m.id)).toEqual([msg1.id]);

    // Combined FTS5 + label: search
    const combinedMatches = await mailRepo.searchMessages(mailbox.id, "label:finance Cloudflare");
    expect(combinedMatches.map((m) => m.id)).toEqual([msg1.id]);

    // Label-only search
    const securityMatches = await mailRepo.searchMessages(mailbox.id, "label:security");
    expect(securityMatches).toHaveLength(1);
    expect(securityMatches[0]?.subject).toBe("Quarterly Security Audit");

    // Non-matching label + FTS returns empty
    expect(await mailRepo.searchMessages(mailbox.id, "label:security invoice")).toEqual([]);

    // Update message: move to folder, snooze, then trash (preserves prior_status & clears snooze)
    const snoozed = await mailRepo.updateMessage(mailbox.id, msg1.id, {
      folderId: folder.id,
      snoozedUntil: "2026-12-01T00:00:00.000Z",
      read: true,
    });
    expect(snoozed?.folderId).toBe(folder.id);
    expect(snoozed?.snoozedUntil).toBe("2026-12-01T00:00:00.000Z");

    const trashed = await mailRepo.updateMessage(mailbox.id, msg1.id, { status: "trashed" });
    expect(trashed?.status).toBe("trashed");
    expect(trashed?.priorStatus).toBe("received");
    expect(trashed?.snoozedUntil).toBeNull();

    // Send with idempotency key: first send creates, identical replay returns same IDs, payload mismatch throws
    const firstSend = await mailRepo.sendWithIdempotency({
      mailboxId: mailbox.id,
      idempotencyKey: "idem-send-001",
      fromName: "Mail User",
      fromAddress: "admin@tower.local",
      to: ["client@example.org"],
      subject: "Contract Approved",
      textBody: "Looks great, let's ship it.",
    });
    expect(firstSend.replayed).toBe(false);

    const replaySend = await mailRepo.sendWithIdempotency({
      mailboxId: mailbox.id,
      idempotencyKey: "idem-send-001",
      fromName: "Mail User",
      fromAddress: "admin@tower.local",
      to: ["client@example.org"],
      subject: "Contract Approved",
      textBody: "Looks great, let's ship it.",
    });
    expect(replaySend.replayed).toBe(true);
    expect(replaySend.message.id).toBe(firstSend.message.id);
    expect(replaySend.sendJob.id).toBe(firstSend.sendJob.id);

    await expect(
      mailRepo.sendWithIdempotency({
        mailboxId: mailbox.id,
        idempotencyKey: "idem-send-001",
        fromName: "Mail User",
        fromAddress: "admin@tower.local",
        to: ["client@example.org"],
        subject: "Different Subject",
        textBody: "Different body",
      }),
    ).rejects.toThrow(IdempotencyConflictError);
  });

  it("enforces Chat + First-Class Agent Identity explicit invite/remove, pause kill-switch, visibility, and anti-loop consecutive turn cap", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "chat@tower.local",
      displayName: "Chat Lead",
      passwordHash: "hash",
    });

    const channel = await chatRepo.createChannel({
      slug: "incidents",
      name: "incidents",
      kind: "private",
      createdBy: admin.id,
    });

    const agent = await chatRepo.createAgentIdentity({
      handle: "ops-bot",
      displayName: "Ops Bot",
      sponsorUserId: admin.id,
      maxConsecutiveTurns: 3,
    });

    // Default-deny: uninvited agent cannot respond
    expect(
      await chatRepo.canAgentRespondInChannel(channel.id, agent.id, { isMentioned: true }),
    ).toEqual({ allowed: false, reason: "not_member", consecutiveTurns: 0 });

    // Invite with mention-only visibility
    await chatRepo.inviteAgentToChannel({
      agentId: agent.id,
      channelId: channel.id,
      visibility: "mention-only",
      canPost: true,
      addedByUserId: admin.id,
    });

    expect(
      await chatRepo.canAgentRespondInChannel(channel.id, agent.id, { isMentioned: false }),
    ).toEqual({ allowed: false, reason: "mention_required", consecutiveTurns: 0 });

    expect(
      await chatRepo.canAgentRespondInChannel(channel.id, agent.id, { isMentioned: true }),
    ).toEqual({ allowed: true, consecutiveTurns: 0 });

    // Pause kill-switch blocks immediately
    await chatRepo.setAgentPaused(agent.id, true);
    expect(
      await chatRepo.canAgentRespondInChannel(channel.id, agent.id, { isMentioned: true }),
    ).toEqual({ allowed: false, reason: "paused", consecutiveTurns: 0 });

    // Resume agent and test consecutive turn anti-loop counter
    await chatRepo.setAgentPaused(agent.id, false);
    const rootMsg = await chatRepo.postMessage({
      channelId: channel.id,
      authorId: admin.id,
      authorName: admin.displayName,
      authorHandle: "chat-lead",
      authorType: "human",
      body: "@ops-bot check queue backlog",
    });

    // Post 3 consecutive agent replies in thread
    for (let i = 1; i <= 3; i++) {
      await chatRepo.postMessage({
        channelId: channel.id,
        threadRootId: rootMsg.id,
        authorId: agent.id,
        authorName: agent.displayName,
        authorHandle: agent.handle,
        authorType: "agent",
        body: `Agent turn ${i}`,
      });
    }

    expect(await chatRepo.getConsecutiveAgentTurns(channel.id, rootMsg.id)).toBe(3);
    expect(
      await chatRepo.canAgentRespondInChannel(channel.id, agent.id, {
        threadRootId: rootMsg.id,
        isMentioned: true,
      }),
    ).toEqual({ allowed: false, reason: "max_turns_reached", consecutiveTurns: 3 });

    // Human reply resets consecutive agent turn counter
    await chatRepo.postMessage({
      channelId: channel.id,
      threadRootId: rootMsg.id,
      authorId: admin.id,
      authorName: admin.displayName,
      authorHandle: "chat-lead",
      authorType: "human",
      body: "Thanks, continue @ops-bot",
    });
    expect(await chatRepo.getConsecutiveAgentTurns(channel.id, rootMsg.id)).toBe(0);
    expect(
      await chatRepo.canAgentRespondInChannel(channel.id, agent.id, {
        threadRootId: rootMsg.id,
        isMentioned: true,
      }),
    ).toEqual({ allowed: true, consecutiveTurns: 0 });

    // Reactions toggle cleanly
    const rx1 = await chatRepo.toggleReaction(rootMsg.id, admin.id, "human", "🚀");
    expect(rx1.added).toBe(true);
    const msgs = await chatRepo.listMessages(channel.id);
    expect(msgs[0]?.reactions).toEqual([{ emoji: "🚀", count: 1, actorIds: [admin.id] }]);
    expect(msgs[0]?.replyCount).toBe(4);
    const rx2 = await chatRepo.toggleReaction(rootMsg.id, admin.id, "human", "🚀");
    expect(rx2.added).toBe(false);

    // Removing agent immediately revokes channel access
    expect(await chatRepo.removeAgentFromChannel(channel.id, agent.id)).toBe(true);
    expect(
      await chatRepo.canAgentRespondInChannel(channel.id, agent.id, { isMentioned: true }),
    ).toEqual({ allowed: false, reason: "not_member", consecutiveTurns: 0 });
  });

  it("enforces Push Subscription 20-device per-user LRU eviction and rejects cross-user endpoint hijacking", async () => {
    const userA = await authRepo.bootstrapAdmin({
      email: "alice@tower.local",
      displayName: "Alice",
      passwordHash: "hash",
    });
    const userB = await authRepo.createUser({
      email: "bob@tower.local",
      displayName: "Bob",
    });

    // Register 22 devices for Alice with deterministic increasing timestamps
    const baseMs = Date.UTC(2026, 10, 28, 12, 0, 0);
    for (let i = 1; i <= 22; i++) {
      const ts = new Date(baseMs + i * 1000).toISOString();
      const res = await opsRepo.upsertPushSubscription(userA.id, {
        endpoint: `https://fcm.googleapis.com/fcm/send/device-${i}`,
        p256dh: `p256dh-key-material-${i}`,
        auth: `auth-secret-${i}`,
        now: ts,
      });
      if (i <= 20) {
        expect(res.evictedCount).toBe(0);
      } else {
        expect(res.evictedCount).toBe(1);
      }
    }

    const aliceSubs = await opsRepo.listPushSubscriptions(userA.id);
    expect(aliceSubs).toHaveLength(20);
    // Oldest two devices (device-1, device-2) must have been evicted; device-3..22 retained
    const endpoints = new Set(aliceSubs.map((s) => s.endpoint));
    expect(endpoints.has("https://fcm.googleapis.com/fcm/send/device-1")).toBe(false);
    expect(endpoints.has("https://fcm.googleapis.com/fcm/send/device-2")).toBe(false);
    expect(endpoints.has("https://fcm.googleapis.com/fcm/send/device-3")).toBe(true);
    expect(endpoints.has("https://fcm.googleapis.com/fcm/send/device-22")).toBe(true);

    // Cross-user endpoint hijacking MUST be rejected
    await expect(
      opsRepo.upsertPushSubscription(userB.id, {
        endpoint: "https://fcm.googleapis.com/fcm/send/device-22",
        p256dh: "attacker-p256dh-key",
        auth: "attacker-auth",
      }),
    ).rejects.toThrow(PushEndpointOwnershipError);

    // Same user updating existing endpoint succeeds without eviction
    const refreshed = await opsRepo.upsertPushSubscription(userA.id, {
      endpoint: "https://fcm.googleapis.com/fcm/send/device-3",
      p256dh: "rotated-p256dh-key",
      auth: "rotated-auth",
      now: new Date(baseMs + 99_000).toISOString(),
    });
    expect(refreshed.evictedCount).toBe(0);
    expect(refreshed.subscription.p256dh).toBe("rotated-p256dh-key");
    expect((await opsRepo.listPushSubscriptions(userA.id))[0]?.endpoint).toBe(
      "https://fcm.googleapis.com/fcm/send/device-3",
    );
  });

  it("handles Calendar ETag optimistic concurrency, DLP no self-approval, and idempotent demo seeding", async () => {
    const seeded1 = await seedDemoWorkspace(db);
    expect(seeded1.seeded).toBe(true);
    const seeded2 = await seedDemoWorkspace(db);
    expect(seeded2.seeded).toBe(false);
    expect(seeded2.adminUserId).toBe(seeded1.adminUserId);

    // Calendar ETag concurrency
    const calendars = await calRepo.listCalendars(seeded1.adminUserId);
    const cal = calendars[0];
    expect(cal).toBeDefined();
    if (!cal) return;

    const event = await calRepo.createEvent({
      calendarId: cal.id,
      ownerUserId: seeded1.adminUserId,
      title: "Architecture Review",
      startsAt: "2026-12-01T15:00:00.000Z",
      endsAt: "2026-12-01T16:00:00.000Z",
    });

    const stale = await calRepo.updateEventWithEtag(event.id, '"wrong-etag"', {
      title: "Should Fail",
    });
    expect(stale.ok).toBe(false);
    if (!stale.ok) expect(stale.reason).toBe("etag_mismatch");

    const updated = await calRepo.updateEventWithEtag(event.id, event.etag, {
      title: "Architecture Review (Updated)",
    });
    expect(updated.ok).toBe(true);
    if (updated.ok) {
      expect(updated.event.title).toBe("Architecture Review (Updated)");
      expect(updated.event.etag).not.toBe(event.etag);
    }

    // DLP review enforces no self-approval
    const reviewer = await authRepo.createUser({
      email: "dlp-reviewer@tower.local",
      displayName: "DLP Reviewer",
      role: "dlp_reviewer",
    });
    const review = await opsRepo.createDlpReview({
      submittedByUserId: seeded1.adminUserId,
      matchedRules: ["credit-card-luhn"],
      contentHash: await sha256Hex("draft-body"),
    });
    await expect(
      opsRepo.decideDlpReview(review.id, seeded1.adminUserId, "approved"),
    ).rejects.toThrow(DlpSelfApprovalError);

    const decided = await opsRepo.decideDlpReview(
      review.id,
      reviewer.id,
      "approved",
      "Verified safe",
    );
    expect(decided.status).toBe("approved");
    expect(decided.reviewerUserId).toBe(reviewer.id);
  });

  it("retries concurrent audit_log prev_hash collisions without forking and persists audit checkpoints + feedback dedup (SEC-13, COST-01, SEC-07)", async () => {
    // Launch 4 concurrent appends; each awaits async Web Crypto SHA-256 after reading latest prev_hash,
    // causing real UNIQUE(prev_hash) collisions that appendAuditLog retries cleanly.
    const appended = await Promise.all([
      opsRepo.appendAuditLog({
        actorPseudonym: "user:a",
        action: "mail.send",
        target: "msg_1",
        outcome: "ok",
      }),
      opsRepo.appendAuditLog({
        actorPseudonym: "user:b",
        action: "mail.send",
        target: "msg_2",
        outcome: "ok",
      }),
      opsRepo.appendAuditLog({
        actorPseudonym: "user:c",
        action: "mail.send",
        target: "msg_3",
        outcome: "ok",
      }),
      opsRepo.appendAuditLog({
        actorPseudonym: "user:d",
        action: "mail.send",
        target: "msg_4",
        outcome: "ok",
      }),
    ]);

    expect(appended).toHaveLength(4);
    expect(new Set(appended.map((e) => e.prevHash)).size).toBe(4);

    // Checkpoint is empty before first verifyAuditChain()
    expect(await opsRepo.getAuditCheckpoint()).toBeNull();

    const verified = await opsRepo.verifyAuditChain();
    expect(verified).toEqual({ valid: true, count: 4 });

    const checkpoint = await opsRepo.getAuditCheckpoint();
    expect(checkpoint).not.toBeNull();
    const sorted = [...appended].sort((a, b) => a.seq - b.seq);
    const tail = sorted[sorted.length - 1];
    expect(checkpoint?.chainValid).toBe(true);
    expect(checkpoint?.entryCount).toBe(4);
    expect(checkpoint?.lastVerifiedSeq).toBe(tail?.seq);
    expect(checkpoint?.lastVerifiedHash).toBe(tail?.chainHash);

    // Durable provider feedback deduplication (SEC-07)
    expect(await opsRepo.hasProviderFeedbackEvent("ses", "evt_bounce_1")).toBe(false);
    expect(await opsRepo.recordProviderFeedbackEvent("ses", "evt_bounce_1")).toBe(true);
    expect(await opsRepo.recordProviderFeedbackEvent("ses", "evt_bounce_1")).toBe(false);
    expect(await opsRepo.hasProviderFeedbackEvent("ses", "evt_bounce_1")).toBe(true);
  });

  it("enforces atomic pending-only DLP review decisions via decideDlpReviewAtomic (SEC-11)", async () => {
    const submitter = await authRepo.bootstrapAdmin({
      email: "submitter@tower.local",
      displayName: "Submitter",
      passwordHash: "hash",
    });
    const reviewer1 = await authRepo.createUser({
      email: "rev1@tower.local",
      displayName: "Reviewer One",
      role: "dlp_reviewer",
    });
    const reviewer2 = await authRepo.createUser({
      email: "rev2@tower.local",
      displayName: "Reviewer Two",
      role: "dlp_reviewer",
    });

    const review = await opsRepo.createDlpReview({
      submittedByUserId: submitter.id,
      matchedRules: ["ssn-pattern"],
      contentHash: await sha256Hex("secret-body"),
    });

    // Unknown review returns not-found shape
    const missing = await opsRepo.decideDlpReviewAtomic("dlr_missing", reviewer1.id, "approved");
    expect(missing).toEqual({ updated: false, conflict: false, review: null });

    // Self-approval still throws
    await expect(
      opsRepo.decideDlpReviewAtomic(review.id, submitter.id, "approved"),
    ).rejects.toThrow(DlpSelfApprovalError);

    // First terminal decision wins
    const first = await opsRepo.decideDlpReviewAtomic(
      review.id,
      reviewer1.id,
      "approved",
      "Legitimate transfer",
    );
    expect(first.updated).toBe(true);
    expect(first.conflict).toBe(false);
    expect(first.review?.status).toBe("approved");
    expect(first.review?.reviewerUserId).toBe(reviewer1.id);

    // Contradictory repeat decision returns conflict and preserves original terminal state
    const second = await opsRepo.decideDlpReviewAtomic(
      review.id,
      reviewer2.id,
      "rejected",
      "Attempted overwrite",
    );
    expect(second.updated).toBe(false);
    expect(second.conflict).toBe(true);
    expect(second.review?.status).toBe("approved");
    expect(second.review?.reviewerUserId).toBe(reviewer1.id);
    expect(second.review?.reviewerNote).toBe("Legitimate transfer");
  });

  it("preserves active TOTP during pending re-enrollment and binds Email OTP to userId/purpose/loginTicketId (SEC-09)", async () => {
    const userA = await authRepo.bootstrapAdmin({
      email: "mfa-a@tower.local",
      displayName: "MFA User A",
      passwordHash: "hash",
      recoveryEmail: "recovery-a@example.org",
    });
    const userB = await authRepo.createUser({
      email: "mfa-b@tower.local",
      displayName: "MFA User B",
    });

    const oldRecHash = await sha256Hex("OLD-REC-1");
    const newRecHash = await sha256Hex("NEW-REC-1");

    // Start with an active TOTP factor
    await authRepo.upsertTotp({
      userId: userA.id,
      secretEnvelopeJson: '{"v":1,"ct":"active-secret"}',
      enabled: true,
      recoveryCodes: [oldRecHash],
    });
    await authRepo.enableTotp(userA.id, 100);

    // Starting re-enrollment stages pending secret WITHOUT disabling or overwriting active TOTP
    const staged = await authRepo.savePendingTotpEnrollment(
      userA.id,
      '{"v":2,"ct":"pending-secret"}',
      [newRecHash],
    );
    expect(staged.enabled).toBe(true);
    expect(staged.secretEnvelopeJson).toBe('{"v":1,"ct":"active-secret"}');
    expect(staged.pendingSecretEnvelopeJson).toBe('{"v":2,"ct":"pending-secret"}');
    expect(staged.recoveryCodes).toEqual([oldRecHash]);
    expect(staged.pendingRecoveryCodes).toEqual([newRecHash]);

    // Mismatched expectedPendingEnvelopeJson fails safely without promoting
    const mismatchPromote = await authRepo.activatePendingTotp(
      userA.id,
      JSON.stringify([newRecHash]),
      250,
      '{"v":2,"ct":"wrong-pending-secret"}',
    );
    expect(mismatchPromote).toEqual({ activated: false, totp: null });

    // Confirming with exact staged envelope activates the pending secret and clears pending columns
    const activated = await authRepo.activatePendingTotp(
      userA.id,
      JSON.stringify([newRecHash]),
      250,
      '{"v":2,"ct":"pending-secret"}',
    );
    expect(activated.activated).toBe(true);
    expect(activated.totp).not.toBeNull();
    expect(activated.totp?.enabled).toBe(true);
    expect(activated.totp?.secretEnvelopeJson).toBe('{"v":2,"ct":"pending-secret"}');
    expect(activated.totp?.pendingSecretEnvelopeJson).toBeNull();
    expect(activated.totp?.recoveryCodes).toEqual([newRecHash]);
    expect(activated.totp?.lastUsedStep).toBe(250);

    // Calling activatePendingTotp when nothing is pending returns activated: false
    expect(await authRepo.activatePendingTotp(userA.id)).toEqual({ activated: false, totp: null });

    // Email OTP strict binding to (userId, purpose, loginTicketId)
    const future = new Date(Date.now() + 10 * 60_000).toISOString();
    const codeHash = await sha256Hex("918273");
    const challenge = await authRepo.createEmailOtpChallenge({
      userId: userA.id,
      targetEmail: "recovery-a@example.org",
      purpose: "login",
      loginTicketId: "tkt_login_42",
      codeHash,
      expiresAt: future,
    });
    expect(challenge.loginTicketId).toBe("tkt_login_42");

    // Wrong user, wrong purpose, wrong ticket, or omitted ticket must all fail with context_mismatch
    expect(
      await authRepo.verifyAndConsumeEmailOtp(challenge.id, codeHash, {
        userId: userB.id,
        purpose: "login",
        loginTicketId: "tkt_login_42",
      }),
    ).toEqual({ ok: false, reason: "context_mismatch" });

    expect(
      await authRepo.verifyAndConsumeEmailOtp(challenge.id, codeHash, {
        userId: userA.id,
        purpose: "step_up",
        loginTicketId: "tkt_login_42",
      }),
    ).toEqual({ ok: false, reason: "context_mismatch" });

    expect(
      await authRepo.verifyAndConsumeEmailOtp(challenge.id, codeHash, {
        userId: userA.id,
        purpose: "login",
        loginTicketId: "tkt_wrong",
      }),
    ).toEqual({ ok: false, reason: "context_mismatch" });

    expect(await authRepo.verifyAndConsumeEmailOtp(challenge.id, codeHash)).toEqual({
      ok: false,
      reason: "context_mismatch",
    });

    // Exact context match succeeds and consumes once
    expect(
      await authRepo.verifyAndConsumeEmailOtp(challenge.id, codeHash, {
        userId: userA.id,
        purpose: "login",
        loginTicketId: "tkt_login_42",
      }),
    ).toEqual({ ok: true });

    expect(
      await authRepo.verifyAndConsumeEmailOtp(challenge.id, codeHash, {
        userId: userA.id,
        purpose: "login",
        loginTicketId: "tkt_login_42",
      }),
    ).toEqual({ ok: false, reason: "consumed" });
  });

  it("throttles touchSession, touchApiKey, and touchScimToken writes within cutoff interval (COST-05)", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "touch@tower.local",
      displayName: "Touch Admin",
      passwordHash: "hash",
    });
    const future = new Date(Date.now() + 3600_000).toISOString();
    const tokenHash = await sha256Hex("touch-session");
    const session = await authRepo.createSession({
      userId: admin.id,
      tokenHash,
      authGeneration: admin.authGeneration,
      expiresAt: future,
    });

    const createdMs = Date.parse(session.lastSeenAt);
    const twoMinLater = new Date(createdMs + 2 * 60_000).toISOString();
    const sixMinLater = new Date(createdMs + 6 * 60_000).toISOString();

    // Fast-path skip when currentTimestamp is fresh (zero D1 prepare calls!)
    const prepareSpy = vi.spyOn(db, "prepare");
    const skippedFast = await authRepo.touchSession(session.id, {
      currentTimestamp: session.lastSeenAt,
      now: twoMinLater,
    });
    expect(skippedFast).toBe(false);
    expect(prepareSpy).not.toHaveBeenCalled();
    prepareSpy.mockRestore();

    // SQL-level WHERE cutoff skip when currentTimestamp is not passed
    const skippedSql = await authRepo.touchSession(session.id, { now: twoMinLater });
    expect(skippedSql).toBe(false);

    // Past 5-minute cutoff -> updates last_seen_at
    const updated = await authRepo.touchSession(session.id, { now: sixMinLater });
    expect(updated).toBe(true);
    const reloaded = await authRepo.getActiveSessionByTokenHash(tokenHash);
    expect(reloaded?.session.lastSeenAt).toBe(sixMinLater);

    // API key throttled touch
    const apiKey = await authRepo.createApiKey({
      userId: admin.id,
      kind: "agent_api_key",
      name: "Telemetry Test Key",
      prefix: "twr_test",
      secretHash: await sha256Hex("secret-key-val"),
      scopes: ["mail:read"],
    });
    expect(await authRepo.touchApiKey(apiKey.id, { now: twoMinLater })).toBe(true);
    expect(
      await authRepo.touchApiKey(apiKey.id, {
        now: new Date(createdMs + 4 * 60_000).toISOString(),
      }),
    ).toBe(false);
    expect(
      await authRepo.touchApiKey(apiKey.id, {
        now: new Date(createdMs + 8 * 60_000).toISOString(),
      }),
    ).toBe(true);

    // SCIM token throttled touch
    const scimId = "scim_tok_1";
    await db
      .prepare(
        `INSERT INTO scim_tokens (id, name, token_hash, created_by_user_id, created_at)
         VALUES (?, 'Okta SCIM', ?, ?, ?)`,
      )
      .bind(scimId, await sha256Hex("scim-secret"), admin.id, session.createdAt)
      .run();
    expect(await authRepo.touchScimToken(scimId, { now: twoMinLater })).toBe(true);
    expect(
      await authRepo.touchScimToken(scimId, {
        now: new Date(createdMs + 4 * 60_000).toISOString(),
      }),
    ).toBe(false);
    expect(
      await authRepo.touchScimToken(scimId, {
        now: new Date(createdMs + 9 * 60_000).toISOString(),
      }),
    ).toBe(true);
  });

  it("batches relation reads, optimizes folder counts, supports includeBody: false, and atomically claims Realtime rooms & mailbox DEKs (COST-02, COST-08, SEC-04, SEC-10)", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "cost@tower.local",
      displayName: "Cost Admin",
      passwordHash: "hash",
    });
    const delegate = await authRepo.createUser({
      email: "delegate@tower.local",
      displayName: "Delegate User",
    });
    const domain = await mailRepo.createDomain({
      hostname: "cost.tower.local",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const mailbox = await mailRepo.createMailbox({
      ownerUserId: admin.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "inbox",
      displayName: "Cost Inbox",
    });

    // SEC-10: Atomic DEK claim prevents concurrent clobber
    const dekClaim1 = await mailRepo.claimMailboxDek(mailbox.id, '{"v":1,"ct":"winner-dek"}');
    expect(dekClaim1).toEqual({ claimed: true, wrappedDekJson: '{"v":1,"ct":"winner-dek"}' });
    const dekClaim2 = await mailRepo.claimMailboxDek(mailbox.id, '{"v":1,"ct":"loser-dek"}');
    expect(dekClaim2).toEqual({ claimed: false, wrappedDekJson: '{"v":1,"ct":"winner-dek"}' });

    // SEC-04: Mailbox delegation lookup (direct + highest-privilege ordering)
    expect(await mailRepo.getMailboxDelegation(mailbox.id, delegate.id)).toBeNull();
    await mailRepo.grantMailboxDelegation({
      mailboxId: mailbox.id,
      granteeId: delegate.id,
      permission: "read",
      grantedByUserId: admin.id,
    });
    await mailRepo.grantMailboxDelegation({
      mailboxId: mailbox.id,
      granteeId: delegate.id,
      permission: "full_access",
      grantedByUserId: admin.id,
    });
    const topDelegation = await mailRepo.getMailboxDelegation(mailbox.id, delegate.id);
    expect(topDelegation?.permission).toBe("full_access");
    const allDelegations = await mailRepo.listActiveMailboxDelegations(mailbox.id, delegate.id);
    expect(allDelegations.map((g) => g.permission)).toEqual(["full_access", "read"]);

    // COST-02: listMessages({ includeBody: false }) omits text/html bodies; getFolderSummaries uses grouped query
    const f1 = await mailRepo.createFolder({ mailboxId: mailbox.id, name: "Clients" });
    const f2 = await mailRepo.createFolder({ mailboxId: mailbox.id, name: "Vendors" });
    const f3 = await mailRepo.createFolder({ mailboxId: mailbox.id, name: "Receipts" });
    await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "inbound",
      status: "received",
      folderId: f1.id,
      fromName: "Client",
      fromAddress: "client@example.org",
      to: ["inbox@cost.tower.local"],
      subject: "Big Message",
      textBody: "Very long plain text body content",
      htmlBody: "<p>Very long <b>HTML</b> body content</p>",
      read: false,
    });
    await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "inbound",
      status: "received",
      folderId: f2.id,
      fromName: "Vendor",
      fromAddress: "vendor@example.org",
      to: ["inbox@cost.tower.local"],
      subject: "Vendor Update",
      textBody: "Vendor body",
      read: true,
    });

    const slimPage = await mailRepo.listMessages({ mailboxId: mailbox.id, includeBody: false });
    expect(slimPage.items).toHaveLength(2);
    expect(slimPage.items[0]?.textBody).toBe("");
    expect(slimPage.items[0]?.htmlBody).toBeNull();
    expect(slimPage.items[0]?.snippet.length).toBeGreaterThan(0);

    const fullPage = await mailRepo.listMessages({ mailboxId: mailbox.id, includeBody: true });
    expect(fullPage.items.some((m) => m.textBody === "Very long plain text body content")).toBe(
      true,
    );
    expect(
      fullPage.items.some((m) => m.htmlBody === "<p>Very long <b>HTML</b> body content</p>"),
    ).toBe(true);

    const folderSpy = vi.spyOn(db, "prepare");
    const summaries = await mailRepo.getFolderSummaries(mailbox.id);
    // Strictly 2 D1 queries regardless of how many custom folders exist (GROUP BY + mail_folders)
    expect(folderSpy).toHaveBeenCalledTimes(2);
    folderSpy.mockRestore();

    expect(summaries.find((s) => s.id === f1.id)).toMatchObject({ totalCount: 1, unreadCount: 1 });
    expect(summaries.find((s) => s.id === f2.id)).toMatchObject({ totalCount: 1, unreadCount: 0 });
    expect(summaries.find((s) => s.id === f3.id)).toMatchObject({ totalCount: 0, unreadCount: 0 });

    // COST-02 & COST-08: Batched listMeetingRooms + limit + atomic claimRealtimeRoomId
    const room1 = await calRepo.createMeetingRoom({ title: "Room 1", hostUserId: admin.id });
    const room2 = await calRepo.createMeetingRoom({ title: "Room 2", hostUserId: admin.id });
    const room3 = await calRepo.createMeetingRoom({ title: "Room 3", hostUserId: admin.id });

    const p1 = await calRepo.joinMeetingParticipant({
      meetingId: room1.id,
      userId: admin.id,
      displayName: "Admin",
      role: "host",
    });
    const pDeparted = await calRepo.joinMeetingParticipant({
      meetingId: room1.id,
      displayName: "Left Guest",
    });
    await calRepo.leaveMeetingParticipant(pDeparted.id);
    await calRepo.joinMeetingParticipant({
      meetingId: room2.id,
      userId: delegate.id,
      displayName: "Delegate",
    });

    const mtgSpy = vi.spyOn(db, "prepare");
    const listedRooms = await calRepo.listMeetingRooms();
    // Strictly 2 queries (meeting_rooms + single batched IN(...) meeting_participants)
    expect(mtgSpy).toHaveBeenCalledTimes(2);
    mtgSpy.mockRestore();

    expect(listedRooms).toHaveLength(3);
    expect(listedRooms.find((r) => r.id === room1.id)?.participants.map((p) => p.id)).toEqual([
      p1.id,
    ]);
    expect(listedRooms.find((r) => r.id === room2.id)?.participants).toHaveLength(1);
    expect(listedRooms.find((r) => r.id === room3.id)?.participants).toHaveLength(0);

    // Bounded limit on listMeetingRooms & listEvents
    expect(await calRepo.listMeetingRooms({ limit: 2 })).toHaveLength(2);

    const cal = await calRepo.createCalendar({ ownerUserId: admin.id, name: "Work" });
    for (let i = 1; i <= 4; i++) {
      await calRepo.createEvent({
        calendarId: cal.id,
        ownerUserId: admin.id,
        title: `Event ${i}`,
        startsAt: `2026-12-0${i}T10:00:00.000Z`,
        endsAt: `2026-12-0${i}T11:00:00.000Z`,
      });
    }
    expect(await calRepo.listCalendarEvents(admin.id, { limit: 2 })).toHaveLength(2);

    // Atomic Realtime room claim
    const claimWin = await calRepo.claimRealtimeRoomId(room1.id, "cf_rtk_winner");
    expect(claimWin.claimed).toBe(true);
    expect(claimWin.providerMeetingId).toBe("cf_rtk_winner");
    expect(claimWin.room?.status).toBe("live");

    const claimLose = await calRepo.claimRealtimeRoomId(room1.id, "cf_rtk_duplicate");
    expect(claimLose.claimed).toBe(false);
    expect(claimLose.providerMeetingId).toBe("cf_rtk_winner");

    // COST-02: Batched ChatAgentRepository listChannelsForUser & listAgentIdentities (2 queries each)
    const ch1 = await chatRepo.createChannel({ slug: "ops-1", name: "Ops 1", createdBy: admin.id });
    const ch2 = await chatRepo.createChannel({ slug: "ops-2", name: "Ops 2", createdBy: admin.id });
    const ag1 = await chatRepo.createAgentIdentity({
      handle: "triage-1",
      displayName: "Triage 1",
      sponsorUserId: admin.id,
    });
    const ag2 = await chatRepo.createAgentIdentity({
      handle: "triage-2",
      displayName: "Triage 2",
      sponsorUserId: admin.id,
    });
    await chatRepo.inviteAgentToChannel({
      agentId: ag1.id,
      channelId: ch1.id,
      addedByUserId: admin.id,
    });
    await chatRepo.inviteAgentToChannel({
      agentId: ag2.id,
      channelId: ch2.id,
      addedByUserId: admin.id,
    });

    const chSpy = vi.spyOn(db, "prepare");
    const channels = await chatRepo.listChannelsForUser(admin.id);
    expect(chSpy).toHaveBeenCalledTimes(2);
    chSpy.mockRestore();
    expect(channels.find((c) => c.id === ch1.id)?.agents.map((a) => a.handle)).toEqual([
      "triage-1",
    ]);

    const agSpy = vi.spyOn(db, "prepare");
    const agents = await chatRepo.listAgentIdentities();
    expect(agSpy).toHaveBeenCalledTimes(2);
    agSpy.mockRestore();
    expect(agents.find((a) => a.id === ag2.id)?.joinedChannels.map((c) => c.channelId)).toEqual([
      ch2.id,
    ]);
  });

  it("uses SQLite query-plan indexes, eliminates FTS5 scans via mail_fts_map, and filters readable mailboxes (NEW-COST-01, NEW-COST-02, NEW-COST-08, SEC-04)", async () => {
    const owner = await authRepo.bootstrapAdmin({
      email: "owner@tower.local",
      displayName: "Owner",
      passwordHash: "hash",
    });
    const reader = await authRepo.createUser({
      email: "reader@tower.local",
      displayName: "Reader",
    });
    const domain = await mailRepo.createDomain({
      hostname: "plan.tower.local",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });

    const ownedMbx = await mailRepo.createMailbox({
      ownerUserId: reader.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "reader",
      displayName: "Reader Personal",
    });
    const readGrantMbx = await mailRepo.createMailbox({
      ownerUserId: owner.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "shared-read",
      displayName: "Shared Read",
    });
    const groupReadMbx = await mailRepo.createMailbox({
      ownerUserId: owner.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "group-read",
      displayName: "Group Read",
    });
    const sendAsMbx = await mailRepo.createMailbox({
      ownerUserId: owner.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "send-as-only",
      displayName: "Send As Only",
    });
    const sendOnBehalfMbx = await mailRepo.createMailbox({
      ownerUserId: owner.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "send-on-behalf-only",
      displayName: "Send On Behalf Only",
    });

    // Direct grants
    await mailRepo.grantMailboxDelegation({
      mailboxId: readGrantMbx.id,
      granteeId: reader.id,
      permission: "read",
      grantedByUserId: owner.id,
    });
    await mailRepo.grantMailboxDelegation({
      mailboxId: sendAsMbx.id,
      granteeId: reader.id,
      permission: "send_as",
      grantedByUserId: owner.id,
    });
    await mailRepo.grantMailboxDelegation({
      mailboxId: sendOnBehalfMbx.id,
      granteeId: reader.id,
      permission: "send_on_behalf",
      grantedByUserId: owner.id,
    });

    // SCIM group read_write grant
    const now = new Date().toISOString();
    await db
      .prepare(
        "INSERT INTO scim_groups (id, display_name, etag, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
      )
      .bind("grp_support", "Support", "etag1", now, now)
      .run();
    await db
      .prepare("INSERT INTO scim_group_members (group_id, user_id, added_at) VALUES (?, ?, ?)")
      .bind("grp_support", reader.id, now)
      .run();
    await mailRepo.grantMailboxDelegation({
      mailboxId: groupReadMbx.id,
      granteeType: "group",
      granteeId: "grp_support",
      permission: "read_write",
      grantedByUserId: owner.id,
    });

    // SEC-04: listReadableMailboxesForUser includes owned + direct read + SCIM group read_write,
    // and explicitly EXCLUDES send_as and send_on_behalf!
    const readable = await mailRepo.listReadableMailboxesForUser(reader.id);
    const readableIds = new Set(readable.map((m) => m.id));
    expect(readableIds.has(ownedMbx.id)).toBe(true);
    expect(readableIds.has(readGrantMbx.id)).toBe(true);
    expect(readableIds.has(groupReadMbx.id)).toBe(true);
    expect(readableIds.has(sendAsMbx.id)).toBe(false);
    expect(readableIds.has(sendOnBehalfMbx.id)).toBe(false);

    // NEW-COST-01: Brand-new insert MUST NOT run DELETE FROM mail_fts_a/b
    const insertSqls: string[] = [];
    const origPrepare = db.prepare.bind(db);
    const prepareSpy = vi.spyOn(db, "prepare").mockImplementation((sql: string) => {
      insertSqls.push(sql);
      return origPrepare(sql);
    });
    const msg = await mailRepo.insertMessage({
      mailboxId: ownedMbx.id,
      rfcMessageId: "<rfc-root-1@example.org>",
      direction: "inbound",
      status: "received",
      fromName: "Alice",
      fromAddress: "alice@example.org",
      to: ["reader@plan.tower.local"],
      subject: "Original Phoenix Draft",
      textBody: "Initial body mentioning phoenix project",
    });
    prepareSpy.mockRestore();

    expect(insertSqls.some((s) => /DELETE\s+FROM\s+mail_fts_[ab]/i.test(s))).toBe(false);
    const mapRow = await db
      .prepare("SELECT * FROM mail_fts_map WHERE message_id = ?")
      .bind(msg.id)
      .first<{ message_id: string; slot: string; fts_rowid: number }>();
    expect(mapRow).not.toBeNull();
    expect(mapRow?.slot).toBe("a");
    expect(mapRow?.fts_rowid).toBeGreaterThan(0);

    // NEW-COST-01: Updating message content uses O(1) DELETE WHERE rowid = ? (zero WHERE message_id = ?)
    const updateSqls: string[] = [];
    const updateSpy = vi.spyOn(db, "prepare").mockImplementation((sql: string) => {
      updateSqls.push(sql);
      return origPrepare(sql);
    });
    await mailRepo.updateMessage(ownedMbx.id, msg.id, {
      subject: "Renamed Falcon Launch",
      textBody: "Updated body mentioning falcon launch",
    });
    updateSpy.mockRestore();

    expect(updateSqls.some((s) => /DELETE\s+FROM\s+mail_fts_a\s+WHERE\s+rowid\s*=/i.test(s))).toBe(
      true,
    );
    expect(
      updateSqls.some((s) => /DELETE\s+FROM\s+mail_fts_[ab]\s+WHERE\s+message_id/i.test(s)),
    ).toBe(false);
    expect(await mailRepo.searchMessages(ownedMbx.id, "phoenix")).toEqual([]);
    expect((await mailRepo.searchMessages(ownedMbx.id, "falcon")).map((m) => m.id)).toEqual([
      msg.id,
    ]);

    // NEW-COST-02 & NEW-COST-08: Indexed lookups + EXPLAIN QUERY PLAN checks
    const msg2 = await mailRepo.insertMessage({
      mailboxId: ownedMbx.id,
      rfcMessageId: "<rfc-reply-2@example.org>",
      direction: "inbound",
      status: "received",
      fromName: "Bob",
      fromAddress: "bob@example.org",
      to: ["reader@plan.tower.local"],
      subject: "Re: Renamed Falcon Launch",
      textBody: "Second message",
    });
    const byRfc = await mailRepo.findMessagesByRfcMessageIds(ownedMbx.id, [
      "<rfc-root-1@example.org>",
      "<rfc-reply-2@example.org>",
    ]);
    expect(new Set(byRfc.map((m) => m.id))).toEqual(new Set([msg.id, msg2.id]));

    await db
      .prepare(
        `INSERT INTO mail_attachments (id, message_id, filename, mime_type, size_bytes, r2_key, sha256, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        "att_1",
        msg.id,
        "spec.pdf",
        "application/pdf",
        1024,
        `mail/${ownedMbx.id}/${msg.id}/spec.pdf`,
        "deadbeef",
        now,
      )
      .run();
    const att = await mailRepo.getAttachmentByR2Key(`mail/${ownedMbx.id}/${msg.id}/spec.pdf`);
    expect(att?.id).toBe("att_1");
    expect(att?.filename).toBe("spec.pdf");

    // Explicit SQLite EXPLAIN QUERY PLAN checks
    const rfcPlan = await db
      .prepare(
        "EXPLAIN QUERY PLAN SELECT * FROM mail_messages WHERE mailbox_id = ? AND rfc_message_id IN (?, ?)",
      )
      .bind(ownedMbx.id, "<rfc-root-1@example.org>", "<rfc-reply-2@example.org>")
      .all<{ detail: string }>();
    expect(
      rfcPlan.results.some((r) => r.detail.includes("idx_mail_messages_mailbox_rfc_id")),
      `Expected idx_mail_messages_mailbox_rfc_id in plan: ${JSON.stringify(rfcPlan.results)}`,
    ).toBe(true);

    const attPlan = await db
      .prepare("EXPLAIN QUERY PLAN SELECT * FROM mail_attachments WHERE r2_key = ?")
      .bind(`mail/${ownedMbx.id}/${msg.id}/spec.pdf`)
      .all<{ detail: string }>();
    expect(
      attPlan.results.some((r) => r.detail.includes("idx_mail_attachments_r2_key")),
      `Expected idx_mail_attachments_r2_key in plan: ${JSON.stringify(attPlan.results)}`,
    ).toBe(true);

    const bouncePlan = await db
      .prepare(
        "EXPLAIN QUERY PLAN SELECT COUNT(*) FROM mail_soft_bounces WHERE recipient_email = ? AND recorded_at >= ?",
      )
      .bind("bounced@example.org", "2026-11-01T00:00:00.000Z")
      .all<{ detail: string }>();
    expect(
      bouncePlan.results.some((r) => r.detail.includes("idx_mail_soft_bounces_recipient_time")),
      `Expected idx_mail_soft_bounces_recipient_time in plan: ${JSON.stringify(bouncePlan.results)}`,
    ).toBe(true);

    // Permanent delete removes ONLY msg's FTS5 row via rowid and cascades mail_fts_map
    expect(await mailRepo.deleteMessage(ownedMbx.id, msg.id)).toBe(true);
    expect((await mailRepo.searchMessages(ownedMbx.id, "falcon")).map((m) => m.id)).toEqual([
      msg2.id,
    ]);
    const mapAfterDel = await db
      .prepare("SELECT * FROM mail_fts_map WHERE message_id = ?")
      .bind(msg.id)
      .first();
    expect(mapAfterDel).toBeNull();
  });

  it("enforces atomic TOTP/recovery/OTP/ticket/passkey/OAuth operations and full credential revocation (SEC-02, SEC-03, SEC-09, NEW-COST-07)", async () => {
    const user = await authRepo.bootstrapAdmin({
      email: "sec@tower.local",
      displayName: "Security User",
      passwordHash: "hash",
      recoveryEmail: "sec-rec@example.org",
    });
    const future = new Date(Date.now() + 3600_000).toISOString();

    // consumeTotpStepAtomic & consumeRecoveryCodeAtomic
    const code1 = await sha256Hex("REC-A");
    const code2 = await sha256Hex("REC-B");
    await authRepo.upsertTotp({
      userId: user.id,
      secretEnvelopeJson: '{"v":1,"ct":"s"}',
      enabled: true,
      recoveryCodes: [code1, code2],
    });
    expect(await authRepo.consumeTotpStepAtomic(user.id, 1000)).toBe(true);
    expect(await authRepo.consumeTotpStepAtomic(user.id, 1000)).toBe(false);
    expect(await authRepo.consumeTotpStepAtomic(user.id, 999)).toBe(false);
    expect(await authRepo.consumeTotpStepAtomic(user.id, 1001)).toBe(true);

    const currentJson = JSON.stringify([code1, code2]);
    const nextJson = JSON.stringify([code2]);
    expect(await authRepo.consumeRecoveryCodeAtomic(user.id, currentJson, nextJson)).toBe(true);
    // Stale CAS must fail
    expect(await authRepo.consumeRecoveryCodeAtomic(user.id, currentJson, "[]")).toBe(false);

    // Email OTP atomic attempt budget enforcement BEFORE hash comparison
    const otpHash = await sha256Hex("777888");
    const otp = await authRepo.createEmailOtpChallenge({
      userId: user.id,
      targetEmail: "sec-rec@example.org",
      codeHash: otpHash,
      maxAttempts: 2,
      expiresAt: future,
    });
    expect(await authRepo.verifyAndConsumeEmailOtp(otp.id, await sha256Hex("111111"))).toEqual({
      ok: false,
      reason: "mismatch",
    });
    expect(await authRepo.verifyAndConsumeEmailOtp(otp.id, await sha256Hex("222222"))).toEqual({
      ok: false,
      reason: "mismatch",
    });
    // Third attempt (even with correct hash!) must fail with too_many_attempts
    expect(await authRepo.verifyAndConsumeEmailOtp(otp.id, otpHash)).toEqual({
      ok: false,
      reason: "too_many_attempts",
    });

    // Persisted login_tickets & auth_generation binding
    const ticket = await authRepo.createLoginTicket({
      userId: user.id,
      authGeneration: user.authGeneration,
      availableMethods: ["totp", "passkey"],
      expiresAt: future,
    });
    expect((await authRepo.getActiveLoginTicket(ticket.id))?.availableMethods).toEqual([
      "totp",
      "passkey",
    ]);
    // Wrong expectedAuthGeneration fails without consuming
    expect(await authRepo.consumeLoginTicketAtomic(ticket.id, user.authGeneration + 1)).toBeNull();
    const consumedTicket = await authRepo.consumeLoginTicketAtomic(ticket.id, user.authGeneration);
    expect(consumedTicket?.id).toBe(ticket.id);
    expect(consumedTicket?.consumedAt).not.toBeNull();
    // Replay fails
    expect(await authRepo.consumeLoginTicketAtomic(ticket.id, user.authGeneration)).toBeNull();

    // Persisted passkey_challenges
    const pkChallenge = await authRepo.createPasskeyChallenge({
      mode: "authenticate",
      userId: user.id,
      challenge: "base64url-challenge-xyz",
      rpId: "tower.local",
      origin: "https://tower.local",
      expiresAt: future,
    });
    // Wrong mode fails without consuming
    expect(
      await authRepo.consumePasskeyChallengeAtomic(pkChallenge.id, { mode: "register" }),
    ).toBeNull();
    const consumedPk = await authRepo.consumePasskeyChallengeAtomic(pkChallenge.id, {
      mode: "authenticate",
      userId: user.id,
    });
    expect(consumedPk?.challenge).toBe("base64url-challenge-xyz");
    expect(await authRepo.consumePasskeyChallengeAtomic(pkChallenge.id)).toBeNull();

    // Atomic OAuth consent, non-consuming code lookup, atomic code consume, and atomic refresh rotation (SEC-02)
    const app = await opsRepo.createIdpApp({
      name: "CLI Agent",
      slug: "cli-agent",
      protocol: "oidc",
      clientId: "cli_123",
      redirectUris: ["http://127.0.0.1:8787/callback"],
      allowedScopes: ["openid", "mail:read"],
    });
    const consent = await authRepo.recordIdpConsent({
      appId: app.id,
      userId: user.id,
      scopes: ["openid", "mail:read"],
      audience: "https://tower.local/mcp",
      mailboxAllowlist: ["mbx_1"],
    });
    const latestConsent = await authRepo.getLatestIdpConsent(app.id, user.id);
    expect(latestConsent?.id).toBe(consent.id);
    expect(latestConsent?.audience).toBe("https://tower.local/mcp");
    expect(latestConsent?.mailboxAllowlist).toEqual(["mbx_1"]);

    const codeHash = await sha256Hex("auth-code-secret");
    const authCode = await authRepo.createIdpAuthCode({
      appId: app.id,
      userId: user.id,
      codeHash,
      redirectUri: "http://127.0.0.1:8787/callback",
      scopes: ["openid", "mail:read"],
      audience: "https://tower.local/mcp",
      mailboxAllowlist: ["mbx_1"],
      consentId: consent.id,
      codeChallenge: "pkce-challenge",
      authTime: Math.floor(Date.now() / 1000),
      expiresAt: future,
    });
    expect(authCode.audience).toBe("https://tower.local/mcp");
    expect(authCode.mailboxAllowlist).toEqual(["mbx_1"]);
    expect(authCode.consentId).toBe(consent.id);

    // Non-consuming lookup leaves consumedAt null
    const lookedUp = await authRepo.getIdpAuthCodeByHash(codeHash);
    expect(lookedUp?.consumedAt).toBeNull();
    // Atomic consume succeeds exactly once
    expect(await authRepo.consumeIdpAuthCodeByIdAtomic(authCode.id)).toBe(true);
    expect(await authRepo.consumeIdpAuthCodeByIdAtomic(authCode.id)).toBe(false);

    // Refresh token rotation atomic CAS
    const refresh1 = await authRepo.createIdpToken({
      appId: app.id,
      userId: user.id,
      tokenType: "refresh",
      tokenHash: await sha256Hex("rt-1"),
      audience: "https://tower.local/mcp",
      scopes: ["openid", "mail:read"],
      mailboxAllowlist: ["mbx_1"],
      expiresAt: future,
    });
    expect(refresh1.mailboxAllowlist).toEqual(["mbx_1"]);
    const refresh2 = await authRepo.createIdpToken({
      appId: app.id,
      userId: user.id,
      tokenType: "refresh",
      tokenHash: await sha256Hex("rt-2"),
      familyId: refresh1.familyId,
      audience: "https://tower.local/mcp",
      scopes: ["openid", "mail:read"],
      mailboxAllowlist: ["mbx_1"],
      expiresAt: future,
    });
    expect(await authRepo.rotateIdpRefreshTokenAtomic(refresh1.id, refresh2.id)).toBe(true);
    expect(await authRepo.rotateIdpRefreshTokenAtomic(refresh1.id, "tok_race")).toBe(false);

    // SEC-03: revokeAllUserCredentials revokes sessions, API keys, OAuth tokens, login tickets, and bumps auth_generation
    const sessHash = await sha256Hex("active-session");
    await authRepo.createSession({
      userId: user.id,
      tokenHash: sessHash,
      authGeneration: user.authGeneration,
      expiresAt: future,
    });
    const keyHash = await sha256Hex("active-api-key");
    await authRepo.createApiKey({
      userId: user.id,
      kind: "agent_api_key",
      name: "Active Key",
      prefix: "twr_act",
      secretHash: keyHash,
      scopes: ["mail:read"],
    });
    const activeTicket = await authRepo.createLoginTicket({
      userId: user.id,
      authGeneration: user.authGeneration,
      availableMethods: ["totp"],
      expiresAt: future,
    });

    await authRepo.revokeAllUserCredentials(user.id);

    expect(await authRepo.getActiveSessionByTokenHash(sessHash)).toBeNull();
    expect(await authRepo.getActiveApiKeyBySecretHash(keyHash)).toBeNull();
    expect((await opsRepo.getTokenByHash(refresh2.tokenHash))?.revokedAt).not.toBeNull();
    expect(await authRepo.getActiveLoginTicket(activeTicket.id)).toBeNull();
    expect((await authRepo.getUserById(user.id))?.authGeneration).toBe(user.authGeneration + 1);
  });

  it("returns newest chat page chronologically, validates channel-scoped messages, manages meeting leases/guest tokens, preserves suppressions, counts soft bounces, and exports keyset pages (COST-02, SEC-06, SEC-08, COST-08, SEC-07, NEW-COST-05, COST-07, SEC-11, NEW-SEC-03)", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "wave6@tower.local",
      displayName: "Wave 6 Admin",
      passwordHash: "hash",
    });

    // COST-02 & SEC-06: Chat newest page ordering + getMessageInChannel
    const ch1 = await chatRepo.createChannel({
      slug: "general-6a",
      name: "General",
      createdBy: admin.id,
    });
    const ch2 = await chatRepo.createChannel({
      slug: "private-6a",
      name: "Private",
      kind: "private",
      createdBy: admin.id,
    });
    const posted: string[] = [];
    for (let i = 1; i <= 6; i++) {
      const m = await chatRepo.postMessage({
        channelId: ch1.id,
        authorId: admin.id,
        authorName: admin.displayName,
        authorHandle: "admin",
        authorType: "human",
        body: `Message ${i}`,
        createdAt: `2026-11-29T00:00:0${i}.000Z`,
      });
      posted.push(m.id);
    }

    const newestPage = await chatRepo.listChannelMessages(ch1.id, { limit: 3 });
    expect(newestPage.map((m) => m.body)).toEqual(["Message 4", "Message 5", "Message 6"]);
    expect(newestPage.map((m) => m.id)).toEqual(posted.slice(3));

    const catchUp = await chatRepo.listChannelMessages(ch1.id, {
      limit: 2,
      afterCursor: `2026-11-29T00:00:02.000Z|${posted[1]}`,
    });
    expect(catchUp.map((m) => m.body)).toEqual(["Message 3", "Message 4"]);

    const firstMsgId = posted[0];
    expect(firstMsgId).toBeDefined();
    if (firstMsgId) {
      expect((await chatRepo.getMessageInChannel(ch1.id, firstMsgId))?.id).toBe(firstMsgId);
      expect(await chatRepo.getMessageInChannel(ch2.id, firstMsgId)).toBeNull();
    }

    // SEC-08 & COST-08: Meeting guest token hash + admission status + provisioning lease
    const room = await calRepo.createMeetingRoom({ title: "Lease Test", hostUserId: admin.id });
    const guestHash = await sha256Hex("guest-secret-token-1");
    const guest = await calRepo.joinMeetingParticipant({
      meetingId: room.id,
      displayName: "External Guest",
      role: "guest",
      admissionState: "waiting",
      guestTokenHash: guestHash,
    });
    expect(guest.guestTokenHash).toBe(guestHash);
    expect((await calRepo.findParticipantByGuestTokenHash(room.id, guestHash))?.id).toBe(guest.id);
    expect(await calRepo.findParticipantByGuestTokenHash(room.id, "wrong-hash")).toBeNull();

    const admitted = await calRepo.updateParticipantAdmissionStatus(room.id, guest.id, "admitted");
    expect(admitted?.admissionState).toBe("admitted");

    const t0 = "2026-11-29T01:00:00.000Z";
    const t10 = "2026-11-29T01:00:10.000Z";
    const t40 = "2026-11-29T01:00:40.000Z";

    // Worker A acquires lease
    expect(await calRepo.acquireRealtimeRoomLease(room.id, "lease-a", 30, t0)).toEqual({
      acquired: true,
      existingRoomId: null,
    });
    // Worker B cannot acquire while lease A is active
    expect(await calRepo.acquireRealtimeRoomLease(room.id, "lease-b", 30, t10)).toEqual({
      acquired: false,
      existingRoomId: null,
    });
    // After expiry (t40), Worker B takes over expired lease
    expect(await calRepo.acquireRealtimeRoomLease(room.id, "lease-b", 30, t40)).toEqual({
      acquired: true,
      existingRoomId: null,
    });
    // Worker A's stale finalize fails
    expect(
      (await calRepo.finalizeRealtimeRoomClaim(room.id, "lease-a", "rtk_stale")).finalized,
    ).toBe(false);
    // Worker B releases lease on transient error, then Worker C acquires and finalizes
    expect(await calRepo.releaseRealtimeRoomLease(room.id, "lease-b")).toBe(true);
    expect(await calRepo.acquireRealtimeRoomLease(room.id, "lease-c", 30, t40)).toEqual({
      acquired: true,
      existingRoomId: null,
    });
    const finalized = await calRepo.finalizeRealtimeRoomClaim(room.id, "lease-c", "rtk_final_123");
    expect(finalized.finalized).toBe(true);
    expect(finalized.providerMeetingId).toBe("rtk_final_123");
    expect(finalized.room?.status).toBe("live");
    // Subsequent acquire sees existingRoomId without claiming
    expect(await calRepo.acquireRealtimeRoomLease(room.id, "lease-d", 30, t40)).toEqual({
      acquired: false,
      existingRoomId: "rtk_final_123",
    });

    // SEC-07: upsertSuppression preserves stronger manual/admin suppressions
    const manualSup = await opsRepo.upsertSuppression({
      email: "vip@example.org",
      reason: "manual",
      source: "admin",
    });
    expect(manualSup.reason).toBe("manual");
    const afterWebhook = await opsRepo.upsertSuppression({
      email: "vip@example.org",
      reason: "soft_bounce",
      source: "webhook:ses",
      expiresAt: "2026-12-01T00:00:00.000Z",
    });
    expect(afterWebhook.reason).toBe("manual");
    expect(afterWebhook.source).toBe("admin");
    expect(afterWebhook.expiresAt).toBeNull();

    // Explicit manual override succeeds
    const overridden = await opsRepo.upsertSuppression({
      email: "vip@example.org",
      reason: "complaint",
      source: "admin",
    });
    expect(overridden.reason).toBe("complaint");

    // NEW-COST-05: Indexed soft-bounce tracking
    await opsRepo.recordSoftBounce("flaky@example.org", "ses", "2026-11-28T10:00:00.000Z");
    await opsRepo.recordSoftBounce("flaky@example.org", "ses", "2026-11-29T01:00:00.000Z");
    await opsRepo.recordSoftBounce("flaky@example.org", "resend", "2026-11-29T02:00:00.000Z");
    expect(
      await opsRepo.countRecentSoftBounces("flaky@example.org", "2026-11-29T00:00:00.000Z"),
    ).toBe(2);

    // COST-07: Keyset table export
    const page1 = await opsRepo.listTableRowsKeyset("chat_messages", "id", null, 2);
    expect(page1).toHaveLength(2);
    const lastId1 = String(page1[1]?.id ?? "");
    const page2 = await opsRepo.listTableRowsKeyset("chat_messages", "id", lastId1, 2);
    expect(page2).toHaveLength(2);
    expect(String(page2[0]?.id ?? "") > lastId1).toBe(true);
    await expect(
      opsRepo.listTableRowsKeyset("users; DROP TABLE users", "id", null, 10),
    ).rejects.toThrow(/Invalid SQL identifier/);

    // NEW-SEC-03 & SEC-11: Encrypted transport secret envelope + nullable policyId on dlp_reviews
    const transport = await opsRepo.createOutboundTransport({
      name: "Encrypted Resend",
      kind: "resend",
      secretEnvelopeJson: '{"v":1,"alg":"AES-256-GCM","iv":"abc","ct":"def"}',
      dataResidencyAccepted: true,
    });
    expect(transport.secretEnvelopeJson).toBe('{"v":1,"alg":"AES-256-GCM","iv":"abc","ct":"def"}');

    const truncatedReview = await opsRepo.createDlpReview({
      policyId: null,
      submittedByUserId: admin.id,
      matchedRules: ["dlp_budget_truncated"],
      contentHash: await sha256Hex("huge-body"),
    });
    expect(truncatedReview.policyId).toBeNull();
  });

  it("enforces Wave 7A atomic OAuth rotation, full SCIM disable+revoke, meeting denial/row-only fetch, chunked/stub mail queries, and atomic feedback dedup (SEC-02, SEC-03, SEC-07, SEC-08, COST-08, NEW-COST-01, NEW-COST-02, NEW-COST-06)", async () => {
    const user = await authRepo.bootstrapAdmin({
      email: "wave7a@tower.local",
      displayName: "Wave 7A Admin",
      passwordHash: "hash",
    });
    const guestUser = await authRepo.createUser({
      email: "guest7a@tower.local",
      displayName: "Guest 7A",
    });
    const future = new Date(Date.now() + 3600_000).toISOString();

    // 1. SEC-02: rotateAndInsertIdpTokensAtomic inserts replacement tokens ONLY when parent rotation succeeds
    const app = await opsRepo.createIdpApp({
      name: "Wave7A OIDC App",
      slug: "wave7a-oidc",
      protocol: "oidc",
      clientId: "cli_wave7a",
      redirectUris: ["https://client.example/cb"],
      allowedScopes: ["openid", "mail:read"],
    });
    const origRefresh = await authRepo.createIdpToken({
      appId: app.id,
      userId: user.id,
      tokenType: "refresh",
      tokenHash: await sha256Hex("w7a-rt-1"),
      audience: "https://tower.local/api",
      scopes: ["openid", "mail:read"],
      expiresAt: future,
    });

    const newAccessHash = await sha256Hex("w7a-at-2");
    const newRefreshHash = await sha256Hex("w7a-rt-2");
    const rot1 = await authRepo.rotateAndInsertIdpTokensAtomic(
      origRefresh.id,
      {
        appId: app.id,
        userId: user.id,
        tokenType: "access",
        tokenHash: newAccessHash,
        audience: "https://tower.local/api",
        scopes: ["openid", "mail:read"],
        expiresAt: future,
      },
      {
        appId: app.id,
        userId: user.id,
        tokenType: "refresh",
        tokenHash: newRefreshHash,
        audience: "https://tower.local/api",
        scopes: ["openid", "mail:read"],
        expiresAt: future,
      },
    );
    expect(rot1.rotated).toBe(true);
    const insertedAccess = await opsRepo.getTokenByHash(newAccessHash);
    const insertedRefresh = await opsRepo.getTokenByHash(newRefreshHash);
    expect(insertedAccess?.familyId).toBe(origRefresh.familyId);
    expect(insertedRefresh?.familyId).toBe(origRefresh.familyId);
    expect((await opsRepo.getTokenByHash(origRefresh.tokenHash))?.rotatedToId).toBe(
      rot1.refreshTokenId,
    );

    // Replay rotation MUST return rotated: false and insert ZERO replacement tokens
    const replayAccessHash = await sha256Hex("w7a-at-replay");
    const replayRefreshHash = await sha256Hex("w7a-rt-replay");
    const rotReplay = await authRepo.rotateAndInsertIdpTokensAtomic(
      origRefresh.id,
      {
        appId: app.id,
        userId: user.id,
        tokenType: "access",
        tokenHash: replayAccessHash,
        audience: "https://tower.local/api",
        scopes: ["openid", "mail:read"],
        expiresAt: future,
      },
      {
        appId: app.id,
        userId: user.id,
        tokenType: "refresh",
        tokenHash: replayRefreshHash,
        audience: "https://tower.local/api",
        scopes: ["openid", "mail:read"],
        expiresAt: future,
      },
    );
    expect(rotReplay.rotated).toBe(false);
    expect(await opsRepo.getTokenByHash(replayAccessHash)).toBeNull();
    expect(await opsRepo.getTokenByHash(replayRefreshHash)).toBeNull();

    // 2. SEC-03: disableUserAndRevokeAllCredentials atomically disables user & revokes all 7 credential tables
    const targetUser = await authRepo.createUser({
      email: "scim-offboard@tower.local",
      displayName: "Offboard Target",
    });
    const sessHash = await sha256Hex("offboard-sess");
    await authRepo.createSession({
      userId: targetUser.id,
      tokenHash: sessHash,
      authGeneration: targetUser.authGeneration,
      expiresAt: future,
    });
    const apiKeyHash = await sha256Hex("offboard-key");
    await authRepo.createApiKey({
      userId: targetUser.id,
      kind: "agent_api_key",
      name: "Offboard Key",
      prefix: "twr_off",
      secretHash: apiKeyHash,
      scopes: ["mail:read"],
    });
    const idpTokHash = await sha256Hex("offboard-idp-tok");
    await authRepo.createIdpToken({
      appId: app.id,
      userId: targetUser.id,
      tokenType: "access",
      tokenHash: idpTokHash,
      audience: "https://tower.local/api",
      scopes: ["openid"],
      expiresAt: future,
    });
    const authCodeHash = await sha256Hex("offboard-auth-code");
    const authCode = await authRepo.createIdpAuthCode({
      appId: app.id,
      userId: targetUser.id,
      codeHash: authCodeHash,
      redirectUri: "https://client.example/cb",
      scopes: ["openid"],
      codeChallenge: "pkce-offboard",
      authTime: Math.floor(Date.now() / 1000),
      expiresAt: future,
    });
    const ticket = await authRepo.createLoginTicket({
      userId: targetUser.id,
      authGeneration: targetUser.authGeneration,
      availableMethods: ["totp"],
      expiresAt: future,
    });
    const scimTokId = "scim_offboard_1";
    await db
      .prepare(
        "INSERT INTO scim_tokens (id, name, token_hash, created_by_user_id, created_at) VALUES (?, 'SCIM', ?, ?, ?)",
      )
      .bind(scimTokId, await sha256Hex("offboard-scim"), targetUser.id, new Date().toISOString())
      .run();
    const sponsoredAgent = await chatRepo.createAgentIdentity({
      handle: "offboard-agent",
      displayName: "Offboard Agent",
      sponsorUserId: targetUser.id,
    });
    const agentCredId = "acrd_offboard_1";
    await db
      .prepare(
        `INSERT INTO agent_credentials (id, agent_id, kind, name, prefix, secret_hash, scopes_json, created_at)
         VALUES (?, ?, 'api_key', 'Bot Key', 'agt_off', ?, '["chat:write"]', ?)`,
      )
      .bind(
        agentCredId,
        sponsoredAgent.id,
        await sha256Hex("offboard-agent-cred"),
        new Date().toISOString(),
      )
      .run();

    await authRepo.disableUserAndRevokeAllCredentials(targetUser.id);

    const disabledUser = await authRepo.getUserById(targetUser.id);
    expect(disabledUser?.disabled).toBe(true);
    expect(disabledUser?.authGeneration).toBe(targetUser.authGeneration + 1);
    expect(await authRepo.getActiveSessionByTokenHash(sessHash)).toBeNull();
    expect(await authRepo.getActiveApiKeyBySecretHash(apiKeyHash)).toBeNull();
    expect((await opsRepo.getTokenByHash(idpTokHash))?.revokedAt).not.toBeNull();
    expect((await authRepo.getIdpAuthCodeByHash(authCode.codeHash))?.consumedAt).not.toBeNull();
    expect(await authRepo.getActiveLoginTicket(ticket.id)).toBeNull();
    const scimRow = await db
      .prepare("SELECT revoked_at FROM scim_tokens WHERE id = ?")
      .bind(scimTokId)
      .first<{ revoked_at: string | null }>();
    expect(scimRow?.revoked_at).not.toBeNull();
    const agentCredRow = await db
      .prepare("SELECT revoked_at FROM agent_credentials WHERE id = ?")
      .bind(agentCredId)
      .first<{ revoked_at: string | null }>();
    expect(agentCredRow?.revoked_at).not.toBeNull();

    // 3. SEC-08 & COST-08: Meeting participant denial preservation & lightweight room-row fetch
    const room = await calRepo.createMeetingRoom({ title: "Denial Guard", hostUserId: user.id });
    const joined = await calRepo.upsertMeetingParticipantRespectingDenial({
      meetingId: room.id,
      userId: guestUser.id,
      displayName: "Guest 7A",
      admissionState: "waiting",
    });
    expect(joined.admissionState).toBe("waiting");
    const denied = await calRepo.updateParticipantAdmissionStatus(room.id, joined.id, "denied");
    expect(denied?.admissionState).toBe("denied");

    // Re-joining or updating MUST NOT overwrite admission_state = 'denied' and returns persisted row
    const afterRejoin = await calRepo.upsertMeetingParticipantRespectingDenial({
      id: joined.id,
      meetingId: room.id,
      userId: guestUser.id,
      displayName: "Renamed Guest",
      admissionState: "admitted",
    });
    expect(afterRejoin.admissionState).toBe("denied");
    expect(afterRejoin.displayName).toBe("Guest 7A");

    // getMeetingRoomRowOnly executes strictly 1 SELECT query without loading participants
    const roomOnlySpy = vi.spyOn(db, "prepare");
    const roomRow = await calRepo.getMeetingRoomRowOnly(room.id);
    expect(roomOnlySpy).toHaveBeenCalledTimes(1);
    roomOnlySpy.mockRestore();
    expect(roomRow?.id).toBe(room.id);
    expect(roomRow?.title).toBe("Denial Guard");

    // 4. NEW-COST-02 & NEW-COST-06: Lightweight RFC thread stubs & chunked ID lookup (<= 50 binds)
    const domain = await mailRepo.createDomain({
      hostname: "w7a.tower.local",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const mailbox = await mailRepo.createMailbox({
      ownerUserId: user.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "ops",
      displayName: "Ops Mailbox",
    });

    const createdIds: string[] = [];
    for (let i = 1; i <= 65; i++) {
      const m = await mailRepo.insertMessage({
        mailboxId: mailbox.id,
        rfcMessageId: `<w7a-${i}@example.org>`,
        direction: "inbound",
        status: "received",
        fromName: "Sender",
        fromAddress: "sender@example.org",
        to: ["ops@w7a.tower.local"],
        subject: `Message #${i}`,
        textBody: `Body for message ${i}`,
        htmlBody: `<p>HTML ${i}</p>`,
        labels: i <= 3 ? ["vip"] : undefined,
      });
      createdIds.push(m.id);
    }

    // findThreadStubsByRfcMessageIds executes 1 lightweight query (zero label hydration)
    const stubSpy = vi.spyOn(db, "prepare");
    const stubs = await mailRepo.findThreadStubsByRfcMessageIds(mailbox.id, [
      "<w7a-1@example.org>",
      "<w7a-2@example.org>",
    ]);
    expect(stubSpy).toHaveBeenCalledTimes(1);
    stubSpy.mockRestore();
    expect(stubs).toHaveLength(2);
    expect(Object.keys(stubs[0] ?? {}).sort()).toEqual([
      "bodyR2Key",
      "id",
      "rfcMessageId",
      "threadId",
    ]);

    // listMessagesByIdsChunked fetches 65 IDs across 2 chunks (<= 50 params each) and preserves order
    const requestedOrder = [...createdIds].reverse();
    const fetchedSlim = await mailRepo.listMessagesByIdsChunked(mailbox.id, requestedOrder, {
      includeBody: false,
    });
    expect(fetchedSlim).toHaveLength(65);
    expect(fetchedSlim.map((m) => m.id)).toEqual(requestedOrder);
    expect(fetchedSlim[0]?.textBody).toBe("");
    expect(fetchedSlim[64]?.labels).toEqual(["vip"]);

    // 5. SEC-07: Atomic dedup + soft-bounce prevents double-counting overlapping webhooks
    const sinceIso = "2026-11-01T00:00:00.000Z";
    const fb1 = await opsRepo.recordFeedbackAndSoftBounceAtomic({
      provider: "ses",
      eventId: "evt_overlap_1",
      recipientEmail: "bounce-race@example.org",
      occurredAt: "2026-11-29T03:00:00.000Z",
      sinceIso,
    });
    expect(fb1).toEqual({ inserted: true, recentSoftBounces: 1 });

    // Duplicate delivery of same eventId inserts 0 soft-bounce rows and keeps count at 1
    const fbDup = await opsRepo.recordFeedbackAndSoftBounceAtomic({
      provider: "ses",
      eventId: "evt_overlap_1",
      recipientEmail: "bounce-race@example.org",
      occurredAt: "2026-11-29T03:00:01.000Z",
      sinceIso,
    });
    expect(fbDup).toEqual({ inserted: false, recentSoftBounces: 1 });

    // Distinct eventId increments to 2
    const fb2 = await opsRepo.recordFeedbackAndSoftBounceAtomic({
      provider: "ses",
      eventId: "evt_overlap_2",
      recipientEmail: "bounce-race@example.org",
      occurredAt: "2026-11-29T03:05:00.000Z",
      sinceIso,
    });
    expect(fb2).toEqual({ inserted: true, recentSoftBounces: 2 });

    expect(await opsRepo.recordFeedbackEventIfNewAtomic("resend", "evt_single_1")).toEqual({
      inserted: true,
    });
    expect(await opsRepo.recordFeedbackEventIfNewAtomic("resend", "evt_single_1")).toEqual({
      inserted: false,
    });
  });

  it("enforces Wave 8A atomic batches for meeting participants, feedback+suppression, DLP decisions, outbound sends, and FTS inserts (SEC-07, SEC-08, SEC-11, COST-04, NEW-COST-01)", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "wave8a@tower.local",
      displayName: "Wave 8A Admin",
      passwordHash: "hash",
    });
    const reviewer = await authRepo.createUser({
      email: "reviewer8a@tower.local",
      displayName: "DLP Reviewer 8A",
      role: "dlp_reviewer",
    });
    const attendee = await authRepo.createUser({
      email: "attendee8a@tower.local",
      displayName: "Attendee 8A",
    });
    const domain = await mailRepo.createDomain({
      hostname: "w8a.tower.local",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const mailbox = await mailRepo.createMailbox({
      ownerUserId: admin.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "sender",
      displayName: "Sender 8A",
    });

    // 1. SEC-08: idx_meeting_participants_active_user prevents duplicate active signed-in participants & preserves denied
    const room = await calRepo.createMeetingRoom({ title: "Wave 8A Room", hostUserId: admin.id });
    const pFirst = await calRepo.upsertMeetingParticipantRespectingDenial({
      meetingId: room.id,
      userId: attendee.id,
      displayName: "Attendee 8A",
      admissionState: "waiting",
    });

    // Direct duplicate active INSERT for same (meeting_id, user_id) MUST fail UNIQUE constraint
    await expect(
      db
        .prepare(
          `INSERT INTO meeting_participants (
            id, meeting_id, user_id, display_name, role, admission_state, joined_at
          ) VALUES (?, ?, ?, 'Dup', 'participant', 'admitted', ?)`,
        )
        .bind("mpt_dup_raw", room.id, attendee.id, new Date().toISOString())
        .run(),
    ).rejects.toThrow(/UNIQUE constraint failed/i);

    // Deny participant, then simulate concurrent first-join race with a fresh ID (forces INSERT collision path)
    await calRepo.updateParticipantAdmissionStatus(room.id, pFirst.id, "denied");
    const afterRace = await calRepo.upsertMeetingParticipantRespectingDenial({
      id: "mpt_race_new_id",
      meetingId: room.id,
      userId: attendee.id,
      displayName: "Bypass Attempt",
      admissionState: "admitted",
    });
    expect(afterRace.id).toBe(pFirst.id);
    expect(afterRace.admissionState).toBe("denied");
    expect(afterRace.displayName).toBe("Attendee 8A");

    // Lightweight single-row getParticipantById runs strictly 1 query
    const partSpy = vi.spyOn(db, "prepare");
    const fetchedPart = await calRepo.getParticipantById(room.id, pFirst.id);
    expect(partSpy).toHaveBeenCalledTimes(1);
    partSpy.mockRestore();
    expect(fetchedPart?.id).toBe(pFirst.id);
    expect(fetchedPart?.admissionState).toBe("denied");
    expect(await calRepo.getParticipantById(room.id, "mpt_missing")).toBeNull();

    // After leaving (left_at IS NOT NULL), partial unique index allows a clean new active row
    expect(await calRepo.leaveMeetingParticipant(pFirst.id)).toBe(true);
    const rejoined = await calRepo.upsertMeetingParticipantRespectingDenial({
      meetingId: room.id,
      userId: attendee.id,
      displayName: "Attendee Rejoined",
      admissionState: "waiting",
    });
    expect(rejoined.id).not.toBe(pFirst.id);
    expect(rejoined.admissionState).toBe("waiting");

    // 2. SEC-07: recordFeedbackAndUpsertSuppressionAtomic commits atomically & ignores duplicates
    const hard1 = await opsRepo.recordFeedbackAndUpsertSuppressionAtomic({
      provider: "ses",
      eventId: "evt_hard_8a_1",
      email: "hard-bounce@example.org",
      reason: "hard_bounce",
      source: "webhook:ses",
      details: "550 5.1.1 User unknown",
    });
    expect(hard1).toEqual({ duplicated: false, suppressed: true });
    expect(await opsRepo.isEmailSuppressed("hard-bounce@example.org")).toBe(true);

    // Duplicate eventId returns duplicated: true, suppressed: false without re-suppressing after release
    expect(await opsRepo.releaseSuppression("hard-bounce@example.org", admin.id)).toBe(true);
    const hardDup = await opsRepo.recordFeedbackAndUpsertSuppressionAtomic({
      provider: "ses",
      eventId: "evt_hard_8a_1",
      email: "hard-bounce@example.org",
      reason: "hard_bounce",
      source: "webhook:ses",
    });
    expect(hardDup).toEqual({ duplicated: true, suppressed: false });
    expect(await opsRepo.isEmailSuppressed("hard-bounce@example.org")).toBe(false);

    // Preserves manual/admin suppressions
    await opsRepo.upsertSuppression({
      email: "protected@example.org",
      reason: "manual",
      source: "admin",
    });
    const manualRes = await opsRepo.recordFeedbackAndUpsertSuppressionAtomic({
      provider: "resend",
      eventId: "evt_manual_keep_1",
      email: "protected@example.org",
      reason: "hard_bounce",
      source: "webhook:resend",
    });
    expect(manualRes).toEqual({ duplicated: false, suppressed: false });

    // 3. SEC-07: recordFeedbackSoftBounceAndMaybeSuppressAtomic thresholds & dedup in ONE batch
    const sinceIso = "2026-11-01T00:00:00.000Z";
    const sb1 = await opsRepo.recordFeedbackSoftBounceAndMaybeSuppressAtomic({
      provider: "ses",
      eventId: "evt_sb_8a_1",
      email: "soft-8a@example.org",
      sinceIso,
      threshold: 2,
      receivedAt: "2026-11-29T10:00:00.000Z",
    });
    expect(sb1).toEqual({ duplicated: false, recentSoftBounces: 1, suppressed: false });
    expect(await opsRepo.isEmailSuppressed("soft-8a@example.org")).toBe(false);

    // Duplicate does not increment or suppress
    const sb1Dup = await opsRepo.recordFeedbackSoftBounceAndMaybeSuppressAtomic({
      provider: "ses",
      eventId: "evt_sb_8a_1",
      email: "soft-8a@example.org",
      sinceIso,
      threshold: 2,
      receivedAt: "2026-11-29T10:01:00.000Z",
    });
    expect(sb1Dup).toEqual({ duplicated: true, recentSoftBounces: 1, suppressed: false });

    // Second distinct soft bounce hits threshold=2 and suppresses atomically
    const sb2 = await opsRepo.recordFeedbackSoftBounceAndMaybeSuppressAtomic({
      provider: "ses",
      eventId: "evt_sb_8a_2",
      email: "soft-8a@example.org",
      sinceIso,
      threshold: 2,
      receivedAt: "2026-11-29T10:05:00.000Z",
    });
    expect(sb2).toEqual({ duplicated: false, recentSoftBounces: 2, suppressed: true });
    expect(await opsRepo.isEmailSuppressed("soft-8a@example.org")).toBe(true);

    // Releasing suppression then replaying duplicate event MUST NOT re-suppress!
    expect(await opsRepo.releaseSuppression("soft-8a@example.org", admin.id)).toBe(true);
    const sb2DupAfterRelease = await opsRepo.recordFeedbackSoftBounceAndMaybeSuppressAtomic({
      provider: "ses",
      eventId: "evt_sb_8a_2",
      email: "soft-8a@example.org",
      sinceIso,
      threshold: 2,
      receivedAt: "2026-11-29T10:06:00.000Z",
    });
    expect(sb2DupAfterRelease).toEqual({
      duplicated: true,
      recentSoftBounces: 2,
      suppressed: false,
    });
    expect(await opsRepo.isEmailSuppressed("soft-8a@example.org")).toBe(false);

    // 4. NEW-COST-01: insertMessage commits mail_messages + FTS5 + mail_fts_map in ONE db.batch()
    const batchSpy = vi.spyOn(db, "batch");
    const atomicMsg = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "inbound",
      status: "received",
      fromName: "Atomic Sender",
      fromAddress: "atomic@example.org",
      to: ["sender@w8a.tower.local"],
      subject: "Quantum Batch Commit",
      textBody: "Message and FTS committed together atomically.",
    });
    expect(batchSpy).toHaveBeenCalledTimes(1);
    batchSpy.mockRestore();
    expect((await mailRepo.searchMessages(mailbox.id, "Quantum")).map((m) => m.id)).toEqual([
      atomicMsg.id,
    ]);

    // 5. COST-04: createQueuedSendAtomic — honest 'queued' status, UTC scheduledAt, idempotent atomic batch
    const queued1 = await mailRepo.createQueuedSendAtomic({
      mailboxId: mailbox.id,
      idempotencyKey: "idem-queued-8a-1",
      fromName: "Sender 8A",
      fromAddress: "sender@w8a.tower.local",
      to: ["recipient@example.org"],
      subject: "Queued Dispatch",
      textBody: "Never marked sent prematurely.",
      scheduledAt: "2026-11-29T12:00:00-06:00",
    });
    expect(queued1.replayed).toBe(false);
    expect(queued1.message.status).toBe("queued");
    expect(queued1.sendJob.status).toBe("queued");
    expect(queued1.message.scheduledAt).toBe("2026-11-29T18:00:00.000Z");
    expect(queued1.sendJob.scheduledAt).toBe("2026-11-29T18:00:00.000Z");

    // Replay returns identical IDs with zero duplicate jobs
    const queuedReplay = await mailRepo.createQueuedSendAtomic({
      mailboxId: mailbox.id,
      idempotencyKey: "idem-queued-8a-1",
      fromName: "Sender 8A",
      fromAddress: "sender@w8a.tower.local",
      to: ["recipient@example.org"],
      subject: "Queued Dispatch",
      textBody: "Never marked sent prematurely.",
      scheduledAt: "2026-11-29T18:00:00.000Z",
    });
    expect(queuedReplay.replayed).toBe(true);
    expect(queuedReplay.message.id).toBe(queued1.message.id);
    expect(queuedReplay.sendJob.id).toBe(queued1.sendJob.id);

    const jobCount = await db
      .prepare("SELECT COUNT(*) AS count FROM mail_send_jobs WHERE idempotency_key = ?")
      .bind("idem-queued-8a-1")
      .first<number>("count");
    expect(jobCount).toBe(1);

    // Payload mismatch throws IdempotencyConflictError
    await expect(
      mailRepo.createQueuedSendAtomic({
        mailboxId: mailbox.id,
        idempotencyKey: "idem-queued-8a-1",
        fromName: "Sender 8A",
        fromAddress: "sender@w8a.tower.local",
        to: ["recipient@example.org"],
        subject: "Tampered Subject",
        textBody: "Different body",
      }),
    ).rejects.toThrow(IdempotencyConflictError);

    // 6. COST-04: updateOutboundOutcomeAtomic updates both mail_send_jobs and mail_messages in ONE batch
    const outcomeBatchSpy = vi.spyOn(db, "batch");
    await mailRepo.updateOutboundOutcomeAtomic({
      jobId: queued1.sendJob.id,
      messageId: queued1.message.id,
      jobStatus: "sent",
      messageStatus: "sent",
      providerMessageId: "ses_msg_8a_999",
      lastError: null,
      nextAttemptAt: null,
      sentAt: "2026-11-29T18:00:05.000Z",
    });
    expect(outcomeBatchSpy).toHaveBeenCalledTimes(1);
    outcomeBatchSpy.mockRestore();

    const updatedMsg = await mailRepo.getMessageById(mailbox.id, queued1.message.id);
    const updatedJob = await db
      .prepare("SELECT status, provider_message_id, updated_at FROM mail_send_jobs WHERE id = ?")
      .bind(queued1.sendJob.id)
      .first<{ status: string; provider_message_id: string | null; updated_at: string }>();
    expect(updatedMsg?.status).toBe("sent");
    expect(updatedMsg?.version).toBe(2);
    expect(updatedJob?.status).toBe("sent");
    expect(updatedJob?.provider_message_id).toBe("ses_msg_8a_999");

    // 7. SEC-11: createHeldDlpSendAtomic & decideDlpReviewAndUpdateLinkedAtomic
    const held1 = await mailRepo.createHeldDlpSendAtomic({
      mailboxId: mailbox.id,
      idempotencyKey: "idem-dlp-8a-1",
      fromName: "Sender 8A",
      fromAddress: "sender@w8a.tower.local",
      to: ["external@partner.example"],
      subject: "Confidential SSN Export",
      textBody: "Held pending DLP review.",
      submittedByUserId: admin.id,
      matchedRules: ["pii:ssn"],
      contentHash: await sha256Hex("Held pending DLP review."),
    });
    expect(held1.replayed).toBe(false);
    expect(held1.message.status).toBe("awaiting_dlp");
    expect(held1.sendJob.status).toBe("awaiting_dlp");
    expect(held1.review?.status).toBe("pending");
    expect(held1.review?.sendJobId).toBe(held1.sendJob.id);

    // Replay returns exact same held message, job, and review without duplicating rows
    const heldReplay = await mailRepo.createHeldDlpSendAtomic({
      mailboxId: mailbox.id,
      idempotencyKey: "idem-dlp-8a-1",
      fromName: "Sender 8A",
      fromAddress: "sender@w8a.tower.local",
      to: ["external@partner.example"],
      subject: "Confidential SSN Export",
      textBody: "Held pending DLP review.",
      submittedByUserId: admin.id,
      matchedRules: ["pii:ssn"],
      contentHash: await sha256Hex("Held pending DLP review."),
    });
    expect(heldReplay.replayed).toBe(true);
    expect(heldReplay.message.id).toBe(held1.message.id);
    expect(heldReplay.sendJob.id).toBe(held1.sendJob.id);
    expect(heldReplay.review?.id).toBe(held1.review?.id);

    const reviewId = held1.review?.id;
    expect(reviewId).toBeDefined();
    if (!reviewId) return;

    // Self-approval throws DlpSelfApprovalError without mutating job or message
    await expect(
      opsRepo.decideDlpReviewAndUpdateLinkedAtomic({
        reviewId,
        decision: "approved",
        reviewerUserId: admin.id,
        nextJobStatus: "queued",
        nextMessageStatus: "queued",
      }),
    ).rejects.toThrow(DlpSelfApprovalError);

    // Atomic approval transitions review + job + message in ONE batch
    const decideBatchSpy = vi.spyOn(db, "batch");
    const approved = await opsRepo.decideDlpReviewAndUpdateLinkedAtomic({
      reviewId,
      decision: "approved",
      reviewerUserId: reviewer.id,
      note: "Verified encrypted attachment",
      nextJobStatus: "queued",
      nextMessageStatus: "queued",
    });
    expect(decideBatchSpy).toHaveBeenCalledTimes(1);
    decideBatchSpy.mockRestore();
    expect(approved.updated).toBe(true);
    expect(approved.conflict).toBe(false);
    expect(approved.review?.status).toBe("approved");
    expect(approved.review?.reviewerNote).toBe("Verified encrypted attachment");

    const postApproveJob = await db
      .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
      .bind(held1.sendJob.id)
      .first<{ status: string }>();
    const postApproveMsg = await mailRepo.getMessageById(mailbox.id, held1.message.id);
    expect(postApproveJob?.status).toBe("queued");
    expect(postApproveMsg?.status).toBe("queued");

    // Repeat contradictory decision returns conflict: true and mutates NOTHING
    const repeatReject = await opsRepo.decideDlpReviewAndUpdateLinkedAtomic({
      reviewId,
      decision: "rejected",
      reviewerUserId: reviewer.id,
      note: "Late rejection attempt",
      nextJobStatus: "failed",
      nextMessageStatus: "blocked",
    });
    expect(repeatReject.updated).toBe(false);
    expect(repeatReject.conflict).toBe(true);
    expect(repeatReject.review?.status).toBe("approved");

    const postConflictJob = await db
      .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
      .bind(held1.sendJob.id)
      .first<{ status: string }>();
    const postConflictMsg = await mailRepo.getMessageById(mailbox.id, held1.message.id);
    expect(postConflictJob?.status).toBe("queued");
    expect(postConflictMsg?.status).toBe("queued");

    // 8. Concurrent Promise.all race directly hitting UNIQUE(mailbox_id, idempotency_key) inside db.batch()
    const [raceQueuedA, raceQueuedB] = await Promise.all([
      mailRepo.createQueuedSendAtomic({
        mailboxId: mailbox.id,
        idempotencyKey: "idem-race-queued-8a",
        fromName: "Sender 8A",
        fromAddress: "sender@w8a.tower.local",
        to: ["race@example.org"],
        subject: "Concurrent Race Queued",
        textBody: "Concurrent queued send must roll back loser completely.",
      }),
      mailRepo.createQueuedSendAtomic({
        mailboxId: mailbox.id,
        idempotencyKey: "idem-race-queued-8a",
        fromName: "Sender 8A",
        fromAddress: "sender@w8a.tower.local",
        to: ["race@example.org"],
        subject: "Concurrent Race Queued",
        textBody: "Concurrent queued send must roll back loser completely.",
      }),
    ]);
    expect(raceQueuedA.message.id).toBe(raceQueuedB.message.id);
    expect(raceQueuedA.sendJob.id).toBe(raceQueuedB.sendJob.id);
    expect([raceQueuedA.replayed, raceQueuedB.replayed].sort()).toEqual([false, true]);
    expect(
      await db
        .prepare("SELECT COUNT(*) AS count FROM mail_send_jobs WHERE idempotency_key = ?")
        .bind("idem-race-queued-8a")
        .first<number>("count"),
    ).toBe(1);
    expect(
      await db
        .prepare("SELECT COUNT(*) AS count FROM mail_messages WHERE subject = ?")
        .bind("Concurrent Race Queued")
        .first<number>("count"),
    ).toBe(1);

    const raceContentHash = await sha256Hex("Concurrent held body");
    const [raceHeldA, raceHeldB] = await Promise.all([
      mailRepo.createHeldDlpSendAtomic({
        mailboxId: mailbox.id,
        idempotencyKey: "idem-race-held-8a",
        fromName: "Sender 8A",
        fromAddress: "sender@w8a.tower.local",
        to: ["external@example.org"],
        subject: "Concurrent Race Held DLP",
        textBody: "Concurrent held body",
        submittedByUserId: admin.id,
        matchedRules: ["pii:ssn"],
        contentHash: raceContentHash,
      }),
      mailRepo.createHeldDlpSendAtomic({
        mailboxId: mailbox.id,
        idempotencyKey: "idem-race-held-8a",
        fromName: "Sender 8A",
        fromAddress: "sender@w8a.tower.local",
        to: ["external@example.org"],
        subject: "Concurrent Race Held DLP",
        textBody: "Concurrent held body",
        submittedByUserId: admin.id,
        matchedRules: ["pii:ssn"],
        contentHash: raceContentHash,
      }),
    ]);
    expect(raceHeldA.message.id).toBe(raceHeldB.message.id);
    expect(raceHeldA.sendJob.id).toBe(raceHeldB.sendJob.id);
    expect(raceHeldA.review?.id).toBe(raceHeldB.review?.id);
    expect([raceHeldA.replayed, raceHeldB.replayed].sort()).toEqual([false, true]);
    expect(
      await db
        .prepare("SELECT COUNT(*) AS count FROM dlp_reviews WHERE content_hash = ?")
        .bind(raceContentHash)
        .first<number>("count"),
    ).toBe(1);
    expect(
      await db
        .prepare("SELECT COUNT(*) AS count FROM mail_messages WHERE subject = ?")
        .bind("Concurrent Race Held DLP")
        .first<number>("count"),
    ).toBe(1);
  });

  it("Wave 9A: uses mail_send_jobs covering indexes in EXPLAIN QUERY PLAN, persists SAML pending requests atomically, verifies recovery email, reactivates SCIM users, and batches suppression checks", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "admin-w9a@tower.local",
      displayName: "Admin 9A",
      passwordHash: "hash-9a",
    });

    // 1. Pass 5 MEDIUM Cost: EXPLAIN QUERY PLAN uses idx_mail_send_jobs_status_due and idx_mail_send_jobs_status_updated
    const dueRetryPlan = await db
      .prepare(
        `EXPLAIN QUERY PLAN
         SELECT id, message_id, mailbox_id
         FROM mail_send_jobs
         WHERE status = 'retry_scheduled'
           AND next_attempt_at <= ?
         ORDER BY next_attempt_at ASC
         LIMIT 50`,
      )
      .bind("2026-11-29T18:00:00.000Z")
      .all<{ detail: string }>();
    const dueRetryDetails = dueRetryPlan.results.map((r) => r.detail).join(" | ");
    expect(dueRetryDetails).toContain("idx_mail_send_jobs_status_due");
    expect(dueRetryDetails).not.toContain("TEMP B-TREE");

    const dueScheduledPlan = await db
      .prepare(
        `EXPLAIN QUERY PLAN
         SELECT id, message_id, mailbox_id
         FROM mail_send_jobs
         WHERE status = 'queued'
           AND next_attempt_at IS NULL
           AND scheduled_at <= ?
         ORDER BY scheduled_at ASC
         LIMIT 50`,
      )
      .bind("2026-11-29T18:00:00.000Z")
      .all<{ detail: string }>();
    const dueScheduledDetails = dueScheduledPlan.results.map((r) => r.detail).join(" | ");
    expect(dueScheduledDetails).toContain("idx_mail_send_jobs_status_due");
    expect(dueScheduledDetails).not.toContain("TEMP B-TREE");

    const staleClaimPlan = await db
      .prepare(
        `EXPLAIN QUERY PLAN
         SELECT id, message_id
         FROM mail_send_jobs
         WHERE status = 'sending'
           AND provider_message_id IS NULL
           AND updated_at < ?
         ORDER BY updated_at ASC
         LIMIT 50`,
      )
      .bind("2026-11-29T17:55:00.000Z")
      .all<{ detail: string }>();
    const staleClaimDetails = staleClaimPlan.results.map((r) => r.detail).join(" | ");
    expect(staleClaimDetails).toContain("idx_mail_send_jobs_status_updated");
    expect(staleClaimDetails).not.toContain("TEMP B-TREE");

    // 2. SEC-15: Persisted SAML pending requests (supports >4096-byte POST relay_state, ForceAuthn, atomic single-use consume)
    const largeRelayState = "R".repeat(5200);
    const t0 = "2026-11-29T18:00:00.000Z";
    const tWithin = "2026-11-29T18:02:00.000Z";
    const tExpired = "2026-11-29T18:10:00.000Z";

    const pending = await authRepo.createSamlPendingRequest({
      spEntityId: "https://sp.partner.example/saml/metadata",
      acsUrl: "https://sp.partner.example/saml/acs",
      requestId: "_req_9a_001",
      relayState: largeRelayState,
      forceAuthn: true,
      ttlSeconds: 300,
      now: t0,
    });
    expect(pending.spEntityId).toBe("https://sp.partner.example/saml/metadata");
    expect(pending.acsUrl).toBe("https://sp.partner.example/saml/acs");
    expect(pending.requestId).toBe("_req_9a_001");
    expect(pending.relayState).toBe(largeRelayState);
    expect(pending.forceAuthn).toBe(true);
    expect(pending.createdAt).toBe(t0);
    expect(pending.expiresAt).toBe("2026-11-29T18:05:00.000Z");
    expect(pending.consumedAt).toBeNull();

    // Active before expiry, invisible after expiry
    expect((await authRepo.getActiveSamlPendingRequest(pending.id, tWithin))?.id).toBe(pending.id);
    expect(await authRepo.getActiveSamlPendingRequest(pending.id, tExpired)).toBeNull();

    // Expired request cannot be consumed
    expect(await authRepo.consumeSamlPendingRequestAtomic(pending.id, tExpired)).toBe(false);

    // Concurrent single-use consume allows exactly one winner
    const [winA, winB] = await Promise.all([
      authRepo.consumeSamlPendingRequestAtomic(pending.id, tWithin),
      authRepo.consumeSamlPendingRequestAtomic(pending.id, tWithin),
    ]);
    expect([winA, winB].sort()).toEqual([false, true]);
    expect(await authRepo.getActiveSamlPendingRequest(pending.id, tWithin)).toBeNull();
    expect(await authRepo.consumeSamlPendingRequestAtomic(pending.id, tWithin)).toBe(false);

    // 3. SEC-09: markRecoveryEmailVerified matches case-insensitively and rejects mismatches
    const member = await authRepo.createUser({
      email: "member-w9a@tower.local",
      displayName: "Member 9A",
      recoveryEmail: "Recovery.Member@Example.Org",
      recoveryEmailVerified: false,
    });
    expect(member.recoveryEmailVerified).toBe(false);
    expect(await authRepo.markRecoveryEmailVerified(member.id, "wrong@example.org")).toBe(false);
    expect((await authRepo.getUserById(member.id))?.recoveryEmailVerified).toBe(false);

    expect(
      await authRepo.markRecoveryEmailVerified(member.id, "  RECOVERY.MEMBER@example.org "),
    ).toBe(true);
    expect((await authRepo.getUserById(member.id))?.recoveryEmailVerified).toBe(true);

    // User without recovery_email cannot be marked verified
    expect(await authRepo.markRecoveryEmailVerified(admin.id, "any@example.org")).toBe(false);

    // 4. SCIM compatibility: reactivateUserForScim cleanly reactivates soft-deactivated retained-history user
    expect(
      await authRepo.reactivateUserForScim(member.id, { displayName: "Should Not Run" }),
    ).toBeNull();
    const genBeforeDisable = (await authRepo.getUserById(member.id))?.authGeneration ?? 0;
    await authRepo.disableUserAndRevokeAllCredentials(member.id);
    const disabledMember = await authRepo.getUserById(member.id);
    expect(disabledMember?.disabled).toBe(true);
    expect(disabledMember?.authGeneration).toBe(genBeforeDisable + 1);

    const reactivated = await authRepo.reactivateUserForScim(member.id, {
      displayName: "Member 9A Reprovisioned",
      role: "user",
    });
    expect(reactivated).not.toBeNull();
    expect(reactivated?.disabled).toBe(false);
    expect(reactivated?.idpManaged).toBe(true);
    expect(reactivated?.displayName).toBe("Member 9A Reprovisioned");
    expect(reactivated?.role).toBe("user");
    expect(reactivated?.authGeneration).toBe(genBeforeDisable + 2);
    // Calling again on now-active user returns null (race-safe)
    expect(await authRepo.reactivateUserForScim(member.id, {})).toBeNull();
    expect(await authRepo.reactivateUserForScim("usr_nonexistent", {})).toBeNull();

    // 5. SEC-07: listActiveSuppressedEmails batches <=50-param chunks and filters released/expired rows
    const checkNow = "2026-11-29T18:00:00.000Z";
    const futureExpiry = "2026-12-05T00:00:00.000Z";
    const pastExpiry = "2026-11-20T00:00:00.000Z";

    // Empty input performs zero DB queries
    const emptySpy = vi.spyOn(db, "prepare");
    expect(await opsRepo.listActiveSuppressedEmails([], checkNow)).toEqual(new Set());
    expect(emptySpy).toHaveBeenCalledTimes(0);
    emptySpy.mockRestore();

    await opsRepo.upsertSuppression({
      email: "permanent@example.org",
      reason: "hard_bounce",
      source: "webhook:ses",
    });
    await opsRepo.upsertSuppression({
      email: "temp-active@example.org",
      reason: "soft_bounce",
      source: "webhook:ses",
      expiresAt: futureExpiry,
    });
    await opsRepo.upsertSuppression({
      email: "temp-expired@example.org",
      reason: "soft_bounce",
      source: "webhook:ses",
      expiresAt: pastExpiry,
    });
    await opsRepo.upsertSuppression({
      email: "released@example.org",
      reason: "hard_bounce",
      source: "webhook:ses",
    });
    await opsRepo.releaseSuppression("released@example.org", admin.id);

    // Build 65 distinct recipients (>50) to verify multi-chunk batching (<=50 params per query)
    const manyRecipients = [
      "PERMANENT@Example.Org",
      "temp-active@example.org",
      "temp-expired@example.org",
      "released@example.org",
      ...Array.from({ length: 61 }, (_, i) => `clean-${i}@example.org`),
    ];
    // Suppress one recipient in the second chunk as well
    await opsRepo.upsertSuppression({
      email: "clean-58@example.org",
      reason: "complaint",
      source: "webhook:resend",
    });

    const chunkSpy = vi.spyOn(db, "prepare");
    const activeSuppressed = await opsRepo.listActiveSuppressedEmails(manyRecipients, checkNow);
    expect(chunkSpy).toHaveBeenCalledTimes(2);
    chunkSpy.mockRestore();

    expect(activeSuppressed).toEqual(
      new Set(["permanent@example.org", "temp-active@example.org", "clean-58@example.org"]),
    );
  });

  it("supports Mail message metadata, threading, and enhanced FTS5 queries (after:, before:, phrases, -negation, listMessages q)", async () => {
    const user = await authRepo.bootstrapAdmin({
      email: "search@tower.local",
      displayName: "Search Owner",
      passwordHash: "hash",
    });
    const domain = await mailRepo.createDomain({
      hostname: "search.tower.local",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const mailbox = await mailRepo.createMailbox({
      ownerUserId: user.id,
      domainId: domain.id,
      localPart: "owner",
      displayName: "Search Owner",
    });

    const msg1 = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      threadId: "thr_alpha",
      rfcMessageId: "<root@example.com>",
      inReplyTo: null,
      references: [],
      direction: "inbound",
      status: "received",
      fromName: "Alice",
      fromAddress: "alice@example.com",
      to: ["owner@search.tower.local"],
      subject: "Quarterly Cloud Budget Review",
      textBody: "Please review the exact phrase quarterly budget forecast before Friday.",
      spamScore: 15,
      spamVerdict: "suspicious",
      spamReasons: ["bulk_sender", "missing_dmarc"],
      listUnsubscribe: "<mailto:unsub@example.com>",
      receivedAt: "2026-06-05T10:00:00.000Z",
    });

    expect(msg1.spamReasons).toEqual(["bulk_sender", "missing_dmarc"]);
    expect(msg1.listUnsubscribe).toBe("<mailto:unsub@example.com>");
    expect(msg1.rfcMessageId).toBe("<root@example.com>");
    expect(msg1.version).toBe(1);

    const msg2 = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      threadId: "thr_alpha",
      rfcMessageId: "<reply@example.com>",
      inReplyTo: "<root@example.com>",
      references: ["<root@example.com>"],
      direction: "inbound",
      status: "received",
      fromName: "Bob",
      fromAddress: "bob@example.com",
      to: ["owner@search.tower.local"],
      subject: "Re: Quarterly Cloud Budget Review",
      textBody: "Budget forecast looks great, excluding promotional newsletter noise.",
      receivedAt: "2026-06-20T10:00:00.000Z",
    });
    expect(msg2.inReplyTo).toBe("<root@example.com>");
    expect(msg2.references).toEqual(["<root@example.com>"]);

    const msg3 = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "inbound",
      status: "received",
      fromName: "Promo",
      fromAddress: "promo@shop.example",
      to: ["owner@search.tower.local"],
      subject: "Weekly Newsletter",
      textBody: "Big newsletter sale on quarterly items and forecast tools.",
      receivedAt: "2026-07-10T10:00:00.000Z",
    });

    // Thread listing in chronological order
    const thread = await mailRepo.listThreadMessages(mailbox.id, "thr_alpha");
    expect(thread.map((m) => m.id)).toEqual([msg1.id, msg2.id]);

    // Quoted exact phrase search
    const phraseHits = await mailRepo.searchMessages(mailbox.id, '"quarterly budget forecast"');
    expect(phraseHits.map((m) => m.id)).toEqual([msg1.id]);

    // Date range after: and before:
    const juneHits = await mailRepo.searchMessages(
      mailbox.id,
      "after:2026-06-01 before:2026-06-30",
    );
    expect(juneHits.map((m) => m.id)).toEqual([msg2.id, msg1.id]);

    const earlyJune = await mailRepo.searchMessages(mailbox.id, "before:2026-06-10");
    expect(earlyJune.map((m) => m.id)).toEqual([msg1.id]);

    const lateHits = await mailRepo.searchMessages(mailbox.id, "after:2026-07-01");
    expect(lateHits.map((m) => m.id)).toEqual([msg3.id]);

    // Negated term with positive term
    const budgetNotNewsletter = await mailRepo.searchMessages(mailbox.id, "budget -newsletter");
    expect(budgetNotNewsletter.map((m) => m.id)).toEqual([msg1.id]);

    // Standalone negated term (no positive FTS term)
    const noNewsletter = await mailRepo.searchMessages(mailbox.id, "-newsletter");
    expect(noNewsletter.map((m) => m.id)).toEqual([msg1.id]);

    // listMessages with q combines structured query + status filter
    const listed = await mailRepo.listMessages({
      mailboxId: mailbox.id,
      status: "received",
      q: '"quarterly budget" after:2026-06-01 -newsletter',
    });
    expect(listed.items.map((m) => m.id)).toEqual([msg1.id]);
  });

  it("supports Drafts CRUD with optimistic revision concurrency and staged/inbound attachment binding", async () => {
    const user = await authRepo.bootstrapAdmin({
      email: "drafts@tower.local",
      displayName: "Draft Author",
      passwordHash: "hash",
    });
    const domain = await mailRepo.createDomain({
      hostname: "drafts.tower.local",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const mailbox = await mailRepo.createMailbox({
      ownerUserId: user.id,
      domainId: domain.id,
      localPart: "writer",
      displayName: "Draft Author",
    });

    // Create draft at revision 1
    const d1 = await mailRepo.upsertDraft({
      mailboxId: mailbox.id,
      ownerUserId: user.id,
      fromAddress: "writer@drafts.tower.local",
      to: ["peer@example.com"],
      subject: "Draft v1",
      textBody: "First version",
      expectedRevision: 0,
    });
    expect(d1.version).toBe(1);
    expect(d1.revision).toBe(1);
    expect((await mailRepo.listDrafts(mailbox.id)).map((d) => d.id)).toEqual([d1.id]);
    expect((await mailRepo.getDraft(mailbox.id, d1.id))?.subject).toBe("Draft v1");

    // Stale expectedRevision throws DraftRevisionConflictError
    await expect(
      mailRepo.upsertDraft({
        id: d1.id,
        mailboxId: mailbox.id,
        ownerUserId: user.id,
        subject: "Stale update",
        expectedRevision: 99,
      }),
    ).rejects.toThrow(DraftRevisionConflictError);

    // Matching expectedRevision succeeds and increments revision to 2
    const d2 = await mailRepo.upsertDraft({
      id: d1.id,
      mailboxId: mailbox.id,
      ownerUserId: user.id,
      subject: "Draft v2",
      textBody: "Second version",
      expectedRevision: 1,
    });
    expect(d2.version).toBe(2);
    expect(d2.subject).toBe("Draft v2");

    // Non-existent draft with expectedRevision > 0 throws conflict
    await expect(
      mailRepo.upsertDraft({
        id: "drf_missing",
        mailboxId: mailbox.id,
        ownerUserId: user.id,
        expectedRevision: 2,
      }),
    ).rejects.toThrow(DraftRevisionConflictError);

    // Uploaded / staged attachments + binding to message
    const up1 = await mailRepo.insertUploadedAttachment({
      mailboxId: mailbox.id,
      uploadedByUserId: user.id,
      draftId: d1.id,
      filename: "report.pdf",
      mimeType: "application/pdf",
      sizeBytes: 4096,
      r2Key: "uploads/report-1.pdf",
      sha256: "abc123",
    });
    const up2 = await mailRepo.insertUploadedAttachment({
      mailboxId: mailbox.id,
      uploadedByUserId: user.id,
      draftId: d1.id,
      filename: "logo.png",
      mimeType: "image/png",
      sizeBytes: 1024,
      contentId: "cid:logo",
      isInline: true,
      r2Key: "uploads/logo-1.png",
      sha256: "def456",
    });
    expect((await mailRepo.getUploadedAttachment(up1.id))?.filename).toBe("report.pdf");
    expect(
      (await mailRepo.listUploadedAttachmentsByIds(mailbox.id, [up2.id, up1.id])).map((a) => a.id),
    ).toEqual([up2.id, up1.id]);

    const outMsg = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "outbound",
      status: "sent",
      fromName: "Draft Author",
      fromAddress: "writer@drafts.tower.local",
      to: ["peer@example.com"],
      subject: "With Attachments",
      textBody: "See attached.",
    });

    const bound = await mailRepo.bindUploadedAttachmentsToMessage(
      mailbox.id,
      [up1.id, up2.id],
      outMsg.id,
    );
    expect(bound).toHaveLength(2);
    expect(bound.map((a) => a.filename).sort()).toEqual(["logo.png", "report.pdf"]);
    expect((await mailRepo.getUploadedAttachment(up1.id))?.messageId).toBe(outMsg.id);
    expect((await mailRepo.getAttachmentByR2Key("uploads/report-1.pdf"))?.messageId).toBe(
      outMsg.id,
    );

    // Inbound attachment direct insert + has:attachment search
    const inMsg = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "inbound",
      status: "received",
      fromName: "Vendor",
      fromAddress: "vendor@example.org",
      to: ["writer@drafts.tower.local"],
      subject: "Invoice PDF",
      textBody: "Attached invoice.",
    });
    const inAtt = await mailRepo.insertInboundAttachment({
      messageId: inMsg.id,
      filename: "invoice.pdf",
      mimeType: "application/pdf",
      sizeBytes: 2048,
      r2Key: "inbound/invoice-1.pdf",
      sha256: "999aaa",
    });
    expect(inAtt.messageId).toBe(inMsg.id);
    const withAtt = await mailRepo.searchMessages(mailbox.id, "has:attachment");
    expect(withAtt.map((m) => m.id).sort()).toEqual([inMsg.id, outMsg.id].sort());

    expect(await mailRepo.deleteDraft(mailbox.id, d1.id)).toBe(true);
    expect(await mailRepo.getDraft(mailbox.id, d1.id)).toBeNull();
  });

  it("supports Mailboxes, Aliases, Send-As mirroring, Delegations, Domain updates, Domain/Mailbox Rules & Distribution List expansion with cycle/depth protection", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "ops-mail@tower.local",
      displayName: "Ops Admin",
      passwordHash: "hash",
    });
    const delegate = await authRepo.createUser({
      email: "delegate@tower.local",
      displayName: "Delegate",
    });

    const dom1 = await mailRepo.createDomain({
      hostname: "alpha.example",
      status: "pending",
      inboundEnabled: false,
      outboundEnabled: false,
    });
    const dom2 = await mailRepo.createDomain({
      hostname: "beta.example",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const dom3 = await mailRepo.createDomain({
      hostname: "inactive.example",
      status: "disabled",
    });

    const activatedDom1 = await mailRepo.updateDomain(dom1.id, {
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
      dnsAuditJson: JSON.stringify({ mx: "verified" }),
    });
    expect(activatedDom1?.status).toBe("active");
    expect(activatedDom1?.inboundEnabled).toBe(true);
    expect(activatedDom1?.dnsAuditJson).toBe(JSON.stringify({ mx: "verified" }));

    const mbx1 = await mailRepo.createMailbox({
      ownerUserId: admin.id,
      domainId: dom1.id,
      localPart: "alice",
      displayName: "Alice",
      mirrorAllDomains: true,
    });
    const mbx2 = await mailRepo.createMailbox({
      ownerUserId: delegate.id,
      domainId: dom2.id,
      localPart: "bob",
      displayName: "Bob",
    });

    expect((await mailRepo.listAllMailboxes()).map((m) => m.id)).toEqual([mbx1.id, mbx2.id]);
    const updatedMbx = await mailRepo.updateMailbox(mbx1.id, {
      displayName: "Alice Updated",
      oooEnabled: true,
      oooSubject: "Away",
      oooBody: "Back Monday",
    });
    expect(updatedMbx?.displayName).toBe("Alice Updated");
    expect(updatedMbx?.oooEnabled).toBe(true);

    // Aliases & Send-As addresses (primary + aliases + mirrored active domains, excluding disabled dom3)
    const alias = await mailRepo.createMailboxAlias({
      mailboxId: mbx1.id,
      domainId: dom1.id,
      localPart: "support",
    });
    expect((await mailRepo.listMailboxAliases(mbx1.id)).map((a) => a.id)).toEqual([alias.id]);
    const sendAs = await mailRepo.listSendAsAddresses(mbx1.id);
    expect(sendAs).toEqual(["alice@alpha.example", "support@alpha.example", "alice@beta.example"]);
    expect(sendAs).not.toContain(`alice@${dom3.hostname}`);

    expect(await mailRepo.deleteMailboxAlias(mbx1.id, alias.id)).toBe(true);
    expect(await mailRepo.listMailboxAliases(mbx1.id)).toHaveLength(0);

    // Delegations CRUD
    const grant = await mailRepo.grantMailboxDelegation({
      mailboxId: mbx1.id,
      granteeType: "user",
      granteeId: delegate.id,
      permission: "send_as",
      grantedByUserId: admin.id,
    });
    expect((await mailRepo.listMailboxGrants(mbx1.id)).map((g) => g.id)).toEqual([grant.id]);
    expect(await mailRepo.revokeMailboxDelegation(mbx1.id, grant.id)).toBe(true);
    expect(await mailRepo.listMailboxGrants(mbx1.id)).toHaveLength(0);

    // Domain rules CRUD & hit counter
    const domRule = await mailRepo.createDomainRule({
      domainId: dom1.id,
      priority: 200,
      matchField: "sender",
      matchOperator: "ends_with",
      matchValue: "@spam.invalid",
      action: "reject",
      rejectReason: "Blocked domain",
    });
    expect((await mailRepo.listDomainRules(dom1.id)).map((r) => r.id)).toEqual([domRule.id]);
    expect(await mailRepo.recordDomainRuleHit(domRule.id)).toBe(true);
    const hitRule = (await mailRepo.listDomainRules(dom1.id))[0];
    expect(hitRule?.hitCount).toBe(1);
    expect(hitRule?.lastMatchedAt).not.toBeNull();
    expect(await mailRepo.deleteDomainRule(domRule.id)).toBe(true);
    expect(await mailRepo.listDomainRules(dom1.id)).toHaveLength(0);

    // Mailbox rules helpers
    const mRule = await mailRepo.createMailRule({
      mailboxId: mbx1.id,
      name: "Archive receipts",
      matchField: "title",
      matchOperator: "contains",
      matchValue: "Receipt",
      action: "archive",
    });
    expect((await mailRepo.listEnabledMailboxRules(mbx1.id)).map((r) => r.id)).toEqual([mRule.id]);
    expect(await mailRepo.updateMailRuleHit(mRule.id)).toBe(true);
    expect((await mailRepo.listEnabledMailboxRules(mbx1.id))[0]?.hitCount).toBe(1);

    // Distribution Lists CRUD & nested expansion with cycle detection + depth 8 cap
    const engList = await mailRepo.createDistributionList({
      domainId: dom1.id,
      localPart: "eng",
      displayName: "Engineering",
      ownerUserId: admin.id,
      members: [
        { memberType: "mailbox", memberValue: mbx1.id },
        { memberType: "external", memberValue: "contractor@ext.example" },
      ],
    });
    const allList = await mailRepo.createDistributionList({
      domainId: dom1.id,
      localPart: "all",
      displayName: "Everyone",
      ownerUserId: admin.id,
      members: [
        { memberType: "list", memberValue: "eng@alpha.example" },
        { memberType: "external", memberValue: "bob@beta.example" }, // resolves to mbx2
        { memberType: "external", memberValue: "contractor@ext.example" }, // duplicate
      ],
    });
    // Introduce a cycle: eng -> all -> eng
    const updatedEng = await mailRepo.updateDistributionList(engList.id, {
      members: [
        { memberType: "mailbox", memberValue: mbx1.id },
        { memberType: "external", memberValue: "contractor@ext.example" },
        { memberType: "list", memberValue: "all@alpha.example" },
      ],
    });
    expect(updatedEng?.members).toHaveLength(3);
    expect((await mailRepo.listDistributionLists(dom1.id)).length).toBe(2);

    const expanded = await mailRepo.expandDistributionList("all@alpha.example");
    expect(expanded.emails.sort()).toEqual([
      "alice@alpha.example",
      "bob@beta.example",
      "contractor@ext.example",
    ]);
    expect(expanded.mailboxIds.sort()).toEqual([mbx1.id, mbx2.id].sort());

    // Build a 10-level deep chain (depth 0 -> 1 -> ... -> 9) to prove depth 8 cap stops recursion
    for (let i = 9; i >= 0; i--) {
      const members: Array<{ memberType: string; memberValue: string }> = [
        { memberType: "external", memberValue: `level-${i}@chain.example` },
      ];
      if (i < 9) {
        members.push({ memberType: "list", memberValue: `chain-${i + 1}@alpha.example` });
      }
      await mailRepo.createDistributionList({
        domainId: dom1.id,
        localPart: `chain-${i}`,
        displayName: `Chain ${i}`,
        ownerUserId: admin.id,
        members,
      });
    }
    const chainExpanded = await mailRepo.expandDistributionList("chain-0@alpha.example");
    expect(chainExpanded.emails).toContain("level-0@chain.example");
    expect(chainExpanded.emails).toContain("level-8@chain.example");
    expect(chainExpanded.emails).not.toContain("level-9@chain.example");

    expect(await mailRepo.deleteDistributionList(allList.id)).toBe(true);
  });

  it("supports Naive Bayes, Sender Reputation, Contacts/Blocklist, OOO Cooldown, Send Rate Counts, Storage Quotas, Snooze Wake, JMAP State & Dual-Slot FTS5 Rebuild", async () => {
    const user = await authRepo.bootstrapAdmin({
      email: "suite@tower.local",
      displayName: "Suite Owner",
      passwordHash: "hash",
    });
    const domain = await mailRepo.createDomain({
      hostname: "suite.tower.local",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const mailbox = await mailRepo.createMailbox({
      ownerUserId: user.id,
      domainId: domain.id,
      localPart: "suite",
      displayName: "Suite Owner",
    });

    // Naive Bayes training + class reclassification
    await mailRepo.trainMessageSpamFeedback(mailbox.id, ["crypto", "jackpot", "crypto"], "spam");
    await mailRepo.trainMessageSpamFeedback(mailbox.id, ["invoice", "crypto"], "ham");
    let bayes = await mailRepo.loadMailboxBayesModel(mailbox.id);
    expect(bayes.tokens.crypto).toEqual({ spam: 1, ham: 1 });
    expect(bayes.tokens.jackpot).toEqual({ spam: 1, ham: 0 });
    expect(bayes.tokens.invoice).toEqual({ spam: 0, ham: 1 });

    // Reclassify previous spam -> ham
    await mailRepo.trainMessageSpamFeedback(mailbox.id, ["jackpot"], "ham", "spam");
    bayes = await mailRepo.loadMailboxBayesModel(mailbox.id);
    expect(bayes.tokens.jackpot).toEqual({ spam: 0, ham: 1 });

    // Sender reputation
    const rep1 = await mailRepo.updateSenderReputation(mailbox.id, "sender", "hash_bad", true);
    expect(rep1.spamCount).toBe(1);
    expect(rep1.scoreAdjustment).toBe(5);
    const rep2 = await mailRepo.updateSenderReputation(mailbox.id, "domain", "hash_good", false);
    expect(rep2.hamCount).toBe(1);
    expect(rep2.scoreAdjustment).toBe(-5);
    await mailRepo.updateSenderReputation(mailbox.id, "sender", "hash_bad", true);
    expect(await mailRepo.getSenderReputationScore(mailbox.id, ["hash_bad", "hash_good"])).toBe(5);

    // Personal contacts (2-arg overload), blocklist & correspondent auto-collection
    const manualContact = await mailRepo.upsertPersonalContact(user.id, {
      email: "Partner@Example.Org",
      displayName: "Key Partner",
      source: "manual",
      notes: "VIP",
    });
    expect(manualContact.email).toBe("partner@example.org");
    expect(manualContact.source).toBe("manual");

    const collected = await mailRepo.collectCorrespondentsFromMessage(user.id, [
      "Key Partner Override <partner@example.org>",
      "New Friend <friend@example.org>",
      { email: "colleague@example.org", displayName: "Colleague" },
    ]);
    expect(collected).toBe(3);
    // Manual display name preserved over collected update
    const contacts = await mailRepo.listPersonalContacts(user.id, "partner");
    expect(contacts[0]?.displayName).toBe("Key Partner");

    expect(await mailRepo.isSenderBlocked(user.id, "spammer@evil.test")).toBe(false);
    await mailRepo.setSenderBlocked(user.id, "spammer@evil.test", true);
    expect(await mailRepo.isSenderBlocked(user.id, "spammer@evil.test")).toBe(true);
    await mailRepo.setSenderBlocked(user.id, "spammer@evil.test", false);
    expect(await mailRepo.isSenderBlocked(user.id, "spammer@evil.test")).toBe(false);
    expect(await mailRepo.deletePersonalContact(user.id, manualContact.id)).toBe(true);

    // OOO cooldown
    const t0 = Date.UTC(2026, 10, 1, 12, 0, 0);
    expect(await mailRepo.canSendOooReply(mailbox.id, "sender@ext.test", t0)).toBe(true);
    await mailRepo.recordOooReply(mailbox.id, "sender@ext.test", new Date(t0).toISOString());
    expect(
      await mailRepo.canSendOooReply(mailbox.id, "sender@ext.test", t0 + 2 * 60 * 60 * 1000),
    ).toBe(false);
    expect(
      await mailRepo.canSendOooReply(mailbox.id, "sender@ext.test", t0 + 25 * 60 * 60 * 1000),
    ).toBe(true);

    // Send rate counts
    const nowMs = Date.UTC(2026, 10, 15, 15, 0, 0);
    await mailRepo.recordSendRateEvent(
      user.id,
      mailbox.id,
      3,
      new Date(nowMs - 30_000).toISOString(),
    );
    await mailRepo.recordSendRateEvent(
      user.id,
      mailbox.id,
      5,
      new Date(nowMs - 20 * 60_000).toISOString(),
    );
    await mailRepo.recordSendRateEvent(
      user.id,
      mailbox.id,
      10,
      new Date(nowMs - 5 * 3_600_000).toISOString(),
    );
    const rates = await mailRepo.getSendRateCounts(user.id, mailbox.id, nowMs);
    expect(rates).toEqual({
      userLastMinute: 3,
      userLastHour: 8,
      userLastDay: 18,
      mailboxLastHour: 8,
      mailboxLastDay: 18,
    });

    // Atomically reserved send-rate events respect every window boundary
    const reserveNow = new Date(nowMs).toISOString();
    const reserveNowMs = nowMs;
    const minuteRace = await Promise.all([
      mailRepo.reserveSendRateAtomic({
        userId: user.id,
        mailboxId: mailbox.id,
        recipientCount: 2,
        perMinute: 4,
        perHour: 100,
        perDay: 100,
        now: reserveNow,
      }),
      mailRepo.reserveSendRateAtomic({
        userId: user.id,
        mailboxId: mailbox.id,
        recipientCount: 2,
        perMinute: 4,
        perHour: 100,
        perDay: 100,
        now: reserveNow,
      }),
      mailRepo.reserveSendRateAtomic({
        userId: user.id,
        mailboxId: mailbox.id,
        recipientCount: 2,
        perMinute: 4,
        perHour: 100,
        perDay: 100,
        now: reserveNow,
      }),
    ]);
    // Existing minute total is already 3, so a 2-recipient request straddles perMinute=4.
    expect(minuteRace.filter((r) => r.reserved)).toHaveLength(0);
    expect(minuteRace.filter((r) => !r.reserved)).toHaveLength(3);
    const minuteRejected = minuteRace.find((r) => !r.reserved);
    expect(minuteRejected?.exceededWindow).toBe("minute");
    expect(
      (await mailRepo.getSendRateCounts(user.id, mailbox.id, reserveNowMs)).userLastMinute,
    ).toBe(3);

    // A 1-recipient reservation fits exactly at the cap; releasing it is safe to repeat.
    const reservedMinute = await mailRepo.reserveSendRateAtomic({
      userId: user.id,
      mailboxId: mailbox.id,
      recipientCount: 1,
      perMinute: 4,
      perHour: 100,
      perDay: 100,
      now: reserveNow,
    });
    expect(reservedMinute.reserved).toBe(true);
    if (!reservedMinute.reserved) throw new Error("Expected one minute reservation");
    expect(
      (await mailRepo.getSendRateCounts(user.id, mailbox.id, reserveNowMs)).userLastMinute,
    ).toBe(4);
    await mailRepo.releaseSendRateReservation(reservedMinute.eventId);
    await mailRepo.releaseSendRateReservation(reservedMinute.eventId);
    expect(
      (await mailRepo.getSendRateCounts(user.id, mailbox.id, reserveNowMs)).userLastMinute,
    ).toBe(3);

    // A multi-recipient request that would straddle a limit is rejected without inserting a row
    const straddle = await mailRepo.reserveSendRateAtomic({
      userId: user.id,
      mailboxId: mailbox.id,
      recipientCount: 2,
      perMinute: 4,
      perHour: 100,
      perDay: 100,
      now: reserveNow,
    });
    expect(straddle).toEqual(
      expect.objectContaining({ reserved: false, exceededWindow: "minute" }),
    );
    expect(
      (await mailRepo.getSendRateCounts(user.id, mailbox.id, reserveNowMs)).userLastMinute,
    ).toBe(3);

    // Hour and day windows fail closed under concurrent distinct reservations
    const hourRace = await Promise.all([
      mailRepo.reserveSendRateAtomic({
        userId: user.id,
        mailboxId: mailbox.id,
        recipientCount: 3,
        perMinute: 100,
        perHour: 10,
        perDay: 100,
        now: reserveNow,
      }),
      mailRepo.reserveSendRateAtomic({
        userId: user.id,
        mailboxId: mailbox.id,
        recipientCount: 3,
        perMinute: 100,
        perHour: 10,
        perDay: 100,
        now: reserveNow,
      }),
    ]);
    // Existing hour total is 8, so exactly one 3-recipient reservation would exceed 10.
    expect(hourRace.filter((r) => r.reserved)).toHaveLength(0);
    expect(hourRace.find((r) => !r.reserved)?.exceededWindow).toBe("hour");

    const dayRace = await Promise.all([
      mailRepo.reserveSendRateAtomic({
        userId: user.id,
        mailboxId: mailbox.id,
        recipientCount: 1,
        perMinute: 100,
        perHour: 100,
        perDay: 19,
        now: reserveNow,
      }),
      mailRepo.reserveSendRateAtomic({
        userId: user.id,
        mailboxId: mailbox.id,
        recipientCount: 1,
        perMinute: 100,
        perHour: 100,
        perDay: 19,
        now: reserveNow,
      }),
    ]);
    expect(dayRace.filter((r) => r.reserved)).toHaveLength(1);
    expect(dayRace.find((r) => !r.reserved)?.exceededWindow).toBe("day");
    const reservedDay = dayRace.find((r) => r.reserved);
    if (!reservedDay?.reserved) throw new Error("Expected one day reservation");
    await mailRepo.releaseSendRateReservation(reservedDay.eventId);

    // Mailbox-scoped hour/day predicates also block another user sharing the mailbox limits
    const otherUser = await authRepo.createUser({
      email: "rate-other@tower.local",
      displayName: "Rate Other",
    });
    const mailboxBlocked = await mailRepo.reserveSendRateAtomic({
      userId: otherUser.id,
      mailboxId: mailbox.id,
      recipientCount: 3,
      perMinute: 100,
      perHour: 10,
      perDay: 100,
      now: reserveNow,
    });
    expect(mailboxBlocked).toEqual(
      expect.objectContaining({ reserved: false, exceededWindow: "hour" }),
    );

    // Zero limits mean unlimited without charging beyond the requested recipients
    const unlimited = await mailRepo.reserveSendRateAtomic({
      userId: otherUser.id,
      mailboxId: mailbox.id,
      recipientCount: 100,
      perMinute: 0,
      perHour: 0,
      perDay: 0,
      now: reserveNow,
    });
    expect(unlimited.reserved).toBe(true);
    if (!unlimited.reserved) throw new Error("Expected unlimited reservation");
    await mailRepo.releaseSendRateReservation(unlimited.eventId);

    // createQueuedSendAtomic reserves atomically: concurrent distinct keys stop at the cap
    const queuedNowMs = Date.UTC(2026, 10, 16, 15, 0, 0);
    const queuedNow = new Date(queuedNowMs).toISOString();
    const queuedInput = (key: string) => ({
      mailboxId: mailbox.id,
      idempotencyKey: key,
      fromName: "Rate Sender",
      fromAddress: "rate@suite.tower.local",
      to: ["one@example.org", "two@example.org"],
      subject: `Rate queued ${key}`,
      textBody: "Rate-limited queued send",
      now: queuedNow,
      sendRateLimit: {
        userId: user.id,
        perMinute: 4,
        perHour: 100,
        perDay: 100,
      },
    });
    const queuedResults = await Promise.allSettled([
      mailRepo.createQueuedSendAtomic(queuedInput("rate-distinct-a")),
      mailRepo.createQueuedSendAtomic(queuedInput("rate-distinct-b")),
      mailRepo.createQueuedSendAtomic(queuedInput("rate-distinct-c")),
    ]);
    expect(queuedResults.filter((r) => r.status === "fulfilled")).toHaveLength(2);
    const queuedRejected = queuedResults.filter((r) => r.status === "rejected");
    expect(queuedRejected).toHaveLength(1);
    expect(
      queuedRejected.every(
        (r) => r.status === "rejected" && r.reason instanceof SendRateLimitExceededError,
      ),
    ).toBe(true);
    expect(
      (await mailRepo.getSendRateCounts(user.id, mailbox.id, queuedNowMs)).userLastMinute,
    ).toBe(4);

    // Sequential replay at the cap returns the accepted send without another charge
    const firstQueued = queuedResults.find((r) => r.status === "fulfilled");
    if (firstQueued?.status !== "fulfilled") {
      throw new Error("Expected one fulfilled queued send");
    }
    const firstKey =
      firstQueued.value.message.subject === "Rate queued rate-distinct-a"
        ? "rate-distinct-a"
        : firstQueued.value.message.subject === "Rate queued rate-distinct-b"
          ? "rate-distinct-b"
          : "rate-distinct-c";
    const replayAtCap = await mailRepo.createQueuedSendAtomic(queuedInput(firstKey));
    expect(replayAtCap.replayed).toBe(true);
    expect(replayAtCap.message.id).toBe(firstQueued.value.message.id);
    expect(
      (await mailRepo.getSendRateCounts(user.id, mailbox.id, queuedNowMs)).userLastMinute,
    ).toBe(4);

    // Concurrent same-key sends charge once and both observe the same accepted send
    const sameKeyNowMs = Date.UTC(2026, 10, 17, 15, 0, 0);
    const sameKeyNow = new Date(sameKeyNowMs).toISOString();
    const sameKeyInput = {
      mailboxId: mailbox.id,
      idempotencyKey: "rate-same-key",
      fromName: "Rate Sender",
      fromAddress: "rate@suite.tower.local",
      to: ["same@example.org"],
      subject: "Same key rate queued",
      textBody: "Concurrent same-key send",
      now: sameKeyNow,
      sendRateLimit: { userId: user.id, perMinute: 1, perHour: 100, perDay: 100 },
    };
    const [sameA, sameB] = await Promise.all([
      mailRepo.createQueuedSendAtomic(sameKeyInput),
      mailRepo.createQueuedSendAtomic(sameKeyInput),
    ]);
    expect(sameA.message.id).toBe(sameB.message.id);
    expect([sameA.replayed, sameB.replayed].sort()).toEqual([false, true]);
    expect(
      (await mailRepo.getSendRateCounts(user.id, mailbox.id, sameKeyNowMs)).userLastMinute,
    ).toBe(1);

    // A forced batch failure releases the reservation instead of leaking a charge
    const existingMessage = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "outbound",
      status: "received",
      fromName: "Existing",
      fromAddress: "existing@suite.tower.local",
      to: ["existing@example.org"],
      subject: "Existing rate message",
      textBody: "Existing body",
    });
    const failureNowMs = Date.UTC(2026, 10, 18, 15, 0, 0);
    const failureNow = new Date(failureNowMs).toISOString();
    await expect(
      mailRepo.createQueuedSendAtomic({
        mailboxId: mailbox.id,
        messageId: existingMessage.id,
        idempotencyKey: "rate-forced-failure",
        fromName: "Rate Sender",
        fromAddress: "rate@suite.tower.local",
        to: ["failure@example.org"],
        subject: "Forced failure send",
        textBody: "This batch must fail",
        now: failureNow,
        sendRateLimit: { userId: user.id, perMinute: 10, perHour: 100, perDay: 100 },
      }),
    ).rejects.toThrow();
    expect(
      (await mailRepo.getSendRateCounts(user.id, mailbox.id, failureNowMs)).userLastMinute,
    ).toBe(0);
    expect(
      await db
        .prepare("SELECT COUNT(*) AS count FROM mail_send_rate_events WHERE created_at = ?")
        .bind(failureNow)
        .first("count"),
    ).toBe(0);

    // Deterministic interleaved same-key requests right at the cap replay instead of returning 429
    const interleavedNowMs = Date.UTC(2026, 10, 19, 15, 0, 0);
    const interleavedNow = new Date(interleavedNowMs).toISOString();
    let initialIdemChecks = 0;
    let releaseBarrier!: () => void;
    const barrierPromise = new Promise<void>((resolve) => {
      releaseBarrier = resolve;
    });
    const interleavedDb: D1Database = {
      prepare(query: string): D1PreparedStatement {
        const inner = db.prepare(query);
        if (
          !query.trimStart().startsWith("SELECT") ||
          !query.includes("FROM mail_idempotency_keys")
        ) {
          return inner;
        }
        return {
          bind(...values: unknown[]) {
            const bound = inner.bind(...values);
            return {
              ...bound,
              bind: (...next: unknown[]) => bound.bind(...next),
              async first<T = unknown>(colName?: string): Promise<T | null> {
                const res =
                  colName !== undefined ? await bound.first<T>(colName) : await bound.first<T>();
                if (res === null && initialIdemChecks < 2) {
                  initialIdemChecks += 1;
                  if (initialIdemChecks === 2) {
                    releaseBarrier();
                  }
                  await barrierPromise;
                }
                return res;
              },
              run: () => bound.run(),
              all: <T = unknown>() => bound.all<T>(),
              raw: bound.raw.bind(bound),
            } as D1PreparedStatement;
          },
          first: inner.first.bind(inner),
          run: inner.run.bind(inner),
          all: inner.all.bind(inner),
          raw: inner.raw.bind(inner),
        } as D1PreparedStatement;
      },
      batch: <T = unknown>(stmts: D1PreparedStatement[]) => db.batch<T>(stmts),
      exec: (q: string) => db.exec(q),
      withSession: db.withSession.bind(db),
      dump: () => db.dump(),
    };
    const interleavedMailRepo = new MailRepository(interleavedDb);
    const interleavedInput = {
      mailboxId: mailbox.id,
      idempotencyKey: "rate-interleaved-same-key",
      payloadHash: "sha256-interleaved-same-key",
      fromName: "Rate Sender",
      fromAddress: "rate@suite.tower.local",
      to: ["interleaved@example.org"],
      subject: "Interleaved same key at cap",
      textBody: "Both concurrent requests miss initial lookup at cap",
      now: interleavedNow,
      sendRateLimit: { userId: user.id, perMinute: 1, perHour: 100, perDay: 100 },
    };
    const [interleavedA, interleavedB] = await Promise.all([
      interleavedMailRepo.createQueuedSendAtomic(interleavedInput),
      interleavedMailRepo.createQueuedSendAtomic(interleavedInput),
    ]);
    expect(initialIdemChecks).toBe(2);
    expect(interleavedA.message.id).toBe(interleavedB.message.id);
    expect(interleavedA.sendJob.id).toBe(interleavedB.sendJob.id);
    expect([interleavedA.replayed, interleavedB.replayed].sort()).toEqual([false, true]);
    expect(
      (await mailRepo.getSendRateCounts(user.id, mailbox.id, interleavedNowMs)).userLastMinute,
    ).toBe(1);

    // Pre-commit failures (IMAP UID assignment or FTS lookup) leave zero rate reservations behind
    const precommitNowMs = Date.UTC(2026, 10, 20, 15, 0, 0);
    const precommitNow = new Date(precommitNowMs).toISOString();
    const makeFailingDb = (failPattern: string): D1Database => ({
      prepare(query: string): D1PreparedStatement {
        if (query.includes(failPattern)) {
          throw new Error(`Simulated pre-commit failure on ${failPattern}`);
        }
        return db.prepare(query);
      },
      batch: <T = unknown>(stmts: D1PreparedStatement[]) => db.batch<T>(stmts),
      exec: (q: string) => db.exec(q),
      withSession: db.withSession.bind(db),
      dump: () => db.dump(),
    });
    for (const pattern of ["mailbox_uid_counters", "mail_fts_meta"]) {
      const failingMailRepo = new MailRepository(makeFailingDb(pattern));
      await expect(
        failingMailRepo.createQueuedSendAtomic({
          mailboxId: mailbox.id,
          idempotencyKey: `rate-precommit-${pattern}`,
          fromName: "Rate Sender",
          fromAddress: "rate@suite.tower.local",
          to: ["precommit@example.org"],
          subject: "Pre-commit failure check",
          textBody: "Must not charge rate quota on pre-commit error",
          now: precommitNow,
          sendRateLimit: { userId: user.id, perMinute: 10, perHour: 100, perDay: 100 },
        }),
      ).rejects.toThrow(`Simulated pre-commit failure on ${pattern}`);
    }
    expect(
      await db
        .prepare("SELECT COUNT(*) AS count FROM mail_send_rate_events WHERE created_at = ?")
        .bind(precommitNow)
        .first("count"),
    ).toBe(0);

    // DLP review approval enforces atomic send-rate limits and preserves awaiting_dlp state on denial
    const dlpOpsRepo = new IdpOpsRepository(db);
    const dlpReviewer = await authRepo.createUser({
      email: "rate-dlp-reviewer@tower.local",
      displayName: "Rate DLP Reviewer",
    });
    const dlpNowMs = Date.UTC(2026, 10, 21, 15, 0, 0);
    const dlpNow = new Date(dlpNowMs).toISOString();
    const heldOne = await mailRepo.createHeldDlpSendAtomic({
      mailboxId: mailbox.id,
      fromName: "Rate Sender",
      fromAddress: "rate@suite.tower.local",
      to: ["dlp1@example.org"],
      subject: "Held send 1",
      textBody: "Held body 1",
      submittedByUserId: user.id,
      matchedRules: ["rule:approval"],
      contentHash: "hash-dlp-rate-1",
      now: dlpNow,
      sendRateLimit: { userId: user.id, perMinute: 1, perHour: 100, perDay: 100 },
    });
    const heldTwo = await mailRepo.createHeldDlpSendAtomic({
      mailboxId: mailbox.id,
      fromName: "Rate Sender",
      fromAddress: "rate@suite.tower.local",
      to: ["dlp2@example.org"],
      subject: "Held send 2",
      textBody: "Held body 2",
      submittedByUserId: user.id,
      matchedRules: ["rule:approval"],
      contentHash: "hash-dlp-rate-2",
      now: dlpNow,
      sendRateLimit: { userId: user.id, perMinute: 1, perHour: 100, perDay: 100 },
    });
    if (!heldOne.review || !heldTwo.review) {
      throw new Error("Expected held DLP reviews");
    }
    const dlpApprovalResults = await Promise.allSettled([
      dlpOpsRepo.decideDlpReviewAndUpdateLinkedAtomic({
        reviewId: heldOne.review.id,
        decision: "approved",
        reviewerUserId: dlpReviewer.id,
        decidedAt: dlpNow,
        nextJobStatus: "queued",
        nextMessageStatus: "queued",
        sendRateLimit: { perMinute: 1, perHour: 100, perDay: 100 },
      }),
      dlpOpsRepo.decideDlpReviewAndUpdateLinkedAtomic({
        reviewId: heldTwo.review.id,
        decision: "approved",
        reviewerUserId: dlpReviewer.id,
        decidedAt: dlpNow,
        nextJobStatus: "queued",
        nextMessageStatus: "queued",
        sendRateLimit: { perMinute: 1, perHour: 100, perDay: 100 },
      }),
    ]);
    expect(dlpApprovalResults.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    const dlpRejected = dlpApprovalResults.filter((r) => r.status === "rejected");
    expect(dlpRejected).toHaveLength(1);
    expect(
      dlpRejected.every(
        (r) => r.status === "rejected" && r.reason instanceof SendRateLimitExceededError,
      ),
    ).toBe(true);
    expect((await mailRepo.getSendRateCounts(user.id, mailbox.id, dlpNowMs)).userLastMinute).toBe(
      1,
    );
    const rejectedReviewId =
      dlpApprovalResults[0]?.status === "rejected" ? heldOne.review.id : heldTwo.review.id;
    const rejectedJobId =
      dlpApprovalResults[0]?.status === "rejected" ? heldOne.sendJob.id : heldTwo.sendJob.id;
    const rejectedMsgId =
      dlpApprovalResults[0]?.status === "rejected" ? heldOne.message.id : heldTwo.message.id;
    expect(
      await db
        .prepare("SELECT status FROM dlp_reviews WHERE id = ?")
        .bind(rejectedReviewId)
        .first<{ status: string }>(),
    ).toEqual({ status: "pending" });
    expect(
      await db
        .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
        .bind(rejectedJobId)
        .first<{ status: string }>(),
    ).toEqual({ status: "awaiting_dlp" });
    expect(
      await db
        .prepare("SELECT status FROM mail_messages WHERE id = ?")
        .bind(rejectedMsgId)
        .first<{ status: string }>(),
    ).toEqual({ status: "awaiting_dlp" });

    // Storage quotas recount + Snooze wake + Dual-slot FTS5 rebuild
    const storageBeforeRate = await mailRepo.recountMailboxStorageUsed(mailbox.id);
    const m1 = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "inbound",
      status: "archived",
      fromName: "Snooze Sender",
      fromAddress: "snooze@example.org",
      to: ["suite@suite.tower.local"],
      subject: "Wake Me Up",
      textBody: "Important reminder about phoenix deployment.",
    });
    await mailRepo.updateMessage(mailbox.id, m1.id, {
      snoozedUntil: "2026-11-15T14:00:00.000Z",
    });
    await mailRepo.insertInboundAttachment({
      messageId: m1.id,
      filename: "notes.txt",
      mimeType: "text/plain",
      sizeBytes: 500,
      r2Key: "inbound/notes-quota.txt",
    });

    // Rate-section queued sends also live in this mailbox, so assert the delta.
    expect(storageBeforeRate).toBeGreaterThan(0);
    const usedBytes = await mailRepo.recountMailboxStorageUsed(mailbox.id);
    expect(usedBytes - storageBeforeRate).toBe(m1.sizeBytes + 500);
    const allUsed = await mailRepo.recountAllMailboxStorageUsed();
    expect(allUsed[mailbox.id]).toBe(usedBytes);
    expect((await mailRepo.getMailboxById(mailbox.id))?.storageUsedBytes).toBe(usedBytes);

    // Snooze wake
    expect(await mailRepo.wakeExpiredSnoozes("2026-11-15T13:00:00.000Z")).toBe(0);
    expect(await mailRepo.wakeExpiredSnoozes("2026-11-15T14:30:00.000Z")).toBe(1);
    const woken = await mailRepo.getMessageById(mailbox.id, m1.id);
    expect(woken?.status).toBe("received");
    expect(woken?.snoozedUntil).toBeNull();

    // JMAP state counters
    const initState = await mailRepo.getJmapState(mailbox.id);
    expect(initState.emailState).toBe(1);
    expect(initState.mailboxState).toBe(1);
    const bumpedEmail = await mailRepo.bumpJmapState(mailbox.id, "email");
    expect(bumpedEmail.emailState).toBe(2);
    expect(bumpedEmail.mailboxState).toBe(1);
    const bumpedMbx = await mailRepo.bumpJmapState(mailbox.id, "mailbox");
    expect(bumpedMbx.emailState).toBe(2);
    expect(bumpedMbx.mailboxState).toBe(2);

    // Dual-slot FTS5 rebuild: a -> b -> a
    const beforeFts = await mailRepo.getFtsStatus();
    expect(beforeFts.activeSlot).toBe("a");
    // Rate-section queued sends are also indexed in this mailbox.
    expect(beforeFts.indexedCount).toBeGreaterThanOrEqual(1);

    const job1 = await mailRepo.rebuildFtsIndex(user.id);
    expect(job1.status).toBe("completed");
    expect(job1.targetSlot).toBe("b");
    expect(job1.processedCount).toBe(beforeFts.indexedCount);

    const afterFts1 = await mailRepo.getFtsStatus();
    expect(afterFts1.activeSlot).toBe("b");
    expect(afterFts1.rebuildingSlot).toBeNull();
    expect(afterFts1.indexedCount).toBe(beforeFts.indexedCount);
    expect(afterFts1.recentJobs[0]?.id).toBe(job1.id);
    expect((await mailRepo.searchMessages(mailbox.id, "phoenix")).map((m) => m.id)).toEqual([
      m1.id,
    ]);

    const job2 = await mailRepo.rebuildFtsIndex(user.id);
    expect(job2.targetSlot).toBe("a");
    expect((await mailRepo.getFtsStatus()).activeSlot).toBe("a");
    expect(await mailRepo.deleteMessage(mailbox.id, m1.id)).toBe(true);
    expect(await mailRepo.searchMessages(mailbox.id, "phoenix")).toEqual([]);
  });

  it("supports Calendar/Sharing/Events/FreeBusy, AddressBooks/vCards CRUD & Meeting Moderation", async () => {
    const owner = await authRepo.bootstrapAdmin({
      email: "cal-owner@tower.local",
      displayName: "Cal Owner",
      passwordHash: "hash",
    });
    const guest = await authRepo.createUser({
      email: "cal-guest@tower.local",
      displayName: "Cal Guest",
    });

    // Calendar CRUD & sharing grants
    const cal = await calRepo.createCalendar({
      ownerUserId: owner.id,
      name: "Work",
      color: "#0ea5e9",
      timezone: "America/Chicago",
    });
    expect((await calRepo.getCalendarById(cal.id))?.name).toBe("Work");
    const updatedCal = await calRepo.updateCalendar(cal.id, { name: "Engineering" });
    expect(updatedCal?.name).toBe("Engineering");
    expect(updatedCal?.ctag).not.toBe(cal.ctag);

    // Guest cannot see unshared calendar yet
    expect(await calRepo.listCalendarsForUser(guest.id)).toHaveLength(0);

    const grant = await calRepo.upsertCalendarGrant({
      calendarId: cal.id,
      granteeType: "user",
      granteeId: guest.id,
      permission: "read",
      grantedByUserId: owner.id,
    });
    expect(grant.permission).toBe("read");
    const upgradedGrant = await calRepo.upsertCalendarGrant({
      calendarId: cal.id,
      granteeType: "user",
      granteeId: guest.id,
      permission: "write",
      grantedByUserId: owner.id,
    });
    expect(upgradedGrant.permission).toBe("write");
    expect(await calRepo.listCalendarGrants(cal.id)).toHaveLength(1);
    expect((await calRepo.listCalendarsForUser(guest.id)).map((c) => c.id)).toEqual([cal.id]);

    // Events CRUD, getEventByUid, listEventsInRange, updateEvent (with & without etag), deleteEvent bumping ctag, queryFreeBusy
    const evt1 = await calRepo.createEvent({
      calendarId: cal.id,
      ownerUserId: owner.id,
      uid: "standup-1@tower.local",
      title: "Daily Standup",
      startsAt: "2026-12-01T14:00:00.000Z",
      endsAt: "2026-12-01T14:30:00.000Z",
      hideGuestList: true,
      exdates: ["2026-12-25T14:00:00.000Z"],
    });
    expect(evt1.hideGuestList).toBe(true);
    expect(evt1.exdates).toEqual(["2026-12-25T14:00:00.000Z"]);
    expect((await calRepo.getEventByUid(cal.id, "standup-1@tower.local"))?.id).toBe(evt1.id);

    const evt2 = await calRepo.createEvent({
      calendarId: cal.id,
      ownerUserId: owner.id,
      title: "Design Sync",
      startsAt: "2026-12-01T16:00:00.000Z",
      endsAt: "2026-12-01T17:00:00.000Z",
    });

    const inRange = await calRepo.listEventsInRange(
      [cal.id],
      "2026-12-01T13:00:00.000Z",
      "2026-12-01T18:00:00.000Z",
    );
    expect(inRange.map((e) => e.id)).toEqual([evt1.id, evt2.id]);

    const freeBusy = await calRepo.queryFreeBusy(
      [cal.id],
      "2026-12-01T13:00:00.000Z",
      "2026-12-01T15:00:00.000Z",
    );
    expect(freeBusy).toEqual([
      {
        calendarId: cal.id,
        busy: [{ startsAt: "2026-12-01T14:00:00.000Z", endsAt: "2026-12-01T14:30:00.000Z" }],
      },
    ]);

    const ctagBeforeUpdate = (await calRepo.getCalendarById(cal.id))?.ctag;
    const mismatchRes = await calRepo.updateEvent(evt1.id, { title: "Nope" }, '"bad-etag"');
    expect(mismatchRes.ok).toBe(false);

    const updateRes = await calRepo.updateEvent(evt1.id, { title: "Morning Standup" });
    expect(updateRes.ok).toBe(true);
    if (updateRes.ok) expect(updateRes.event.title).toBe("Morning Standup");
    const ctagAfterUpdate = (await calRepo.getCalendarById(cal.id))?.ctag;
    expect(ctagAfterUpdate).not.toBe(ctagBeforeUpdate);

    const delRes = await calRepo.deleteEvent(evt1.id);
    expect(delRes.ok).toBe(true);
    expect((await calRepo.getCalendarById(cal.id))?.ctag).not.toBe(ctagAfterUpdate);

    expect(await calRepo.deleteCalendarGrant(cal.id, upgradedGrant.id)).toBe(true);
    expect(await calRepo.listCalendarsForUser(guest.id)).toHaveLength(0);
    expect(await calRepo.deleteCalendar(cal.id)).toBe(true);

    // Address Books & vCard Cards CRUD
    const ab = await calRepo.createAddressBook({
      ownerUserId: owner.id,
      name: "Team Contacts",
      description: "Internal directory",
    });
    expect((await calRepo.getAddressBookById(ab.id))?.name).toBe("Team Contacts");
    expect((await calRepo.listAddressBooksForUser(owner.id)).map((a) => a.id)).toEqual([ab.id]);
    const abUpdated = await calRepo.updateAddressBook(ab.id, { name: "Engineering Contacts" });
    expect(abUpdated?.name).toBe("Engineering Contacts");
    expect(abUpdated?.ctag).not.toBe(ab.ctag);

    const ctagBeforeCard = abUpdated?.ctag;
    const card = await calRepo.upsertContactCard({
      addressBookId: ab.id,
      uid: "card-ada@tower.local",
      fullName: "Ada Lovelace",
      email: "ada@example.org",
      organization: "Analytical Engines",
      rawVcard: "BEGIN:VCARD\nVERSION:4.0\nFN:Ada Lovelace\nEND:VCARD",
    });
    expect((await calRepo.getContactCardByUid(ab.id, "card-ada@tower.local"))?.id).toBe(card.id);
    expect((await calRepo.listContactCards(ab.id, "analytical")).map((c) => c.id)).toEqual([
      card.id,
    ]);
    const ctagAfterCard = (await calRepo.getAddressBookById(ab.id))?.ctag;
    expect(ctagAfterCard).not.toBe(ctagBeforeCard);

    // Delete contact card by UID bumps ctag
    expect(await calRepo.deleteContactCard(ab.id, "card-ada@tower.local")).toBe(true);
    expect((await calRepo.getAddressBookById(ab.id))?.ctag).not.toBe(ctagAfterCard);
    expect(await calRepo.deleteAddressBook(ab.id)).toBe(true);

    // Meeting Moderation
    const room = await calRepo.createMeetingRoom({
      title: "Incident Bridge",
      hostUserId: owner.id,
    });
    const hostP = await calRepo.joinMeetingParticipant({
      meetingId: room.id,
      userId: owner.id,
      displayName: "Cal Owner",
      role: "host",
    });
    const guestP = await calRepo.joinMeetingParticipant({
      meetingId: room.id,
      userId: guest.id,
      displayName: "Cal Guest",
      role: "participant",
    });
    expect((await calRepo.listMeetingParticipants(room.id)).map((p) => p.id)).toEqual([
      hostP.id,
      guestP.id,
    ]);

    const lockedRoom = await calRepo.updateMeetingRoomSettings(room.id, {
      locked: true,
      recordingEnabled: true,
      status: "live",
    });
    expect(lockedRoom?.locked).toBe(true);
    expect(lockedRoom?.recordingEnabled).toBe(true);
    expect(lockedRoom?.status).toBe("live");

    expect(await calRepo.removeMeetingParticipant(room.id, guestP.id)).toBe(true);
    expect((await calRepo.listMeetingParticipants(room.id)).map((p) => p.id)).toEqual([hostP.id]);
    const removedGuest = await calRepo.getParticipantById(room.id, guestP.id);
    expect(removedGuest?.admissionState).toBe("denied");
    expect(removedGuest?.leftAt).not.toBeNull();

    const endedRoom = await calRepo.updateMeetingRoomSettings(room.id, { status: "ended" });
    expect(endedRoom?.status).toBe("ended");
    expect(endedRoom?.endedAt).not.toBeNull();
  });

  it("supports Chat message edit/delete, Channel update, and Agent credential list/revoke", async () => {
    const admin = await authRepo.bootstrapAdmin({
      email: "chat-admin@tower.local",
      displayName: "Chat Admin",
      passwordHash: "hash",
    });
    const member = await authRepo.createUser({
      email: "chat-member@tower.local",
      displayName: "Chat Member",
    });

    const channel = await chatRepo.createChannel({
      slug: "releases",
      name: "releases",
      kind: "public",
      createdBy: admin.id,
    });

    const updatedCh = await chatRepo.updateChannel(channel.id, {
      topic: "Release coordination",
      description: "All release announcements",
      postingPolicy: "moderators",
    });
    expect(updatedCh?.topic).toBe("Release coordination");
    expect(updatedCh?.description).toBe("All release announcements");
    expect(updatedCh?.postingPolicy).toBe("moderators");

    const msg = await chatRepo.postMessage({
      channelId: channel.id,
      authorId: member.id,
      authorName: member.displayName,
      authorHandle: "chat-member",
      authorType: "human",
      body: "Initial release note",
    });

    // Non-author cannot edit
    expect(await chatRepo.editMessage(channel.id, msg.id, admin.id, "Tampered")).toBeNull();

    // Author can edit
    const edited = await chatRepo.editMessage(
      channel.id,
      msg.id,
      member.id,
      "Updated release note",
    );
    expect(edited?.body).toBe("Updated release note");
    expect(edited?.editedAt).not.toBeNull();

    // Non-author non-admin cannot delete
    expect(await chatRepo.deleteMessage(channel.id, msg.id, admin.id, false)).toBe(false);
    // Admin can delete any message
    expect(await chatRepo.deleteMessage(channel.id, msg.id, admin.id, true)).toBe(true);
    expect(await chatRepo.getMessageInChannel(channel.id, msg.id)).toBeNull();

    // Author can delete own message
    const msg2 = await chatRepo.postMessage({
      channelId: channel.id,
      authorId: member.id,
      authorName: member.displayName,
      authorHandle: "chat-member",
      authorType: "human",
      body: "Self delete",
    });
    expect(await chatRepo.deleteMessage(channel.id, msg2.id, member.id, false)).toBe(true);

    // Archive channel
    const archived = await chatRepo.updateChannel(channel.id, { archived: true });
    expect(archived?.archived).toBe(true);

    // Agent credentials list & revoke
    const agent = await chatRepo.createAgentIdentity({
      handle: "release-bot",
      displayName: "Release Bot",
      sponsorUserId: admin.id,
    });
    const cred = await chatRepo.createAgentCredential({
      agentId: agent.id,
      name: "CI Key",
      prefix: "twr_agt",
      secretHash: await sha256Hex("secret-ci-key"),
      scopes: ["chat:read", "chat:write"],
    });
    const creds = await chatRepo.listAgentCredentials(agent.id);
    expect(creds.map((c) => c.id)).toEqual([cred.id]);
    expect(creds[0]?.revokedAt).toBeNull();

    expect(await chatRepo.revokeAgentCredential(agent.id, cred.id)).toBe(true);
    expect(await chatRepo.revokeAgentCredential(agent.id, cred.id)).toBe(false); // already revoked
    const afterRevoke = await chatRepo.listAgentCredentials(agent.id);
    expect(afterRevoke[0]?.revokedAt).not.toBeNull();
  });

  it("correlates feedback only on exact normalized rfc_message_id and exact recipient membership", async () => {
    const user = await authRepo.bootstrapAdmin({
      email: "feedback-correlation@tower.local",
      displayName: "Feedback Correlation",
      passwordHash: "hash",
    });
    const domain = await mailRepo.createDomain({
      hostname: "tower.local",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const mailbox = await mailRepo.createMailbox({
      ownerUserId: user.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "sender",
      displayName: "Sender",
    });

    const now = new Date().toISOString();
    const seedJob = async (
      suffix: string,
      rfcMessageId: string | null,
      to: string[],
      cc: string[] = [],
      bcc: string[] = [],
      providerMessageId: string | null = null,
    ) => {
      const messageId = `msg-fb-${suffix}`;
      const jobId = `job-fb-${suffix}`;
      await db
        .prepare(
          `INSERT INTO mail_messages (
             id, mailbox_id, thread_id, rfc_message_id, direction, status,
             from_name, from_address, to_json, cc_json, bcc_json,
             subject, snippet, received_at, updated_at
           ) VALUES (?, ?, ?, ?, 'outbound', 'sent', 'Sender', 'sender@tower.local', ?, ?, ?, 'Subject', 'Snippet', ?, ?)`,
        )
        .bind(
          messageId,
          mailbox.id,
          `thr-fb-${suffix}`,
          rfcMessageId,
          JSON.stringify(to),
          JSON.stringify(cc),
          JSON.stringify(bcc),
          now,
          now,
        )
        .run();
      await db
        .prepare(
          `INSERT INTO mail_send_jobs (
             id, mailbox_id, message_id, status, provider_message_id, created_at, updated_at
           ) VALUES (?, ?, ?, 'sent', ?, ?, ?)`,
        )
        .bind(jobId, mailbox.id, messageId, providerMessageId, now, now)
        .run();
      return {
        sendJobId: jobId,
        messageId,
        mailboxId: mailbox.id,
        transactionalAccountId: null,
      };
    };

    const exact = await seedJob("a", "<Orig-1@Tower.Local>", ["rcpt@example.org"]);
    const ccOnly = await seedJob(
      "b",
      "<orig-2@tower.local>",
      ["other@example.org"],
      ["CC-Rcpt@Example.ORG"],
    );
    const bccOnly = await seedJob(
      "c",
      "<orig-3@tower.local>",
      ["other@example.org"],
      [],
      ["bcc-rcpt@example.org"],
    );
    await seedJob("d", "<orig-4@tower.local>", ["rcpt@example.org.evil"], [], [], null);
    await seedJob(
      "e",
      "<actual-rfc-5@tower.local>",
      ["rcpt5@example.org"],
      [],
      [],
      "provider-id-5@example.org",
    );

    // Exact match, stored with brackets/case variants, correlated.
    expect(
      await opsRepo.findCorrelatedOutboundSendJobForFeedback({
        recipientEmail: "RCPT@example.org",
        originalMessageId: "orig-1@tower.local",
        now,
      }),
    ).toEqual(exact);
    expect(
      await opsRepo.findCorrelatedOutboundSendJobForFeedback({
        recipientEmail: "rcpt@example.org",
        originalMessageId: " <ORIG-1@Tower.Local> ",
        now,
      }),
    ).toEqual(exact);

    // Missing/empty Original-Message-ID never correlates.
    expect(
      await opsRepo.findCorrelatedOutboundSendJobForFeedback({
        recipientEmail: "rcpt@example.org",
        originalMessageId: null,
        now,
      }),
    ).toBeNull();
    expect(
      await opsRepo.findCorrelatedOutboundSendJobForFeedback({
        recipientEmail: "rcpt@example.org",
        originalMessageId: "  ",
        now,
      }),
    ).toBeNull();
    expect(
      await opsRepo.findCorrelatedOutboundSendJobForFeedback({
        recipientEmail: "rcpt@example.org",
        now,
      }),
    ).toBeNull();

    // Mismatched Message-ID never correlates despite recipient match.
    expect(
      await opsRepo.findCorrelatedOutboundSendJobForFeedback({
        recipientEmail: "rcpt@example.org",
        originalMessageId: "orig-9@tower.local",
        now,
      }),
    ).toBeNull();

    // Matching Message-ID but substring-only / similar recipient does not correlate.
    expect(
      await opsRepo.findCorrelatedOutboundSendJobForFeedback({
        recipientEmail: "rcpt@example.org",
        originalMessageId: "orig-4@tower.local",
        now,
      }),
    ).toBeNull();
    expect(
      await opsRepo.findCorrelatedOutboundSendJobForFeedback({
        recipientEmail: "rcpt@example.or",
        originalMessageId: "orig-1@tower.local",
        now,
      }),
    ).toBeNull();

    // Provider message id alone does not correlate; only rfc_message_id counts.
    expect(
      await opsRepo.findCorrelatedOutboundSendJobForFeedback({
        recipientEmail: "rcpt5@example.org",
        originalMessageId: "provider-id-5@example.org",
        now,
      }),
    ).toBeNull();
    expect(
      await opsRepo.findCorrelatedOutboundSendJobForFeedback({
        recipientEmail: "rcpt5@example.org",
        originalMessageId: "actual-rfc-5@tower.local",
        now,
      }),
    ).toMatchObject({ mailboxId: mailbox.id });

    // Recipient in cc / bcc arrays correlates by exact membership.
    expect(
      await opsRepo.findCorrelatedOutboundSendJobForFeedback({
        recipientEmail: "cc-rcpt@example.org",
        originalMessageId: "ORIG-2@TOWER.LOCAL",
        now,
      }),
    ).toEqual(ccOnly);
    expect(
      await opsRepo.findCorrelatedOutboundSendJobForFeedback({
        recipientEmail: "bcc-rcpt@example.org",
        originalMessageId: "orig-3@tower.local",
        now,
      }),
    ).toEqual(bccOnly);

    // Candidate crowding (>50 newer rows sharing the same rfc_message_id) must not hide a matching recipient.
    const nowMs = Date.parse(now);
    const olderTime = new Date(nowMs - 120_000).toISOString();
    const targetMsgId = "msg-fb-crowded-target";
    const targetJobId = "job-fb-crowded-target";
    await db
      .prepare(
        `INSERT INTO mail_messages (
           id, mailbox_id, thread_id, rfc_message_id, direction, status,
           from_name, from_address, to_json, cc_json, bcc_json,
           subject, snippet, received_at, updated_at
         ) VALUES (?, ?, 'thr-fb-crowded-target', '<shared-id@tower.local>', 'outbound', 'sent', 'Sender', 'sender@tower.local', '["needle@example.org"]', '[]', '[]', 'Subject', 'Snippet', ?, ?)`,
      )
      .bind(targetMsgId, mailbox.id, olderTime, olderTime)
      .run();
    await db
      .prepare(
        `INSERT INTO mail_send_jobs (
           id, mailbox_id, message_id, status, created_at, updated_at
         ) VALUES (?, ?, ?, 'sent', ?, ?)`,
      )
      .bind(targetJobId, mailbox.id, targetMsgId, olderTime, olderTime)
      .run();

    const crowdingStmts: D1PreparedStatement[] = [];
    for (let i = 0; i < 60; i++) {
      const mId = `msg-fb-crowd-${i}`;
      const jId = `job-fb-crowd-${i}`;
      const ts = new Date(nowMs - 60_000 + i * 500).toISOString();
      crowdingStmts.push(
        db
          .prepare(
            `INSERT INTO mail_messages (
               id, mailbox_id, thread_id, rfc_message_id, direction, status,
               from_name, from_address, to_json, cc_json, bcc_json,
               subject, snippet, received_at, updated_at
             ) VALUES (?, ?, ?, '<shared-id@tower.local>', 'outbound', 'sent', 'Sender', 'sender@tower.local', ?, '[]', '[]', 'Subject', 'Snippet', ?, ?)`,
          )
          .bind(
            mId,
            mailbox.id,
            `thr-crowd-${i}`,
            JSON.stringify([`other-${i}@example.org`]),
            ts,
            ts,
          ),
      );
      crowdingStmts.push(
        db
          .prepare(
            `INSERT INTO mail_send_jobs (
               id, mailbox_id, message_id, status, created_at, updated_at
             ) VALUES (?, ?, ?, 'sent', ?, ?)`,
          )
          .bind(jId, mailbox.id, mId, ts, ts),
      );
    }
    await db.batch(crowdingStmts);

    expect(
      await opsRepo.findCorrelatedOutboundSendJobForFeedback({
        recipientEmail: "needle@example.org",
        originalMessageId: "<shared-id@tower.local>",
        now,
      }),
    ).toEqual({
      sendJobId: targetJobId,
      messageId: targetMsgId,
      mailboxId: mailbox.id,
      transactionalAccountId: null,
    });

    // Stored recipients wrapped in tabs or Unicode whitespace (e.g. NBSP) still normalize and match.
    const unicodeWs = await seedJob("unicode-ws", "<orig-unicode-ws@tower.local>", [
      "\t\u00A0recipient@example.com\t",
    ]);
    expect(
      await opsRepo.findCorrelatedOutboundSendJobForFeedback({
        recipientEmail: "recipient@example.com",
        originalMessageId: "orig-unicode-ws@tower.local",
        now,
      }),
    ).toEqual(unicodeWs);
  });

  it("insertFeedbackSuppressionIfAbsent stamps auto_feedback source and preserves existing or released rows", async () => {
    const opsRepo = new IdpOpsRepository(db);
    const authRepo = new AuthRepository(db);
    const admin = await authRepo.createUser({
      email: "sup-admin@tower.local",
      displayName: "Sup Admin",
      role: "super_admin",
    });

    // Fresh insert creates row with fixed internal source 'auto_feedback'.
    const fresh = await opsRepo.insertFeedbackSuppressionIfAbsent({
      email: "fresh-bounce@example.org",
      reason: "hard_bounce",
      scopeType: "org",
      scopeId: "",
      details: { diagnostic: "admin", statusCode: "5.1.1" },
    });
    expect(fresh.inserted).toBe(true);
    expect(fresh.record?.source).toBe("auto_feedback");
    expect(fresh.record?.reason).toBe("hard_bounce");

    // Existing active suppression row is never overwritten.
    const existingActive = await opsRepo.insertFeedbackSuppressionIfAbsent({
      email: "fresh-bounce@example.org",
      reason: "complaint",
      scopeType: "transactional_account",
      scopeId: "tx_123",
      details: { diagnostic: "manual" },
    });
    expect(existingActive.inserted).toBe(false);
    expect(existingActive.record?.reason).toBe("hard_bounce");
    expect(existingActive.record?.source).toBe("auto_feedback");
    expect(existingActive.record?.scopeType).toBe("org");

    // Manually released row is never reactivated or modified.
    const released = await opsRepo.releaseSuppression("fresh-bounce@example.org", admin.id);
    expect(released).toBe(true);

    const afterRelease = await opsRepo.insertFeedbackSuppressionIfAbsent({
      email: "fresh-bounce@example.org",
      reason: "complaint",
      scopeType: "org",
      scopeId: "",
      details: { diagnostic: "5.1.1" },
    });
    expect(afterRelease.inserted).toBe(false);
    expect(afterRelease.record?.releasedAt).not.toBeNull();
    expect(afterRelease.record?.releasedByUserId).toBe(admin.id);
    expect(afterRelease.record?.reason).toBe("hard_bounce");
    expect(afterRelease.record?.source).toBe("auto_feedback");
  });
});
