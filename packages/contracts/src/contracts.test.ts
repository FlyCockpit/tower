import { describe, expect, it } from "vitest";
import {
  acceptAccountInviteSchema,
  addSuppressionSchema,
  archiveChatChannelSchema,
  batchLabelActionSchema,
  blockSenderSchema,
  bootstrapAdminSetupSchema,
  buildOpenApiSpec,
  bulkMailActionSchema,
  CHAT_MEDIA_LIMITS,
  chatAttachmentKindSchema,
  chatReactionSchema,
  createAccountInviteSchema,
  createAddressBookSchema,
  createAgentApiKeySchema,
  createAgentIdentityCredentialSchema,
  createAgentIdentitySchema,
  createCalendarEventSchema,
  createCalendarSchema,
  createChatChannelSchema,
  createDistributionListSchema,
  createDlpPolicySchema,
  createDomainRuleSchema,
  createDomainSchema,
  createEmailTemplateSchema,
  createFolderSchema,
  createLabelSchema,
  createLegalHoldSchema,
  createMailboxAliasSchema,
  createMailboxRuleSchema,
  createMailboxSchema,
  createMeetingSchema,
  createRetentionRuleSchema,
  createTransactionalAccountSchema,
  createTransactionalTokenSchema,
  createWebhookSubscriptionSchema,
  dlpReviewDecisionSchema,
  editChatMessageSchema,
  emailOtpRequestSchema,
  emailOtpVerifySchema,
  FILE_SHARE_LIMITS,
  fileShareExpiryOptionSchema,
  fileShareStatusSchema,
  freeBusyQuerySchema,
  grantMailboxDelegationSchema,
  inviteAgentToChannelSchema,
  ipAllowlistPolicySchema,
  isAllowedPushEndpoint,
  isoDateTimeSchema,
  isSafeWebhookUrl,
  isValidCidr,
  isValidRedirectUri,
  MAIL_LIMITS,
  meetingTokenResponseSchema,
  moderateMeetingSchema,
  oauthConsentNarrowSchema,
  oidcClientRegistrationSchema,
  oooSettingsSchema,
  outboundTransportConfigSchema,
  passkeyLoginVerifySchema,
  passkeyRegistrationVerifySchema,
  passwordLoginSchema,
  postChatMessageSchema,
  pushSubscriptionSchema,
  releaseLegalHoldSchema,
  releaseSuppressionSchema,
  rotateAgentApiKeySchema,
  rsvpResponseSchema,
  SCIM_GROUP_SCHEMA_URN,
  SCIM_PATCH_SCHEMA_URN,
  SCIM_USER_SCHEMA_URN,
  samlSpRegistrationSchema,
  saveDraftSchema,
  scimGroupMappingSchema,
  scimGroupSchema,
  scimPatchOpSchema,
  scimUserSchema,
  sendMailSchema,
  signatureSettingsSchema,
  stepUpChallengeRequestSchema,
  stepUpProofVerifySchema,
  TOWER_SCOPES,
  totpDisableSchema,
  totpEnrollVerifySchema,
  totpVerifySchema,
  towerScopeSchema,
  updateAgentIdentitySchema,
  updateCalendarEventSchema,
  updateMailMessageSchema,
  upsertPersonalContactSchema,
  upsertVCardSchema,
  upstreamOidcProviderSchema,
  upstreamSamlProviderSchema,
} from "./index.ts";

const SAMPLE_PEM = [
  "-----BEGIN CERTIFICATE-----",
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0Z3VS5JJcds3xfn/ygWy",
  "F8PbnGy0AHB7MhgHcTz6sE2I2yA3uF4dC9rE6kL7mN8pQ9rS0tU1vW2xY3zA4bC5",
  "-----END CERTIFICATE-----",
].join("\n");

describe("scopes & zero-wildcard invariants", () => {
  it("contains only finite non-wildcard scopes", () => {
    expect(TOWER_SCOPES.length).toBeGreaterThanOrEqual(17);
    for (const scope of TOWER_SCOPES) {
      expect(scope.includes("*")).toBe(false);
      expect(towerScopeSchema.safeParse(scope).success).toBe(true);
    }
  });

  it("rejects wildcard and unknown scopes across schemas", () => {
    for (const bad of ["*", "mail:*", "*:*", "admin:all", ""]) {
      expect(towerScopeSchema.safeParse(bad).success).toBe(false);
    }

    const badKey = createAgentApiKeySchema.safeParse({
      name: "Wildcard Key",
      audience: "mcp",
      scopes: ["mail:*"],
    });
    expect(badKey.success).toBe(false);

    const badConsent = oauthConsentNarrowSchema.safeParse({
      consentId: "con_1",
      scopes: ["*"],
    });
    expect(badConsent.success).toBe(false);
  });

  it("defaults agent API keys and OAuth consents to empty mailbox and collection grants", () => {
    const key = createAgentApiKeySchema.parse({
      name: "Triage Agent Key",
      audience: "mcp",
      scopes: ["mail:read", "mcp:access"],
    });
    expect(key.mailboxIds).toEqual([]);
    expect(key.allowAllReachableMailboxes).toBe(false);
    expect(key.calendarGrants).toEqual([]);
    expect(key.addressBookGrants).toEqual([]);

    const consent = oauthConsentNarrowSchema.parse({
      consentId: "con_123",
      scopes: ["calendar:read"],
    });
    expect(consent.mailboxIds).toEqual([]);
    expect(consent.allowAllReachableMailboxes).toBe(false);
    expect(consent.calendarGrants).toEqual([]);
    expect(consent.addressBookGrants).toEqual([]);
  });
});

describe("SSRF-safe URL, push endpoint, webhook, redirect URI, and CIDR checks", () => {
  it("accepts only allowlisted HTTPS browser push endpoints", () => {
    expect(isAllowedPushEndpoint("https://fcm.googleapis.com/fcm/send/token123")).toBe(true);
    expect(isAllowedPushEndpoint("https://web.push.apple.com/QBS123")).toBe(true);
    expect(isAllowedPushEndpoint("https://updates.push.services.mozilla.com/wpush/v2/abc")).toBe(
      true,
    );
    expect(isAllowedPushEndpoint("https://wns2-bn3p.notify.windows.com/w/?token=abc")).toBe(true);

    expect(isAllowedPushEndpoint("http://fcm.googleapis.com/fcm/send/token123")).toBe(false);
    expect(isAllowedPushEndpoint("https://fcm.googleapis.com:8443/fcm/send/token123")).toBe(false);
    expect(isAllowedPushEndpoint("https://evil.example.com/push")).toBe(false);
    expect(isAllowedPushEndpoint("https://127.0.0.1/push")).toBe(false);
    expect(isAllowedPushEndpoint("https://user:pass@fcm.googleapis.com/push")).toBe(false);

    expect(
      pushSubscriptionSchema.safeParse({
        endpoint: "https://fcm.googleapis.com/fcm/send/token123",
        keys: { p256dh: "a".repeat(32), auth: "b".repeat(16) },
      }).success,
    ).toBe(true);
  });

  it("enforces HTTPS-only port 443 SSRF-safe webhook URLs", () => {
    expect(isSafeWebhookUrl("https://hooks.example.com/tower/events")).toBe(true);
    expect(isSafeWebhookUrl("https://hooks.example.com:443/tower/events")).toBe(true);

    const forbidden = [
      "http://hooks.example.com/events",
      "https://hooks.example.com:8443/events",
      "https://localhost/events",
      "https://sub.localhost/events",
      "https://service.local/events",
      "https://metadata.internal/events",
      "https://intranet/events",
      "https://127.0.0.1/events",
      "https://10.0.0.5/events",
      "https://169.254.169.254/latest/meta-data",
      "https://172.16.0.1/events",
      "https://192.168.1.10/events",
      "https://100.64.0.1/events",
      "https://224.0.0.1/events",
      "https://[::1]/events",
      "https://user:secret@hooks.example.com/events",
    ];
    for (const url of forbidden) {
      expect(isSafeWebhookUrl(url), `expected ${url} to be rejected`).toBe(false);
    }
  });

  it("validates OAuth 2.1 redirect URIs (public HTTPS or RFC 8252 loopback IPs)", () => {
    expect(isValidRedirectUri("https://app.example.com/oauth/callback")).toBe(true);
    expect(isValidRedirectUri("https://app.example.com:8443/oauth/callback")).toBe(true);
    expect(isValidRedirectUri("http://127.0.0.1:8787/callback")).toBe(true);
    expect(isValidRedirectUri("http://[::1]:8787/callback")).toBe(true);

    expect(isValidRedirectUri("http://localhost:8787/callback")).toBe(false);
    expect(isValidRedirectUri("http://app.example.com/callback")).toBe(false);
    expect(isValidRedirectUri("https://192.168.1.1/callback")).toBe(false);
    expect(isValidRedirectUri("https://app.example.com/callback#frag")).toBe(false);
  });

  it("validates IPv4 and IPv6 CIDRs", () => {
    expect(isValidCidr("203.0.113.0/24")).toBe(true);
    expect(isValidCidr("10.0.0.1/32")).toBe(true);
    expect(isValidCidr("2001:db8::/32")).toBe(true);
    expect(isValidCidr("::1/128")).toBe(true);

    expect(isValidCidr("203.0.113.0/33")).toBe(false);
    expect(isValidCidr("999.0.0.1/24")).toBe(false);
    expect(isValidCidr("2001:db8::/129")).toBe(false);
    expect(isValidCidr("not-a-cidr")).toBe(false);
  });

  it("normalizes ISO-8601 offset timestamps to canonical UTC ISO strings (COST-04)", () => {
    expect(isoDateTimeSchema.parse("2026-11-29T12:00:00-06:00")).toBe("2026-11-29T18:00:00.000Z");
    expect(isoDateTimeSchema.parse("2026-11-29T20:30:15.250+02:30")).toBe(
      "2026-11-29T18:00:15.250Z",
    );
    expect(isoDateTimeSchema.parse("2026-11-29T18:00:00Z")).toBe("2026-11-29T18:00:00.000Z");

    const parsedSend = sendMailSchema.parse({
      mailboxId: "mbx_1",
      to: ["alice@example.com"],
      subject: "Scheduled UTC check",
      text: "Hello",
      scheduledAt: "2026-11-29T12:00:00-06:00",
    });
    expect(parsedSend.scheduledAt).toBe("2026-11-29T18:00:00.000Z");

    expect(isoDateTimeSchema.safeParse("2026-11-29T12:00:00").success).toBe(false);
    expect(isoDateTimeSchema.safeParse("not-a-date").success).toBe(false);
  });
});

describe("auth, 2FA, sessions, invites, step-up & IP allowlist schemas", () => {
  it("validates bootstrap, password login, passkey, TOTP, Email OTP, and invites", () => {
    expect(
      bootstrapAdminSetupSchema.safeParse({
        email: "admin@example.com",
        displayName: "Operator",
        password: "correct-horse-battery-staple",
        orgName: "Acme Tower",
        primaryDomain: "example.com",
        bootstrapSecret: "bootstrap-secret-123456",
      }).success,
    ).toBe(true);

    expect(
      passwordLoginSchema.safeParse({
        email: "alice@example.com",
        password: "secret",
      }).success,
    ).toBe(true);

    expect(
      passkeyRegistrationVerifySchema.safeParse({
        challengeId: "chg_1",
        name: "MacBook Touch ID",
        credentialId: "cred_1234567890abcdef",
        clientDataJSON: "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0=",
        attestationObject: "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YQ==",
        transports: ["internal"],
      }).success,
    ).toBe(true);

    expect(
      passkeyLoginVerifySchema.safeParse({
        challengeId: "chg_2",
        credentialId: "cred_1234567890abcdef",
        authenticatorData: "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2M=",
        clientDataJSON: "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0=",
        signature: "MEUCIQDf1234567890abcdef1234567890abcdef",
      }).success,
    ).toBe(true);

    expect(
      totpEnrollVerifySchema.safeParse({ enrollmentId: "enr_1", code: "123456" }).success,
    ).toBe(true);
    expect(totpVerifySchema.safeParse({ code: "123456" }).success).toBe(true);
    expect(totpVerifySchema.safeParse({ recoveryCode: "ABCD-EFGH" }).success).toBe(true);
    expect(totpVerifySchema.safeParse({ code: "123456", recoveryCode: "ABCD-EFGH" }).success).toBe(
      false,
    );
    expect(totpDisableSchema.safeParse({ stepUpProofId: "stp_1", confirm: true }).success).toBe(
      true,
    );

    expect(emailOtpRequestSchema.safeParse({ purpose: "verify_recovery_email" }).success).toBe(
      false,
    );
    expect(
      emailOtpRequestSchema.safeParse({
        purpose: "verify_recovery_email",
        recoveryEmail: "backup@example.org",
      }).success,
    ).toBe(true);
    expect(emailOtpVerifySchema.safeParse({ challengeId: "otp_1", code: "482910" }).success).toBe(
      true,
    );

    expect(
      createAccountInviteSchema.safeParse({
        email: "newuser@example.com",
        displayName: "New User",
        roles: ["user", "dlp_reviewer"],
      }).success,
    ).toBe(true);
    expect(
      acceptAccountInviteSchema.safeParse({
        token: "inv_token_1234567890abcdefghij",
        password: "a-very-strong-passphrase",
      }).success,
    ).toBe(true);

    expect(
      stepUpChallengeRequestSchema.safeParse({
        action: "compliance.legal_hold.release",
        requirePhishingResistant: true,
      }).success,
    ).toBe(true);
    expect(
      stepUpProofVerifySchema.safeParse({
        challengeId: "chg_step",
        method: "totp",
        code: "654321",
      }).success,
    ).toBe(true);

    expect(
      ipAllowlistPolicySchema.safeParse({
        scope: "admin",
        cidrs: ["203.0.113.0/24", "2001:db8::/32"],
      }).success,
    ).toBe(true);
  });
});

describe("IdP, upstream SSO, credentials & SCIM 2.0 schemas", () => {
  it("validates OIDC clients, SAML SPs, upstream providers, rotation & SCIM 2.0", () => {
    const oidc = oidcClientRegistrationSchema.parse({
      name: "FlyCockpit App",
      redirectUris: ["https://app.example.com/callback", "http://127.0.0.1:9000/cb"],
      mfaPolicy: "passkey-required",
    });
    expect(oidc.requirePkce).toBe(true);
    expect(oidc.mfaPolicy).toBe("passkey-required");

    expect(
      samlSpRegistrationSchema.safeParse({
        name: "Enterprise Wiki",
        entityId: "https://wiki.example.com/saml/meta",
        acsUrl: "https://wiki.example.com/saml/acs",
        spCertificatesPem: [SAMPLE_PEM],
        mfaPolicy: "mfa-required",
      }).success,
    ).toBe(true);

    expect(rotateAgentApiKeySchema.safeParse({ keyId: "key_1", overlapHours: 168 }).success).toBe(
      true,
    );
    expect(rotateAgentApiKeySchema.safeParse({ keyId: "key_1", overlapHours: 169 }).success).toBe(
      false,
    );

    expect(
      upstreamOidcProviderSchema.safeParse({
        name: "Corporate Okta",
        issuerUrl: "https://corp.okta.com/oauth2/default",
        clientId: "0oa123456",
        clientSecretRef: "secret_okta_oidc_1",
      }).success,
    ).toBe(true);

    expect(
      upstreamSamlProviderSchema.safeParse({
        name: "Corporate SAML",
        idpEntityId: "https://idp.corp.example.com",
        ssoUrl: "https://idp.corp.example.com/sso",
        pinnedCertificatesPem: [SAMPLE_PEM],
      }).success,
    ).toBe(true);

    expect(
      scimUserSchema.safeParse({
        schemas: [SCIM_USER_SCHEMA_URN],
        userName: "jdoe@example.com",
        emails: [{ value: "jdoe@example.com", primary: true }],
      }).success,
    ).toBe(true);

    expect(
      scimGroupSchema.safeParse({
        schemas: [SCIM_GROUP_SCHEMA_URN],
        displayName: "Engineering",
        members: [{ value: "usr_1", display: "Jane Doe" }],
      }).success,
    ).toBe(true);

    expect(
      scimPatchOpSchema.safeParse({
        schemas: [SCIM_PATCH_SCHEMA_URN],
        Operations: [{ op: "replace", path: "active", value: false }],
      }).success,
    ).toBe(true);

    expect(
      scimGroupMappingSchema.safeParse({
        scimGroupId: "grp_eng",
        targetRoles: ["user"],
        targetMailboxGrants: [{ mailboxId: "mbx_team", permissions: ["read", "write"] }],
        dryRun: true,
      }).success,
    ).toBe(true);
  });
});

describe("mail, drafts, bulk caps, rules, templates, contacts & directory schemas", () => {
  it("enforces max 50 combined recipients in sendMailSchema and saveDraftSchema", () => {
    const fifty = Array.from({ length: 50 }, (_, i) => `user${i}@example.com`);
    const validSend = sendMailSchema.safeParse({
      mailboxId: "mbx_1",
      to: fifty.slice(0, 20),
      cc: fifty.slice(20, 40),
      bcc: fifty.slice(40, 50),
      subject: "Quarterly Update",
      text: "Hello team",
    });
    expect(validSend.success).toBe(true);

    const fiftyOneSend = sendMailSchema.safeParse({
      mailboxId: "mbx_1",
      to: fifty.slice(0, 25),
      cc: fifty.slice(25, 50),
      bcc: ["extra@example.com"],
      subject: "Too Many Recipients",
      text: "Hello team",
    });
    expect(fiftyOneSend.success).toBe(false);

    const validDraft = saveDraftSchema.safeParse({
      mailboxId: "mbx_1",
      expectedRevision: 3,
      to: ["alice@example.com"],
      subject: "Draft",
      text: "WIP",
    });
    expect(validDraft.success).toBe(true);

    const badDraftRecipients = saveDraftSchema.safeParse({
      mailboxId: "mbx_1",
      expectedRevision: 0,
      to: fifty,
      bcc: ["overflow@example.com"],
    });
    expect(badDraftRecipients.success).toBe(false);

    expect(
      saveDraftSchema.safeParse({
        mailboxId: "mbx_1",
        expectedRevision: -1,
      }).success,
    ).toBe(false);
  });

  it("enforces max 100 bulk IDs and folder action requirement", () => {
    const hundredIds = Array.from({ length: MAIL_LIMITS.maxBulkActionItems }, (_, i) => `msg_${i}`);
    expect(
      bulkMailActionSchema.safeParse({
        mailboxId: "mbx_1",
        action: "archive",
        messageIds: hundredIds,
      }).success,
    ).toBe(true);

    expect(
      bulkMailActionSchema.safeParse({
        mailboxId: "mbx_1",
        action: "archive",
        messageIds: [...hundredIds, "msg_100"],
      }).success,
    ).toBe(false);

    expect(
      bulkMailActionSchema.safeParse({
        mailboxId: "mbx_1",
        action: "folder",
        messageIds: ["msg_1"],
      }).success,
    ).toBe(false);

    expect(
      batchLabelActionSchema.safeParse({
        mailboxId: "mbx_1",
        messageIds: [...hundredIds, "msg_overflow"],
        addLabelIds: ["lbl_1"],
      }).success,
    ).toBe(false);
  });

  it("validates domains, mailboxes, rules, templates, OOO, signatures, contacts & lists", () => {
    expect(createDomainSchema.safeParse({ domain: "Mail.Example.COM" }).success).toBe(true);
    expect(
      createMailboxSchema.safeParse({
        domainId: "dom_1",
        localPart: "ops",
        displayName: "Operations",
        kind: "shared",
      }).success,
    ).toBe(true);
    expect(
      createMailboxAliasSchema.safeParse({
        mailboxId: "mbx_1",
        domainId: "dom_2",
        localPart: "support",
      }).success,
    ).toBe(true);
    expect(
      grantMailboxDelegationSchema.safeParse({
        mailboxId: "mbx_1",
        granteeType: "user",
        granteeId: "usr_2",
        permissions: ["read", "send_on_behalf"],
      }).success,
    ).toBe(true);
    expect(
      createFolderSchema.safeParse({ mailboxId: "mbx_1", name: "Receipts", color: "#4f46e5" })
        .success,
    ).toBe(true);
    expect(
      createLabelSchema.safeParse({ mailboxId: "mbx_1", name: "Urgent", color: "#ef4444" }).success,
    ).toBe(true);

    expect(
      createDomainRuleSchema.safeParse({
        domainId: "dom_1",
        name: "Forward sales",
        field: "recipient",
        operator: "exact",
        pattern: "sales@example.com",
        action: "forward",
      }).success,
    ).toBe(false);
    expect(
      createMailboxRuleSchema.safeParse({
        mailboxId: "mbx_1",
        name: "Move alerts",
        field: "title",
        operator: "starts_with",
        pattern: "[ALERT]",
        action: "move_folder",
        targetFolderId: "fld_alerts",
      }).success,
    ).toBe(true);

    expect(
      createEmailTemplateSchema.safeParse({
        name: "Welcome",
        subject: "Welcome aboard",
        textBody: "Hi there!",
      }).success,
    ).toBe(true);

    expect(
      oooSettingsSchema.safeParse({
        mailboxId: "mbx_1",
        enabled: true,
        subject: "Out of office",
        textBody: "Back Monday",
        startsAt: "2026-12-01T00:00:00Z",
        endsAt: "2026-11-30T00:00:00Z",
      }).success,
    ).toBe(false);

    expect(
      signatureSettingsSchema.safeParse({
        mailboxId: "mbx_1",
        textBody: "Best,\nAlice",
      }).success,
    ).toBe(true);

    expect(upsertPersonalContactSchema.safeParse({ email: "bob@example.com" }).success).toBe(true);
    expect(blockSenderSchema.safeParse({ addressOrDomain: "spammer.example.net" }).success).toBe(
      true,
    );
    expect(
      createDistributionListSchema.safeParse({
        domainId: "dom_1",
        localPart: "engineering",
        displayName: "Engineering List",
        memberAddresses: ["a@example.com", "b@example.com"],
      }).success,
    ).toBe(true);

    expect(updateMailMessageSchema.safeParse({ read: true, starred: false }).success).toBe(true);
  });
});

describe("workspace: chat, agent identities, calendar, address books & meetings", () => {
  it("validates chat, agent identities, calendar ETag, vCards, and meeting moderation/tokens", () => {
    expect(
      createChatChannelSchema.safeParse({ name: "Incidents", slug: "incidents", kind: "private" })
        .success,
    ).toBe(true);
    expect(archiveChatChannelSchema.safeParse({ channelId: "ch_1", archived: true }).success).toBe(
      true,
    );
    expect(postChatMessageSchema.safeParse({ body: "Hello @triage-bot" }).success).toBe(true);
    expect(postChatMessageSchema.safeParse({ body: "", attachmentIds: ["catt_1"] }).success).toBe(
      true,
    );
    expect(postChatMessageSchema.safeParse({ body: "   ", attachmentIds: [] }).success).toBe(false);
    expect(postChatMessageSchema.safeParse({}).success).toBe(false);
    expect(chatAttachmentKindSchema.safeParse("image").success).toBe(true);
    expect(chatAttachmentKindSchema.safeParse("executable").success).toBe(false);
    expect(fileShareExpiryOptionSchema.safeParse("never").success).toBe(true);
    expect(fileShareExpiryOptionSchema.safeParse("1y").success).toBe(false);
    expect(fileShareStatusSchema.safeParse("active").success).toBe(true);
    expect(CHAT_MEDIA_LIMITS.maxAttachmentsPerMessage).toBe(10);
    expect(FILE_SHARE_LIMITS.maxShareBytes).toBe(100 * 1024 * 1024);
    expect(editChatMessageSchema.safeParse({ body: "Updated body" }).success).toBe(true);
    expect(chatReactionSchema.safeParse({ emoji: "thumbs_up" }).success).toBe(true);

    expect(
      createAgentIdentitySchema.safeParse({
        displayName: "Triage Bot",
        handle: "triage-bot",
      }).success,
    ).toBe(true);
    expect(
      inviteAgentToChannelSchema.safeParse({ agentId: "agt_1", visibility: "mention-only" })
        .success,
    ).toBe(true);
    expect(
      updateAgentIdentitySchema.safeParse({
        paused: true,
        webhookUrl: "http://127.0.0.1:8080/hook",
      }).success,
    ).toBe(false);
    expect(
      createAgentIdentityCredentialSchema.safeParse({
        agentId: "agt_1",
        name: "Primary MCP Key",
        scopes: ["chat:read", "chat:write", "mcp:access"],
      }).success,
    ).toBe(true);

    expect(createCalendarSchema.safeParse({ mailboxId: "mbx_1", name: "Work" }).success).toBe(true);
    expect(
      createCalendarEventSchema.safeParse({
        title: "Standup",
        startsAt: "2026-12-01T15:00:00Z",
        endsAt: "2026-12-01T15:30:00Z",
      }).success,
    ).toBe(true);
    expect(
      updateCalendarEventSchema.safeParse({
        etag: '"v42"',
        title: "Updated Standup",
      }).success,
    ).toBe(true);
    expect(updateCalendarEventSchema.safeParse({ title: "Missing ETag" }).success).toBe(false);
    expect(rsvpResponseSchema.safeParse({ status: "accepted" }).success).toBe(true);
    expect(
      freeBusyQuerySchema.safeParse({
        calendarIds: ["cal_1"],
        startsAt: "2026-12-01T00:00:00Z",
        endsAt: "2026-12-02T00:00:00Z",
      }).success,
    ).toBe(true);

    expect(createAddressBookSchema.safeParse({ mailboxId: "mbx_1", name: "Clients" }).success).toBe(
      true,
    );
    expect(
      upsertVCardSchema.safeParse({
        addressBookId: "ab_1",
        fullName: "Ada Lovelace",
        emails: ["ada@example.com"],
      }).success,
    ).toBe(true);

    expect(createMeetingSchema.safeParse({ title: "Design Review" }).success).toBe(true);
    expect(moderateMeetingSchema.safeParse({ action: "mute_participant" }).success).toBe(false);
    expect(
      moderateMeetingSchema.safeParse({
        action: "mute_participant",
        targetParticipantId: "part_9",
      }).success,
    ).toBe(true);
    expect(moderateMeetingSchema.safeParse({ action: "lock_room" }).success).toBe(true);

    expect(
      meetingTokenResponseSchema.safeParse({
        meetingId: "mtg_1",
        roomId: "room_1",
        participantId: "part_1",
        role: "host",
        provider: "cloudflare-realtimekit",
        authToken: "rtk_token_1234567890abcdef",
        expiresAt: "2026-12-01T17:00:00Z",
      }).success,
    ).toBe(true);
  });
});

describe("ops, deliverability, compliance & OpenAPI 3.1 builder", () => {
  it("validates outbound transports, transactional accounts, suppressions, webhooks & compliance", () => {
    expect(
      outboundTransportConfigSchema.safeParse({ kind: "edge", name: "Default Edge" }).success,
    ).toBe(true);
    expect(
      outboundTransportConfigSchema.safeParse({
        kind: "ses",
        name: "SES US East",
        region: "us-east-1",
        accessKeySecretRef: "sec_ses_ak",
        secretKeySecretRef: "sec_ses_sk",
      }).success,
    ).toBe(true);
    expect(
      outboundTransportConfigSchema.safeParse({
        kind: "resend",
        name: "Resend Relay",
        apiKeySecretRef: "sec_resend",
        dataResidencyDisclosureAccepted: false,
      }).success,
    ).toBe(false);
    expect(
      outboundTransportConfigSchema.safeParse({
        kind: "resend",
        name: "Resend Relay",
        apiKeySecretRef: "sec_resend",
        dataResidencyDisclosureAccepted: true,
      }).success,
    ).toBe(true);

    expect(
      createTransactionalAccountSchema.safeParse({
        name: "Billing Notifications",
        ownerUserId: "usr_1",
        approvedFromAddresses: ["billing@example.com"],
      }).success,
    ).toBe(true);
    expect(
      createTransactionalTokenSchema.safeParse({
        accountId: "tx_1",
        label: "Prod HTTP",
        kind: "http",
        expiresInDays: 366,
      }).success,
    ).toBe(true);
    expect(
      createTransactionalTokenSchema.safeParse({
        accountId: "tx_1",
        label: "Too Long",
        kind: "http",
        expiresInDays: 367,
      }).success,
    ).toBe(false);

    expect(addSuppressionSchema.safeParse({ email: "bounced@example.net" }).success).toBe(true);
    expect(
      releaseSuppressionSchema.safeParse({
        suppressionId: "sup_1",
        justification: "Recipient re-verified mailbox",
        optInConfirmed: true,
      }).success,
    ).toBe(true);

    expect(
      createWebhookSubscriptionSchema.safeParse({
        name: "Audit Relay",
        url: "https://hooks.example.com/tower",
        events: ["message.inbound", "message.outbound"],
      }).success,
    ).toBe(true);
    expect(
      createWebhookSubscriptionSchema.safeParse({
        name: "Unsafe Port",
        url: "https://hooks.example.com:8443/tower",
        events: ["message.inbound"],
      }).success,
    ).toBe(false);
    expect(
      createWebhookSubscriptionSchema.safeParse({
        name: "Missing Mailbox Scope",
        url: "https://hooks.example.com/tower",
        events: ["message.inbound"],
        includeEncryptedBody: true,
      }).success,
    ).toBe(false);

    expect(
      createDlpPolicySchema.safeParse({
        name: "Org Card Guard",
        scope: "org",
        rules: [
          {
            name: "Block credit cards",
            matcher: "luhn_credit_card",
            verdict: "require-approval",
          },
        ],
      }).success,
    ).toBe(true);
    expect(
      dlpReviewDecisionSchema.safeParse({
        queueItemId: "dlp_item_1",
        decision: "approve",
        reason: "Verified test card number",
      }).success,
    ).toBe(true);

    expect(
      createRetentionRuleSchema.safeParse({
        name: "Purge spam fast",
        scope: "org",
        target: "spam_and_trash",
        retainDays: 7,
      }).success,
    ).toBe(true);
    expect(
      createRetentionRuleSchema.safeParse({
        name: "Too short general retention",
        scope: "org",
        target: "all_mail",
        retainDays: 14,
      }).success,
    ).toBe(false);

    expect(
      createLegalHoldSchema.safeParse({
        name: "Case 2026-01",
        caseReference: "LIT-2026-01",
        scope: "mailbox",
        targetId: "mbx_1",
        reason: "Active litigation hold",
        stepUpProofId: "stp_99",
      }).success,
    ).toBe(true);
    expect(
      releaseLegalHoldSchema.safeParse({
        holdId: "hold_1",
        disposition: "apply_retention",
        reason: "Matter closed by counsel",
        stepUpProofId: "stp_100",
      }).success,
    ).toBe(true);
  });

  it("builds a valid OpenAPI 3.1.0 specification and rejects wildcards or duplicates", () => {
    const doc = buildOpenApiSpec(
      [
        {
          method: "GET",
          path: "/api/health",
          auth: "public",
          action: "system.health",
          scopes: [],
        },
        {
          method: "PATCH",
          path: "/api/mail/messages/:messageId",
          auth: "bearer_or_session",
          action: "mail.message.update",
          scopes: ["mail:write"],
        },
        {
          method: "POST",
          path: "/mcp",
          auth: "mcp_bearer",
          action: "mcp.invoke",
          scopes: ["mcp:access"],
        },
      ],
      { title: "Cockpit Tower Test API", version: "1.0.0" },
    );

    expect(doc.openapi).toBe("3.1.0");
    expect(doc.info.title).toBe("Cockpit Tower Test API");
    expect(doc.info.license.name).toBe("MIT");
    expect(doc["x-tower-route-count"]).toBe(3);

    const healthOp = doc.paths["/api/health"]?.get;
    expect(healthOp?.security).toEqual([]);
    expect(healthOp?.["x-tower-auth"]).toBe("public");

    const patchOp = doc.paths["/api/mail/messages/{messageId}"]?.patch;
    expect(patchOp?.parameters).toEqual([
      { name: "messageId", in: "path", required: true, schema: { type: "string" } },
    ]);
    expect(patchOp?.["x-tower-scopes"]).toEqual(["mail:write"]);
    expect(patchOp?.security).toEqual([{ bearerAuth: ["mail:write"] }, { sessionCookie: [] }]);

    const mcpOp = doc.paths["/mcp"]?.post;
    expect(mcpOp?.security).toEqual([{ mcpBearer: ["mcp:access"] }]);

    expect(() =>
      buildOpenApiSpec([
        {
          method: "GET",
          path: "/api/bad",
          auth: "bearer_or_session",
          action: "bad.wildcard",
          scopes: ["*" as unknown as (typeof TOWER_SCOPES)[number]],
        },
      ]),
    ).toThrow(/wildcard|invalid/i);

    expect(() =>
      buildOpenApiSpec([
        { method: "GET", path: "/api/dup", auth: "public", action: "dup.one", scopes: [] },
        { method: "GET", path: "/api/dup", auth: "public", action: "dup.two", scopes: [] },
      ]),
    ).toThrow(/duplicate/i);
  });
});
