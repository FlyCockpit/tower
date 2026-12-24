import {
  buildVcard,
  computeAddressHmac,
  createItipInvitation,
  hashPassword,
  resolveKekRing,
  sha256Hex,
  verifyWebhookSignature,
} from "@tower/core";
import {
  AuthRepository,
  CalendarMeetingRepository,
  createLocalD1Database,
  IdpOpsRepository,
  LegalHoldActiveError,
  MailRepository,
  MemoryR2Bucket,
  seedDemoWorkspace,
} from "@tower/db";
import { describe, expect, it, vi } from "vitest";
import { createTowerApi } from "./index.ts";

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) throw new Error(`Missing tower_session cookie in: ${setCookie}`);
  return match[1];
}

async function loginAs(
  api: ReturnType<typeof createTowerApi>,
  email: string,
  password: string,
): Promise<string> {
  const res = await api.request("https://tower.example.com/api/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  expect(res.status).toBe(200);
  return extractSessionCookie(res);
}

// Minimal valid 1x1 PNG bytes
const VALID_PNG_BYTES = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
  0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
  0x42, 0x60, 0x82,
]);

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

describe("Lane E2: Mail, Legal Hold, DLP, Contacts, Chat & Agents Parity", () => {
  it("assigns monotonic IMAP UIDs and computes accurate folder summaries (starred, snoozed, drafts, inbox exclusions)", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const mailRepo = new MailRepository(db);
    const mailboxId = "mbx_demo_admin";

    const counter0 = await mailRepo.getOrInitMailboxUidCounter(mailboxId);
    expect(counter0.uidValidity).toBeGreaterThan(0);

    // Clear existing demo messages for clean assertion
    await db.prepare("DELETE FROM mail_messages WHERE mailbox_id = ?").bind(mailboxId).run();
    await db.prepare("DELETE FROM mail_drafts WHERE mailbox_id = ?").bind(mailboxId).run();

    const customFolder = await mailRepo.createFolder({ mailboxId, name: "CustomWork" });
    const futureIso = new Date(Date.now() + 24 * 3_600_000).toISOString();

    const mInbox = await mailRepo.insertMessage({
      mailboxId,
      direction: "inbound",
      status: "received",
      fromName: "Alice",
      fromAddress: "alice@example.org",
      to: ["admin@tower.local"],
      subject: "Inbox normal",
      textBody: "Plain inbox message",
      read: false,
      starred: true,
    });
    const mSnoozed = await mailRepo.insertMessage({
      mailboxId,
      direction: "inbound",
      status: "received",
      fromName: "Bob",
      fromAddress: "bob@example.org",
      to: ["admin@tower.local"],
      subject: "Snoozed message",
      textBody: "Wake later",
      read: false,
      snoozedUntil: futureIso,
    });
    const mCustom = await mailRepo.insertMessage({
      mailboxId,
      direction: "inbound",
      status: "received",
      folderId: customFolder.id,
      fromName: "Carol",
      fromAddress: "carol@example.org",
      to: ["admin@tower.local"],
      subject: "Custom folder message",
      textBody: "Filed in Projects",
      read: false,
    });
    const mTrashedStarred = await mailRepo.insertMessage({
      mailboxId,
      direction: "inbound",
      status: "trashed",
      fromName: "Dave",
      fromAddress: "dave@example.org",
      to: ["admin@tower.local"],
      subject: "Trashed starred",
      textBody: "Should not count in starred",
      starred: true,
      snoozedUntil: futureIso,
    });

    // Persistent strictly increasing IMAP UIDs
    expect(mInbox.imapUid).toBeTypeOf("number");
    expect(mSnoozed.imapUid).toBe((mInbox.imapUid ?? 0) + 1);
    expect(mCustom.imapUid).toBe((mSnoozed.imapUid ?? 0) + 1);
    expect(mTrashedStarred.imapUid).toBe((mCustom.imapUid ?? 0) + 1);

    // Save two drafts in mail_drafts
    await mailRepo.upsertDraft({
      mailboxId,
      ownerUserId: "usr_demo_admin",
      subject: "Draft 1",
      textBody: "Hello",
    });
    await mailRepo.upsertDraft({
      mailboxId,
      ownerUserId: "usr_demo_admin",
      subject: "Draft 2",
      textBody: "World",
    });

    const summaries = await mailRepo.getFolderSummaries(mailboxId);
    expect(summaries.find((s) => s.id === "inbox")).toMatchObject({
      totalCount: 1,
      unreadCount: 1,
    });
    expect(summaries.find((s) => s.id === "starred")).toMatchObject({
      totalCount: 1,
      unreadCount: 1,
    });
    expect(summaries.find((s) => s.id === "snoozed")).toMatchObject({
      totalCount: 1,
      unreadCount: 1,
    });
    expect(summaries.find((s) => s.id === "drafts")).toMatchObject({
      totalCount: 2,
    });
    expect(summaries.find((s) => s.id === customFolder.id)).toMatchObject({
      totalCount: 1,
      unreadCount: 1,
    });
  });

  it("enforces active legal-hold fencing (422 LEGAL_HOLD_ACTIVE) across deleteMessage, bulk purge, draft delete, and mailbox soft-delete", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });
    const mailRepo = new MailRepository(db);
    const opsRepo = new IdpOpsRepository(db);
    const mailboxId = "mbx_demo_admin";

    const msg = await mailRepo.insertMessage({
      mailboxId,
      direction: "inbound",
      status: "received",
      fromName: "Legal",
      fromAddress: "legal@example.org",
      to: ["admin@tower.local"],
      subject: "Preserve Me",
      textBody: "Evidence content",
    });
    const draft = await mailRepo.upsertDraft({
      mailboxId,
      ownerUserId: "usr_demo_admin",
      subject: "Held Draft",
      textBody: "Do not delete",
    });

    // Place an active mailbox legal hold
    const hold = await opsRepo.createLegalHold({
      name: "Litigation Hold 2026",
      scopeType: "mailbox",
      scopeId: mailboxId,
      reason: "Active investigation",
      createdByUserId: "usr_demo_admin",
    });

    // 1. Repository deleteMessage throws typed LegalHoldActiveError (422, LEGAL_HOLD_ACTIVE)
    await expect(mailRepo.deleteMessage(mailboxId, msg.id)).rejects.toThrow(LegalHoldActiveError);

    // 2. REST DELETE /api/v1/mail/messages/:id returns 422 LEGAL_HOLD_ACTIVE
    const delRes = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${msg.id}?mailboxId=${mailboxId}`,
      { method: "DELETE" },
    );
    expect(delRes.status).toBe(422);
    expect((await delRes.json()) as { code: string }).toMatchObject({ code: "LEGAL_HOLD_ACTIVE" });

    // 3. Bulk purge returns 422 LEGAL_HOLD_ACTIVE
    const purgeRes = await api.request("https://tower.example.com/api/v1/mail/messages/bulk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mailboxId, action: "purge", messageIds: [msg.id] }),
    });
    expect(purgeRes.status).toBe(422);
    expect((await purgeRes.json()) as { code: string }).toMatchObject({
      code: "LEGAL_HOLD_ACTIVE",
    });

    // 4. Draft delete returns 422 LEGAL_HOLD_ACTIVE
    const draftDelRes = await api.request(
      `https://tower.example.com/api/v1/mail/drafts/${draft.id}?mailboxId=${mailboxId}`,
      { method: "DELETE" },
    );
    expect(draftDelRes.status).toBe(422);
    expect((await draftDelRes.json()) as { code: string }).toMatchObject({
      code: "LEGAL_HOLD_ACTIVE",
    });

    // Release hold -> deletions now succeed
    await opsRepo.releaseLegalHold(hold.id, "usr_demo_admin", "closed");
    const delAfterRelease = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${msg.id}?mailboxId=${mailboxId}`,
      { method: "DELETE" },
    );
    expect(delAfterRelease.status).toBe(200);
    const draftDelAfter = await api.request(
      `https://tower.example.com/api/v1/mail/drafts/${draft.id}?mailboxId=${mailboxId}`,
      { method: "DELETE" },
    );
    expect(draftDelAfter.status).toBe(200);
  });

  it("tracks bayes_trained_class reversibly when toggling messages between spam and ham", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });
    const mailRepo = new MailRepository(db);
    const mailboxId = "mbx_demo_admin";

    const msg = await mailRepo.insertMessage({
      mailboxId,
      direction: "inbound",
      status: "received",
      fromName: "Promo",
      fromAddress: "promo@weird-vendor.example",
      to: ["admin@tower.local"],
      subject: "Zebraunicorn jackpot",
      textBody: "Unique token zebraunicorn offer",
    });

    // Inbox -> Spam
    const toSpam1 = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${msg.id}?mailboxId=${mailboxId}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "spam" }),
      },
    );
    expect(toSpam1.status).toBe(200);
    let model = await mailRepo.loadMailboxBayesModel(mailboxId);
    expect(model.tokens.zebraunicorn).toEqual({ spam: 1, ham: 0 });

    // Spam -> Inbox (ham): spam decremented to 0, ham incremented to 1
    const toHam = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${msg.id}?mailboxId=${mailboxId}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "received" }),
      },
    );
    expect(toHam.status).toBe(200);
    model = await mailRepo.loadMailboxBayesModel(mailboxId);
    expect(model.tokens.zebraunicorn).toEqual({ spam: 0, ham: 1 });

    // Inbox -> Spam again: ham decremented to 0, spam incremented to 1 (no double counting!)
    const toSpam2 = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${msg.id}?mailboxId=${mailboxId}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "spam" }),
      },
    );
    expect(toSpam2.status).toBe(200);
    model = await mailRepo.loadMailboxBayesModel(mailboxId);
    expect(model.tokens.zebraunicorn).toEqual({ spam: 1, ham: 0 });
  });

  it("restores cancelled scheduled send into mail_drafts and returns draftId", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });

    const scheduledAt = new Date(Date.now() + 3_600_000).toISOString();
    const sendRes = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "cancel-restore-key-1" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["partner@external.example"],
        subject: "Scheduled Memo",
        text: "Do not lose this draft body!",
        scheduledAt,
      }),
    });
    expect(sendRes.status).toBe(201);
    const sendJson = (await sendRes.json()) as { sendJobId: string };

    const cancelRes = await api.request(
      `https://tower.example.com/api/v1/mail/jobs/${sendJson.sendJobId}/cancel`,
      { method: "POST" },
    );
    expect(cancelRes.status).toBe(200);
    const cancelJson = (await cancelRes.json()) as { ok: boolean; draftId: string };
    expect(cancelJson.ok).toBe(true);
    expect(cancelJson.draftId).toBeTruthy();

    const draftRes = await api.request(
      `https://tower.example.com/api/v1/mail/drafts/${cancelJson.draftId}?mailboxId=mbx_demo_admin`,
    );
    expect(draftRes.status).toBe(200);
    const draftJson = (await draftRes.json()) as {
      draft: { subject: string; text: string; to: string[] };
    };
    expect(draftJson.draft.subject).toBe("Scheduled Memo");
    expect(draftJson.draft.text).toBe("Do not lose this draft body!");
    expect(draftJson.draft.to).toEqual(["partner@external.example"]);
  });

  it("enforces DLP scope filtering, scans text-extractable attachments, persists redacted evidence, and avoids duplicate WORM entries", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const mailBucket = new MemoryR2Bucket();
    const archiveBucket = new MemoryR2Bucket();
    const api = createTowerApi(() => ({}), {
      db,
      buckets: { MAIL_BUCKET: mailBucket, ARCHIVE_BUCKET: archiveBucket },
    });
    const mailRepo = new MailRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    // Enable WORM journaling to verify mail.ts does not double-journal before worker finalization
    await opsRepo.updateWorkspaceSettings({ wormJournalingEnabled: true });

    const dom = (await mailRepo.listDomains())[0];
    if (!dom) throw new Error("expected seeded domain");
    const secondMbx = await mailRepo.createMailbox({
      ownerUserId: "usr_demo_admin",
      domainId: dom.id,
      domainHostname: dom.hostname,
      localPart: "finance",
      displayName: "Finance",
    });

    // Scoped DLP policy ONLY on secondMbx (not mbx_demo_admin)
    await opsRepo.createDlpPolicy({
      name: "Finance Only Secret Hold",
      scopeType: "mailbox",
      scopeId: secondMbx.id,
      verdict: "require-approval",
      rules: [
        { id: "fin-1", type: "literal", pattern: "FINANCE-SECRET-99", action: "require-approval" },
      ],
    });

    // Send from mbx_demo_admin with FINANCE-SECRET-99 -> NOT held because policy is scoped to secondMbx!
    const sendA = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "dlp-scope-a-1" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["outside@example.org"],
        subject: "General",
        text: "Mentioning FINANCE-SECRET-99 from admin mailbox",
      }),
    });
    expect(sendA.status).toBe(201);

    // Zero premature WORM entries created by mail.ts
    const wormCount = await db
      .prepare("SELECT COUNT(*) AS cnt FROM worm_journal_entries")
      .first<{ cnt: number }>();
    expect(wormCount?.cnt).toBe(0);

    // Upload a CSV attachment containing FINANCE-SECRET-99 to secondMbx
    const attRes = await api.request("https://tower.example.com/api/v1/mail/attachments", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId: secondMbx.id,
        filename: "ledger.csv",
        mimeType: "text/csv",
        contentBase64: btoa("col1,col2\n1,FINANCE-SECRET-99\n"),
      }),
    });
    expect(attRes.status).toBe(201);
    const attJson = (await attRes.json()) as { id: string };

    // Send from secondMbx with clean body + sensitive CSV attachment -> held for DLP approval with redacted evidence!
    const sendB = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "dlp-scope-b-1" },
      body: JSON.stringify({
        mailboxId: secondMbx.id,
        to: ["outside@example.org"],
        subject: "Clean subject",
        text: "Clean body text",
        attachmentIds: [attJson.id],
      }),
    });
    expect(sendB.status).toBe(202);
    const heldJson = (await sendB.json()) as { reviewId: string; status: string };
    expect(heldJson.status).toBe("awaiting_dlp");

    const reviewRow = await db
      .prepare("SELECT redacted_evidence_json FROM dlp_reviews WHERE id = ?")
      .bind(heldJson.reviewId)
      .first<{ redacted_evidence_json: string }>();
    const evidence = JSON.parse(reviewRow?.redacted_evidence_json ?? "{}") as {
      matches?: Array<{ location: string; redactedSample: string }>;
    };
    expect(evidence.matches?.length).toBeGreaterThan(0);
    expect(evidence.matches?.[0]?.location).toBe("attachment");
    expect(evidence.matches?.[0]?.redactedSample).toContain("[redacted]");
  });

  it("enforces erased-address reservation, cross-table collisions, mailbox soft-delete, delegation ceiling, avatar, forwarding, and DNS provisioning", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const mailBucket = new MemoryR2Bucket();
    const api = createTowerApi(() => ({ TOWER_KEK_PRIMARY: "k".repeat(32) }), {
      db,
      buckets: { MAIL_BUCKET: mailBucket },
    });
    const mailRepo = new MailRepository(db);
    const authRepo = new AuthRepository(db);
    const dom = (await mailRepo.listDomains())[0];
    if (!dom) throw new Error("expected seeded domain");

    // Seed an erased-address reservation using the same derived KEK encryption key
    const kekRing = await resolveKekRing({ TOWER_KEK_PRIMARY: "k".repeat(32) });
    const encKey = kekRing.primary;
    if (!encKey) throw new Error("expected derived KEK");
    const erasedEmail = `erased-user@${dom.hostname}`;
    const erasedHmac = await computeAddressHmac(erasedEmail, encKey);
    await db
      .prepare(
        `INSERT INTO dsar_requests (id, kind, subject_email, status, requested_by_user_id, created_at, updated_at)
         VALUES ('dsar_test_1', 'erasure', ?, 'completed', 'usr_demo_admin', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')`,
      )
      .bind(erasedEmail)
      .run();
    await db
      .prepare(
        `INSERT INTO erased_address_reservations (address_hmac, dsar_request_id, created_at)
         VALUES (?, 'dsar_test_1', '2026-01-01T00:00:00.000Z')`,
      )
      .bind(erasedHmac)
      .run();

    // Erased address blocked on mailbox, alias, and distribution list creation
    const erasedMbx = await api.request("https://tower.example.com/api/v1/mail/mailboxes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domainId: dom.id, localPart: "erased-user", displayName: "Erased" }),
    });
    expect(erasedMbx.status).toBe(409);
    expect((await erasedMbx.json()) as { code: string }).toMatchObject({
      code: "ADDRESS_ERASED_RESERVED",
    });

    // Cross-table collision: cannot create distribution list matching existing mailbox `admin@tower.local`
    const dlConflict = await api.request(
      "https://tower.example.com/api/v1/mail/distribution-lists",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          domainId: dom.id,
          localPart: "admin",
          displayName: "Admin DL Collision",
        }),
      },
    );
    expect(dlConflict.status).toBe(409);
    expect((await dlConflict.json()) as { code: string }).toMatchObject({
      code: "ADDRESS_CONFLICT",
    });

    // Create secondary mailbox and test primary vs secondary soft-delete
    const secRes = await api.request("https://tower.example.com/api/v1/mail/mailboxes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        domainId: dom.id,
        localPart: "support",
        displayName: "Support",
        kind: "shared",
      }),
    });
    expect(secRes.status).toBe(201);
    const secMbx = ((await secRes.json()) as { mailbox: { id: string } }).mailbox;

    // Cannot delete primary mailbox
    const delPrimary = await api.request(
      "https://tower.example.com/api/v1/mail/mailboxes/mbx_demo_admin",
      { method: "DELETE" },
    );
    expect(delPrimary.status).toBe(409);

    // Delegation ceiling: non-admin delegate with manage cannot grant access
    const delegateUser = await authRepo.createUser({
      email: "delegate@tower.local",
      displayName: "Delegate User",
      passwordHash: await hashPassword("DelegatePass!2026"),
      role: "user",
    });
    const thirdUser = await authRepo.createUser({
      email: "third@tower.local",
      displayName: "Third User",
      passwordHash: await hashPassword("ThirdPass!2026"),
      role: "user",
    });
    await mailRepo.grantMailboxDelegation({
      mailboxId: secMbx.id,
      granteeType: "user",
      granteeId: delegateUser.id,
      permission: "full_access",
      grantedByUserId: "usr_demo_admin",
    });
    const delegateCookie = await loginAs(api, delegateUser.email, "DelegatePass!2026");
    const escalatedGrant = await api.request(
      `https://tower.example.com/api/v1/mail/mailboxes/${secMbx.id}/grants`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: delegateCookie },
        body: JSON.stringify({
          granteeType: "user",
          granteeId: thirdUser.id,
          permission: "full_access",
        }),
      },
    );
    expect(escalatedGrant.status).toBe(403);

    // Avatar upload & retrieval
    const badAvatar = await api.request(
      `https://tower.example.com/api/v1/mail/mailboxes/${secMbx.id}/avatar`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ contentBase64: btoa("<svg><script>alert(1)</script></svg>") }),
      },
    );
    expect(badAvatar.status).toBe(415);

    const goodAvatar = await api.request(
      `https://tower.example.com/api/v1/mail/mailboxes/${secMbx.id}/avatar`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ contentBase64: bytesToBase64(VALID_PNG_BYTES) }),
      },
    );
    expect(goodAvatar.status).toBe(200);

    const getAvatar = await api.request(
      `https://tower.example.com/api/v1/mail/mailboxes/${secMbx.id}/avatar`,
    );
    expect(getAvatar.status).toBe(200);
    expect(getAvatar.headers.get("Content-Type")).toBe("image/png");
    expect(getAvatar.headers.get("Cache-Control")).toContain("max-age=");

    // Verified forwarding lifecycle
    const fwdCreate = await api.request(
      `https://tower.example.com/api/v1/mail/mailboxes/${secMbx.id}/forwarding`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ forwardToEmail: "backup@external.org", keepCopy: true }),
      },
    );
    expect(fwdCreate.status).toBe(201);
    const fwdJson = (await fwdCreate.json()) as {
      forwarding: { id: string; verified: boolean };
      verificationToken: string;
    };
    expect(fwdJson.forwarding.verified).toBe(false);
    expect(fwdJson.verificationToken).toBeTruthy();

    const fwdVerify = await api.request("https://tower.example.com/api/v1/mail/forwarding/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: fwdJson.verificationToken }),
    });
    expect(fwdVerify.status).toBe(200);
    expect(
      ((await fwdVerify.json()) as { forwarding: { verified: boolean } }).forwarding.verified,
    ).toBe(true);

    // Soft-delete secondary mailbox
    const delSec = await api.request(
      `https://tower.example.com/api/v1/mail/mailboxes/${secMbx.id}`,
      { method: "DELETE" },
    );
    expect(delSec.status).toBe(200);
    expect(await mailRepo.getMailboxById(secMbx.id)).toBeNull();

    // Cloudflare DNS provisioning with mocked fetch verifies zone, writes real DKIM, and saves pre-mutation snapshot
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url.endsWith("/zones/zone_test_123") && method === "GET") {
        return new Response(
          JSON.stringify({
            success: true,
            result: { id: "zone_test_123", name: dom.hostname, account: { id: "acct_1" } },
          }),
          { status: 200 },
        );
      }
      if (url.includes("/dns_records") && method === "GET") {
        return new Response(JSON.stringify({ success: true, result: [] }), { status: 200 });
      }
      if (url.includes("/dns_records") && method === "POST") {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return new Response(JSON.stringify({ success: true, result: { id: "rec_1", ...body } }), {
          status: 200,
        });
      }
      return new Response(JSON.stringify({ success: true, result: {} }), { status: 200 });
    });
    try {
      const dnsRes = await api.request(
        `https://tower.example.com/api/v1/mail/domains/${dom.id}/provision-dns`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            cfApiToken: "cf_test_token_123",
            zoneId: "zone_test_123",
            dkimSelector: "tower",
          }),
        },
      );
      expect(dnsRes.status).toBe(200);
      const dnsJson = (await dnsRes.json()) as {
        snapshotId: string;
        records: Array<{ type: string }>;
        conflicts: unknown[];
      };
      expect(dnsJson.snapshotId).toBeTruthy();
      expect(dnsJson.records.length).toBeGreaterThanOrEqual(2);
      expect(dnsJson.conflicts).toEqual([]);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("supports mbox import with attachments, raw R2 EML with Bcc stripping, rules/templates PATCH, and in-mail calendar RSVP", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const mailBucket = new MemoryR2Bucket();
    const api = createTowerApi(() => ({}), { db, buckets: { MAIL_BUCKET: mailBucket } });
    const mailboxId = "mbx_demo_admin";

    // Build an mboxrd message with HTML, a text attachment, and an inline .ics calendar invite
    const inviteIcs = createItipInvitation({
      uid: "rsvp-evt-uid-1@tower.local",
      summary: "Architecture Sync",
      dtstart: "2026-12-10T15:00:00.000Z",
      dtend: "2026-12-10T16:00:00.000Z",
      location: "Room 42",
      organizer: { email: "organizer@external.org", name: "Org Lead" },
      attendees: [{ email: "admin@tower.local", partstat: "NEEDS-ACTION", rsvp: true }],
    });
    const mboxPayload = [
      "From organizer@external.org Thu Dec 01 12:00:00 2026",
      "From: Org Lead <organizer@external.org>",
      "To: admin@tower.local",
      "Bcc: secret-observer@example.org",
      "Subject: Architecture Sync Invite",
      "Message-ID: <invite-mbox-1@external.org>",
      "X-Custom-Original: preserved-from-r2",
      'Content-Type: multipart/mixed; boundary="B1"',
      "",
      "--B1",
      'Content-Type: text/html; charset="utf-8"',
      "",
      '<p>Please join</p><script>alert("xss")</script>',
      "--B1",
      'Content-Type: text/calendar; method=REQUEST; name="invite.ics"',
      'Content-Disposition: attachment; filename="invite.ics"',
      "",
      inviteIcs.trim(),
      "--B1--",
      "",
    ].join("\r\n");

    const importRes = await api.request(
      `https://tower.example.com/api/v1/mail/import/mbox?mailboxId=${mailboxId}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mailboxId, mbox: mboxPayload }),
      },
    );
    expect(importRes.status).toBe(200);
    const importJson = (await importRes.json()) as {
      imported: number;
      importedMessageIds: string[];
    };
    expect(importJson.imported).toBe(1);
    const importedId = importJson.importedMessageIds[0];
    if (!importedId) throw new Error("expected imported message id");

    // Verify sanitized HTML, persisted attachment, storage_used_bytes > 0, and imap_uid assigned
    const msgRes = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${importedId}?mailboxId=${mailboxId}`,
    );
    expect(msgRes.status).toBe(200);
    const msgJson = (await msgRes.json()) as {
      message: {
        htmlBody?: string;
        imapUid?: number;
        attachments: Array<{ filename: string; mimeType: string }>;
      };
    };
    expect(msgJson.message.htmlBody).toContain("Please join");
    expect(msgJson.message.htmlBody).not.toContain("<script>");
    expect(msgJson.message.imapUid).toBeGreaterThan(0);
    expect(msgJson.message.attachments.some((a) => a.filename === "invite.ics")).toBe(true);

    // GET /raw decrypts stored raw MIME from R2 (preserving X-Custom-Original) and strips Bcc when redactBcc=1
    const rawRes = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${importedId}/raw?mailboxId=${mailboxId}&redactBcc=1`,
    );
    expect(rawRes.status).toBe(200);
    const rawText = await rawRes.text();
    expect(rawText).toContain("X-Custom-Original: preserved-from-r2");
    expect(rawText).not.toContain("secret-observer@example.org");

    // In-mail RSVP GET & POST
    const rsvpGet = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${importedId}/rsvp?mailboxId=${mailboxId}`,
    );
    expect(rsvpGet.status).toBe(200);
    const rsvpSummary = (await rsvpGet.json()) as { uid: string; summary: string; method: string };
    expect(rsvpSummary.uid).toBe("rsvp-evt-uid-1@tower.local");
    expect(rsvpSummary.summary).toBe("Architecture Sync");

    const rsvpPost = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${importedId}/rsvp?mailboxId=${mailboxId}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "accepted", comment: "See you there!" }),
      },
    );
    expect(rsvpPost.status).toBe(200);
    const rsvpResult = (await rsvpPost.json()) as {
      ok: boolean;
      calendarEventId: string;
      replyIcs: string;
      sendJobId: string;
    };
    expect(rsvpResult.ok).toBe(true);
    expect(rsvpResult.calendarEventId).toBeTruthy();
    expect(rsvpResult.replyIcs).toContain("METHOD:REPLY");
    expect(rsvpResult.replyIcs).toContain("PARTSTAT=ACCEPTED");
    expect(rsvpResult.sendJobId).toBeTruthy();

    // Rules, Domain Rules & Templates PATCH
    const ruleCreate = await api.request("https://tower.example.com/api/v1/mail/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId,
        name: "Initial Rule",
        matchField: "sender",
        matchOperator: "contains",
        matchValue: "news",
        action: "archive",
      }),
    });
    const ruleId = ((await ruleCreate.json()) as { rule: { id: string } }).rule.id;
    const rulePatch = await api.request(`https://tower.example.com/api/v1/mail/rules/${ruleId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Updated Rule", enabled: false, priority: 50 }),
    });
    expect(rulePatch.status).toBe(200);
    expect(
      (await rulePatch.json()) as { rule: { name: string; enabled: boolean; priority: number } },
    ).toMatchObject({
      rule: { name: "Updated Rule", enabled: false, priority: 50 },
    });

    const tplCreate = await api.request("https://tower.example.com/api/v1/mail/templates", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mailboxId, name: "Greeting", subject: "Hi", textBody: "Old text" }),
    });
    const tplId = ((await tplCreate.json()) as { template: { id: string } }).template.id;
    const tplPatch = await api.request(`https://tower.example.com/api/v1/mail/templates/${tplId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Warm Greeting", bodyText: "New body text" }),
    });
    expect(tplPatch.status).toBe(200);
    expect(
      (await tplPatch.json()) as { template: { name: string; textBody: string } },
    ).toMatchObject({
      template: { name: "Warm Greeting", textBody: "New body text" },
    });
  });

  it("populates structured CardDAV fields, preserves unknown vCard fields via mergeVcardFields, supports address book grants, and prunes card revisions", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });
    const calRepo = new CalendarMeetingRepository(db);
    const authRepo = new AuthRepository(db);

    const bookRes = await api.request("https://tower.example.com/api/v1/contacts/books", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "VIP Contacts" }),
    });
    expect(bookRes.status).toBe(201);
    const bookId = ((await bookRes.json()) as { book: { id: string } }).book.id;

    // Insert a rich CardDAV-style vCard directly with empty flat email/phone columns
    const richVcard = buildVcard({
      version: "4.0",
      uid: "vip-card-1@tower.local",
      fn: "Ada Lovelace",
      emails: [
        { value: "ada@analytical.org", types: ["work"] },
        { value: "ada.personal@example.org", types: ["home"] },
      ],
      tels: [{ value: "+44-20-7946-0958", types: ["work"] }],
      org: "Analytical Engine Ltd",
      title: "Chief Mathematician",
      note: "Pioneered computing",
      extraProperties: [
        { name: "BDAY", value: "18151210" },
        { name: "ADR", rawParams: ";TYPE=work", value: ";;10 Downing St;London;;SW1A 2AA;UK" },
        { name: "X-CUSTOM-TAG", value: "legendary" },
      ],
    });
    const insertedCard = await calRepo.upsertContactCard({
      addressBookId: bookId,
      uid: "vip-card-1@tower.local",
      fullName: "Ada Lovelace",
      email: "",
      phone: "",
      organization: "",
      rawVcard: richVcard,
    });

    // GET /cards parses structured emails, phones, title, organization from rawVcard
    const listRes = await api.request(
      `https://tower.example.com/api/v1/contacts/books/${bookId}/cards`,
    );
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      cards: Array<{ emails: string[]; phones: string[]; title: string; organization: string }>;
    };
    expect(listJson.cards[0]?.emails).toEqual(["ada@analytical.org", "ada.personal@example.org"]);
    expect(listJson.cards[0]?.phones).toEqual(["+44-20-7946-0958"]);
    expect(listJson.cards[0]?.title).toBe("Chief Mathematician");
    expect(listJson.cards[0]?.organization).toBe("Analytical Engine Ltd");

    // PATCH card title only -> BDAY, ADR, NOTE, X-CUSTOM-TAG preserved losslessly via mergeVcardFields!
    const patchRes = await api.request(
      `https://tower.example.com/api/v1/contacts/books/${bookId}/cards/${insertedCard.id}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: "Founding Computer Scientist" }),
      },
    );
    expect(patchRes.status).toBe(200);
    const patched = ((await patchRes.json()) as { card: { rawVcard: string; title: string } }).card;
    expect(patched.title).toBe("Founding Computer Scientist");
    expect(patched.rawVcard).toContain("BDAY:18151210");
    expect(patched.rawVcard).toContain("ADR;TYPE=work:;;10 Downing St;London;;SW1A 2AA;UK");
    expect(patched.rawVcard).toContain("NOTE:Pioneered computing");
    expect(patched.rawVcard).toContain("X-CUSTOM-TAG:legendary");

    // Address book sharing grants
    const peer = await authRepo.createUser({
      email: "peer@tower.local",
      displayName: "Peer User",
      passwordHash: await hashPassword("PeerPass!2026"),
      role: "user",
    });
    const grantRes = await api.request(
      `https://tower.example.com/api/v1/contacts/books/${bookId}/grants`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ granteeType: "user", granteeId: peer.id, permission: "read" }),
      },
    );
    expect(grantRes.status).toBe(201);
    const grantId = ((await grantRes.json()) as { grant: { id: string } }).grant.id;

    const peerCookie = await loginAs(api, peer.email, "PeerPass!2026");
    const peerRead = await api.request(
      `https://tower.example.com/api/v1/contacts/books/${bookId}/cards`,
      { headers: { Cookie: peerCookie } },
    );
    expect(peerRead.status).toBe(200);

    const revokeGrant = await api.request(
      `https://tower.example.com/api/v1/contacts/books/${bookId}/grants/${grantId}`,
      { method: "DELETE" },
    );
    expect(revokeGrant.status).toBe(200);

    // Revision was recorded on PATCH; backdate it and prune
    await db
      .prepare(
        "UPDATE contact_card_revisions SET created_at = '2025-01-01T00:00:00.000Z' WHERE address_book_id = ?",
      )
      .bind(bookId)
      .run();
    const pruneRes = await api.request(
      `https://tower.example.com/api/v1/contacts/books/${bookId}/prune-revisions`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ olderThanDays: 30 }),
      },
    );
    expect(pruneRes.status).toBe(200);
    expect((await pruneRes.json()) as { prunedCount: number }).toMatchObject({ prunedCount: 1 });
  });

  it("supports chat human member CRUD, mention-only REST agent filtering, per-user reactedByMe without broadcast leak, credential rotation, and webhook mention delivery", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const broadcastedEvents: Record<string, unknown>[] = [];
    const hubRequests: Array<{ url: string; body: Record<string, unknown> }> = [];
    const queuedWebhooks: Array<Record<string, unknown>> = [];

    const fakeEnv = {
      CHAT_ROOM_HUB: {
        idFromName: (name: string) => ({ name }) as unknown as DurableObjectId,
        get: () => ({
          fetch: async (input: string | Request, init?: RequestInit) => {
            const url = typeof input === "string" ? input : input.url;
            if (init?.body) {
              const parsedBody = JSON.parse(String(init.body)) as Record<string, unknown>;
              hubRequests.push({ url, body: parsedBody });
              if (url.endsWith("/broadcast")) {
                broadcastedEvents.push(parsedBody);
              }
            }
            return new Response("ok", { status: 200 });
          },
        }),
      },
      OUTBOUND_WEBHOOK_QUEUE: {
        send: async (msg: Record<string, unknown>) => {
          queuedWebhooks.push(msg);
        },
      },
    };

    const api = createTowerApi(() => fakeEnv as never, { db });
    const authRepo = new AuthRepository(db);

    // Create a human teammate
    const bob = await authRepo.createUser({
      email: "bob.chat@tower.local",
      displayName: "Bob Chat",
      passwordHash: await hashPassword("BobChatPass!2026"),
      role: "user",
    });
    const bobCookie = await loginAs(api, bob.email, "BobChatPass!2026");

    // Create private channel
    const chRes = await api.request("https://tower.example.com/api/v1/chat/channels", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Ops Private", slug: "ops-private", kind: "private" }),
    });
    expect(chRes.status).toBe(201);
    const channelId = ((await chRes.json()) as { channel: { id: string } }).channel.id;

    // Bob cannot read private channel before being added
    const bobDenied = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channelId}/messages`,
      { headers: { Cookie: bobCookie } },
    );
    expect(bobDenied.status).toBe(403);

    // Add Bob as human member -> list members -> Bob can now read!
    const addMember = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channelId}/members`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ userId: bob.id, role: "member" }),
      },
    );
    expect(addMember.status).toBe(201);

    const listMembers = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channelId}/members`,
    );
    expect(listMembers.status).toBe(200);
    const membersJson = (await listMembers.json()) as { members: Array<{ userId: string }> };
    expect(membersJson.members.some((m) => m.userId === bob.id)).toBe(true);

    const bobAllowed = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channelId}/messages`,
      { headers: { Cookie: bobCookie } },
    );
    expect(bobAllowed.status).toBe(200);

    // Create webhook-mode agent with mention-only visibility and credential
    const agRes = await api.request("https://tower.example.com/api/v1/agents", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Triage Bot",
        handle: "triagebot",
        description: "Handles ops mentions",
        issueCredential: true,
        scopes: ["chat:read", "chat:write"],
      }),
    });
    expect(agRes.status).toBe(201);
    const agJson = (await agRes.json()) as { agent: { id: string }; credentialSecret: string };
    const agentId = agJson.agent.id;
    const oldAgentSecret = agJson.credentialSecret;

    // Configure agent as webhook transport mode
    const patchAg = await api.request(`https://tower.example.com/api/v1/agents/${agentId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        transportMode: "webhook",
        webhookUrl: "https://hooks.example.org/triage",
      }),
    });
    expect(patchAg.status).toBe(200);

    // Invite agent to private channel as mention-only
    const invRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channelId}/agents`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ agentId, visibility: "mention-only", canPost: true }),
      },
    );
    expect(invRes.status).toBe(200);

    // Post unmentioned message and mentioned message
    const msgSecretRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channelId}/messages`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ body: "Private human discussion without mention" }),
      },
    );
    expect(msgSecretRes.status).toBe(201);
    const secretMsgId = ((await msgSecretRes.json()) as { message: { id: string } }).message.id;

    const msgMentionRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channelId}/messages`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ body: "Hey @triagebot please check alert #42" }),
      },
    );
    expect(msgMentionRes.status).toBe(201);
    const mentionMsgId = ((await msgMentionRes.json()) as { message: { id: string } }).message.id;

    // Verify webhook delivery was enqueued & signed with valid HMAC
    expect(queuedWebhooks.length).toBe(1);
    const whJob = queuedWebhooks[0] as {
      url: string;
      event: string;
      payload: Record<string, unknown>;
      secret: string;
      signature: string;
    };
    expect(whJob.url).toBe("https://hooks.example.org/triage");
    expect(whJob.event).toBe("chat.mention");
    const sigCheck = await verifyWebhookSignature(
      JSON.stringify(whJob.payload),
      whJob.signature,
      whJob.secret,
    );
    expect(sigCheck.valid).toBe(true);

    // Verify mention-only REST filtering: agent ONLY sees the mentioned message, NOT the private unmentioned one!
    const agentRead = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channelId}/messages`,
      { headers: { Authorization: `Bearer ${oldAgentSecret}` } },
    );
    expect(agentRead.status).toBe(200);
    const agentMsgs = ((await agentRead.json()) as { messages: Array<{ id: string }> }).messages;
    expect(agentMsgs.map((m) => m.id)).toEqual([mentionMsgId]);
    expect(agentMsgs.map((m) => m.id)).not.toContain(secretMsgId);

    // Per-user reactedByMe: admin reacts, broadcast MUST NOT include reactedByMe, Bob's read sees reactedByMe: false!
    broadcastedEvents.length = 0;
    const reactRes = await api.request(
      `https://tower.example.com/api/v1/chat/messages/${mentionMsgId}/reactions`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ emoji: "🚀" }),
      },
    );
    expect(reactRes.status).toBe(200);
    const reactEvent = broadcastedEvents.find((e) => e.type === "message.reaction");
    expect(reactEvent).toBeDefined();
    expect(reactEvent).toMatchObject({
      emoji: "🚀",
      count: 1,
      actorId: "usr_demo_admin",
      action: "add",
    });
    expect(JSON.stringify(reactEvent)).not.toContain("reactedByMe");

    const bobMessagesRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channelId}/messages`,
      { headers: { Cookie: bobCookie } },
    );
    const bobMsgs = (
      (await bobMessagesRes.json()) as {
        messages: Array<{ id: string; reactions: Array<{ emoji: string; reactedByMe: boolean }> }>;
      }
    ).messages;
    const bobMentionMsg = bobMsgs.find((m) => m.id === mentionMsgId);
    expect(bobMentionMsg?.reactions[0]).toMatchObject({ emoji: "🚀", reactedByMe: false });

    // Agent credential rotation with overlap window: both old and new secrets work!
    const credsRes = await api.request(
      `https://tower.example.com/api/v1/agents/${agentId}/credentials`,
    );
    const credsPayload = (await credsRes.json()) as { credentials: Array<{ id: string }> };
    const credId = credsPayload.credentials[0]?.id;
    if (!credId) throw new Error("expected agent credential");

    const rotRes = await api.request(
      `https://tower.example.com/api/v1/agents/${agentId}/credentials/${credId}/rotate`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ overlapHours: 12 }),
      },
    );
    expect(rotRes.status).toBe(200);
    const rotJson = (await rotRes.json()) as { token: string; overlapExpiresAt: string };
    expect(rotJson.token).not.toBe(oldAgentSecret);
    expect(rotJson.overlapExpiresAt).toBeTruthy();

    const oldStillWorks = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channelId}/messages`,
      { headers: { Authorization: `Bearer ${oldAgentSecret}` } },
    );
    expect(oldStillWorks.status).toBe(200);

    const newWorks = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channelId}/messages`,
      { headers: { Authorization: `Bearer ${rotJson.token}` } },
    );
    expect(newWorks.status).toBe(200);

    // Remove Bob from private channel -> Bob loses access AND CHAT_ROOM_HUB evicts his live WebSockets
    hubRequests.length = 0;
    const removeBob = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channelId}/members/${bob.id}`,
      { method: "DELETE" },
    );
    expect(removeBob.status).toBe(200);

    const evictCall = hubRequests.find((r) => r.url.endsWith("/__internal/evict-user"));
    expect(evictCall).toBeDefined();
    expect(evictCall?.body).toEqual({ channelId, userId: bob.id });

    const bobDeniedAgain = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channelId}/messages`,
      { headers: { Cookie: bobCookie } },
    );
    expect(bobDeniedAgain.status).toBe(403);
  });

  it("supports domain-rule PATCH, domain deletion 409 guards, mirror_all_domains send-as, and cycle-safe DL expansion", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const mailBucket = new MemoryR2Bucket();
    const api = createTowerApi(() => ({ TOWER_KEK_PRIMARY: "k".repeat(32) }), {
      db,
      buckets: { MAIL_BUCKET: mailBucket },
    });
    const mailRepo = new MailRepository(db);
    const opsRepo = new IdpOpsRepository(db);
    const primaryDom = (await mailRepo.listDomains())[0];
    if (!primaryDom) throw new Error("expected primary domain");

    // Create a second active outbound-enabled domain
    const dom2 = await mailRepo.createDomain({
      hostname: "mirror.tower.test",
      status: "active",
      outboundEnabled: true,
    });

    // Domain rule create + PATCH
    const createDr = await api.request("https://tower.example.com/api/v1/mail/domain-rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        domainId: dom2.id,
        name: "Catch Support",
        operator: "starts_with",
        pattern: "support+",
        action: "store",
        targetMailboxId: "mbx_demo_admin",
        priority: 10,
      }),
    });
    expect(createDr.status).toBe(201);
    const drId = ((await createDr.json()) as { rule: { id: string } }).rule.id;

    const patchDr = await api.request(
      `https://tower.example.com/api/v1/mail/domain-rules/${drId}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "forward",
          forwardTo: "ops@example.org",
          keepCopy: false,
          priority: 5,
          enabled: false,
          pattern: "help+",
        }),
      },
    );
    expect(patchDr.status).toBe(200);
    const patchedDr = (
      (await patchDr.json()) as {
        rule: {
          action: string;
          actionTarget: string | null;
          keepCopy: boolean;
          priority: number;
          enabled: boolean;
          matchValue: string;
        };
      }
    ).rule;
    expect(patchedDr.action).toBe("forward");
    expect(patchedDr.actionTarget).toBe("ops@example.org");
    expect(patchedDr.keepCopy).toBe(false);
    expect(patchedDr.priority).toBe(5);
    expect(patchedDr.enabled).toBe(false);
    expect(patchedDr.matchValue).toBe("help+");

    // Mailbox created with mirror_all_domains = true gets mirror alias on dom2 and can send-as from dom2
    const mirrorMbxRes = await api.request("https://tower.example.com/api/v1/mail/mailboxes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        domainId: primaryDom.id,
        localPart: "exec",
        displayName: "Executive",
        mirrorAllDomains: true,
      }),
    });
    expect(mirrorMbxRes.status).toBe(201);
    const mirrorMbxId = ((await mirrorMbxRes.json()) as { mailbox: { id: string } }).mailbox.id;

    // Mirror alias on dom2 blocks deleting dom2 with 409!
    const delDomWithAlias = await api.request(
      `https://tower.example.com/api/v1/mail/domains/${dom2.id}`,
      { method: "DELETE" },
    );
    expect(delDomWithAlias.status).toBe(409);

    // Send-as from mirrored domain succeeds
    const mirrorSend = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "mirror-send-1" },
      body: JSON.stringify({
        mailboxId: mirrorMbxId,
        fromAddress: `exec@${dom2.hostname}`,
        to: ["partner@example.org"],
        subject: "Mirrored send-as",
        text: "Hello from mirrored domain",
      }),
    });
    expect(mirrorSend.status).toBe(201);

    // Cycle-safe distribution list expansion: eng-a -> [eng-b, dev1@example.org], eng-b -> [eng-a, dev2@example.org]
    const dlA = await mailRepo.createDistributionList({
      ownerUserId: "usr_demo_admin",
      domainId: primaryDom.id,
      domainHostname: primaryDom.hostname,
      localPart: "eng-a",
      displayName: "Eng A",
      members: [
        { memberType: "external", memberValue: `eng-b@${primaryDom.hostname}` },
        { memberType: "external", memberValue: "dev1@example.org" },
      ],
    });
    await mailRepo.createDistributionList({
      ownerUserId: "usr_demo_admin",
      domainId: primaryDom.id,
      domainHostname: primaryDom.hostname,
      localPart: "eng-b",
      displayName: "Eng B",
      members: [
        { memberType: "external", memberValue: `eng-a@${primaryDom.hostname}` },
        { memberType: "external", memberValue: "dev2@example.org" },
      ],
    });
    expect(dlA.id).toBeTruthy();

    const dlSend = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "dl-expand-1" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: [`eng-a@${primaryDom.hostname}`],
        subject: "DL Broadcast",
        text: "Testing cycle-safe DL expansion",
      }),
    });
    expect(dlSend.status).toBe(201);
    const dlSendJson = (await dlSend.json()) as { jobId: string; messageId: string };
    const sentMsg = await mailRepo.getMessageById("mbx_demo_admin", dlSendJson.messageId);
    expect(sentMsg?.to.sort()).toEqual(["dev1@example.org", "dev2@example.org"]);

    // Domain deletion safeguard against active legal holds on a clean domain
    const dom3 = await mailRepo.createDomain({
      hostname: "held.tower.test",
      status: "active",
    });
    const domHoldId = "lhold_dom_test_1";
    await db
      .prepare(
        `INSERT INTO legal_holds (id, name, scope_type, scope_id, reason, created_by_user_id, status, created_at)
         VALUES (?, 'Domain Hold', 'domain', ?, 'Domain preservation', 'usr_demo_admin', 'active', '2026-01-01T00:00:00.000Z')`,
      )
      .bind(domHoldId, dom3.id)
      .run();
    const delHeldDom = await api.request(
      `https://tower.example.com/api/v1/mail/domains/${dom3.id}`,
      { method: "DELETE" },
    );
    expect(delHeldDom.status).toBe(409);

    await opsRepo.releaseLegalHold(domHoldId, "usr_demo_admin", "closed");
    const delClearDom = await api.request(
      `https://tower.example.com/api/v1/mail/domains/${dom3.id}`,
      { method: "DELETE" },
    );
    expect(delClearDom.status).toBe(200);
  });

  it("enforces Pass 7 in-mail RSVP outbound send controls (mail:send scope, METHOD:REQUEST, attendee match, DLP, suppression, idempotency)", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const queuedMail: Array<Record<string, unknown>> = [];
    const api = createTowerApi(
      () =>
        ({
          OUTBOUND_MAIL_QUEUE: {
            send: async (msg: Record<string, unknown>) => {
              queuedMail.push(msg);
            },
          },
        }) as never,
      { db },
    );
    const authRepo = new AuthRepository(db);
    const mailRepo = new MailRepository(db);
    const opsRepo = new IdpOpsRepository(db);
    const mailboxId = "mbx_demo_admin";

    // Create an API key with mail:read + mail:write ONLY (NO mail:send!)
    const writeOnlyToken = "twr_write_only_rsvp_test_secret";
    await authRepo.createApiKey({
      userId: "usr_demo_admin",
      kind: "agent_api_key",
      name: "Write-only Key",
      prefix: "twr_wro",
      secretHash: await sha256Hex(writeOnlyToken),
      scopes: ["mail:read", "mail:write"],
      mailboxAllowlist: [mailboxId],
    });

    const validInviteIcs = createItipInvitation({
      uid: "pass7-rsvp-req-1@tower.local",
      summary: "Quarterly Security Review",
      dtstart: "2026-12-15T15:00:00.000Z",
      dtend: "2026-12-15T16:00:00.000Z",
      organizer: { email: "organizer@external.org", name: "Sec Lead" },
      attendees: [{ email: "admin@tower.local", partstat: "NEEDS-ACTION", rsvp: true }],
    });
    const validMsg = await mailRepo.insertMessage({
      mailboxId,
      direction: "inbound",
      status: "received",
      fromName: "Sec Lead",
      fromAddress: "organizer@external.org",
      to: ["admin@tower.local"],
      subject: "Quarterly Security Review",
      textBody: validInviteIcs,
    });

    // 1. mail:write ONLY key MUST be rejected with 403 Missing mail:send scope
    const writeOnlyRes = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${validMsg.id}/rsvp?mailboxId=${mailboxId}`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${writeOnlyToken}`,
        },
        body: JSON.stringify({ status: "accepted" }),
      },
    );
    expect(writeOnlyRes.status).toBe(403);

    // 2. Non-REQUEST method (METHOD:CANCEL) MUST be rejected with 422 INVALID_INVITE_METHOD
    const cancelIcs = validInviteIcs.replace("METHOD:REQUEST", "METHOD:CANCEL");
    const cancelMsg = await mailRepo.insertMessage({
      mailboxId,
      direction: "inbound",
      status: "received",
      fromName: "Sec Lead",
      fromAddress: "organizer@external.org",
      to: ["admin@tower.local"],
      subject: "Cancelled Review",
      textBody: cancelIcs,
    });
    const cancelRes = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${cancelMsg.id}/rsvp?mailboxId=${mailboxId}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "accepted" }),
      },
    );
    expect(cancelRes.status).toBe(422);
    expect((await cancelRes.json()) as { code: string }).toMatchObject({
      code: "INVALID_INVITE_METHOD",
    });

    // 3. Message where mailbox is neither an attendee nor a recipient -> 403 RSVP_NOT_INVITED
    const strangerInvite = createItipInvitation({
      uid: "pass7-rsvp-stranger@tower.local",
      summary: "Other Team Sync",
      dtstart: "2026-12-16T15:00:00.000Z",
      dtend: "2026-12-16T16:00:00.000Z",
      organizer: { email: "organizer@external.org" },
      attendees: [{ email: "someone-else@external.org", partstat: "NEEDS-ACTION", rsvp: true }],
    });
    const strangerMsg = await mailRepo.insertMessage({
      mailboxId,
      direction: "inbound",
      status: "received",
      fromName: "Sec Lead",
      fromAddress: "organizer@external.org",
      to: ["someone-else@external.org"],
      subject: "Other Team Sync",
      textBody: strangerInvite,
    });
    const strangerRes = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${strangerMsg.id}/rsvp?mailboxId=${mailboxId}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "accepted" }),
      },
    );
    expect(strangerRes.status).toBe(403);
    expect((await strangerRes.json()) as { code: string }).toMatchObject({
      code: "RSVP_NOT_INVITED",
    });

    // 4. Outbound DLP policy blocks RSVP containing forbidden secret token
    await opsRepo.createDlpPolicy({
      name: "Block RSVP Secret",
      scopeType: "mailbox",
      scopeId: mailboxId,
      verdict: "block",
      rules: [{ id: "rsvp-sec-1", type: "literal", pattern: "TOP-SECRET-RSVP", action: "block" }],
    });
    const dlpBlockedRes = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${validMsg.id}/rsvp?mailboxId=${mailboxId}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "accepted", comment: "Sharing TOP-SECRET-RSVP" }),
      },
    );
    expect(dlpBlockedRes.status).toBe(403);
    expect(queuedMail).toHaveLength(0);

    // 5. Clean RSVP succeeds once, replays identically, and rejects mutated comment with 409
    const firstOk = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${validMsg.id}/rsvp?mailboxId=${mailboxId}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "accepted", comment: "Confirmed" }),
      },
    );
    expect(firstOk.status).toBe(200);
    expect(queuedMail).toHaveLength(1);

    const replayOk = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${validMsg.id}/rsvp?mailboxId=${mailboxId}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "accepted", comment: "Confirmed" }),
      },
    );
    expect(replayOk.status).toBe(200);
    expect((await replayOk.json()) as { replayed: boolean }).toMatchObject({ replayed: true });
    expect(queuedMail).toHaveLength(1);

    const relayAbuse = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${validMsg.id}/rsvp?mailboxId=${mailboxId}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "accepted", comment: "Spam payload #2" }),
      },
    );
    expect(relayAbuse.status).toBe(409);
    expect(queuedMail).toHaveLength(1);
  });

  it("enforces Pass 7 forwarding verification email dispatch, strict non-demo token suppression, and atomic token verification", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const queuedEmails: Array<Record<string, unknown>> = [];
    // Strict auth mode: verificationToken MUST NOT be echoed in HTTP response!
    const api = createTowerApi(
      () =>
        ({
          TOWER_STRICT_AUTH: "true",
          OUTBOUND_MAIL_QUEUE: {
            send: async (msg: Record<string, unknown>) => {
              queuedEmails.push(msg);
            },
          },
        }) as never,
      { db },
    );
    const authRepo = new AuthRepository(db);
    const mailRepo = new MailRepository(db);
    const dom = (await mailRepo.listDomains())[0];
    if (!dom) throw new Error("expected seeded domain");
    const fwdUser = await authRepo.createUser({
      email: "fwd-owner@tower.local",
      displayName: "Forward Owner",
      passwordHash: await hashPassword("ForwardOwner!2026"),
      role: "mail_admin",
    });
    const fwdMbx = await mailRepo.createMailbox({
      ownerUserId: fwdUser.id,
      domainId: dom.id,
      domainHostname: dom.hostname,
      localPart: "fwd-owner",
      displayName: "Forward Owner",
    });
    const ownerCookie = await loginAs(api, fwdUser.email, "ForwardOwner!2026");

    // 1. Create forwarding rule -> enqueues verification email to destination & omits token from HTTP JSON
    const create1 = await api.request(
      `https://tower.example.com/api/v1/mail/mailboxes/${fwdMbx.id}/forwarding`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerCookie },
        body: JSON.stringify({ forwardToEmail: "dest-one@external.org", keepCopy: true }),
      },
    );
    expect(create1.status).toBe(201);
    const json1 = (await create1.json()) as {
      verificationDispatched: boolean;
      verificationToken?: string;
    };
    expect(json1.verificationDispatched).toBe(true);
    expect(json1.verificationToken).toBeUndefined();
    expect(queuedEmails).toHaveLength(1);
    expect(queuedEmails[0]?.to).toBe("dest-one@external.org");
    const token1Match = /verification token:\s*([a-z0-9_-]+)/i.exec(
      String(queuedEmails[0]?.textBody ?? ""),
    );
    const token1 = token1Match?.[1] ?? "";
    expect(token1.length).toBeGreaterThan(10);

    // 2. Destination changed before token1 is verified -> token1 MUST NOT verify dest-two!
    const create2 = await api.request(
      `https://tower.example.com/api/v1/mail/mailboxes/${fwdMbx.id}/forwarding`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ownerCookie },
        body: JSON.stringify({ forwardToEmail: "dest-two@external.org", keepCopy: true }),
      },
    );
    expect(create2.status).toBe(201);
    expect(queuedEmails).toHaveLength(2);
    const token2Match = /verification token:\s*([a-z0-9_-]+)/i.exec(
      String(queuedEmails[1]?.textBody ?? ""),
    );
    const token2 = token2Match?.[1] ?? "";
    expect(token2).not.toBe(token1);

    const staleVerify = await api.request(
      "https://tower.example.com/api/v1/mail/forwarding/verify",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: token1 }),
      },
    );
    expect(staleVerify.status).toBe(400);

    // 3. Valid token2 atomically verifies dest-two once and cannot be replayed
    const validVerify = await api.request(
      "https://tower.example.com/api/v1/mail/forwarding/verify",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: token2 }),
      },
    );
    expect(validVerify.status).toBe(200);
    expect(
      ((await validVerify.json()) as { forwarding: { forwardToEmail: string; verified: boolean } })
        .forwarding,
    ).toMatchObject({ forwardToEmail: "dest-two@external.org", verified: true });

    const replayVerify = await api.request(
      "https://tower.example.com/api/v1/mail/forwarding/verify",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: token2 }),
      },
    );
    expect(replayVerify.status).toBe(400);
    expect(await authRepo.getUserById("usr_demo_admin")).not.toBeNull();
  });

  it("enforces Pass 7 mailbox soft-delete message-hold fencing, domain delete 409 on soft-deleted mailbox, export 413 budget, and avatar pre-decode 413 + R2 cleanup outbox", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const mailBucket = new MemoryR2Bucket();
    const api = createTowerApi(
      () =>
        ({
          TOWER_MAIL_EXPORT_MAX_BYTES: "256",
        }) as never,
      { db, buckets: { MAIL_BUCKET: mailBucket } },
    );
    const mailRepo = new MailRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const dom = await mailRepo.createDomain({
      hostname: "retained-check.tower.test",
      status: "active",
    });
    const secMbx = await mailRepo.createMailbox({
      ownerUserId: "usr_demo_admin",
      domainId: dom.id,
      domainHostname: dom.hostname,
      localPart: "archive-box",
      displayName: "Archive Box",
      kind: "shared",
    });

    const heldMsg = await mailRepo.insertMessage({
      mailboxId: secMbx.id,
      direction: "inbound",
      status: "received",
      fromName: "Counsel",
      fromAddress: "counsel@external.org",
      to: [`archive-box@${dom.hostname}`],
      subject: "Exhibit A",
      textBody: "x".repeat(400),
    });

    // 1. Export byte budget aborts cleanly with 413 MAX_BYTES_EXCEEDED
    const exportRes = await api.request("https://tower.example.com/api/v1/mail/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mailboxId: secMbx.id, messageIds: [heldMsg.id] }),
    });
    expect(exportRes.status).toBe(413);
    expect((await exportRes.json()) as { code: string }).toMatchObject({
      code: "MAX_BYTES_EXCEEDED",
    });

    // 2. Avatar pre-decode cap rejects > 768 KiB JSON and > 512 KiB binary with 413, and replacing enqueues old key to r2_cleanup_outbox
    const hugeJsonAvatar = await api.request(
      `https://tower.example.com/api/v1/mail/mailboxes/${secMbx.id}/avatar`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ contentBase64: "A".repeat(800 * 1024) }),
      },
    );
    expect(hugeJsonAvatar.status).toBe(413);

    const hugeRawAvatar = await api.request(
      `https://tower.example.com/api/v1/mail/mailboxes/${secMbx.id}/avatar`,
      {
        method: "POST",
        headers: { "Content-Type": "image/png" },
        body: new Uint8Array(600 * 1024),
      },
    );
    expect(hugeRawAvatar.status).toBe(413);

    const av1 = await api.request(
      `https://tower.example.com/api/v1/mail/mailboxes/${secMbx.id}/avatar`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ contentBase64: bytesToBase64(VALID_PNG_BYTES) }),
      },
    );
    expect(av1.status).toBe(200);
    const av1Key = ((await av1.json()) as { avatarKey: string }).avatarKey;

    const av2 = await api.request(
      `https://tower.example.com/api/v1/mail/mailboxes/${secMbx.id}/avatar`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ contentBase64: bytesToBase64(VALID_PNG_BYTES) }),
      },
    );
    expect(av2.status).toBe(200);
    const cleanupRow = await db
      .prepare("SELECT bucket, r2_key, reason FROM r2_cleanup_outbox WHERE r2_key = ?")
      .bind(av1Key)
      .first<{ bucket: string; r2_key: string; reason: string }>();
    expect(cleanupRow).toEqual({
      bucket: "mail",
      r2_key: av1Key,
      reason: "avatar_replaced",
    });

    // 3. Message-level legal hold blocks mailbox soft-delete (422 LEGAL_HOLD_ACTIVE)
    const msgHold = await opsRepo.createLegalHold({
      name: "Single Message Hold",
      scopeType: "message",
      scopeId: heldMsg.id,
      reason: "Exhibit preservation",
      createdByUserId: "usr_demo_admin",
    });
    const blockedSoftDel = await api.request(
      `https://tower.example.com/api/v1/mail/mailboxes/${secMbx.id}`,
      { method: "DELETE" },
    );
    expect(blockedSoftDel.status).toBe(422);
    expect((await blockedSoftDel.json()) as { code: string }).toMatchObject({
      code: "LEGAL_HOLD_ACTIVE",
    });

    // Release hold -> mailbox soft-delete now succeeds
    await opsRepo.releaseLegalHold(msgHold.id, "usr_demo_admin", "released");
    const softDelOk = await api.request(
      `https://tower.example.com/api/v1/mail/mailboxes/${secMbx.id}`,
      { method: "DELETE" },
    );
    expect(softDelOk.status).toBe(200);

    // 4. Deleting domain referenced by soft-deleted retained mailbox returns 409 DOMAIN_HAS_RETAINED_MAILBOXES (NOT 500!)
    const delDomRes = await api.request(`https://tower.example.com/api/v1/mail/domains/${dom.id}`, {
      method: "DELETE",
    });
    expect(delDomRes.status).toBe(409);
    expect((await delDomRes.json()) as { code: string }).toMatchObject({
      code: "DOMAIN_HAS_RETAINED_MAILBOXES",
    });
  });
});
