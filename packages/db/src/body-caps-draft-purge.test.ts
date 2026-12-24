import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  AuthRepository,
  applyInitialMigration,
  createLocalD1Database,
  IdpOpsRepository,
  type LocalD1Database,
  MailRepository,
} from "./index.ts";
import {
  AttachmentBindingError,
  DraftLimitExceededError,
  LegalHoldActiveError,
} from "./repositories/mail-repo.ts";

const LIMIT = 256 * 1024;
const LT = String.fromCharCode(60);

async function makeMailbox(mailRepo: MailRepository, authRepo: AuthRepository, tag: string) {
  const existing = await authRepo.getUserByEmail(tag + "@tower.local");
  const user =
    existing ??
    (await authRepo.createUser({
      email: tag + "@tower.local",
      displayName: tag,
      passwordHash: "hash",
    }));
  const domain = await mailRepo.createDomain({
    hostname: tag + ".tower.local",
    status: "active",
    inboundEnabled: true,
    outboundEnabled: true,
  });
  const mailbox = await mailRepo.createMailbox({
    ownerUserId: user.id,
    domainId: domain.id,
    localPart: tag,
    displayName: tag,
  });
  return { user, domain, mailbox };
}

describe("mail storage hardening", () => {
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

  it("caps inline bodies on insert and update on UTF-8 byte boundaries, keeps full size_bytes, caps FTS", async () => {
    const { mailbox } = await makeMailbox(mailRepo, authRepo, "bodycaps");
    const enc = new TextEncoder();
    const pairBody = "é".repeat(LIMIT / 2 + 1);
    expect(enc.encode(pairBody).byteLength).toBe(LIMIT + 2);
    const emojiBody = "a".repeat(LIMIT - 1) + "😀" + "tail-marker-zzzqqq";
    const emojiHtml = "h".repeat(LIMIT - 1) + "😀" + "tail-html-marker-zzzqqq";
    const msg = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "inbound",
      status: "received",
      fromName: "Vendor",
      fromAddress: "vendor@example.org",
      to: ["bodycaps@bodycaps.tower.local"],
      subject: "Big body",
      textBody: emojiBody,
      htmlBody: emojiHtml,
      bodyR2Key: "mail/bodycaps/raw.eml",
    });
    expect(enc.encode(msg.textBody).byteLength).toBe(LIMIT - 1);
    expect(msg.textBody.includes("😀")).toBe(false);
    expect(msg.textBody.includes("tail-marker-zzzqqq")).toBe(false);
    expect(msg.textBody).not.toContain("\uFFFD");
    expect(enc.encode(msg.htmlBody ?? "").byteLength).toBe(LIMIT - 1);
    expect((msg.htmlBody ?? "").includes("tail-html-marker-zzzqqq")).toBe(false);
    expect(msg.sizeBytes).toBe(enc.encode(emojiBody + emojiHtml).byteLength);
    expect(msg.sizeBytes).toBeGreaterThan(LIMIT * 2);

    const insideProbe = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "inbound",
      status: "received",
      fromName: "Vendor",
      fromAddress: "vendor@example.org",
      to: ["bodycaps@bodycaps.tower.local"],
      subject: "Fts body",
      textBody: "findabletoken " + "x".repeat(LIMIT) + " hidetokenzzzqqq",
    });
    expect(enc.encode(insideProbe.textBody).byteLength).toBe(LIMIT);
    const findable = await mailRepo.searchMessages(mailbox.id, "findabletoken");
    expect(findable.map((m) => m.id)).toContain(insideProbe.id);
    const hidden = await mailRepo.searchMessages(mailbox.id, "hidetokenzzzqqq");
    expect(hidden.map((m) => m.id)).not.toContain(insideProbe.id);

    const updated = await mailRepo.updateMessage(mailbox.id, msg.id, {
      textBody: pairBody,
      htmlBody: pairBody,
    });
    expect(enc.encode(updated?.textBody ?? "").byteLength).toBe(LIMIT);
    expect(enc.encode(updated?.htmlBody ?? "").byteLength).toBe(LIMIT);
    expect(updated?.sizeBytes).toBe(msg.sizeBytes);
  });

  it("caps queued, DLP-held, and draft inline bodies while persisting body_r2_key", async () => {
    const { user, mailbox } = await makeMailbox(mailRepo, authRepo, "sendcaps");
    const enc = new TextEncoder();
    const bigText = "q".repeat(LIMIT + 5000);
    const bigHtml = "w".repeat(LIMIT + 5000);

    const queued = await mailRepo.createQueuedSendAtomic({
      mailboxId: mailbox.id,
      fromName: "Sender",
      fromAddress: "sender@sendcaps.tower.local",
      to: ["peer@example.org"],
      subject: "Queued big",
      textBody: bigText,
      htmlBody: bigHtml,
      bodyR2Key: `mail/bodies/${mailbox.id}/msg_q1.json`,
    });
    expect(enc.encode(queued.message.textBody).byteLength).toBe(LIMIT);
    expect(enc.encode(queued.message.htmlBody ?? "").byteLength).toBe(LIMIT);
    expect(queued.message.bodyR2Key).toBe(`mail/bodies/${mailbox.id}/msg_q1.json`);
    expect(queued.message.sizeBytes).toBe(enc.encode(bigText + bigHtml).byteLength);

    const held = await mailRepo.createHeldDlpSendAtomic({
      mailboxId: mailbox.id,
      fromName: "Sender",
      fromAddress: "sender@sendcaps.tower.local",
      to: ["peer@example.org"],
      subject: "Held big",
      textBody: bigText,
      htmlBody: bigHtml,
      bodyR2Key: `mail/bodies/${mailbox.id}/msg_h1.json`,
      submittedByUserId: user.id,
      matchedRules: ["rule-1"],
      contentHash: "hash-held-big",
    });
    expect(enc.encode(held.message.textBody).byteLength).toBe(LIMIT);
    expect(enc.encode(held.message.htmlBody ?? "").byteLength).toBe(LIMIT);
    expect(held.message.bodyR2Key).toBe(`mail/bodies/${mailbox.id}/msg_h1.json`);

    const draft = await mailRepo.upsertDraft({
      mailboxId: mailbox.id,
      ownerUserId: user.id,
      subject: "Draft big",
      textBody: bigText,
      htmlBody: bigHtml,
      bodyR2Key: `mail/bodies/${mailbox.id}/drf_d1.json`,
    });
    expect(enc.encode(draft.textBody).byteLength).toBe(LIMIT);
    expect(enc.encode(draft.htmlBody ?? "").byteLength).toBe(LIMIT);
    expect(draft.bodyR2Key).toBe(`mail/bodies/${mailbox.id}/drf_d1.json`);

    // Deleting a draft with body_r2_key enqueues it into r2_cleanup_outbox.
    expect(await mailRepo.deleteDraft(mailbox.id, draft.id)).toBe(true);
    const outboxRow = await db
      .prepare("SELECT r2_key FROM r2_cleanup_outbox WHERE r2_key = ?")
      .bind(`mail/bodies/${mailbox.id}/drf_d1.json`)
      .first<{ r2_key: string }>();
    expect(outboxRow?.r2_key).toBe(`mail/bodies/${mailbox.id}/drf_d1.json`);
  });

  it("enforces attachment lifecycle binding: blocks rebinding from active/sent messages, allows draft/cancelled rebinds", async () => {
    const { user, mailbox } = await makeMailbox(mailRepo, authRepo, "bindcaps");
    const mkStaged = async (name: string, r2Key: string) =>
      mailRepo.insertUploadedAttachment({
        mailboxId: mailbox.id,
        uploadedByUserId: user.id,
        filename: name,
        mimeType: "application/octet-stream",
        sizeBytes: 128,
        r2Key,
        sha256: "sha-" + name,
      });
    const upA = await mkStaged("a.txt", "uploads/bind-a.txt");
    const upB = await mkStaged("b.txt", "uploads/bind-b.txt");
    const target = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "outbound",
      status: "queued",
      fromName: "Bind",
      fromAddress: "bind@bindcaps.tower.local",
      to: ["peer@example.org"],
      subject: "Bind target",
      textBody: "body",
    });

    await expect(
      mailRepo.bindUploadedAttachmentsToMessage(mailbox.id, [upA.id, "uatt_missing"], target.id),
    ).rejects.toThrow(AttachmentBindingError);
    expect(await mailRepo.listMessageAttachments(target.id)).toEqual([]);
    expect((await mailRepo.getUploadedAttachment(upA.id))?.messageId).toBeNull();

    await expect(
      mailRepo.bindUploadedAttachmentsToMessage(mailbox.id, [], target.id),
    ).resolves.toEqual([]);

    const bound = await mailRepo.bindUploadedAttachmentsToMessage(
      mailbox.id,
      [upA.id, upB.id, upA.id, "  "],
      target.id,
    );
    expect(bound.map((a) => a.id).sort()).toEqual([upA.id, upB.id].sort());

    // An attachment already bound to an active queued message cannot be reassigned to another message.
    const secondQueued = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "outbound",
      status: "queued",
      fromName: "Bind",
      fromAddress: "bind@bindcaps.tower.local",
      to: ["peer@example.org"],
      subject: "Second queued",
      textBody: "body2",
    });
    await expect(
      mailRepo.bindUploadedAttachmentsToMessage(mailbox.id, [upA.id, upB.id], secondQueued.id),
    ).rejects.toThrow(AttachmentBindingError);
    expect((await mailRepo.listMessageAttachments(target.id)).map((a) => a.id).sort()).toEqual(
      [upA.id, upB.id].sort(),
    );
    expect(await mailRepo.listMessageAttachments(secondQueued.id)).toEqual([]);

    // Once the holding message transitions to cancelled, rebinding to a new send succeeds.
    await db
      .prepare("UPDATE mail_messages SET status = 'cancelled' WHERE id = ?")
      .bind(target.id)
      .run();
    const rebound = await mailRepo.bindUploadedAttachmentsToMessage(
      mailbox.id,
      [upA.id, upB.id],
      secondQueued.id,
    );
    expect(rebound.map((a) => a.id).sort()).toEqual([upA.id, upB.id].sort());
    expect(rebound.every((a) => a.messageId === secondQueued.id)).toBe(true);
    expect(await mailRepo.listMessageAttachments(target.id)).toEqual([]);

    // Already-bound row on the same target message remains idempotent.
    const preboundTarget = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "outbound",
      status: "queued",
      fromName: "Bind",
      fromAddress: "bind@bindcaps.tower.local",
      to: ["peer@example.org"],
      subject: "Prebound target",
      textBody: "body3",
    });
    const prebound = await mailRepo.insertInboundAttachment({
      id: "att_prebound1",
      messageId: preboundTarget.id,
      filename: "pre.txt",
      mimeType: "text/plain",
      sizeBytes: 64,
      r2Key: "uploads/prebound.txt",
      sha256: "sha-pre",
    });
    await expect(
      mailRepo.bindUploadedAttachmentsToMessage(mailbox.id, [prebound.id], preboundTarget.id),
    ).resolves.toHaveLength(1);
    expect(LT.length).toBe(1);

    const bindErr = await mailRepo
      .bindUploadedAttachmentsToMessage(mailbox.id, ["uatt_missing_x"], target.id)
      .catch((e: unknown) => e);
    expect(bindErr).toBeInstanceOf(AttachmentBindingError);
    expect((bindErr as AttachmentBindingError).status).toBe(422);
    expect((bindErr as AttachmentBindingError).code).toBe("ATTACHMENT_BINDING_FAILED");
  });

  it("commits attachment bindings atomically with createQueuedSendAtomic and createHeldDlpSendAtomic", async () => {
    const { user, mailbox } = await makeMailbox(mailRepo, authRepo, "atomicbind");
    const up1 = await mailRepo.insertUploadedAttachment({
      mailboxId: mailbox.id,
      uploadedByUserId: user.id,
      filename: "doc.pdf",
      mimeType: "application/pdf",
      sizeBytes: 256,
      r2Key: "uploads/atomic-doc.pdf",
      sha256: "sha-doc",
    });

    // Successful queued send binds attachment in the same D1 batch.
    const first = await mailRepo.createQueuedSendAtomic({
      mailboxId: mailbox.id,
      idempotencyKey: "atomic-ok-1",
      fromName: "Sender",
      fromAddress: "atomicbind@atomicbind.tower.local",
      to: ["peer@example.org"],
      subject: "First send",
      textBody: "hello",
      attachmentIds: [up1.id],
    });
    expect(first.boundAttachments?.map((a) => a.id)).toEqual([up1.id]);
    expect((await mailRepo.listMessageAttachments(first.message.id)).map((a) => a.id)).toEqual([
      up1.id,
    ]);

    // Second queued send referencing the same already-bound active attachment rolls back completely.
    await expect(
      mailRepo.createQueuedSendAtomic({
        mailboxId: mailbox.id,
        idempotencyKey: "atomic-conflict-2",
        fromName: "Sender",
        fromAddress: "atomicbind@atomicbind.tower.local",
        to: ["peer@example.org"],
        subject: "Second send conflict",
        textBody: "hello",
        attachmentIds: [up1.id],
      }),
    ).rejects.toThrow(AttachmentBindingError);

    const secondMsg = await db
      .prepare("SELECT id FROM mail_messages WHERE subject = 'Second send conflict'")
      .first();
    const secondJob = await db
      .prepare("SELECT id FROM mail_send_jobs WHERE idempotency_key = 'atomic-conflict-2'")
      .first();
    expect(secondMsg).toBeNull();
    expect(secondJob).toBeNull();
    // First message's attachment remains intact.
    expect((await mailRepo.listMessageAttachments(first.message.id)).map((a) => a.id)).toEqual([
      up1.id,
    ]);

    // Held DLP send with a missing attachment also rolls back completely (zero review/job rows).
    await expect(
      mailRepo.createHeldDlpSendAtomic({
        mailboxId: mailbox.id,
        idempotencyKey: "atomic-dlp-missing",
        fromName: "Sender",
        fromAddress: "atomicbind@atomicbind.tower.local",
        to: ["peer@example.org"],
        subject: "Held missing att",
        textBody: "hello",
        attachmentIds: ["uatt_does_not_exist"],
        submittedByUserId: user.id,
        matchedRules: ["rule-1"],
        contentHash: "hash-missing",
      }),
    ).rejects.toThrow(AttachmentBindingError);
    expect(
      await db.prepare("SELECT id FROM mail_messages WHERE subject = 'Held missing att'").first(),
    ).toBeNull();
    expect(
      await db.prepare("SELECT id FROM dlp_reviews WHERE content_hash = 'hash-missing'").first(),
    ).toBeNull();
  });

  it("enforces mailbox ownership isolation on attachment binding and fences failed outbound jobs", async () => {
    const mailboxA = await makeMailbox(mailRepo, authRepo, "mbxalpha");
    const mailboxB = await makeMailbox(mailRepo, authRepo, "mbxbeta");

    const alphaMsg = await mailRepo.insertMessage({
      mailboxId: mailboxA.mailbox.id,
      direction: "outbound",
      status: "queued",
      fromName: "Alpha",
      fromAddress: "mbxalpha@mbxalpha.tower.local",
      to: ["peer@example.org"],
      subject: "Alpha message",
      textBody: "body",
    });
    const alphaAtt = await mailRepo.insertInboundAttachment({
      id: "att_shared1",
      messageId: alphaMsg.id,
      filename: "report.txt",
      mimeType: "text/plain",
      sizeBytes: 42,
      r2Key: "uploads/alpha-report.txt",
      sha256: "sha-alpha",
    });

    // Attachment rows remain isolated per mailbox; duplicate staged IDs in another mailbox
    // cannot rebind an existing row owned by mailboxA.
    await mailRepo.insertUploadedAttachment({
      id: alphaAtt.id,
      mailboxId: mailboxB.mailbox.id,
      uploadedByUserId: mailboxB.user.id,
      filename: "report.txt",
      mimeType: "text/plain",
      sizeBytes: 42,
      r2Key: "uploads/beta-copy.txt",
      sha256: "sha-beta",
    });
    const betaMsg = await mailRepo.insertMessage({
      mailboxId: mailboxB.mailbox.id,
      direction: "outbound",
      status: "queued",
      fromName: "Beta",
      fromAddress: "mbxbeta@mbxbeta.tower.local",
      to: ["peer@example.org"],
      subject: "Beta message",
      textBody: "body",
    });

    await expect(
      mailRepo.bindUploadedAttachmentsToMessage(mailboxB.mailbox.id, [alphaAtt.id], betaMsg.id),
    ).rejects.toThrow(AttachmentBindingError);

    // Mailbox A's attachment remains unchanged and mailbox B's message has no bound rows.
    const alphaAfter = await mailRepo.listMessageAttachments(alphaMsg.id);
    expect(alphaAfter.map((a) => a.id)).toEqual([alphaAtt.id]);
    expect(alphaAfter[0]?.r2Key).toBe("uploads/alpha-report.txt");
    expect(await mailRepo.listMessageAttachments(betaMsg.id)).toEqual([]);

    // Binding staged uploads onto a message belonging to a different mailbox is refused.
    const betaOwnStaged = await mailRepo.insertUploadedAttachment({
      mailboxId: mailboxB.mailbox.id,
      uploadedByUserId: mailboxB.user.id,
      filename: "own.txt",
      mimeType: "text/plain",
      sizeBytes: 10,
      r2Key: "uploads/beta-own.txt",
      sha256: "sha-own",
    });
    await expect(
      mailRepo.bindUploadedAttachmentsToMessage(
        mailboxB.mailbox.id,
        [betaOwnStaged.id],
        alphaMsg.id,
      ),
    ).rejects.toThrow(AttachmentBindingError);
    expect((await mailRepo.listMessageAttachments(alphaMsg.id)).map((a) => a.id)).toEqual([
      alphaAtt.id,
    ]);

    // Fence helper transitions a queued job + message to failed in one batch; repeat call is a no-op.
    const queued = await mailRepo.createQueuedSendAtomic({
      mailboxId: mailboxB.mailbox.id,
      fromName: "Beta",
      fromAddress: "mbxbeta@mbxbeta.tower.local",
      to: ["peer@example.org"],
      subject: "Fenced send",
      textBody: "body",
    });
    expect(queued.sendJob.status).toBe("queued");
    const fenced = await mailRepo.failOutboundSendForAttachmentBinding(
      mailboxB.mailbox.id,
      queued.message.id,
      queued.sendJob.id,
      "Attachment binding failed: requested 1 attachment(s), bound 0.",
    );
    expect(fenced).toBe(true);
    const jobRow = await db
      .prepare("SELECT status, last_error FROM mail_send_jobs WHERE id = ?")
      .bind(queued.sendJob.id)
      .first<{ status: string; last_error: string | null }>();
    expect(jobRow?.status).toBe("failed");
    expect(jobRow?.last_error).toContain("Attachment binding failed");
    expect((await mailRepo.getMessageById(mailboxB.mailbox.id, queued.message.id))?.status).toBe(
      "failed",
    );
    const fencedAgain = await mailRepo.failOutboundSendForAttachmentBinding(
      mailboxB.mailbox.id,
      queued.message.id,
      queued.sendJob.id,
      "again",
    );
    expect(fencedAgain).toBe(false);
  });

  it("bounds listDrafts and enforces the 500 cap on create only", async () => {
    const { user, mailbox } = await makeMailbox(mailRepo, authRepo, "draftcaps");
    const first = await mailRepo.upsertDraft({
      mailboxId: mailbox.id,
      ownerUserId: user.id,
      subject: "one",
      textBody: "body",
    });
    const second = await mailRepo.upsertDraft({
      mailboxId: mailbox.id,
      ownerUserId: user.id,
      subject: "two",
      textBody: "body",
    });
    const third = await mailRepo.upsertDraft({
      mailboxId: mailbox.id,
      ownerUserId: user.id,
      subject: "three",
      textBody: "body",
    });
    expect((await mailRepo.listDrafts(mailbox.id)).map((d) => d.id).sort()).toEqual(
      [first.id, second.id, third.id].sort(),
    );
    expect((await mailRepo.listDrafts(mailbox.id, 2)).length).toBe(2);
    expect((await mailRepo.listDrafts(mailbox.id, 0)).length).toBe(1);
    const neg = await mailRepo.listDrafts(mailbox.id, -5);
    expect(neg.length).toBe(1);
    expect((await mailRepo.listDrafts(mailbox.id, 99999)).length).toBe(3);
    const insertSql =
      "INSERT INTO mail_drafts (id, mailbox_id, owner_user_id, from_address, to_json, cc_json, bcc_json, subject, text_body, html_body, in_reply_to, references_json, attachment_ids_json, scheduled_at, version, locked, created_at, updated_at) VALUES (?, ?, ?, '', '[]', '[]', '[]', ?, '', NULL, NULL, '[]', '[]', NULL, 1, 0, ?, ?)";
    const stmts = [];
    const now = new Date().toISOString();
    const missingCount = 500 - 3;
    for (let i = 0; i !== missingCount; i++) {
      stmts.push(
        db.prepare(insertSql).bind("drf_fill_" + i, mailbox.id, user.id, "fill " + i, now, now),
      );
    }
    await db.batch(stmts);
    expect((await mailRepo.listDrafts(mailbox.id, 99999)).length).toBe(500);
    await expect(
      mailRepo.upsertDraft({ mailboxId: mailbox.id, ownerUserId: user.id, subject: "overflow" }),
    ).rejects.toThrow(DraftLimitExceededError);
    const upd = await mailRepo.upsertDraft({
      id: first.id,
      mailboxId: mailbox.id,
      ownerUserId: user.id,
      subject: "updated at cap",
    });
    expect(upd.subject).toBe("updated at cap");
  });

  it("purgeMessageAtomic is retry-safe for quota accounting, respects legal holds, and enqueues r2_cleanup_outbox", async () => {
    const { user, mailbox } = await makeMailbox(mailRepo, authRepo, "purgecaps");
    const msg = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "inbound",
      status: "received",
      fromName: "Purge",
      fromAddress: "purge@example.org",
      to: ["purgecaps@purgecaps.tower.local"],
      subject: "Purge me",
      textBody: "hello purge body",
      htmlBody: LT + "p>hi" + LT + "/p>",
      bodyR2Key: "mail/purgecaps/raw.eml",
    });
    await mailRepo.insertInboundAttachment({
      messageId: msg.id,
      filename: "a.bin",
      mimeType: "application/octet-stream",
      sizeBytes: 111,
      r2Key: "mail/purgecaps/a.bin",
      sha256: "sa",
    });
    await mailRepo.insertInboundAttachment({
      messageId: msg.id,
      filename: "b.bin",
      mimeType: "application/octet-stream",
      sizeBytes: 222,
      r2Key: "mail/purgecaps/b.bin",
      sha256: "sb",
    });
    await mailRepo.updateMailbox(mailbox.id, { storageUsedBytes: 10000 });

    // Read-only metadata lookup does not mutate quota.
    const meta = await mailRepo.purgeMessageMetadata(mailbox.id, msg.id);
    expect(meta).not.toBeNull();
    expect(meta?.bodyR2Key).toBe("mail/purgecaps/raw.eml");
    expect(meta?.attachmentR2Keys.slice().sort()).toEqual([
      "mail/purgecaps/a.bin",
      "mail/purgecaps/b.bin",
    ]);
    const expectedReclaimed = msg.sizeBytes + 333;
    expect(meta?.reclaimedBytes).toBe(expectedReclaimed);
    expect((await mailRepo.getMailboxById(mailbox.id))?.storageUsedBytes).toBe(10000);

    // Legal hold blocks atomic purge without mutating quota or enqueuing R2 cleanup.
    const hold = await opsRepo.createLegalHold({
      name: "Hold mailbox",
      scopeType: "mailbox",
      scopeId: mailbox.id,
      createdByUserId: user.id,
    });
    await expect(mailRepo.purgeMessageAtomic(mailbox.id, msg.id)).rejects.toThrow(
      LegalHoldActiveError,
    );
    expect((await mailRepo.getMailboxById(mailbox.id))?.storageUsedBytes).toBe(10000);
    expect(await mailRepo.getMessageById(mailbox.id, msg.id)).not.toBeNull();
    const outboxUnderHold = await db
      .prepare("SELECT COUNT(*) AS c FROM r2_cleanup_outbox")
      .first<{ c: number }>();
    expect(outboxUnderHold?.c ?? 0).toBe(0);

    // Release hold: atomic purge deletes row, decrements quota once, and enqueues all 3 R2 keys.
    await opsRepo.releaseLegalHold(hold.id, user.id, "matter_closed");
    const purged = await mailRepo.purgeMessageAtomic(mailbox.id, msg.id);
    expect(purged.deleted).toBe(true);
    expect(purged.bodyR2Key).toBe("mail/purgecaps/raw.eml");
    expect(purged.attachmentR2Keys.slice().sort()).toEqual([
      "mail/purgecaps/a.bin",
      "mail/purgecaps/b.bin",
    ]);
    expect((await mailRepo.getMailboxById(mailbox.id))?.storageUsedBytes).toBe(
      10000 - expectedReclaimed,
    );
    expect(await mailRepo.getMessageById(mailbox.id, msg.id)).toBeNull();

    const outboxKeys = (
      await db.prepare("SELECT r2_key FROM r2_cleanup_outbox ORDER BY r2_key ASC").all<{
        r2_key: string;
      }>()
    ).results.map((r) => r.r2_key);
    expect(outboxKeys).toEqual([
      "mail/purgecaps/a.bin",
      "mail/purgecaps/b.bin",
      "mail/purgecaps/raw.eml",
    ]);

    // Retrying purge on an already-deleted message is a no-op and never double-subtracts quota.
    const retryPurge = await mailRepo.purgeMessageAtomic(mailbox.id, msg.id);
    expect(retryPurge.deleted).toBe(false);
    expect((await mailRepo.getMailboxById(mailbox.id))?.storageUsedBytes).toBe(
      10000 - expectedReclaimed,
    );

    // Quota decrement clamps at 0 when message size exceeds stored usage.
    const msg2 = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "inbound",
      status: "received",
      fromName: "Purge",
      fromAddress: "purge@example.org",
      to: ["purgecaps@purgecaps.tower.local"],
      subject: "Clamp me",
      textBody: "x".repeat(500),
    });
    await mailRepo.updateMailbox(mailbox.id, { storageUsedBytes: 10 });
    const purged2 = await mailRepo.purgeMessageAtomic(mailbox.id, msg2.id);
    expect(purged2.deleted).toBe(true);
    expect((await mailRepo.getMailboxById(mailbox.id))?.storageUsedBytes).toBe(0);
  });

  it("retention pruning queries use timestamp indexes on provider_feedback_events and mail_soft_bounces", async () => {
    const fbPlan = await db
      .prepare(
        "EXPLAIN QUERY PLAN SELECT rowid FROM provider_feedback_events WHERE received_at < ? ORDER BY received_at ASC LIMIT 500",
      )
      .bind("2025-01-01T00:00:00.000Z")
      .all<{ detail: string }>();
    expect(
      fbPlan.results.some((r) => r.detail.includes("idx_provider_feedback_events_received")),
    ).toBe(true);

    const sbPlan = await db
      .prepare(
        "EXPLAIN QUERY PLAN SELECT rowid FROM mail_soft_bounces WHERE recorded_at < ? ORDER BY recorded_at ASC LIMIT 500",
      )
      .bind("2025-01-01T00:00:00.000Z")
      .all<{ detail: string }>();
    expect(sbPlan.results.some((r) => r.detail.includes("idx_mail_soft_bounces_recorded"))).toBe(
      true,
    );
  });

  it("purgeMessageAtomic derives cleanup keys and reclaimed quota strictly from the live transactional snapshot", async () => {
    const { user, mailbox } = await makeMailbox(mailRepo, authRepo, "purgesnap");
    const staged = await mailRepo.insertUploadedAttachment({
      mailboxId: mailbox.id,
      uploadedByUserId: user.id,
      filename: "shared.bin",
      mimeType: "application/octet-stream",
      sizeBytes: 4000,
      r2Key: "uploads/snap-shared.bin",
      sha256: "sha-snap",
    });

    const draftMsg = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "outbound",
      status: "draft",
      fromName: "Snap",
      fromAddress: "purgesnap@purgesnap.tower.local",
      to: ["peer@example.org"],
      subject: "Draft original",
      textBody: "x".repeat(500),
      bodyR2Key: `mail/bodies/${mailbox.id}/msg_draft.json`,
    });
    await mailRepo.bindUploadedAttachmentsToMessage(mailbox.id, [staged.id], draftMsg.id);

    const activeMsg = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "outbound",
      status: "queued",
      fromName: "Snap",
      fromAddress: "purgesnap@purgesnap.tower.local",
      to: ["peer@example.org"],
      subject: "Active resend",
      textBody: "y".repeat(500),
    });

    // Rebind attachment from draftMsg onto activeMsg before purging draftMsg.
    await mailRepo.bindUploadedAttachmentsToMessage(mailbox.id, [staged.id], activeMsg.id);
    await mailRepo.updateMailbox(mailbox.id, { storageUsedBytes: 10000 });

    const purged = await mailRepo.purgeMessageAtomic(mailbox.id, draftMsg.id);
    expect(purged.deleted).toBe(true);
    expect(purged.bodyR2Key).toBe(`mail/bodies/${mailbox.id}/msg_draft.json`);
    expect(purged.attachmentR2Keys).toEqual([]);
    expect(purged.reclaimedBytes).toBe(draftMsg.sizeBytes);
    expect((await mailRepo.getMailboxById(mailbox.id))?.storageUsedBytes).toBe(
      10000 - draftMsg.sizeBytes,
    );

    const outboxKeys = (
      await db.prepare("SELECT r2_key FROM r2_cleanup_outbox ORDER BY r2_key ASC").all<{
        r2_key: string;
      }>()
    ).results.map((r) => r.r2_key);
    expect(outboxKeys).toEqual([`mail/bodies/${mailbox.id}/msg_draft.json`]);
    expect(outboxKeys).not.toContain("uploads/snap-shared.bin");
  });

  it("upsertDraft metadata-only update preserves live body columns and body_r2_key without enqueuing cleanup", async () => {
    const { user, mailbox } = await makeMailbox(mailRepo, authRepo, "draftmeta");
    const created = await mailRepo.upsertDraft({
      mailboxId: mailbox.id,
      ownerUserId: user.id,
      fromAddress: "draftmeta@draftmeta.tower.local",
      to: ["peer@example.org"],
      subject: "Initial",
      textBody: "initial preview",
      bodyR2Key: `mail/bodies/${mailbox.id}/drf_meta/bver_v1.json`,
    });

    // Advance live row to v2 in D1, then apply a metadata-only update (no textBody/htmlBody/bodyR2Key).
    await mailRepo.upsertDraft({
      id: created.id,
      mailboxId: mailbox.id,
      ownerUserId: user.id,
      textBody: "updated preview v2",
      bodyR2Key: `mail/bodies/${mailbox.id}/drf_meta/bver_v2.json`,
    });
    await db.prepare("DELETE FROM r2_cleanup_outbox").run();

    const metaUpdated = await mailRepo.upsertDraft({
      id: created.id,
      mailboxId: mailbox.id,
      ownerUserId: user.id,
      subject: "Subject Changed Only",
    });

    expect(metaUpdated.subject).toBe("Subject Changed Only");
    expect(metaUpdated.textBody).toBe("updated preview v2");
    expect(metaUpdated.bodyR2Key).toBe(`mail/bodies/${mailbox.id}/drf_meta/bver_v2.json`);
    expect(
      await mailRepo.isBodyR2KeyReferenced(`mail/bodies/${mailbox.id}/drf_meta/bver_v2.json`),
    ).toBe(true);
    expect(
      await mailRepo.isBodyR2KeyReferenced(`mail/bodies/${mailbox.id}/drf_meta/bver_v1.json`),
    ).toBe(false);

    const outboxAfterMeta = (
      await db.prepare("SELECT r2_key FROM r2_cleanup_outbox").all<{ r2_key: string }>()
    ).results;
    expect(outboxAfterMeta).toEqual([]);
  });

  it("metadata-only updateMessage preserves legacy >256 KiB inline bodies when body_r2_key is NULL", async () => {
    const { mailbox } = await makeMailbox(mailRepo, authRepo, "legacymeta");
    const legacyTail = "LEGACY_INLINE_TAIL_PRESERVED_555";
    const legacyText = "a".repeat(LIMIT + 4096) + legacyTail;
    const legacyHtml = `<p>${"b".repeat(LIMIT + 4096)}${legacyTail}</p>`;
    const now = new Date().toISOString();

    await db
      .prepare(
        `INSERT INTO mail_messages (
          id, mailbox_id, thread_id, direction, status, from_name, from_address,
          to_json, cc_json, bcc_json, subject, snippet, text_body, html_body,
          has_remote_images, body_r2_key, size_bytes, read, starred, draft, answered, forwarded,
          spam_score, spam_verdict, spam_reasons_json, auth_spf, auth_dkim, auth_dmarc,
          received_at, updated_at, version
        ) VALUES (?, ?, ?, 'inbound', 'received', 'Legacy', 'legacy@example.org',
          '["user@example.org"]', '[]', '[]', 'Legacy Large', 'snippet', ?, ?,
          0, NULL, ?, 0, 0, 0, 0, 0, 0, 'inbox', '[]', 'none', 'none', 'none', ?, ?, 1)`,
      )
      .bind(
        "msg_legacy_large",
        mailbox.id,
        "thr_legacy_large",
        legacyText,
        legacyHtml,
        legacyText.length + legacyHtml.length,
        now,
        now,
      )
      .run();

    const updated = await mailRepo.updateMessage(mailbox.id, "msg_legacy_large", {
      read: true,
      starred: true,
      status: "trashed",
    });

    expect(updated).not.toBeNull();
    expect(updated?.read).toBe(true);
    expect(updated?.starred).toBe(true);
    expect(updated?.status).toBe("trashed");
    expect(updated?.textBody).toBe(legacyText);
    expect(updated?.htmlBody).toBe(legacyHtml);
  });

  it("createQueuedSendAtomic and createHeldDlpSendAtomic charge storage_used_bytes matching purgeMessageAtomic reclamation", async () => {
    const { user, mailbox } = await makeMailbox(mailRepo, authRepo, "outquota");
    await mailRepo.updateMailbox(mailbox.id, { storageUsedBytes: 5000 });

    const queued = await mailRepo.createQueuedSendAtomic({
      mailboxId: mailbox.id,
      fromName: "Quota",
      fromAddress: "outquota@outquota.tower.local",
      to: ["peer@example.org"],
      subject: "Queued quota test",
      textBody: "q".repeat(1200),
    });
    expect((await mailRepo.getMailboxById(mailbox.id))?.storageUsedBytes).toBe(
      5000 + queued.message.sizeBytes,
    );

    const held = await mailRepo.createHeldDlpSendAtomic({
      mailboxId: mailbox.id,
      submittedByUserId: user.id,
      fromName: "Quota",
      fromAddress: "outquota@outquota.tower.local",
      to: ["peer@example.org"],
      subject: "Held quota test",
      textBody: "h".repeat(1800),
      matchedRules: ["rule-1"],
      contentHash: "hash-quota-1",
    });
    expect((await mailRepo.getMailboxById(mailbox.id))?.storageUsedBytes).toBe(
      5000 + queued.message.sizeBytes + held.message.sizeBytes,
    );

    await mailRepo.purgeMessageAtomic(mailbox.id, queued.message.id);
    await mailRepo.purgeMessageAtomic(mailbox.id, held.message.id);
    expect((await mailRepo.getMailboxById(mailbox.id))?.storageUsedBytes).toBe(5000);
  });

  it("upsertDraft enforces the 500-draft cap atomically under concurrent inserts at 499 -> 500", async () => {
    const { user, mailbox } = await makeMailbox(mailRepo, authRepo, "draftcap");
    const now = new Date().toISOString();
    const seedStmts = [];
    for (let i = 0; i < 499; i++) {
      seedStmts.push(
        db
          .prepare(
            `INSERT INTO mail_drafts (
              id, mailbox_id, owner_user_id, from_address, to_json, cc_json, bcc_json,
              subject, text_body, html_body, body_r2_key, in_reply_to, references_json,
              attachment_ids_json, scheduled_at, version, locked, created_at, updated_at
            ) VALUES (?, ?, ?, 'a@b.test', '[]', '[]', '[]', 's', '', NULL, NULL, NULL, '[]', '[]', NULL, 1, 0, ?, ?)`,
          )
          .bind(`drf_seed_${i}`, mailbox.id, user.id, now, now),
      );
    }
    await db.batch(seedStmts);

    const outcomes = await Promise.allSettled(
      Array.from({ length: 5 }, (_, idx) =>
        mailRepo.upsertDraft({
          mailboxId: mailbox.id,
          ownerUserId: user.id,
          fromAddress: "a@b.test",
          subject: `Concurrent ${idx}`,
          textBody: "body",
        }),
      ),
    );

    const fulfilled = outcomes.filter((o) => o.status === "fulfilled");
    const rejected = outcomes.filter((o) => o.status === "rejected");
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(4);
    for (const r of rejected) {
      expect(r.status === "rejected" && r.reason instanceof DraftLimitExceededError).toBe(true);
    }

    const totalRow = await db
      .prepare("SELECT COUNT(*) AS total FROM mail_drafts WHERE mailbox_id = ?")
      .bind(mailbox.id)
      .first<{ total: number }>();
    expect(totalRow?.total).toBe(500);
  });

  it("insertInboundAttachmentsAtomic rejects mismatched mailbox ownership and rolls back partial mid-batch failures", async () => {
    const { mailbox: mbxA } = await makeMailbox(mailRepo, authRepo, "attown-a");
    const { mailbox: mbxB } = await makeMailbox(mailRepo, authRepo, "attown-b");

    const msgA = await mailRepo.insertMessage({
      mailboxId: mbxA.id,
      direction: "inbound",
      status: "received",
      fromName: "Sender",
      fromAddress: "s@example.org",
      to: ["attown-a@attown-a.tower.local"],
      subject: "Owner Test",
      textBody: "body",
    });

    await mailRepo.updateMailbox(mbxA.id, { storageUsedBytes: 4000 });
    await mailRepo.updateMailbox(mbxB.id, { storageUsedBytes: 7000 });

    // Mismatched mailboxId must abort the entire batch without inserting attachments or charging quota.
    await expect(
      mailRepo.insertInboundAttachmentsAtomic(mbxB.id, msgA.id, [
        {
          filename: "wrong-owner.bin",
          mimeType: "application/octet-stream",
          sizeBytes: 1500,
          r2Key: "mail/att/wrong-owner.bin",
        },
      ]),
    ).rejects.toThrow();

    expect(await mailRepo.listMessageAttachments(msgA.id)).toEqual([]);
    expect((await mailRepo.getMailboxById(mbxA.id))?.storageUsedBytes).toBe(4000);
    expect((await mailRepo.getMailboxById(mbxB.id))?.storageUsedBytes).toBe(7000);

    // Real SQLite mid-batch failure (duplicate id on 2nd attachment) rolls back the 1st attachment and quota charge.
    await expect(
      mailRepo.insertInboundAttachmentsAtomic(mbxA.id, msgA.id, [
        {
          id: "att_dup_rollback",
          filename: "first.bin",
          mimeType: "application/octet-stream",
          sizeBytes: 1100,
          r2Key: "mail/att/first.bin",
        },
        {
          id: "att_dup_rollback",
          filename: "second.bin",
          mimeType: "application/octet-stream",
          sizeBytes: 2200,
          r2Key: "mail/att/second.bin",
        },
      ]),
    ).rejects.toThrow();

    expect(await mailRepo.listMessageAttachments(msgA.id)).toEqual([]);
    expect((await mailRepo.getMailboxById(mbxA.id))?.storageUsedBytes).toBe(4000);
  });

  it("expandDistributionList counts resolved unique recipients after mailbox/email deduplication", async () => {
    const { user, domain } = await makeMailbox(mailRepo, authRepo, "dl-dedup");
    const members: Array<{ memberType: "mailbox" | "external"; memberValue: string }> = [];
    for (let i = 0; i < 26; i++) {
      const mbx = await mailRepo.createMailbox({
        domainId: domain.id,
        ownerUserId: user.id,
        localPart: `member${i}`,
        displayName: `Member ${i}`,
      });
      members.push({ memberType: "mailbox", memberValue: mbx.id });
      members.push({ memberType: "external", memberValue: `member${i}@${domain.hostname}` });
    }

    await mailRepo.createDistributionList({
      ownerUserId: user.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "dedup26",
      displayName: "Dedup 26",
      members,
    });

    const expanded = await mailRepo.expandDistributionList(`dedup26@${domain.hostname}`);
    expect(expanded.totalRecipientCount).toBe(26);
    expect(expanded.truncated).toBe(false);
    expect(expanded.emails).toHaveLength(26);

    const overCapMembers = Array.from({ length: 51 }, (_, i) => ({
      memberType: "external" as const,
      memberValue: `ext${i}@example.org`,
    }));
    await mailRepo.createDistributionList({
      ownerUserId: user.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "over51",
      displayName: "Over 51",
      members: overCapMembers,
    });
    const overExpanded = await mailRepo.expandDistributionList(`over51@${domain.hostname}`);
    expect(overExpanded.totalRecipientCount).toBe(51);
    expect(overExpanded.truncated).toBe(true);
    expect(overExpanded.emails).toHaveLength(50);

    // Five overlapping nested lists sharing the same 50 recipients (250 raw member rows)
    // deduplicate before hitting the raw candidate cap and resolve cleanly without truncation.
    const shared50 = Array.from({ length: 50 }, (_, i) => ({
      memberType: "external" as const,
      memberValue: `shared${i}@example.org`,
    }));
    const nestedMembers: Array<{ memberType: "list"; memberValue: string }> = [];
    for (let g = 0; g < 5; g++) {
      const sub = await mailRepo.createDistributionList({
        ownerUserId: user.id,
        domainId: domain.id,
        domainHostname: domain.hostname,
        localPart: `overlap-sub-${g}`,
        displayName: `Overlap Sub ${g}`,
        members: shared50,
      });
      nestedMembers.push({ memberType: "list", memberValue: sub.id });
    }
    await mailRepo.createDistributionList({
      ownerUserId: user.id,
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "overlap-parent",
      displayName: "Overlap Parent",
      members: nestedMembers,
    });

    const overlapExpanded = await mailRepo.expandDistributionList(
      `overlap-parent@${domain.hostname}`,
    );
    expect(overlapExpanded.totalRecipientCount).toBe(50);
    expect(overlapExpanded.truncated).toBe(false);
    expect(overlapExpanded.emails).toHaveLength(50);
  });
});
