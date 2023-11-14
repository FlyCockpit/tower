import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  AuthRepository,
  applyInitialMigration,
  createLocalD1Database,
  type LocalD1Database,
  MailRepository,
} from "./index.ts";
import { AttachmentBindingError, DraftLimitExceededError } from "./repositories/mail-repo.ts";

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

  beforeEach(async () => {
    db = createLocalD1Database();
    await applyInitialMigration(db);
    authRepo = new AuthRepository(db);
    mailRepo = new MailRepository(db);
  });

  afterEach(() => {
    db.close();
  });

  it("caps inline bodies on insert and update, keeps full size_bytes, caps FTS", async () => {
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

  it("caps queued and DLP-held sends", async () => {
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
    });
    expect(enc.encode(queued.message.textBody).byteLength).toBe(LIMIT);
    expect(enc.encode(queued.message.htmlBody ?? "").byteLength).toBe(LIMIT);
    expect(queued.message.sizeBytes).toBe(enc.encode(bigText + bigHtml).byteLength);
    const held = await mailRepo.createHeldDlpSendAtomic({
      mailboxId: mailbox.id,
      fromName: "Sender",
      fromAddress: "sender@sendcaps.tower.local",
      to: ["peer@example.org"],
      subject: "Held big",
      textBody: bigText,
      htmlBody: bigHtml,
      submittedByUserId: user.id,
      matchedRules: ["rule-1"],
      contentHash: "hash-held-big",
    });
    expect(enc.encode(held.message.textBody).byteLength).toBe(LIMIT);
    expect(enc.encode(held.message.htmlBody ?? "").byteLength).toBe(LIMIT);
  });

  it("bind fails openly on mismatch and passes legit rebinds and prebound rows", async () => {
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
    const resent = await mailRepo.insertMessage({
      mailboxId: mailbox.id,
      direction: "outbound",
      status: "queued",
      fromName: "Bind",
      fromAddress: "bind@bindcaps.tower.local",
      to: ["peer@example.org"],
      subject: "Bind resent",
      textBody: "body2",
    });
    const rebound = await mailRepo.bindUploadedAttachmentsToMessage(
      mailbox.id,
      [upA.id, upB.id],
      resent.id,
    );
    expect(rebound.map((a) => a.id).sort()).toEqual([upA.id, upB.id].sort());
    expect(rebound.every((a) => a.messageId === resent.id)).toBe(true);
    expect(await mailRepo.listMessageAttachments(target.id)).toEqual([]);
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

    // Error contract: typed errors carry clean client statuses (never a generic 500).
    const bindErr = await mailRepo
      .bindUploadedAttachmentsToMessage(mailbox.id, ["uatt_missing_x"], target.id)
      .catch((e: unknown) => e);
    expect(bindErr).toBeInstanceOf(AttachmentBindingError);
    expect((bindErr as AttachmentBindingError).status).toBe(422);
    expect((bindErr as AttachmentBindingError).code).toBe("ATTACHMENT_BINDING_FAILED");
  });

  it("refuses cross-mailbox attachment theft and cross-mailbox targets, fence flips queued jobs", async () => {
    const victim = await makeMailbox(mailRepo, authRepo, "victimmbx");
    const attacker = await makeMailbox(mailRepo, authRepo, "attackmbx");

    const victimMsg = await mailRepo.insertMessage({
      mailboxId: victim.mailbox.id,
      direction: "outbound",
      status: "queued",
      fromName: "Victim",
      fromAddress: "victim@victimmbx.tower.local",
      to: ["peer@example.org"],
      subject: "Victim holds the file",
      textBody: "body",
    });
    const victimAtt = await mailRepo.insertInboundAttachment({
      id: "att_shared1",
      messageId: victimMsg.id,
      filename: "secret.txt",
      mimeType: "text/plain",
      sizeBytes: 42,
      r2Key: "uploads/victim-secret.txt",
      sha256: "sha-victim",
    });

    // Attacker stages THE SAME id under their own mailbox (staged-count check alone
    // would pass), then tries to bind it onto their own message.
    await mailRepo.insertUploadedAttachment({
      id: victimAtt.id,
      mailboxId: attacker.mailbox.id,
      uploadedByUserId: attacker.user.id,
      filename: "secret.txt",
      mimeType: "text/plain",
      sizeBytes: 42,
      r2Key: "uploads/attacker-copy.txt",
      sha256: "sha-attacker",
    });
    const attackerMsg = await mailRepo.insertMessage({
      mailboxId: attacker.mailbox.id,
      direction: "outbound",
      status: "queued",
      fromName: "Attacker",
      fromAddress: "attacker@attackmbx.tower.local",
      to: ["peer@example.org"],
      subject: "Trying to steal",
      textBody: "body",
    });

    await expect(
      mailRepo.bindUploadedAttachmentsToMessage(
        attacker.mailbox.id,
        [victimAtt.id],
        attackerMsg.id,
      ),
    ).rejects.toThrow(AttachmentBindingError);

    // Victim row untouched: still attached to the victim message, attacker got nothing.
    const victimAfter = await mailRepo.listMessageAttachments(victimMsg.id);
    expect(victimAfter.map((a) => a.id)).toEqual([victimAtt.id]);
    expect(victimAfter[0]?.r2Key).toBe("uploads/victim-secret.txt");
    expect(await mailRepo.listMessageAttachments(attackerMsg.id)).toEqual([]);

    // Binding onto ANOTHER mailbox's message is refused even with own staged files.
    const ownStaged = await mailRepo.insertUploadedAttachment({
      mailboxId: attacker.mailbox.id,
      uploadedByUserId: attacker.user.id,
      filename: "own.txt",
      mimeType: "text/plain",
      sizeBytes: 10,
      r2Key: "uploads/attacker-own.txt",
      sha256: "sha-own",
    });
    await expect(
      mailRepo.bindUploadedAttachmentsToMessage(attacker.mailbox.id, [ownStaged.id], victimMsg.id),
    ).rejects.toThrow(AttachmentBindingError);
    expect((await mailRepo.listMessageAttachments(victimMsg.id)).map((a) => a.id)).toEqual([
      victimAtt.id,
    ]);

    // Fence helper: a queued job + message flip to failed in one batch so the outbox
    // sweep can never send them; a second fencing attempt is a no-op (returns false).
    const queued = await mailRepo.createQueuedSendAtomic({
      mailboxId: attacker.mailbox.id,
      fromName: "Attacker",
      fromAddress: "attacker@attackmbx.tower.local",
      to: ["peer@example.org"],
      subject: "Doomed send",
      textBody: "body",
    });
    expect(queued.sendJob.status).toBe("queued");
    const fenced = await mailRepo.failOutboundSendForAttachmentBinding(
      attacker.mailbox.id,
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
    expect((await mailRepo.getMessageById(attacker.mailbox.id, queued.message.id))?.status).toBe(
      "failed",
    );
    const fencedAgain = await mailRepo.failOutboundSendForAttachmentBinding(
      attacker.mailbox.id,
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

  it("purgeMessageMetadata returns keys and size, decrements clamped, no row delete", async () => {
    const { mailbox } = await makeMailbox(mailRepo, authRepo, "purgecaps");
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
    const meta = await mailRepo.purgeMessageMetadata(mailbox.id, msg.id);
    expect(meta).not.toBeNull();
    expect(meta?.bodyR2Key).toBe("mail/purgecaps/raw.eml");
    expect(meta?.attachmentR2Keys.slice().sort()).toEqual([
      "mail/purgecaps/a.bin",
      "mail/purgecaps/b.bin",
    ]);
    const expectedReclaimed = msg.sizeBytes + 333;
    expect(meta?.reclaimedBytes).toBe(expectedReclaimed);
    const afterDec = await mailRepo.getMailboxById(mailbox.id);
    expect(afterDec?.storageUsedBytes).toBe(10000 - expectedReclaimed);
    expect(await mailRepo.getMessageById(mailbox.id, msg.id)).not.toBeNull();
    await mailRepo.updateMailbox(mailbox.id, { storageUsedBytes: 10 });
    const meta2 = await mailRepo.purgeMessageMetadata(mailbox.id, msg.id);
    expect(meta2?.attachmentR2Keys.length).toBe(2);
    const afterClamp = await mailRepo.getMailboxById(mailbox.id);
    expect(afterClamp?.storageUsedBytes).toBe(0);
    expect(await mailRepo.purgeMessageMetadata(mailbox.id, "msg_missing")).toBeNull();
    expect(await mailRepo.purgeMessageMetadata("mbx_missing", msg.id)).toBeNull();
    expect(await mailRepo.deleteMessage(mailbox.id, msg.id)).toBe(true);
    expect(await mailRepo.getMessageById(mailbox.id, msg.id)).toBeNull();
  });
});
