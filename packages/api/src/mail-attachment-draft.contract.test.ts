import {
  AttachmentBindingError,
  createLocalD1Database,
  DraftLimitExceededError,
  MailRepository,
  MemoryR2Bucket,
  seedDemoWorkspace,
} from "@tower/db";
import { describe, expect, it, vi } from "vitest";
import { createTowerApi } from "./index.ts";

const BASE = "https://tower.example.com";

async function setupEnv() {
  const db = createLocalD1Database({ migrate: true });
  await seedDemoWorkspace(db);
  const api = createTowerApi(() => ({}), {
    db,
    buckets: { MAIL_BUCKET: new MemoryR2Bucket() },
  });
  const mailRepo = new MailRepository(db);
  const mailboxId = "mbx_demo_admin";
  return { db, api, mailRepo, mailboxId };
}

async function stageUpload(
  mailRepo: MailRepository,
  mailboxId: string,
  r2Key: string,
  filename: string,
) {
  const mbx = await mailRepo.getMailboxById(mailboxId);
  if (!mbx) throw new Error("demo mailbox missing");
  return mailRepo.insertUploadedAttachment({
    mailboxId,
    uploadedByUserId: mbx.ownerUserId,
    filename,
    mimeType: "text/plain",
    sizeBytes: 12,
    r2Key,
    sha256: "sha-" + r2Key,
  });
}

async function fillDraftsToCap(
  mailboxId: string,
  ownerUserId: string,
  db: ReturnType<typeof createLocalD1Database>,
) {
  const insertSql =
    "INSERT INTO mail_drafts (id, mailbox_id, owner_user_id, from_address, to_json, cc_json, bcc_json, subject, text_body, html_body, in_reply_to, references_json, attachment_ids_json, scheduled_at, version, locked, created_at, updated_at) VALUES (?, ?, ?, '', '[]', '[]', '[]', ?, '', NULL, NULL, '[]', '[]', NULL, 1, 0, ?, ?)";
  const now = new Date().toISOString();
  const stmts = [];
  for (let i = 0; i !== 500; i++) {
    stmts.push(
      db.prepare(insertSql).bind("drf_cap_" + i, mailboxId, ownerUserId, "cap " + i, now, now),
    );
  }
  await db.batch(stmts);
}

describe("mail send attachment binding fence + draft cap contract", () => {
  it("queued send: bind failure returns 422 ATTACHMENT_BINDING_FAILED and fences job+message to failed", async () => {
    const { db, api, mailRepo, mailboxId } = await setupEnv();
    const staged = await stageUpload(mailRepo, mailboxId, "uploads/fence-queued.txt", "fence.txt");

    const spy = vi
      .spyOn(mailRepo, "bindUploadedAttachmentsToMessage")
      .mockRejectedValueOnce(new AttachmentBindingError(1, 0));

    // Repositories are constructed per-request inside the runtime; patch the class
    // prototype instead so the handler path observes the injected failure.
    spy.mockRestore();
    const protoSpy = vi
      .spyOn(MailRepository.prototype, "bindUploadedAttachmentsToMessage")
      .mockRejectedValueOnce(new AttachmentBindingError(1, 0));

    const res = await api.request(BASE + "/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "fence-queued-1" },
      body: JSON.stringify({
        mailboxId,
        to: ["peer@example.org"],
        subject: "Fence queued",
        text: "body",
        attachmentIds: [staged.id],
      }),
    });
    protoSpy.mockRestore();

    expect(res.status).toBe(422);
    const body = (await res.json()) as { code?: string; requestedCount?: number };
    expect(body.code).toBe("ATTACHMENT_BINDING_FAILED");
    expect(body.requestedCount).toBe(1);

    const msgRow = await db
      .prepare("SELECT id, status FROM mail_messages WHERE mailbox_id = ? AND subject = ?")
      .bind(mailboxId, "Fence queued")
      .first<{ id: string; status: string }>();
    expect(msgRow?.status).toBe("failed");

    const jobRow = await db
      .prepare("SELECT status, last_error FROM mail_send_jobs WHERE message_id = ?")
      .bind(msgRow?.id)
      .first<{ status: string; last_error: string | null }>();
    expect(jobRow?.status).toBe("failed");
    expect(jobRow?.last_error).toContain("Attachment binding failed");

    // Retry with the same idempotency key replays the stored response; the fenced
    // failed job must remain non-sendable (never queued again).
    const retry = await api.request(BASE + "/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "fence-queued-1" },
      body: JSON.stringify({
        mailboxId,
        to: ["peer@example.org"],
        subject: "Fence queued",
        text: "body",
        attachmentIds: [staged.id],
      }),
    });
    expect([200, 201, 202, 409, 422]).toContain(retry.status);
    const jobAfter = await db
      .prepare("SELECT status FROM mail_send_jobs WHERE message_id = ?")
      .bind(msgRow?.id)
      .first<{ status: string }>();
    expect(jobAfter?.status).not.toBe("queued");
  });

  it("draft cap: POST /api/v1/mail/drafts at 500 returns 507 DRAFT_LIMIT_EXCEEDED; updating existing still works", async () => {
    const { db, api, mailRepo, mailboxId } = await setupEnv();
    const mbx = await mailRepo.getMailboxById(mailboxId);
    if (!mbx) throw new Error("demo mailbox missing");
    await fillDraftsToCap(mailboxId, mbx.ownerUserId, db);

    const res = await api.request(BASE + "/api/v1/mail/drafts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId,
        to: ["peer@example.org"],
        subject: "overflow draft",
        text: "body",
      }),
    });
    expect(res.status).toBe(507);
    const body = (await res.json()) as { code?: string; limit?: number };
    expect(body.code).toBe("DRAFT_LIMIT_EXCEEDED");
    expect(body.limit).toBe(500);

    // Direct DB contract: the typed error carries status 507.
    const direct = await mailRepo
      .upsertDraft({ mailboxId, ownerUserId: mbx.ownerUserId, subject: "overflow direct" })
      .catch((e: unknown) => e);
    expect(direct).toBeInstanceOf(DraftLimitExceededError);
    expect((direct as DraftLimitExceededError).status).toBe(507);

    // Update at cap remains allowed through the HTTP route.
    const upd = await api.request(BASE + "/api/v1/mail/drafts/drf_cap_0", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mailboxId, subject: "updated at cap" }),
    });
    expect(upd.status).toBe(200);
  });
});
