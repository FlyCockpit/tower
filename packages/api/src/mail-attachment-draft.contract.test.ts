import {
  createLocalD1Database,
  DraftLimitExceededError,
  MailRepository,
  MemoryR2Bucket,
  seedDemoWorkspace,
} from "@tower/db";
import { describe, expect, it } from "vitest";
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

describe("mail send atomic attachment binding + draft cap contract", () => {
  it("queued send: conflicting attachment fails atomically with 422 ATTACHMENT_BINDING_FAILED and commits zero queued jobs", async () => {
    const { db, api, mailRepo, mailboxId } = await setupEnv();
    const staged = await stageUpload(mailRepo, mailboxId, "uploads/atomic-queued.txt", "file.txt");

    // First send atomically commits and binds the staged attachment.
    const first = await api.request(BASE + "/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "atomic-first-1" },
      body: JSON.stringify({
        mailboxId,
        to: ["peer@example.org"],
        subject: "First send",
        text: "body",
        attachmentIds: [staged.id],
      }),
    });
    expect(first.status).toBe(201);
    const firstJson = (await first.json()) as { messageId: string };
    expect((await mailRepo.listMessageAttachments(firstJson.messageId)).map((a) => a.id)).toEqual([
      staged.id,
    ]);

    // Second send reusing the same attachment already bound to an active queued message
    // fails atomically inside the D1 batch with 422 and commits zero message/job rows.
    const res = await api.request(BASE + "/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "atomic-conflict-2" },
      body: JSON.stringify({
        mailboxId,
        to: ["peer@example.org"],
        subject: "Atomic conflict send",
        text: "body",
        attachmentIds: [staged.id],
      }),
    });

    expect(res.status).toBe(422);
    const body = (await res.json()) as { code?: string; requestedCount?: number };
    expect(body.code).toBe("ATTACHMENT_BINDING_FAILED");
    expect(body.requestedCount).toBe(1);

    const conflictMsg = await db
      .prepare("SELECT id, status FROM mail_messages WHERE mailbox_id = ? AND subject = ?")
      .bind(mailboxId, "Atomic conflict send")
      .first<{ id: string; status: string }>();
    expect(conflictMsg).toBeNull();

    const conflictJob = await db
      .prepare("SELECT id, status FROM mail_send_jobs WHERE idempotency_key = ?")
      .bind("atomic-conflict-2")
      .first<{ id: string; status: string }>();
    expect(conflictJob).toBeNull();

    // First message's attachment remains intact.
    expect((await mailRepo.listMessageAttachments(firstJson.messageId)).map((a) => a.id)).toEqual([
      staged.id,
    ]);

    // Retrying the conflicting request still returns 422 and never queues a job.
    const retry = await api.request(BASE + "/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "atomic-conflict-2" },
      body: JSON.stringify({
        mailboxId,
        to: ["peer@example.org"],
        subject: "Atomic conflict send",
        text: "body",
        attachmentIds: [staged.id],
      }),
    });
    expect(retry.status).toBe(422);
    const jobAfter = await db
      .prepare("SELECT id FROM mail_send_jobs WHERE idempotency_key = ?")
      .bind("atomic-conflict-2")
      .first();
    expect(jobAfter).toBeNull();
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
