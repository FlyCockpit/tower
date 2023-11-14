import { createItipInvitation } from "@tower/core";
import {
  createLocalD1Database,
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
  const mailBucket = new MemoryR2Bucket();
  const api = createTowerApi(() => ({}), { db, buckets: { MAIL_BUCKET: mailBucket } });
  const mailRepo = new MailRepository(db);
  return { db, api, mailRepo, mailBucket, mailboxId: "mbx_demo_admin" };
}
function sendReq(mailboxId: string, key: string, extra: Record<string, unknown> = {}) {
  return {
    method: "POST",
    headers: { "Content-Type": "application/json", "Idempotency-Key": key },
    body: JSON.stringify({
      mailboxId,
      to: ["peer@example.org"],
      subject: "Hygiene",
      text: "body",
      ...extra,
    }),
  };
}
describe("mail hygiene wave2", () => {
  it("1 outbound disabled blocks send", async () => {
    const { db, api, mailRepo, mailboxId } = await setupEnv();
    const mbx = await mailRepo.getMailboxById(mailboxId);
    if (!mbx) throw new Error("missing");
    await mailRepo.updateDomain(mbx.domainId, { outboundEnabled: false });
    const res = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-out-1"),
    );
    expect(res.status).toBe(403);
    expect(((await res.json()) as { code?: string }).code).toBe("DOMAIN_OUTBOUND_DISABLED");
    const cnt = await db
      .prepare("SELECT COUNT(*) AS c FROM mail_messages WHERE mailbox_id=? AND subject=?")
      .bind(mailboxId, "Hygiene")
      .first();
    expect((cnt as { c: number }).c).toBe(0);
  });
  it("2 recipient cap over 50 returns 400", async () => {
    const { api, mailRepo, mailboxId } = await setupEnv();
    const mbx = await mailRepo.getMailboxById(mailboxId);
    if (!mbx) throw new Error("missing");
    const dom = await mailRepo.getDomainById(mbx.domainId);
    if (!dom) throw new Error("missing dom");
    const members = Array.from({ length: 30 }, (_, i) => ({
      memberType: "external",
      memberValue: "u" + i + "@example.org",
    }));
    await mailRepo.createDistributionList({
      ownerUserId: mbx.ownerUserId,
      domainId: dom.id,
      domainHostname: dom.hostname,
      localPart: "biglist",
      displayName: "Big",
      members,
    });
    const to = Array.from({ length: 25 }, (_, i) => "d" + i + "@example.org");
    const res = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-rec-1", { to: ["biglist@" + dom.hostname, ...to] }),
    );
    expect(res.status).toBe(400);
  });
  it("3 RFC5987 CJK emoji filename download", async () => {
    const { api, mailboxId } = await setupEnv();
    const fname =
      String.fromCodePoint(0x65e5, 0x672c, 0x8a9e) + "-" + String.fromCodePoint(0x1f600) + ".txt";
    const up = await api.request(BASE + "/api/v1/mail/attachments", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId,
        filename: fname,
        mimeType: "text/plain",
        contentBase64: btoa("hello"),
      }),
    });
    expect(up.status).toBe(201);
    const upJson = (await up.json()) as { r2Key: string };
    const dl = await api.request(
      BASE +
        "/api/v1/mail/attachments/" +
        encodeURIComponent(upJson.r2Key) +
        "?mailboxId=" +
        mailboxId +
        "&download=1",
    );
    expect(dl.status).toBe(200);
    const cd = dl.headers.get("content-disposition") ?? "";
    expect(cd).toContain("filename*=UTF-8");
    expect(cd).toContain("%E6%97%A5");
    expect([...cd].every((ch) => (ch.codePointAt(0) ?? 0) < 128)).toBe(true);
  });
  it("4 folder ownership rejects foreign folder", async () => {
    const { api, mailboxId, mailRepo } = await setupEnv();
    const dom = (await mailRepo.listDomains())[0];
    if (!dom) throw new Error("missing dom");
    const otherMbx = await mailRepo.createMailbox({
      ownerUserId: "usr_demo_admin",
      domainId: dom.id,
      domainHostname: dom.hostname,
      localPart: "otherbox",
      displayName: "Other",
    });
    const foreignFolder = await mailRepo.createFolder({
      mailboxId: otherMbx.id,
      name: "OtherFolder",
    });
    const msg = await mailRepo.insertMessage({
      mailboxId,
      direction: "inbound",
      status: "received",
      fromName: "A",
      fromAddress: "a@example.org",
      to: ["admin@tower.local"],
      subject: "FolderTest",
      textBody: "hi",
    });
    const patchRes = await api.request(
      BASE + "/api/v1/mail/messages/" + msg.id + "?mailboxId=" + mailboxId,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ folderId: foreignFolder.id }),
      },
    );
    expect([400, 404]).toContain(patchRes.status);
    expect((await mailRepo.getMessageById(mailboxId, msg.id))?.folderId).not.toBe(foreignFolder.id);
    const bulkRes = await api.request(BASE + "/api/v1/mail/messages/bulk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId,
        action: "folder",
        messageIds: [msg.id],
        targetFolderId: foreignFolder.id,
      }),
    });
    expect([400, 404]).toContain(bulkRes.status);
    expect((await mailRepo.getMessageById(mailboxId, msg.id))?.folderId).not.toBe(foreignFolder.id);
  });
  it("5 drafts list limit passthrough", async () => {
    const { api, mailboxId, mailRepo } = await setupEnv();
    const mbx = await mailRepo.getMailboxById(mailboxId);
    if (!mbx) throw new Error("missing");
    for (let i = 0; i < 3; i++)
      await mailRepo.upsertDraft({
        mailboxId,
        ownerUserId: mbx.ownerUserId,
        subject: "d" + i,
        textBody: "x",
      });
    const res = await api.request(BASE + "/api/v1/mail/drafts?mailboxId=" + mailboxId + "&limit=2");
    expect(res.status).toBe(200);
    const j = (await res.json()) as { drafts: unknown[] };
    expect(j.drafts.length).toBeLessThanOrEqual(2);
    expect(j.drafts.length).toBeGreaterThan(0);
  });
  it("6 hard delete and bulk purge clean R2 and quota", async () => {
    const { db, api, mailboxId, mailRepo, mailBucket } = await setupEnv();
    await mailRepo.updateMailbox(mailboxId, { storageUsedBytes: 100000 });
    const msg = await mailRepo.insertMessage({
      mailboxId,
      direction: "inbound",
      status: "received",
      fromName: "A",
      fromAddress: "a@example.org",
      to: ["admin@tower.local"],
      subject: "PurgeMe",
      textBody: "hello",
      bodyR2Key: "mail/purge/raw.eml",
    });
    await mailRepo.insertInboundAttachment({
      messageId: msg.id,
      filename: "a.bin",
      mimeType: "application/octet-stream",
      sizeBytes: 111,
      r2Key: "mail/purge/a.bin",
      sha256: "sa",
    });
    await mailBucket.put("mail/purge/raw.eml", "raw");
    await mailBucket.put("mail/purge/a.bin", "att");
    const del = await api.request(
      BASE + "/api/v1/mail/messages/" + msg.id + "?mailboxId=" + mailboxId,
      { method: "DELETE" },
    );
    expect(del.status).toBe(200);
    expect(await mailBucket.head("mail/purge/raw.eml")).toBeNull();
    expect(await mailBucket.head("mail/purge/a.bin")).toBeNull();
    expect((await mailRepo.getMailboxById(mailboxId))?.storageUsedBytes).toBeLessThan(100000);
    const msg2 = await mailRepo.insertMessage({
      mailboxId,
      direction: "inbound",
      status: "received",
      fromName: "A",
      fromAddress: "a@example.org",
      to: ["admin@tower.local"],
      subject: "PurgeBulk",
      textBody: "hello2",
      bodyR2Key: "mail/purge2/raw.eml",
    });
    await mailBucket.put("mail/purge2/raw.eml", "raw2");
    const bulk = await api.request(BASE + "/api/v1/mail/messages/bulk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mailboxId, action: "purge", messageIds: [msg2.id] }),
    });
    expect(bulk.status).toBe(200);
    expect(await mailBucket.head("mail/purge2/raw.eml")).toBeNull();
    expect(
      await db.prepare("SELECT id FROM mail_messages WHERE id = ?").bind(msg2.id).first(),
    ).toBeNull();
  });
  it("7 bound count mismatch fails without enqueue", async () => {
    const { db, api, mailRepo, mailboxId } = await setupEnv();
    const mbx = await mailRepo.getMailboxById(mailboxId);
    if (!mbx) throw new Error("missing");
    const staged = await mailRepo.insertUploadedAttachment({
      mailboxId,
      uploadedByUserId: mbx.ownerUserId,
      filename: "f.txt",
      mimeType: "text/plain",
      sizeBytes: 12,
      r2Key: "uploads/hyg7.txt",
      sha256: "sha7",
    });
    const spy = vi
      .spyOn(MailRepository.prototype, "bindUploadedAttachmentsToMessage")
      .mockResolvedValueOnce([]);
    const res = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-bind-1", { attachmentIds: [staged.id] }),
    );
    spy.mockRestore();
    expect([400, 409, 422]).toContain(res.status);
    const row = (await db
      .prepare(
        "SELECT COUNT(*) AS c FROM mail_send_jobs j JOIN mail_messages m ON m.id=j.message_id WHERE m.subject=? AND j.status='queued'",
      )
      .bind("Hygiene")
      .first()) as { c: number } | null;
    expect(row?.c ?? 0).toBe(0);
  });
  it("7b idempotent replay after binding failure returns 422, not 200", async () => {
    const { api, mailRepo, mailboxId } = await setupEnv();
    const mbx = await mailRepo.getMailboxById(mailboxId);
    if (!mbx) throw new Error("missing");
    const staged = await mailRepo.insertUploadedAttachment({
      mailboxId,
      uploadedByUserId: mbx.ownerUserId,
      filename: "f2.txt",
      mimeType: "text/plain",
      sizeBytes: 12,
      r2Key: "uploads/hyg7b.txt",
      sha256: "sha7b",
    });
    const spy = vi
      .spyOn(MailRepository.prototype, "bindUploadedAttachmentsToMessage")
      .mockResolvedValueOnce([]);
    const first = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-bind-replay", { attachmentIds: [staged.id] }),
    );
    spy.mockRestore();
    expect(first.status).toBe(422);
    const retry = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-bind-replay", { attachmentIds: [staged.id] }),
    );
    expect(retry.status).toBe(422);
    const j = (await retry.json()) as { code?: string; boundCount?: number };
    expect(j.code).toBe("ATTACHMENT_BINDING_FAILED");
    expect(j.boundCount).toBe(0);
  });
  it("3b RFC5987 boundary-length emoji filename download does not 500", async () => {
    const { api, mailboxId } = await setupEnv();
    // 199 ASCII code units put the emoji's high surrogate at code unit 200.
    const fname = "a".repeat(199) + String.fromCodePoint(0x1f600) + ".txt";
    const up = await api.request(BASE + "/api/v1/mail/attachments", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId,
        filename: fname,
        mimeType: "text/plain",
        contentBase64: btoa("hello"),
      }),
    });
    expect(up.status).toBe(201);
    const upJson = (await up.json()) as { r2Key: string };
    const dl = await api.request(
      BASE +
        "/api/v1/mail/attachments/" +
        encodeURIComponent(upJson.r2Key) +
        "?mailboxId=" +
        mailboxId +
        "&download=1",
    );
    expect(dl.status).toBe(200);
    const cd = dl.headers.get("content-disposition") ?? "";
    expect(cd).toContain('filename="');
    expect(cd).toMatch(/^[\x20-\x7E]*$/);
  });
  it("2b single oversized distribution list returns 400", async () => {
    const { api, mailRepo, mailboxId } = await setupEnv();
    const mbx = await mailRepo.getMailboxById(mailboxId);
    if (!mbx) throw new Error("missing");
    const dom = await mailRepo.getDomainById(mbx.domainId);
    if (!dom) throw new Error("missing dom");
    await mailRepo.createDistributionList({
      ownerUserId: mbx.ownerUserId,
      domainId: dom.id,
      domainHostname: dom.hostname,
      localPart: "suba",
      displayName: "SubA",
      members: Array.from({ length: 30 }, (_, i) => ({
        memberType: "external",
        memberValue: "sa" + i + "@example.org",
      })),
    });
    await mailRepo.createDistributionList({
      ownerUserId: mbx.ownerUserId,
      domainId: dom.id,
      domainHostname: dom.hostname,
      localPart: "subb",
      displayName: "SubB",
      members: Array.from({ length: 30 }, (_, i) => ({
        memberType: "external",
        memberValue: "sb" + i + "@example.org",
      })),
    });
    await mailRepo.createDistributionList({
      ownerUserId: mbx.ownerUserId,
      domainId: dom.id,
      domainHostname: dom.hostname,
      localPart: "bigcombo",
      displayName: "Combo",
      members: [
        { memberType: "list", memberValue: "suba@" + dom.hostname },
        { memberType: "list", memberValue: "subb@" + dom.hostname },
      ],
    });
    const res = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-rec-2", { to: ["bigcombo@" + dom.hostname] }),
    );
    expect(res.status).toBe(400);
    const j = (await res.json()) as { code?: string };
    expect(j.code).toBe("BAD_REQUEST");
  });
  it("8 RSVP blocked when outbound disabled", async () => {
    const { api, mailRepo, mailboxId } = await setupEnv();
    const mbx = await mailRepo.getMailboxById(mailboxId);
    if (!mbx) throw new Error("missing");
    const inviteIcs = createItipInvitation({
      uid: "hyg-rsvp-1@tower.local",
      summary: "Hygiene Sync",
      dtstart: "2026-12-10T15:00:00.000Z",
      dtend: "2026-12-10T16:00:00.000Z",
      location: "Room 1",
      organizer: { email: "organizer@external.org", name: "Org" },
      attendees: [{ email: "admin@tower.local", partstat: "NEEDS-ACTION", rsvp: true }],
    });
    const msg = await mailRepo.insertMessage({
      mailboxId,
      direction: "inbound",
      status: "received",
      fromName: "Org",
      fromAddress: "organizer@external.org",
      to: ["admin@tower.local"],
      subject: "Hygiene Sync",
      textBody: inviteIcs,
    });
    await mailRepo.updateDomain(mbx.domainId, { outboundEnabled: false });
    const res = await api.request(
      BASE + "/api/v1/mail/messages/" + msg.id + "/rsvp?mailboxId=" + mailboxId,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "accepted", comment: "ok" }),
      },
    );
    expect(res.status).toBe(403);
    const j = (await res.json()) as { code?: string };
    expect(j.code).toBe("DOMAIN_OUTBOUND_DISABLED");
  });
  it("5b drafts limit zero falls back to default page", async () => {
    const { api, mailboxId, mailRepo } = await setupEnv();
    const mbx = await mailRepo.getMailboxById(mailboxId);
    if (!mbx) throw new Error("missing");
    for (let i = 0; i !== 3; i++)
      await mailRepo.upsertDraft({
        mailboxId,
        ownerUserId: mbx.ownerUserId,
        subject: "dz" + i,
        textBody: "x",
      });
    const res = await api.request(BASE + "/api/v1/mail/drafts?mailboxId=" + mailboxId + "&limit=0");
    expect(res.status).toBe(200);
    const j = (await res.json()) as { drafts: unknown[] };
    expect(j.drafts.length).toBe(3);
  });
});
