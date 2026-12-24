import { createItipInvitation, parseMimeMessage } from "@tower/core";
import {
  AuthRepository,
  createLocalD1Database,
  IdpOpsRepository,
  MailRepository,
  MemoryR2Bucket,
  seedDemoWorkspace,
  sha256Hex,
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
  it("7 conflicting active attachment fails atomically without enqueue", async () => {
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
    const first = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-bind-owner", { subject: "OwnerSend", attachmentIds: [staged.id] }),
    );
    expect(first.status).toBe(201);

    const res = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-bind-1", { attachmentIds: [staged.id] }),
    );
    expect(res.status).toBe(422);
    const row = (await db
      .prepare(
        "SELECT COUNT(*) AS c FROM mail_send_jobs j JOIN mail_messages m ON m.id=j.message_id WHERE m.subject=? AND j.status='queued'",
      )
      .bind("Hygiene")
      .first()) as { c: number } | null;
    expect(row?.c ?? 0).toBe(0);
  });
  it("7b retry after atomic binding failure still returns 422, not 200", async () => {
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
    const ownerSend = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-bind-owner-2", { subject: "OwnerSend2", attachmentIds: [staged.id] }),
    );
    expect(ownerSend.status).toBe(201);

    const first = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-bind-replay", { attachmentIds: [staged.id] }),
    );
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

  it("9 large body offloads to R2 before D1 truncation, hydrates on GET/JMAP/draft, fails closed when R2 write fails", async () => {
    const { db, api, mailboxId, mailBucket } = await setupEnv();
    const tailMarker = "TAIL_MARKER_FULL_BODY_999";
    const bigText = "é".repeat(150 * 1024) + tailMarker;
    const bigHtml = "<p>" + "é".repeat(150 * 1024) + tailMarker + "</p>";

    const sendRes = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-bigbody-1", {
        subject: "OffloadTest",
        text: bigText,
        html: bigHtml,
      }),
    );
    expect(sendRes.status).toBe(201);
    const sendJson = (await sendRes.json()) as { messageId: string };

    // D1 inline columns are capped at <= 256 KiB UTF-8 bytes and body_r2_key is set.
    const dbRow = (await db
      .prepare("SELECT text_body, html_body, body_r2_key FROM mail_messages WHERE id = ?")
      .bind(sendJson.messageId)
      .first()) as { text_body: string; html_body: string | null; body_r2_key: string | null };
    expect(new TextEncoder().encode(dbRow.text_body).byteLength).toBeLessThanOrEqual(256 * 1024);
    expect(new TextEncoder().encode(dbRow.html_body ?? "").byteLength).toBeLessThanOrEqual(
      256 * 1024,
    );
    expect(dbRow.body_r2_key).toBe(`mail/bodies/${mailboxId}/${sendJson.messageId}.json`);
    expect(await mailBucket.head(dbRow.body_r2_key!)).not.toBeNull();

    // Mail API GET /messages/:id hydrates the full untruncated body from R2.
    const getRes = await api.request(
      BASE + "/api/v1/mail/messages/" + sendJson.messageId + "?mailboxId=" + mailboxId,
    );
    expect(getRes.status).toBe(200);
    const getJson = (await getRes.json()) as {
      message: { textBody: string; htmlBody: string | null };
    };
    expect(getJson.message.textBody).toBe(bigText);
    expect(getJson.message.htmlBody).toContain(tailMarker);

    // JMAP Email/get hydrates the full untruncated body from R2.
    const jmapRes = await api.request(BASE + "/jmap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        using: ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        methodCalls: [
          [
            "Email/get",
            {
              accountId: mailboxId,
              ids: [sendJson.messageId],
              fetchTextBodyValues: true,
              fetchHTMLBodyValues: true,
            },
            "c1",
          ],
        ],
      }),
    });
    expect(jmapRes.status).toBe(200);
    const jmapJson = (await jmapRes.json()) as {
      methodResponses: Array<
        [
          string,
          { list: Array<{ bodyValues?: { text?: { value: string }; html?: { value: string } } }> },
        ]
      >;
    };
    expect(jmapJson.methodResponses[0]?.[1].list[0]?.bodyValues?.text?.value).toBe(bigText);
    expect(jmapJson.methodResponses[0]?.[1].list[0]?.bodyValues?.html?.value).toContain(tailMarker);

    // Draft save offloads large body and GET /drafts/:id hydrates it cleanly.
    const draftSave = await api.request(BASE + "/api/v1/mail/drafts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId,
        subject: "BigDraft",
        text: bigText,
        html: bigHtml,
      }),
    });
    expect(draftSave.status).toBe(201);
    const draftJson = (await draftSave.json()) as { draft: { id: string; text: string } };
    expect(draftJson.draft.text).toBe(bigText);
    const draftGet = await api.request(
      BASE + "/api/v1/mail/drafts/" + draftJson.draft.id + "?mailboxId=" + mailboxId,
    );
    expect(draftGet.status).toBe(200);
    const draftGetJson = (await draftGet.json()) as { draft: { text: string; html?: string } };
    expect(draftGetJson.draft.text).toBe(bigText);
    expect(draftGetJson.draft.html).toContain(tailMarker);

    // Purge cleans up the offloaded body_r2_key in R2.
    const delRes = await api.request(
      BASE + "/api/v1/mail/messages/" + sendJson.messageId + "?mailboxId=" + mailboxId,
      { method: "DELETE" },
    );
    expect(delRes.status).toBe(200);
    expect(await mailBucket.head(dbRow.body_r2_key!)).toBeNull();

    // Fail closed when R2 put fails on a body exceeding the inline cap (zero D1 row created).
    const putSpy = vi
      .spyOn(mailBucket, "put")
      .mockRejectedValueOnce(new Error("simulated R2 outage"));
    const failRes = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-bigbody-fail", { subject: "FailClosedBody", text: bigText }),
    );
    putSpy.mockRestore();
    expect(failRes.status).toBe(503);
    expect(
      await db.prepare("SELECT id FROM mail_messages WHERE subject = 'FailClosedBody'").first(),
    ).toBeNull();
  });

  it("10 bulk purge under legal hold keeps R2 objects intact; failed R2 delete stays in r2_cleanup_outbox", async () => {
    const { db, api, mailboxId, mailRepo, mailBucket } = await setupEnv();
    const opsRepo = new IdpOpsRepository(db);
    await mailRepo.updateMailbox(mailboxId, { storageUsedBytes: 50000 });

    const msg = await mailRepo.insertMessage({
      mailboxId,
      direction: "inbound",
      status: "received",
      fromName: "A",
      fromAddress: "a@example.org",
      to: ["admin@tower.local"],
      subject: "HeldPurge",
      textBody: "hello",
      bodyR2Key: "mail/held/raw.eml",
    });
    await mailBucket.put("mail/held/raw.eml", "raw-held");

    const hold = await opsRepo.createLegalHold({
      name: "Active Hold",
      scopeType: "mailbox",
      scopeId: mailboxId,
      createdByUserId: "usr_demo_admin",
    });

    const bulkHeld = await api.request(BASE + "/api/v1/mail/messages/bulk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mailboxId, action: "purge", messageIds: [msg.id] }),
    });
    expect(bulkHeld.status).toBe(422);
    // R2 object, D1 row, and storage quota must ALL remain untouched.
    expect(await mailBucket.head("mail/held/raw.eml")).not.toBeNull();
    expect(await mailRepo.getMessageById(mailboxId, msg.id)).not.toBeNull();
    expect((await mailRepo.getMailboxById(mailboxId))?.storageUsedBytes).toBe(
      50000 + msg.sizeBytes,
    );

    // Release hold and simulate transient R2 delete failure -> D1 deletes & key remains in r2_cleanup_outbox.
    await opsRepo.releaseLegalHold(hold.id, "usr_demo_admin", "matter_closed");
    const delSpy = vi
      .spyOn(mailBucket, "delete")
      .mockRejectedValueOnce(new Error("transient R2 delete failure"));
    const delRes = await api.request(
      BASE + "/api/v1/mail/messages/" + msg.id + "?mailboxId=" + mailboxId,
      { method: "DELETE" },
    );
    delSpy.mockRestore();
    expect(delRes.status).toBe(200);
    expect((await mailRepo.getMailboxById(mailboxId))?.storageUsedBytes).toBe(50000);
    const outboxRow = await db
      .prepare("SELECT r2_key FROM r2_cleanup_outbox WHERE r2_key = ?")
      .bind("mail/held/raw.eml")
      .first<{ r2_key: string }>();
    expect(outboxRow?.r2_key).toBe("mail/held/raw.eml");
  });

  it("11 outbound domain controls block disabled send-as domain and JMAP EmailSubmission/set", async () => {
    const { api, mailRepo, mailboxId } = await setupEnv();
    const disabledDom = await mailRepo.createDomain({
      hostname: "disabled-sendas.example",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: false,
    });
    await mailRepo.createAlias({
      mailboxId,
      domainId: disabledDom.id,
      domainHostname: disabledDom.hostname,
      localPart: "sales",
    });

    // Primary mailbox domain is active+outboundEnabled, but send-as domain has outboundEnabled=false -> 403.
    const sendAsRes = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-sendas-disabled", {
        fromAddress: "sales@disabled-sendas.example",
      }),
    );
    expect(sendAsRes.status).toBe(403);
    expect(((await sendAsRes.json()) as { code?: string }).code).toBe("DOMAIN_OUTBOUND_DISABLED");

    // JMAP EmailSubmission/set with disabled send-as domain -> notCreated forbidden.
    const draft = await mailRepo.insertMessage({
      mailboxId,
      direction: "outbound",
      status: "draft",
      draft: true,
      fromName: "Sales",
      fromAddress: "sales@disabled-sendas.example",
      to: ["peer@example.org"],
      subject: "JMAP disabled",
      textBody: "hello",
    });
    const jmapRes = await api.request(BASE + "/jmap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        using: [
          "urn:ietf:params:jmap:core",
          "urn:ietf:params:jmap:mail",
          "urn:ietf:params:jmap:submission",
        ],
        methodCalls: [
          [
            "EmailSubmission/set",
            {
              accountId: mailboxId,
              create: {
                sub1: {
                  emailId: draft.id,
                  envelope: {
                    mailFrom: { email: "sales@disabled-sendas.example" },
                    rcptTo: [{ email: "peer@example.org" }],
                  },
                },
              },
            },
            "s1",
          ],
        ],
      }),
    });
    expect(jmapRes.status).toBe(200);
    const jmapJson = (await jmapRes.json()) as {
      methodResponses: Array<[string, { notCreated?: Record<string, { type: string }> }]>;
    };
    expect(jmapJson.methodResponses[0]?.[1].notCreated?.sub1?.type).toBe("forbidden");
  });

  it("12 immutable draft body versions protect accepted revisions, shrink clears key, and failed rollback enqueues r2_cleanup_outbox", async () => {
    const { db, api, mailboxId, mailBucket } = await setupEnv();
    const rev1Tail = "REV1_ACCEPTED_TAIL_MARKER";
    const rev1Text = "é".repeat(150 * 1024) + rev1Tail;
    const staleTail = "STALE_REJECTED_TAIL_MARKER";
    const staleText = "é".repeat(150 * 1024) + staleTail;

    // 1. Create large draft (revision 1) with immutable per-save R2 key.
    const createRes = await api.request(BASE + "/api/v1/mail/drafts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mailboxId, subject: "ImmDraft", text: rev1Text }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as { draft: { id: string; revision: number } };
    expect(created.draft.revision).toBe(1);

    const row1 = (await db
      .prepare("SELECT body_r2_key FROM mail_drafts WHERE id = ?")
      .bind(created.draft.id)
      .first()) as { body_r2_key: string | null };
    expect(row1.body_r2_key).toMatch(
      new RegExp(`^mail/bodies/${mailboxId}/${created.draft.id}/bver_.*\\.json$`),
    );
    expect(await mailBucket.head(row1.body_r2_key!)).not.toBeNull();

    // 2. Stale PATCH with wrong expectedRevision (0) fails with 409; simulate R2 delete error
    // so the rejected upload's immutable key is durably enqueued in r2_cleanup_outbox,
    // while accepted rev1's R2 object remains untouched and intact!
    const delSpy = vi
      .spyOn(mailBucket, "delete")
      .mockRejectedValueOnce(new Error("transient R2 delete failure"));
    const stalePatch = await api.request(BASE + "/api/v1/mail/drafts/" + created.draft.id, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId,
        text: staleText,
        expectedRevision: 0,
      }),
    });
    delSpy.mockRestore();
    expect(stalePatch.status).toBe(409);

    // Accepted revision 1 body is preserved verbatim on GET /drafts/:id and GET /drafts list.
    const getAfterConflict = await api.request(
      BASE + "/api/v1/mail/drafts/" + created.draft.id + "?mailboxId=" + mailboxId,
    );
    expect(getAfterConflict.status).toBe(200);
    expect(((await getAfterConflict.json()) as { draft: { text: string } }).draft.text).toBe(
      rev1Text,
    );
    const listRes = await api.request(BASE + "/api/v1/mail/drafts?mailboxId=" + mailboxId);
    expect(listRes.status).toBe(200);
    const listed = (await listRes.json()) as { drafts: Array<{ id: string; text: string }> };
    expect(listed.drafts.find((d) => d.id === created.draft.id)?.text).toBe(rev1Text);

    // Rejected upload's immutable key is durably recorded in r2_cleanup_outbox (not rev1's key).
    const outboxAfterConflict = (
      await db.prepare("SELECT r2_key FROM r2_cleanup_outbox").all<{ r2_key: string }>()
    ).results.map((r) => r.r2_key);
    expect(outboxAfterConflict.length).toBe(1);
    expect(outboxAfterConflict[0]).not.toBe(row1.body_r2_key);
    expect(outboxAfterConflict[0]).toMatch(
      new RegExp(`^mail/bodies/${mailboxId}/${created.draft.id}/bver_.*\\.json$`),
    );

    // 3. Valid PATCH shrinking draft below inline cap clears body_r2_key to NULL and deletes old R2 key.
    const shrinkRes = await api.request(BASE + "/api/v1/mail/drafts/" + created.draft.id, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mailboxId, text: "short body now", expectedRevision: 1 }),
    });
    expect(shrinkRes.status).toBe(200);
    const rowAfterShrink = (await db
      .prepare("SELECT body_r2_key, text_body FROM mail_drafts WHERE id = ?")
      .bind(created.draft.id)
      .first()) as { body_r2_key: string | null; text_body: string };
    expect(rowAfterShrink.body_r2_key).toBeNull();
    expect(rowAfterShrink.text_body).toBe("short body now");
    expect(await mailBucket.head(row1.body_r2_key!)).toBeNull();
  });

  it("13 missing MAIL_BUCKET binding fails closed (503) for large sends and drafts; post-commit error preserves committed R2 body", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    // Deliberately omit MAIL_BUCKET from both env and buckets options.
    const apiNoBucket = createTowerApi(() => ({}), { db });
    const bigText = "é".repeat(150 * 1024) + "NO_BUCKET_TAIL";

    const sendNoBucket = await apiNoBucket.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq("mbx_demo_admin", "hyg-nobucket-1", { subject: "NoBucketSend", text: bigText }),
    );
    expect(sendNoBucket.status).toBe(503);
    expect(((await sendNoBucket.json()) as { code?: string }).code).toBe(
      "BODY_STORAGE_UNAVAILABLE",
    );
    expect(
      await db.prepare("SELECT id FROM mail_messages WHERE subject = 'NoBucketSend'").first(),
    ).toBeNull();

    const draftNoBucket = await apiNoBucket.request(BASE + "/api/v1/mail/drafts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        subject: "NoBucketDraft",
        text: bigText,
      }),
    });
    expect(draftNoBucket.status).toBe(503);
    expect(((await draftNoBucket.json()) as { code?: string }).code).toBe(
      "BODY_STORAGE_UNAVAILABLE",
    );

    // Post-commit error (e.g. bumpJmapState throws AFTER createQueuedSendAtomic commits)
    // must NEVER delete the committed message's R2 body object.
    const mailBucket = new MemoryR2Bucket();
    const apiWithBucket = createTowerApi(() => ({}), {
      db,
      buckets: { MAIL_BUCKET: mailBucket },
    });
    const bumpSpy = vi
      .spyOn(MailRepository.prototype, "bumpJmapState")
      .mockRejectedValueOnce(new Error("post-commit transient failure"));
    const postErrRes = await apiWithBucket.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq("mbx_demo_admin", "hyg-postcommit-1", { subject: "PostCommitKeep", text: bigText }),
    );
    bumpSpy.mockRestore();
    expect(postErrRes.status).toBe(500);

    const committedRow = (await db
      .prepare("SELECT id, body_r2_key FROM mail_messages WHERE subject = 'PostCommitKeep'")
      .first()) as { id: string; body_r2_key: string | null } | null;
    expect(committedRow?.body_r2_key).toBeTruthy();
    expect(await mailBucket.head(committedRow!.body_r2_key!)).not.toBeNull();

    // Reading the committed message still hydrates the full untruncated body.
    const getRes = await apiWithBucket.request(
      BASE + "/api/v1/mail/messages/" + committedRow!.id + "?mailboxId=mbx_demo_admin",
    );
    expect(getRes.status).toBe(200);
    expect(((await getRes.json()) as { message: { textBody: string } }).message.textBody).toBe(
      bigText,
    );
  });

  it("14 oRPC/MCP large draft offload + draft list hydration, mboxrd export hydration, and 503 propagation on missing R2 body", async () => {
    const { db, api, mailboxId, mailBucket } = await setupEnv();
    const authRepo = new AuthRepository(db);
    const adminUser = await authRepo.getUserById("usr_demo_admin");
    const rawSess = "tok_hyg_orpc_session_secret_123456";
    await authRepo.createSession({
      userId: "usr_demo_admin",
      tokenHash: await sha256Hex(rawSess),
      authGeneration: adminUser?.authGeneration ?? 1,
      expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
    });
    const sessionCookie = `__Host-tower_session=${rawSess}`;

    const mcpSecret = "tk_hyg_mcp_draft_secret_123456";
    await authRepo.createApiKey({
      userId: "usr_demo_admin",
      name: "Hygiene MCP Key",
      kind: "agent_api_key",
      prefix: "tk_hy",
      secretHash: await sha256Hex(mcpSecret),
      scopes: ["mcp:access", "mail:read", "mail:write"],
      mailboxAllowlist: [mailboxId],
    });

    const tailMarker = "ORPC_MCP_EXPORT_TAIL_987";
    const bigText = "é".repeat(150 * 1024) + tailMarker;

    // 1. oRPC mail.drafts.save offloads large body & oRPC mail.drafts.list hydrates full text.
    const orpcSave = await api.request(BASE + "/rpc/mail/drafts/save", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: BASE,
        Cookie: sessionCookie,
      },
      body: JSON.stringify({
        json: {
          to: ["peer@example.org"],
          subject: "OrpcBigDraft",
          bodyText: bigText,
        },
      }),
    });
    expect(orpcSave.status).toBe(200);
    const orpcSaveJson = (await orpcSave.json()) as {
      json: { draft: { id: string; textBody: string; text: string } };
    };
    expect(orpcSaveJson.json.draft.textBody).toBe(bigText);
    expect(orpcSaveJson.json.draft.text).toBe(bigText);

    const orpcDraftRow = (await db
      .prepare("SELECT body_r2_key FROM mail_drafts WHERE id = ?")
      .bind(orpcSaveJson.json.draft.id)
      .first()) as { body_r2_key: string | null };
    expect(orpcDraftRow.body_r2_key).toMatch(
      new RegExp(`^mail/bodies/${mailboxId}/${orpcSaveJson.json.draft.id}/bver_.*\\.json$`),
    );

    const orpcList = await api.request(BASE + "/rpc/mail/drafts/list", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: BASE,
        Cookie: sessionCookie,
      },
      body: JSON.stringify({ json: {} }),
    });
    expect(orpcList.status).toBe(200);
    const orpcListJson = (await orpcList.json()) as {
      json: { drafts: Array<{ id: string; textBody: string; text: string }> };
    };
    expect(
      orpcListJson.json.drafts.find((d) => d.id === orpcSaveJson.json.draft.id)?.textBody,
    ).toBe(bigText);
    expect(orpcListJson.json.drafts.find((d) => d.id === orpcSaveJson.json.draft.id)?.text).toBe(
      bigText,
    );

    // 2. MCP create_draft offloads body when sanitized HTML exceeds inline cap, and GET /drafts/:id hydrates it.
    const mcpTailMarker = "MCP_SANITIZED_OFFLOAD_TAIL_456";
    const mcpHtml = '<a href="https://example.org">x</a>'.repeat(4200) + `<p>${mcpTailMarker}</p>`;
    const mcpRes = await api.request(BASE + "/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2025-06-18",
        Authorization: `Bearer ${mcpSecret}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "create_draft",
          arguments: {
            mailboxId,
            to: ["peer@example.org"],
            subject: "McpBigDraft",
            text: "summary",
            html: mcpHtml,
          },
        },
      }),
    });
    expect(mcpRes.status).toBe(200);
    const mcpJson = (await mcpRes.json()) as {
      result: { content: Array<{ text: string }> };
    };
    const mcpPayload = JSON.parse(mcpJson.result.content[0]?.text ?? "{}") as { draftId: string };
    const mcpDraftRow = (await db
      .prepare("SELECT body_r2_key FROM mail_drafts WHERE id = ?")
      .bind(mcpPayload.draftId)
      .first()) as { body_r2_key: string | null };
    expect(mcpDraftRow.body_r2_key).toMatch(
      new RegExp(`^mail/bodies/${mailboxId}/${mcpPayload.draftId}/bver_.*\\.json$`),
    );
    const mcpDraftGet = await api.request(
      BASE + "/api/v1/mail/drafts/" + mcpPayload.draftId + "?mailboxId=" + mailboxId,
    );
    expect(mcpDraftGet.status).toBe(200);
    expect(((await mcpDraftGet.json()) as { draft: { html?: string } }).draft.html).toContain(
      mcpTailMarker,
    );

    // 3. Mailbox mboxrd export hydrates offloaded message body before exporting.
    const sendRes = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-export-big-1", { subject: "ExportBigMsg", text: bigText }),
    );
    expect(sendRes.status).toBe(201);
    const sendJson = (await sendRes.json()) as { messageId: string };

    const exportRes = await api.request(BASE + "/api/v1/mail/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mailboxId, messageIds: [sendJson.messageId] }),
    });
    expect(exportRes.status).toBe(200);
    const mboxText = await exportRes.text();
    expect(mboxText).toContain(tailMarker);

    // 4. Missing/corrupted R2 body propagates 503 BODY_STORAGE_UNAVAILABLE (never silent truncation).
    const msgKeyRow = (await db
      .prepare("SELECT body_r2_key FROM mail_messages WHERE id = ?")
      .bind(sendJson.messageId)
      .first()) as { body_r2_key: string };
    await mailBucket.delete(msgKeyRow.body_r2_key);

    const getMissing = await api.request(
      BASE + "/api/v1/mail/messages/" + sendJson.messageId + "?mailboxId=" + mailboxId,
    );
    expect(getMissing.status).toBe(503);
    expect(((await getMissing.json()) as { code?: string }).code).toBe("BODY_STORAGE_UNAVAILABLE");

    const exportMissing = await api.request(BASE + "/api/v1/mail/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mailboxId, messageIds: [sendJson.messageId] }),
    });
    expect(exportMissing.status).toBe(503);

    const jmapMissing = await api.request(BASE + "/jmap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        using: ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        methodCalls: [
          [
            "Email/get",
            { accountId: mailboxId, ids: [sendJson.messageId], fetchTextBodyValues: true },
            "c1",
          ],
        ],
      }),
    });
    expect(jmapMissing.status).toBe(503);

    // Deleting draft's R2 object propagates 503 on GET /drafts/:id and GET /drafts list.
    await mailBucket.delete(orpcDraftRow.body_r2_key!);
    const draftGetMissing = await api.request(
      BASE + "/api/v1/mail/drafts/" + orpcSaveJson.json.draft.id + "?mailboxId=" + mailboxId,
    );
    expect(draftGetMissing.status).toBe(503);
    const draftListMissing = await api.request(BASE + "/api/v1/mail/drafts?mailboxId=" + mailboxId);
    expect(draftListMissing.status).toBe(503);
  });

  it("15 post-commit safety preserves committed R2 body, metadata-only oRPC save preserves concurrent body_r2_key, JMAP blob download hydrates/503s, and outbox enqueue failures propagate", async () => {
    const { db, api, mailRepo, mailboxId, mailBucket } = await setupEnv();
    const authRepo = new AuthRepository(db);
    const adminUser = await authRepo.getUserById("usr_demo_admin");
    const rawSess = "tok_hyg_r3_session_secret_123456";
    await authRepo.createSession({
      userId: "usr_demo_admin",
      tokenHash: await sha256Hex(rawSess),
      authGeneration: adminUser?.authGeneration ?? 1,
      expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
    });
    const sessionCookie = `__Host-tower_session=${rawSess}`;

    // 1. JMAP blob download message-ID fallback hydrates offloaded body and returns 503 when R2 object is missing.
    const jmapDlMarker = "JMAP_BLOB_FALLBACK_HYDRATE_TAIL_321";
    const bigSendText = "é".repeat(150 * 1024) + jmapDlMarker;
    const sendRes = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-jmap-dl-1", { subject: "JmapDlBig", text: bigSendText }),
    );
    expect(sendRes.status).toBe(201);
    const sendJson = (await sendRes.json()) as { messageId: string };

    const jmapDlRes = await api.request(
      BASE + `/jmap/download/${mailboxId}/${sendJson.messageId}/message.eml`,
    );
    expect(jmapDlRes.status).toBe(200);
    expect(jmapDlRes.headers.get("content-type")).toBe("message/rfc822");
    const jmapDlParsed = parseMimeMessage(new Uint8Array(await jmapDlRes.arrayBuffer()));
    expect(jmapDlParsed.text).toContain(jmapDlMarker);

    // 2. Post-commit read error or rollback helper never deletes an already-committed R2 body key.
    const committedKeyRow = (await db
      .prepare("SELECT body_r2_key FROM mail_messages WHERE id = ?")
      .bind(sendJson.messageId)
      .first()) as { body_r2_key: string };
    expect(committedKeyRow.body_r2_key).toBeTruthy();
    expect(await mailRepo.isBodyR2KeyReferenced(committedKeyRow.body_r2_key)).toBe(true);

    // Deleting the R2 object then calling JMAP blob download message-ID fallback returns 503.
    await mailBucket.delete(committedKeyRow.body_r2_key);
    const jmapDlMissing = await api.request(
      BASE + `/jmap/download/${mailboxId}/${sendJson.messageId}/message.eml`,
    );
    expect(jmapDlMissing.status).toBe(503);
    expect(((await jmapDlMissing.json()) as { code?: string }).code).toBe(
      "BODY_STORAGE_UNAVAILABLE",
    );

    // 3. Even if createQueuedSendAtomic throws after committing its D1 batch, committed R2 body is never deleted.
    const postCommitMarker = "POST_COMMIT_READ_PROTECT_777";
    const postCommitText = "é".repeat(150 * 1024) + postCommitMarker;
    const origCreateQueued = MailRepository.prototype.createQueuedSendAtomic;
    const postCommitSpy = vi
      .spyOn(MailRepository.prototype, "createQueuedSendAtomic")
      .mockImplementationOnce(async function (this: MailRepository, input) {
        await origCreateQueued.call(this, input);
        throw new Error("simulated post-commit read failure");
      });
    try {
      const failedAfterCommit = await api.request(
        BASE + "/api/v1/mail/messages/send",
        sendReq(mailboxId, "hyg-post-commit-read-err", {
          subject: "PostCommitReadErr",
          text: postCommitText,
        }),
      );
      expect(failedAfterCommit.status).toBe(500);
    } finally {
      postCommitSpy.mockRestore();
    }
    const committedAfterErrRow = (await db
      .prepare("SELECT id, body_r2_key FROM mail_messages WHERE subject = ?")
      .bind("PostCommitReadErr")
      .first()) as { id: string; body_r2_key: string | null };
    expect(committedAfterErrRow.body_r2_key).toBeTruthy();
    expect(await mailBucket.get(committedAfterErrRow.body_r2_key!)).not.toBeNull();

    // 4. Metadata-only oRPC draft save preserves a concurrently replaced body_r2_key instead of restoring stale v1.
    const v1Text = "é".repeat(150 * 1024) + "ORPC_CONCURRENT_V1";
    const v2Text = "é".repeat(150 * 1024) + "ORPC_CONCURRENT_V2";
    const createDraftRes = await api.request(BASE + "/rpc/mail/drafts/save", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: BASE,
        Cookie: sessionCookie,
      },
      body: JSON.stringify({
        json: { to: ["peer@example.org"], subject: "ConcurrentDraft", bodyText: v1Text },
      }),
    });
    expect(createDraftRes.status).toBe(200);
    const createdDraft = ((await createDraftRes.json()) as { json: { draft: { id: string } } }).json
      .draft;
    const v1KeyRow = (await db
      .prepare("SELECT body_r2_key FROM mail_drafts WHERE id = ?")
      .bind(createdDraft.id)
      .first()) as { body_r2_key: string };

    // Interleave a concurrent body update to v2 right after the metadata-only handler reads v1.
    const origGetDraft = MailRepository.prototype.getDraft;
    let interleaved = false;
    const raceSpy = vi
      .spyOn(MailRepository.prototype, "getDraft")
      .mockImplementation(async function (this: MailRepository, mbxId, dId) {
        const result = await origGetDraft.call(this, mbxId, dId);
        if (!interleaved && dId === createdDraft.id) {
          interleaved = true;
          const v2Save = await api.request(BASE + "/rpc/mail/drafts/save", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Origin: BASE,
              Cookie: sessionCookie,
            },
            body: JSON.stringify({
              json: { id: createdDraft.id, bodyText: v2Text },
            }),
          });
          expect(v2Save.status).toBe(200);
        }
        return result;
      });
    let metaSaveRes: Response;
    try {
      metaSaveRes = await api.request(BASE + "/rpc/mail/drafts/save", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: BASE,
          Cookie: sessionCookie,
        },
        body: JSON.stringify({
          json: { id: createdDraft.id, subject: "ConcurrentSubjectOnly" },
        }),
      });
    } finally {
      raceSpy.mockRestore();
    }
    expect(metaSaveRes.status).toBe(200);
    const metaSaveJson = (await metaSaveRes.json()) as {
      json: { draft: { subject: string; textBody: string } };
    };
    expect(metaSaveJson.json.draft.subject).toBe("ConcurrentSubjectOnly");
    expect(metaSaveJson.json.draft.textBody).toBe(v2Text);

    const finalKeyRow = (await db
      .prepare("SELECT body_r2_key FROM mail_drafts WHERE id = ?")
      .bind(createdDraft.id)
      .first()) as { body_r2_key: string };
    expect(finalKeyRow.body_r2_key).not.toBe(v1KeyRow.body_r2_key);
    expect(await mailBucket.get(finalKeyRow.body_r2_key)).not.toBeNull();

    // 5. Outbox persistence failure during unreferenced rollback cleanup propagates (not swallowed silently).
    const origDelete = mailBucket.delete.bind(mailBucket);
    mailBucket.delete = async () => {
      throw new Error("R2 delete failed");
    };
    const outboxFailSpy = vi
      .spyOn(MailRepository.prototype, "enqueueR2CleanupOutbox")
      .mockRejectedValueOnce(new Error("D1 outbox write failed"));
    try {
      const failPatch = await api.request(BASE + "/api/v1/mail/drafts/" + createdDraft.id, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mailboxId,
          expectedRevision: 1,
          text: "é".repeat(150 * 1024) + "OUTBOX_PROPAGATE_FAIL",
        }),
      });
      expect(failPatch.status).toBe(500);
    } finally {
      mailBucket.delete = origDelete;
      outboxFailSpy.mockRestore();
    }
  });

  it("16 JMAP Email/import offloads >256 KiB message bodies to R2 and hydrates full content on read", async () => {
    const { db, api, mailboxId } = await setupEnv();
    const importTail = "JMAP_IMPORT_OFFLOAD_TAIL_888";
    const bigBody = "a".repeat(265 * 1024) + importTail;
    const rawRfc5322 = [
      "From: Sender <sender@example.org>",
      "To: admin@tower.local",
      "Subject: JMAP Large Import",
      "Date: Wed, 24 Dec 2026 03:00:00 +0000",
      "Message-ID: <jmap-import-big-1@example.org>",
      'Content-Type: text/plain; charset="utf-8"',
      "",
      bigBody,
    ].join("\r\n");

    const uploadRes = await api.request(BASE + `/jmap/upload/${mailboxId}`, {
      method: "POST",
      headers: { "Content-Type": "message/rfc822" },
      body: rawRfc5322,
    });
    expect(uploadRes.status).toBe(201);
    const uploadJson = (await uploadRes.json()) as { blobId: string };

    const importRes = await api.request(BASE + "/jmap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        using: ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        methodCalls: [
          [
            "Email/import",
            {
              accountId: mailboxId,
              emails: {
                imp1: {
                  blobId: uploadJson.blobId,
                  mailboxIds: { inbox: true },
                  keywords: { $seen: true },
                },
              },
            },
            "c1",
          ],
        ],
      }),
    });
    expect(importRes.status).toBe(200);
    const importJson = (await importRes.json()) as {
      methodResponses: Array<[string, { created?: Record<string, { id: string }> }, string]>;
    };
    const importedId = importJson.methodResponses[0]?.[1]?.created?.imp1?.id;
    expect(importedId).toBeTruthy();

    const importedRow = (await db
      .prepare("SELECT body_r2_key FROM mail_messages WHERE id = ?")
      .bind(importedId)
      .first()) as { body_r2_key: string | null };
    expect(importedRow.body_r2_key).toBe(`mail/bodies/${mailboxId}/${importedId}.json`);

    const getRes = await api.request(
      BASE + `/api/v1/mail/messages/${importedId}?mailboxId=${mailboxId}`,
    );
    expect(getRes.status).toBe(200);
    const getJson = (await getRes.json()) as { message: { textBody: string } };
    expect(getJson.message.textBody).toContain(importTail);
  });

  it("17 JMAP Email/copy offloads legacy >256 KiB inline bodies with onSuccessDestroyOriginal and insertMessage keeps storage_used_bytes symmetric", async () => {
    const { db, api, mailRepo, mailboxId } = await setupEnv();
    const srcMbx = await mailRepo.getMailboxById(mailboxId);
    if (!srcMbx) throw new Error("missing demo mailbox");
    const dstMbx = await mailRepo.createMailbox({
      domainId: srcMbx.domainId,
      ownerUserId: srcMbx.ownerUserId,
      localPart: "copy-dest",
      displayName: "Copy Dest",
    });

    // 1. Legacy >256 KiB inline message with body_r2_key = NULL copied with onSuccessDestroyOriginal: true.
    const legacyCopyTail = "LEGACY_COPY_DESTROY_TAIL_901";
    const legacyCopyBody = "c".repeat(265 * 1024) + legacyCopyTail;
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
          '["admin@tower.local"]', '[]', '[]', 'Legacy Copy', 'snippet', ?, NULL,
          0, NULL, ?, 0, 0, 0, 0, 0, 0, 'inbox', '[]', 'none', 'none', 'none', ?, ?, 1)`,
      )
      .bind(
        "msg_legacy_copy_src",
        mailboxId,
        "thr_legacy_copy_src",
        legacyCopyBody,
        legacyCopyBody.length,
        now,
        now,
      )
      .run();

    const dstBeforeCopy = (await mailRepo.getMailboxById(dstMbx.id))?.storageUsedBytes ?? 0;
    const copyRes = await api.request(BASE + "/jmap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        using: ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        methodCalls: [
          [
            "Email/copy",
            {
              fromAccountId: mailboxId,
              accountId: dstMbx.id,
              onSuccessDestroyOriginal: true,
              create: {
                cp1: {
                  id: "msg_legacy_copy_src",
                  mailboxIds: { inbox: true },
                },
              },
            },
            "c1",
          ],
        ],
      }),
    });
    expect(copyRes.status).toBe(200);
    const copyJson = (await copyRes.json()) as {
      methodResponses: Array<
        [
          string,
          {
            created?: Record<string, { id: string; size: number }>;
            destroyed?: string[];
          },
          string,
        ]
      >;
    };
    const copied = copyJson.methodResponses[0]?.[1]?.created?.cp1;
    expect(copied?.id).toBeTruthy();
    expect(await mailRepo.getMessageById(mailboxId, "msg_legacy_copy_src")).toBeNull();

    const copiedRow = (await db
      .prepare("SELECT body_r2_key FROM mail_messages WHERE id = ?")
      .bind(copied!.id)
      .first()) as { body_r2_key: string | null };
    expect(copiedRow.body_r2_key).toBe(`mail/bodies/${dstMbx.id}/${copied!.id}.json`);

    const copiedGet = await api.request(
      BASE + `/api/v1/mail/messages/${copied!.id}?mailboxId=${dstMbx.id}`,
    );
    expect(copiedGet.status).toBe(200);
    expect(((await copiedGet.json()) as { message: { textBody: string } }).message.textBody).toBe(
      legacyCopyBody,
    );

    // 2. Destination mailbox storage_used_bytes increased by copied.size and returns to prior value after purge.
    expect((await mailRepo.getMailboxById(dstMbx.id))?.storageUsedBytes).toBe(
      dstBeforeCopy + copied!.size,
    );
    await mailRepo.purgeMessageAtomic(dstMbx.id, copied!.id);
    expect((await mailRepo.getMailboxById(dstMbx.id))?.storageUsedBytes).toBe(dstBeforeCopy);

    // 3. JMAP Email/set create increments storage_used_bytes by sizeBytes and purge returns it to exact baseline.
    const baselineBytes = (await mailRepo.getMailboxById(dstMbx.id))?.storageUsedBytes ?? 0;
    const createRes = await api.request(BASE + "/jmap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        using: ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        methodCalls: [
          [
            "Email/set",
            {
              accountId: dstMbx.id,
              create: {
                e1: {
                  mailboxIds: { inbox: true },
                  subject: "Storage Symmetry",
                  to: [{ email: "peer@example.org" }],
                  bodyValues: { text: { value: "hello storage symmetry".repeat(50) } },
                },
              },
            },
            "c2",
          ],
        ],
      }),
    });
    expect(createRes.status).toBe(200);
    const createJson = (await createRes.json()) as {
      methodResponses: Array<
        [string, { created?: Record<string, { id: string; size: number }> }, string]
      >;
    };
    const createdEmail = createJson.methodResponses[0]?.[1]?.created?.e1;
    expect(createdEmail?.id).toBeTruthy();
    expect((await mailRepo.getMailboxById(dstMbx.id))?.storageUsedBytes).toBe(
      baselineBytes + createdEmail!.size,
    );
    await mailRepo.purgeMessageAtomic(dstMbx.id, createdEmail!.id);
    expect((await mailRepo.getMailboxById(dstMbx.id))?.storageUsedBytes).toBe(baselineBytes);
  });

  it("18 JMAP Email/copy preserves full sizeBytes for offloaded messages and persists copied attachments + storage charge atomically", async () => {
    const { db, api, mailRepo, mailboxId } = await setupEnv();
    const srcMbx = await mailRepo.getMailboxById(mailboxId);
    if (!srcMbx) throw new Error("missing demo mailbox");
    const dstMbx = await mailRepo.createMailbox({
      domainId: srcMbx.domainId,
      ownerUserId: srcMbx.ownerUserId,
      localPart: "copy-r6-dest",
      displayName: "Copy R6 Dest",
    });

    // 1. Send an offloaded >256 KiB message so D1 holds capped inline text + body_r2_key + full sizeBytes.
    const offloadedTail = "OFFLOADED_COPY_SIZE_TAIL_602";
    const bigOffloadedText = "é".repeat(150 * 1024) + offloadedTail;
    const sendRes = await api.request(
      BASE + "/api/v1/mail/messages/send",
      sendReq(mailboxId, "hyg-r6-offloaded-src", {
        subject: "Offloaded Source",
        text: bigOffloadedText,
      }),
    );
    expect(sendRes.status).toBe(201);
    const { messageId: srcOffloadedId } = (await sendRes.json()) as { messageId: string };
    const srcOffloadedMsg = await mailRepo.getMessageById(mailboxId, srcOffloadedId);
    expect(srcOffloadedMsg?.bodyR2Key).toBe(`mail/bodies/${mailboxId}/${srcOffloadedId}.json`);
    expect(srcOffloadedMsg!.sizeBytes).toBeGreaterThan(256 * 1024);

    // Attach 2 encrypted attachments to srcOffloadedMsg.
    const attA = await mailRepo.insertInboundAttachment({
      messageId: srcOffloadedId,
      filename: "a.txt",
      mimeType: "text/plain",
      sizeBytes: 1200,
      r2Key: `mail/att/${mailboxId}/a.bin`,
      sha256: "sha-a",
    });
    const attB = await mailRepo.insertInboundAttachment({
      messageId: srcOffloadedId,
      filename: "b.txt",
      mimeType: "text/plain",
      sizeBytes: 2300,
      r2Key: `mail/att/${mailboxId}/b.bin`,
      sha256: "sha-b",
    });

    await mailRepo.updateMailbox(dstMbx.id, { storageUsedBytes: 10000 });

    // 2. Copy offloaded message + attachments -> preserves full sizeBytes and charges message + attachments.
    const copyRes = await api.request(BASE + "/jmap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        using: ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        methodCalls: [
          [
            "Email/copy",
            {
              fromAccountId: mailboxId,
              accountId: dstMbx.id,
              create: {
                cpOff: {
                  id: srcOffloadedId,
                  mailboxIds: { inbox: true },
                },
              },
            },
            "c1",
          ],
        ],
      }),
    });
    expect(copyRes.status).toBe(200);
    const copyJson = (await copyRes.json()) as {
      methodResponses: Array<
        [string, { created?: Record<string, { id: string; size: number }> }, string]
      >;
    };
    const copied = copyJson.methodResponses[0]?.[1]?.created?.cpOff;
    expect(copied?.id).toBeTruthy();
    expect(copied?.size).toBe(srcOffloadedMsg!.sizeBytes);
    expect((await mailRepo.getMailboxById(dstMbx.id))?.storageUsedBytes).toBe(
      10000 + srcOffloadedMsg!.sizeBytes + attA.sizeBytes + attB.sizeBytes,
    );

    await mailRepo.purgeMessageAtomic(dstMbx.id, copied!.id);
    expect((await mailRepo.getMailboxById(dstMbx.id))?.storageUsedBytes).toBe(10000);

    // 3. Real SQLite mid-batch failure on the 2nd copied attachment rolls back the 1st attachment
    //    and leaves zero partial attachment rows and exact baseline storage_used_bytes.
    await db
      .prepare(
        `CREATE TRIGGER fail_second_copied_attachment
         BEFORE INSERT ON mail_attachments
         WHEN NEW.filename = 'b.txt'
         BEGIN
           SELECT RAISE(ABORT, 'simulated second attachment constraint failure');
         END`,
      )
      .run();
    try {
      const failCopyRes = await api.request(BASE + "/jmap", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          using: ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
          methodCalls: [
            [
              "Email/copy",
              {
                fromAccountId: mailboxId,
                accountId: dstMbx.id,
                create: {
                  cpFail: {
                    id: srcOffloadedId,
                    mailboxIds: { inbox: true },
                  },
                },
              },
              "c2",
            ],
          ],
        }),
      });
      expect(failCopyRes.status).toBe(200);
      const failCopyJson = (await failCopyRes.json()) as {
        methodResponses: Array<[string, { notCreated?: Record<string, { type: string }> }, string]>;
      };
      expect(failCopyJson.methodResponses[0]?.[1]?.notCreated?.cpFail?.type).toBe("serverFail");
    } finally {
      await db.prepare("DROP TRIGGER IF EXISTS fail_second_copied_attachment").run();
    }

    expect((await mailRepo.getMailboxById(dstMbx.id))?.storageUsedBytes).toBe(10000);
    const dstAttCount = await db
      .prepare(
        `SELECT COUNT(*) AS c FROM mail_attachments a
         INNER JOIN mail_messages m ON m.id = a.message_id
         WHERE m.mailbox_id = ?`,
      )
      .bind(dstMbx.id)
      .first<{ c: number }>();
    expect(dstAttCount?.c).toBe(0);
  });
});
