import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  AuthRepository,
  applyInitialMigration,
  CHAT_MEDIA_AND_FILE_SHARES_MIGRATION_SQL,
  ChatAgentRepository,
  CORE_MIGRATIONS,
  computeFileShareStatus,
  createLocalD1Database,
  FileShareRepository,
  type LocalD1Database,
  TOWER_MIGRATIONS,
} from "./index.ts";

describe("@tower/db — Migration 0006: Chat Media Attachments & Mail Drop File Shares", () => {
  let db: LocalD1Database;
  let authRepo: AuthRepository;
  let chatRepo: ChatAgentRepository;
  let shareRepo: FileShareRepository;

  beforeEach(async () => {
    db = createLocalD1Database();
    await applyInitialMigration(db);
    authRepo = new AuthRepository(db);
    chatRepo = new ChatAgentRepository(db);
    shareRepo = new FileShareRepository(db);
  });

  afterEach(() => {
    db.close();
  });

  it("applies all 6 core migrations and keeps 0006 SQL byte-for-byte synced with schema-sql.ts", async () => {
    const migrationPath = resolve(
      import.meta.dirname,
      "../migrations/core/0006_chat_media_and_file_shares.sql",
    );
    const fileSql = readFileSync(migrationPath, "utf8");
    expect(CHAT_MEDIA_AND_FILE_SHARES_MIGRATION_SQL).toBe(fileSql);
    expect(CORE_MIGRATIONS).toHaveLength(6);
    expect(CORE_MIGRATIONS.some((m) => m.filename === "0006_chat_media_and_file_shares.sql")).toBe(
      true,
    );
    expect(TOWER_MIGRATIONS.some((m) => m.id === "core:0006_chat_media_and_file_shares.sql")).toBe(
      true,
    );

    const { results: applied } = await db
      .prepare("SELECT id FROM _tower_migrations ORDER BY id ASC")
      .all<{ id: string }>();
    expect(applied.map((r) => r.id)).toContain("core:0006_chat_media_and_file_shares.sql");

    const { results: attCols } = await db
      .prepare("PRAGMA table_info(chat_attachments)")
      .all<{ name: string }>();
    expect(new Set(attCols.map((c) => c.name))).toEqual(
      new Set([
        "id",
        "channel_id",
        "message_id",
        "uploaded_by_id",
        "uploaded_by_type",
        "r2_key",
        "filename",
        "mime_type",
        "kind",
        "size_bytes",
        "width",
        "height",
        "sha256",
        "created_at",
        "deleted_at",
      ]),
    );

    const { results: shareCols } = await db
      .prepare("PRAGMA table_info(file_shares)")
      .all<{ name: string }>();
    expect(new Set(shareCols.map((c) => c.name))).toEqual(
      new Set([
        "id",
        "token_hash",
        "created_by_user_id",
        "mailbox_id",
        "r2_key",
        "filename",
        "mime_type",
        "size_bytes",
        "sha256",
        "passcode_hash",
        "expires_at",
        "revoked_at",
        "r2_deleted_at",
        "download_count",
        "last_downloaded_at",
        "created_at",
      ]),
    );
  });

  it("stages chat attachments, binds them to a message with empty body, rejects invalid bindings, preserves alsoSendToChannel, and supports deletion & orphan cleanup", async () => {
    const alice = await authRepo.createUser({
      email: "alice@media.example",
      displayName: "Alice",
    });
    const bob = await authRepo.createUser({
      email: "bob@media.example",
      displayName: "Bob",
    });

    const general = await chatRepo.createChannel({
      slug: "general",
      name: "General",
      createdBy: alice.id,
    });
    const otherChannel = await chatRepo.createChannel({
      slug: "other",
      name: "Other",
      createdBy: alice.id,
    });

    const stagedImage = await chatRepo.createChatAttachment({
      channelId: general.id,
      uploadedById: alice.id,
      uploadedByType: "human",
      r2Key: "chat/general/img1.png",
      filename: "diagram.png",
      mimeType: "image/png",
      kind: "image",
      sizeBytes: 4096,
      width: 800,
      height: 600,
      sha256: "abc123",
    });
    expect(stagedImage.messageId).toBeNull();
    expect(stagedImage.deletedAt).toBeNull();

    const loaded = await chatRepo.getChatAttachmentById(stagedImage.id);
    expect(loaded).toEqual(stagedImage);

    // Attachment from another channel
    const wrongChannelAtt = await chatRepo.createChatAttachment({
      channelId: otherChannel.id,
      uploadedById: alice.id,
      uploadedByType: "human",
      r2Key: "chat/other/doc.pdf",
      filename: "doc.pdf",
      mimeType: "application/pdf",
      kind: "file",
      sizeBytes: 1024,
      sha256: "def456",
    });

    // Attachment uploaded by another user
    const wrongUploaderAtt = await chatRepo.createChatAttachment({
      channelId: general.id,
      uploadedById: bob.id,
      uploadedByType: "human",
      r2Key: "chat/general/bob.mp4",
      filename: "clip.mp4",
      mimeType: "video/mp4",
      kind: "video",
      sizeBytes: 9000,
      sha256: "ghi789",
    });

    // Post an attachment-only message (empty body)
    const msg = await chatRepo.postMessage({
      channelId: general.id,
      authorId: alice.id,
      authorName: alice.displayName,
      authorHandle: "alice",
      authorType: "human",
      body: "",
    });
    expect(msg.body).toBe("");
    expect(msg.attachments).toEqual([]);
    expect(msg.alsoSendToChannel).toBe(false);

    // Reject binding from wrong channel
    const badChannel = await chatRepo.bindChatAttachmentsToMessage({
      attachmentIds: [wrongChannelAtt.id],
      channelId: general.id,
      uploadedById: alice.id,
      messageId: msg.id,
    });
    expect(badChannel.ok).toBe(false);

    // Reject binding from wrong uploader
    const badUploader = await chatRepo.bindChatAttachmentsToMessage({
      attachmentIds: [wrongUploaderAtt.id],
      channelId: general.id,
      uploadedById: alice.id,
      messageId: msg.id,
    });
    expect(badUploader.ok).toBe(false);

    // Reject binding missing attachment
    const badMissing = await chatRepo.bindChatAttachmentsToMessage({
      attachmentIds: ["catt_missing"],
      channelId: general.id,
      uploadedById: alice.id,
      messageId: msg.id,
    });
    expect(badMissing.ok).toBe(false);

    // Valid binding
    const bound = await chatRepo.bindChatAttachmentsToMessage({
      attachmentIds: [stagedImage.id],
      channelId: general.id,
      uploadedById: alice.id,
      messageId: msg.id,
    });
    expect(bound.ok).toBe(true);
    if (!bound.ok) throw new Error("expected ok");
    expect(bound.attachments).toEqual([
      {
        id: stagedImage.id,
        channelId: general.id,
        filename: "diagram.png",
        mimeType: "image/png",
        kind: "image",
        sizeBytes: 4096,
        width: 800,
        height: 600,
        url: `/api/v1/chat/attachments/${encodeURIComponent(stagedImage.id)}`,
      },
    ]);

    // Reject double-binding the same attachment
    const msg2 = await chatRepo.postMessage({
      channelId: general.id,
      threadRootId: msg.id,
      authorId: alice.id,
      authorName: alice.displayName,
      authorHandle: "alice",
      authorType: "human",
      body: "Broadcast reply",
      alsoSendToChannel: true,
    });
    expect(msg2.alsoSendToChannel).toBe(true);

    const doubleBind = await chatRepo.bindChatAttachmentsToMessage({
      attachmentIds: [stagedImage.id],
      channelId: general.id,
      uploadedById: alice.id,
      messageId: msg2.id,
    });
    expect(doubleBind.ok).toBe(false);

    // listMessages returns bound attachments and alsoSendToChannel accurately
    const channelMsgs = await chatRepo.listMessages(general.id);
    expect(channelMsgs).toHaveLength(2);
    expect(channelMsgs[0]?.id).toBe(msg.id);
    expect(channelMsgs[0]?.attachments).toHaveLength(1);
    expect(channelMsgs[0]?.attachments[0]?.filename).toBe("diagram.png");
    expect(channelMsgs[0]?.alsoSendToChannel).toBe(false);
    expect(channelMsgs[1]?.id).toBe(msg2.id);
    expect(channelMsgs[1]?.alsoSendToChannel).toBe(true);
    expect(channelMsgs[1]?.attachments).toEqual([]);

    // List attachments by message & mark deleted by message
    const byMsg = await chatRepo.listChatAttachmentsByMessage(msg.id);
    expect(byMsg).toHaveLength(1);
    expect(byMsg[0]?.r2Key).toBe("chat/general/img1.png");

    const deletedRows = await chatRepo.markChatAttachmentsDeletedByMessage(msg.id);
    expect(deletedRows).toHaveLength(1);
    expect(deletedRows[0]?.r2Key).toBe("chat/general/img1.png");
    expect(deletedRows[0]?.deletedAt).not.toBeNull();
    expect(await chatRepo.listChatAttachmentsByMessage(msg.id)).toEqual([]);

    // Orphaned staged attachments listing & row deletion
    const oldOrphan = await chatRepo.createChatAttachment({
      channelId: general.id,
      uploadedById: alice.id,
      uploadedByType: "human",
      r2Key: "chat/general/orphan-old.bin",
      filename: "orphan-old.bin",
      mimeType: "application/octet-stream",
      kind: "file",
      sizeBytes: 512,
      sha256: "oldhash",
      createdAt: "2026-01-01T00:00:00.000Z",
    });
    const freshOrphan = await chatRepo.createChatAttachment({
      channelId: general.id,
      uploadedById: alice.id,
      uploadedByType: "human",
      r2Key: "chat/general/orphan-fresh.bin",
      filename: "orphan-fresh.bin",
      mimeType: "application/octet-stream",
      kind: "file",
      sizeBytes: 512,
      sha256: "freshhash",
      createdAt: "2026-12-04T12:00:00.000Z",
    });

    const orphans = await chatRepo.listOrphanedStagedChatAttachments("2026-06-01T00:00:00.000Z");
    expect(orphans.map((o) => o.id)).toEqual([oldOrphan.id]);
    expect(orphans.some((o) => o.id === freshOrphan.id)).toBe(false);

    await chatRepo.deleteChatAttachmentRow(oldOrphan.id);
    expect(await chatRepo.getChatAttachmentById(oldOrphan.id)).toBeNull();
  });

  it("manages Mail Drop file shares with expiry, never-expire, download counts, revocation, active bytes, and safe expired cleanup", async () => {
    const alice = await authRepo.createUser({
      email: "alice@drop.example",
      displayName: "Alice",
    });
    const bob = await authRepo.createUser({
      email: "bob@drop.example",
      displayName: "Bob",
    });

    // Active share with future expiry & passcode
    const futureExpiry = "2099-01-01T00:00:00.000Z";
    const activeShare = await shareRepo.createShare({
      tokenHash: "tok_hash_active",
      createdByUserId: alice.id,
      r2Key: "shares/alice/active.zip",
      filename: "release.zip",
      mimeType: "application/zip",
      sizeBytes: 5_000_000,
      sha256: "sha_active",
      passcodeHash: "scrypt$hash",
      expiresAt: futureExpiry,
    });
    expect(activeShare.status).toBe("active");
    expect(activeShare.hasPasscode).toBe(true);
    expect(activeShare.downloadCount).toBe(0);

    // Never-expire share (expiresAt: null)
    const neverExpireShare = await shareRepo.createShare({
      tokenHash: "tok_hash_never",
      createdByUserId: alice.id,
      r2Key: "shares/alice/handbook.pdf",
      filename: "handbook.pdf",
      mimeType: "application/pdf",
      sizeBytes: 2_000_000,
      sha256: "sha_never",
      expiresAt: null,
    });
    expect(neverExpireShare.expiresAt).toBeNull();
    expect(neverExpireShare.status).toBe("active");
    expect(neverExpireShare.hasPasscode).toBe(false);

    // Already-expired share
    const expiredShare = await shareRepo.createShare({
      tokenHash: "tok_hash_expired",
      createdByUserId: alice.id,
      r2Key: "shares/alice/old.tar.gz",
      filename: "old.tar.gz",
      mimeType: "application/gzip",
      sizeBytes: 9_000_000,
      sha256: "sha_expired",
      expiresAt: "2020-01-01T00:00:00.000Z",
    });
    expect(expiredShare.status).toBe("expired");

    // Token hash lookup & download count increment
    const byToken = await shareRepo.getShareByTokenHash("tok_hash_active");
    expect(byToken?.id).toBe(activeShare.id);
    expect(byToken?.r2Key).toBe("shares/alice/active.zip");

    await shareRepo.incrementDownloadCount(activeShare.id);
    await shareRepo.incrementDownloadCount(activeShare.id);
    const afterDownloads = await shareRepo.getShareByIdForUser(activeShare.id, alice.id);
    expect(afterDownloads?.downloadCount).toBe(2);
    expect(afterDownloads?.lastDownloadedAt).not.toBeNull();

    // User scoping check
    expect(await shareRepo.getShareByIdForUser(activeShare.id, bob.id)).toBeNull();
    expect(await shareRepo.revokeShare(activeShare.id, bob.id, { r2Deleted: true })).toBeNull();

    // totalActiveBytes includes activeShare + neverExpireShare, excludes expiredShare
    const listedBeforeRevoke = await shareRepo.listSharesByUser(alice.id);
    expect(listedBeforeRevoke.shares).toHaveLength(3);
    expect(listedBeforeRevoke.totalActiveBytes).toBe(7_000_000);

    // Revoke activeShare with r2Deleted: true
    const revoked = await shareRepo.revokeShare(activeShare.id, alice.id, { r2Deleted: true });
    expect(revoked?.status).toBe("revoked");
    expect(revoked?.revokedAt).not.toBeNull();
    expect(revoked?.r2DeletedAt).not.toBeNull();

    // totalActiveBytes now only includes neverExpireShare
    const listedAfterRevoke = await shareRepo.listSharesByUser(alice.id);
    expect(listedAfterRevoke.totalActiveBytes).toBe(2_000_000);

    // computeFileShareStatus edge cases
    expect(computeFileShareStatus({ revokedAt: null, expiresAt: null })).toBe("active");
    expect(
      computeFileShareStatus(
        { revokedAt: "2026-01-01T00:00:00.000Z", expiresAt: "2020-01-01T00:00:00.000Z" },
        "2026-06-01T00:00:00.000Z",
      ),
    ).toBe("revoked");
    expect(
      computeFileShareStatus(
        { revokedAt: null, expiresAt: "2026-06-01T00:00:00.000Z" },
        "2026-06-01T00:00:00.000Z",
      ),
    ).toBe("expired");

    // Expired-share cleanup query MUST NEVER return expires_at IS NULL shares
    const dueForCleanup = await shareRepo.listExpiredSharesForCleanup("2026-12-04T00:00:00.000Z");
    expect(dueForCleanup.map((s) => s.id)).toEqual([expiredShare.id]);
    expect(dueForCleanup.some((s) => s.id === neverExpireShare.id)).toBe(false);

    // Mark R2 deleted and verify it drops out of cleanup queue
    await shareRepo.markShareR2Deleted(expiredShare.id);
    const expiredRec = await shareRepo.getShareByIdForUser(expiredShare.id, alice.id);
    expect(expiredRec?.r2DeletedAt).not.toBeNull();

    const afterCleanup = await shareRepo.listExpiredSharesForCleanup("2026-12-04T00:00:00.000Z");
    expect(afterCleanup).toEqual([]);
  });
});
