import type { FileShareStatus, FileShareView } from "@tower/contracts";
import { createId, nowIso } from "../utils.ts";

export interface FileShareRecord {
  id: string;
  tokenHash: string;
  createdByUserId: string;
  mailboxId: string | null;
  r2Key: string;
  filename: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
  passcodeHash: string | null;
  expiresAt: string | null;
  revokedAt: string | null;
  r2DeletedAt: string | null;
  downloadCount: number;
  lastDownloadedAt: string | null;
  createdAt: string;
}

interface RawFileShareRow {
  id: string;
  token_hash: string;
  created_by_user_id: string;
  mailbox_id: string | null;
  r2_key: string;
  filename: string;
  mime_type: string;
  size_bytes: number;
  sha256: string;
  passcode_hash: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  r2_deleted_at: string | null;
  download_count: number;
  last_downloaded_at: string | null;
  created_at: string;
}

function mapFileShare(row: RawFileShareRow): FileShareRecord {
  return {
    id: row.id,
    tokenHash: row.token_hash,
    createdByUserId: row.created_by_user_id,
    mailboxId: row.mailbox_id,
    r2Key: row.r2_key,
    filename: row.filename,
    mimeType: row.mime_type,
    sizeBytes: row.size_bytes,
    sha256: row.sha256,
    passcodeHash: row.passcode_hash,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    r2DeletedAt: row.r2_deleted_at,
    downloadCount: row.download_count,
    lastDownloadedAt: row.last_downloaded_at,
    createdAt: row.created_at,
  };
}

export function computeFileShareStatus(
  share: { revokedAt: string | null; expiresAt: string | null },
  nowIsoStr?: string,
): FileShareStatus {
  if (share.revokedAt !== null) return "revoked";
  if (share.expiresAt !== null) {
    const nowMs = nowIsoStr ? Date.parse(nowIsoStr) : Date.now();
    const expMs = Date.parse(share.expiresAt);
    if (!Number.isNaN(expMs) && expMs <= nowMs) {
      return "expired";
    }
  }
  return "active";
}

export function toFileShareView(record: FileShareRecord, nowIsoStr?: string): FileShareView {
  return {
    id: record.id,
    filename: record.filename,
    mimeType: record.mimeType,
    sizeBytes: record.sizeBytes,
    sha256: record.sha256,
    hasPasscode: record.passcodeHash !== null && record.passcodeHash.length > 0,
    expiresAt: record.expiresAt,
    revokedAt: record.revokedAt,
    r2DeletedAt: record.r2DeletedAt,
    downloadCount: record.downloadCount,
    lastDownloadedAt: record.lastDownloadedAt,
    createdAt: record.createdAt,
    status: computeFileShareStatus(record, nowIsoStr),
  };
}

export class FileShareRepository {
  readonly #db: D1Database;

  constructor(db: D1Database) {
    this.#db = db;
  }

  async createShare(input: {
    id?: string;
    tokenHash: string;
    createdByUserId: string;
    mailboxId?: string | null;
    r2Key: string;
    filename: string;
    mimeType: string;
    sizeBytes: number;
    sha256?: string;
    passcodeHash?: string | null;
    expiresAt?: string | null;
    createdAt?: string;
  }): Promise<FileShareView> {
    const id = input.id ?? createId("fsh");
    const createdAt = input.createdAt ?? nowIso();
    await this.#db
      .prepare(
        `INSERT INTO file_shares (
          id, token_hash, created_by_user_id, mailbox_id, r2_key,
          filename, mime_type, size_bytes, sha256, passcode_hash,
          expires_at, revoked_at, r2_deleted_at, download_count, last_downloaded_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 0, NULL, ?)`,
      )
      .bind(
        id,
        input.tokenHash,
        input.createdByUserId,
        input.mailboxId ?? null,
        input.r2Key,
        input.filename,
        input.mimeType,
        input.sizeBytes,
        input.sha256 ?? "",
        input.passcodeHash ?? null,
        input.expiresAt ?? null,
        createdAt,
      )
      .run();

    const row = await this.#db
      .prepare("SELECT * FROM file_shares WHERE id = ?")
      .bind(id)
      .first<RawFileShareRow>();
    if (!row) throw new Error("Failed to load created file share.");
    return toFileShareView(mapFileShare(row));
  }

  async listSharesByUser(
    userId: string,
    limit = 100,
  ): Promise<{ shares: FileShareView[]; totalActiveBytes: number }> {
    const safeLimit = Math.min(Math.max(limit, 1), 500);
    const now = nowIso();
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM file_shares
         WHERE created_by_user_id = ?
         ORDER BY created_at DESC, id DESC
         LIMIT ?`,
      )
      .bind(userId, safeLimit)
      .all<RawFileShareRow>();

    const sumRow = await this.#db
      .prepare(
        `SELECT COALESCE(SUM(size_bytes), 0) AS total_bytes
         FROM file_shares
         WHERE created_by_user_id = ?
           AND revoked_at IS NULL
           AND r2_deleted_at IS NULL
           AND (expires_at IS NULL OR expires_at > ?)`,
      )
      .bind(userId, now)
      .first<{ total_bytes: number }>();

    return {
      shares: results.map((row) => toFileShareView(mapFileShare(row), now)),
      totalActiveBytes: Number(sumRow?.total_bytes ?? 0),
    };
  }

  async getShareByIdForUser(id: string, userId: string): Promise<FileShareRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM file_shares WHERE id = ? AND created_by_user_id = ?")
      .bind(id, userId)
      .first<RawFileShareRow>();
    return row ? mapFileShare(row) : null;
  }

  async getShareByTokenHash(tokenHash: string): Promise<FileShareRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM file_shares WHERE token_hash = ?")
      .bind(tokenHash)
      .first<RawFileShareRow>();
    return row ? mapFileShare(row) : null;
  }

  async incrementDownloadCount(id: string): Promise<void> {
    await this.#db
      .prepare(
        `UPDATE file_shares
         SET download_count = download_count + 1,
             last_downloaded_at = ?
         WHERE id = ?`,
      )
      .bind(nowIso(), id)
      .run();
  }

  async revokeShare(
    id: string,
    userId: string,
    opts: { r2Deleted: boolean },
  ): Promise<FileShareView | null> {
    const existing = await this.getShareByIdForUser(id, userId);
    if (!existing) return null;

    const now = nowIso();
    if (opts.r2Deleted) {
      await this.#db
        .prepare(
          `UPDATE file_shares
           SET revoked_at = COALESCE(revoked_at, ?),
               r2_deleted_at = COALESCE(r2_deleted_at, ?)
           WHERE id = ? AND created_by_user_id = ?`,
        )
        .bind(now, now, id, userId)
        .run();
    } else {
      await this.#db
        .prepare(
          `UPDATE file_shares
           SET revoked_at = COALESCE(revoked_at, ?)
           WHERE id = ? AND created_by_user_id = ?`,
        )
        .bind(now, id, userId)
        .run();
    }

    const updated = await this.getShareByIdForUser(id, userId);
    return updated ? toFileShareView(updated, now) : null;
  }

  async listExpiredSharesForCleanup(nowIsoStr: string, limit = 100): Promise<FileShareRecord[]> {
    const safeLimit = Math.min(Math.max(limit, 1), 500);
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM file_shares
         WHERE expires_at IS NOT NULL
           AND expires_at <= ?
           AND r2_deleted_at IS NULL
         ORDER BY expires_at ASC, id ASC
         LIMIT ?`,
      )
      .bind(nowIsoStr, safeLimit)
      .all<RawFileShareRow>();
    return results.map(mapFileShare);
  }

  async markShareR2Deleted(id: string): Promise<void> {
    await this.#db
      .prepare(
        `UPDATE file_shares
         SET r2_deleted_at = COALESCE(r2_deleted_at, ?)
         WHERE id = ?`,
      )
      .bind(nowIso(), id)
      .run();
  }
}
