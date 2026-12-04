import {
  FILE_SHARE_LIMITS,
  type FileSharePublicMetadataView,
  fileShareExpiryOptionSchema,
} from "@tower/contracts";
import { sha256Hex } from "@tower/core";
import { computeFileShareStatus, createId } from "@tower/db";
import type { Context, Hono } from "hono";
import {
  hasScope,
  resolveAuthorizedMailbox,
  type TowerRuntime,
  unauthorizedResponse,
} from "../context.ts";
import {
  computeShareExpiresAt,
  generateShareToken,
  getRawMediaBucket,
  hashSharePasscode,
  sanitizeDownloadFilename,
  sha256HexBytes,
  sniffMediaMime,
  streamR2MediaResponse,
  verifySharePasscode,
} from "./media-utils.ts";

function isUploadedBlob(value: unknown): value is Blob & { name?: string } {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as Blob).arrayBuffer === "function" &&
    typeof (value as Blob).size === "number"
  );
}

function resolvePublicShareOrigin(c: Context, runtime: TowerRuntime): string {
  try {
    const parsed = new URL(c.req.url);
    if (parsed.origin && parsed.origin !== "null") {
      return parsed.origin;
    }
  } catch {
    // Fall through to configured primary domain
  }
  const primaryDomain = runtime.getEnv().TOWER_PRIMARY_DOMAIN?.trim();
  if (primaryDomain) {
    return `https://${primaryDomain.replace(/^https?:\/\//i, "").replace(/\/+$/, "")}`;
  }
  return "";
}

async function extractSharePasscodeFromRequest(c: Context): Promise<string | null> {
  const headerCode = c.req.header("X-Share-Passcode");
  if (typeof headerCode === "string" && headerCode.length > 0) {
    return headerCode;
  }

  if (c.req.method.toUpperCase() === "POST") {
    const contentType = (c.req.header("Content-Type") ?? "").toLowerCase();
    if (contentType.includes("application/json")) {
      const body = (await c.req.json().catch(() => null)) as { passcode?: unknown } | null;
      if (body && typeof body.passcode === "string" && body.passcode.length > 0) {
        return body.passcode;
      }
    } else if (
      contentType.includes("application/x-www-form-urlencoded") ||
      contentType.includes("multipart/form-data")
    ) {
      const form = await c.req.formData().catch(() => null);
      const raw = form?.get("passcode");
      if (typeof raw === "string" && raw.length > 0) {
        return raw;
      }
    } else {
      const body = (await c.req.json().catch(() => null)) as { passcode?: unknown } | null;
      if (body && typeof body.passcode === "string" && body.passcode.length > 0) {
        return body.passcode;
      }
    }
  }

  return null;
}

export function registerFileShareRoutes(app: Hono, runtime: TowerRuntime): void {
  // POST /api/v1/shares — upload a Mail Drop expiring file share (up to 100 MiB)
  app.post("/api/v1/shares", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (actor.kind === "agent" || actor.agentId) {
      return c.json({ error: "Agents cannot create Mail Drop file shares" }, 403);
    }
    if (!hasScope(actor, "mail:write")) {
      return c.json({ error: "Missing mail:write scope" }, 403);
    }

    const contentLengthHeader = c.req.header("content-length");
    if (contentLengthHeader) {
      const declaredLen = Number.parseInt(contentLengthHeader, 10);
      if (
        Number.isFinite(declaredLen) &&
        declaredLen > FILE_SHARE_LIMITS.maxShareBytes + 1024 * 1024
      ) {
        return c.json(
          {
            error: `File exceeds Mail Drop limit of ${FILE_SHARE_LIMITS.maxShareBytes} bytes`,
            maxBytes: FILE_SHARE_LIMITS.maxShareBytes,
          },
          413,
        );
      }
    }

    const formData = await c.req.formData().catch(() => null);
    if (!formData) {
      return c.json({ error: "Expected multipart/form-data upload" }, 400);
    }

    const fileEntry = formData.get("file");
    if (!isUploadedBlob(fileEntry)) {
      return c.json({ error: "Missing required file field" }, 400);
    }

    if (fileEntry.size <= 0) {
      return c.json({ error: "Shared file cannot be empty" }, 400);
    }
    if (fileEntry.size > FILE_SHARE_LIMITS.maxShareBytes) {
      return c.json(
        {
          error: `File exceeds Mail Drop limit of ${FILE_SHARE_LIMITS.maxShareBytes} bytes`,
          maxBytes: FILE_SHARE_LIMITS.maxShareBytes,
        },
        413,
      );
    }

    const rawExpiresIn = formData.get("expiresIn");
    const expiresInInput =
      typeof rawExpiresIn === "string" && rawExpiresIn.trim().length > 0
        ? rawExpiresIn.trim()
        : "7d";
    const parsedExpiry = fileShareExpiryOptionSchema.safeParse(expiresInInput);
    if (!parsedExpiry.success) {
      return c.json(
        {
          error: "Invalid expiresIn option (expected 24h, 7d, 30d, 90d, or never)",
          details: parsedExpiry.error.flatten(),
        },
        400,
      );
    }

    const rawPasscode = formData.get("passcode");
    let passcodeHash: string | null = null;
    if (typeof rawPasscode === "string") {
      const trimmedPasscode = rawPasscode.trim();
      if (trimmedPasscode.length > FILE_SHARE_LIMITS.maxPasscodeLength) {
        return c.json(
          {
            error: `Passcode cannot exceed ${FILE_SHARE_LIMITS.maxPasscodeLength} characters`,
          },
          400,
        );
      }
      if (trimmedPasscode.length > 0) {
        passcodeHash = await hashSharePasscode(trimmedPasscode);
      }
    }

    const rawMailboxId = formData.get("mailboxId");
    let mailboxId: string | null = null;
    if (typeof rawMailboxId === "string" && rawMailboxId.trim().length > 0) {
      const resolved = await resolveAuthorizedMailbox(repos, actor, rawMailboxId.trim(), "read");
      if (!resolved.mailbox) {
        return c.json({ error: resolved.error }, resolved.status);
      }
      mailboxId = resolved.mailbox.id;
    }

    const bytes = new Uint8Array(await fileEntry.arrayBuffer());
    if (bytes.byteLength <= 0) {
      return c.json({ error: "Shared file cannot be empty" }, 400);
    }
    if (bytes.byteLength > FILE_SHARE_LIMITS.maxShareBytes) {
      return c.json(
        {
          error: `File exceeds Mail Drop limit of ${FILE_SHARE_LIMITS.maxShareBytes} bytes`,
          maxBytes: FILE_SHARE_LIMITS.maxShareBytes,
        },
        413,
      );
    }

    const rawName =
      typeof fileEntry.name === "string" && fileEntry.name.trim().length > 0
        ? fileEntry.name
        : "shared-file";
    const safeFilename = sanitizeDownloadFilename(rawName);
    const { mimeType } = sniffMediaMime(bytes, fileEntry.type || "", safeFilename);
    const sha256 = await sha256HexBytes(bytes);

    const shareId = createId("fsh");
    const r2Key = `shares/${shareId}`;
    const { token, tokenHash } = await generateShareToken();
    const expiresAt = computeShareExpiresAt(parsedExpiry.data);

    const bucket = getRawMediaBucket(runtime);
    await bucket.put(r2Key, bytes, {
      httpMetadata: { contentType: mimeType },
    });

    const share = await repos.fileShares.createShare({
      id: shareId,
      tokenHash,
      createdByUserId: actor.user.id,
      mailboxId,
      r2Key,
      filename: safeFilename,
      mimeType,
      sizeBytes: bytes.byteLength,
      sha256,
      passcodeHash,
      expiresAt,
    });

    await runtime.appendAudit(repos, actor, "shares.create", `share:${shareId}`, "ok", {
      sizeBytes: bytes.byteLength,
      expiresIn: parsedExpiry.data,
      hasPasscode: Boolean(passcodeHash),
    });

    const origin = resolvePublicShareOrigin(c, runtime);
    const shareUrl = `${origin}/share/${token}`;

    return c.json({ share, shareUrl, token }, 201);
  });

  // GET /api/v1/shares — list authenticated user's Mail Drop shares + totalActiveBytes
  app.get("/api/v1/shares", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (actor.kind === "agent" || actor.agentId) {
      return c.json({ error: "Agents cannot list user Mail Drop shares" }, 403);
    }
    if (!hasScope(actor, "mail:read")) {
      return c.json({ error: "Missing mail:read scope" }, 403);
    }

    const result = await repos.fileShares.listSharesByUser(actor.user.id, 200);
    return c.json(result);
  });

  // DELETE /api/v1/shares/:id — revoke share & immediately delete R2 object to reclaim storage/cost
  app.delete("/api/v1/shares/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (actor.kind === "agent" || actor.agentId) {
      return c.json({ error: "Agents cannot revoke user Mail Drop shares" }, 403);
    }
    if (!hasScope(actor, "mail:write")) {
      return c.json({ error: "Missing mail:write scope" }, 403);
    }

    const shareId = c.req.param("id");
    const record = await repos.fileShares.getShareByIdForUser(shareId, actor.user.id);
    if (!record) {
      return c.json({ error: "File share not found" }, 404);
    }

    const hadAlreadyDeletedR2 = record.r2DeletedAt !== null;
    let r2Deleted = hadAlreadyDeletedR2;
    if (!r2Deleted) {
      try {
        await getRawMediaBucket(runtime).delete(record.r2Key);
        r2Deleted = true;
      } catch {
        r2Deleted = false;
        await repos.ops.enqueueR2CleanupOutbox([
          { bucket: "mail", r2Key: record.r2Key, reason: "share_revoked" },
        ]);
      }
    }

    const share = await repos.fileShares.revokeShare(shareId, actor.user.id, { r2Deleted });
    const reclaimedBytes = r2Deleted && !hadAlreadyDeletedR2 ? record.sizeBytes : 0;

    await runtime.appendAudit(repos, actor, "shares.revoke", `share:${shareId}`, "ok", {
      r2Deleted,
      reclaimedBytes,
    });

    return c.json({
      ok: true,
      reclaimedBytes,
      share,
    });
  });

  // GET /api/v1/shares/public/:token — unauthenticated metadata for the recipient download page
  app.get("/api/v1/shares/public/:token", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const token = c.req.param("token");
    if (!token || token.length < 8) {
      return c.json({ error: "Share link not found" }, 404, { "Cache-Control": "no-store" });
    }

    const tokenHash = await sha256Hex(token);
    const record = await repos.fileShares.getShareByTokenHash(tokenHash);
    if (!record) {
      return c.json({ error: "Share link not found" }, 404, { "Cache-Control": "no-store" });
    }

    const status = computeFileShareStatus(record);
    if (status !== "active" || record.r2DeletedAt !== null) {
      const effectiveStatus = status !== "active" ? status : "revoked";
      return c.json(
        {
          error:
            effectiveStatus === "revoked"
              ? "This download link was expired by the sender."
              : "This download link has expired.",
          status: effectiveStatus,
        },
        410,
        { "Cache-Control": "no-store" },
      );
    }

    const share: FileSharePublicMetadataView = {
      filename: record.filename,
      mimeType: record.mimeType,
      sizeBytes: record.sizeBytes,
      sha256: record.sha256,
      hasPasscode: Boolean(record.passcodeHash),
      expiresAt: record.expiresAt,
      status,
    };

    return c.json({ share }, 200, { "Cache-Control": "no-store" });
  });

  // Shared handler for GET|POST /api/v1/shares/public/:token/download
  const handlePublicDownload = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const token = c.req.param("token");
    if (!token || token.length < 8) {
      return c.json({ error: "Share link not found" }, 404, { "Cache-Control": "no-store" });
    }

    const tokenHash = await sha256Hex(token);
    const record = await repos.fileShares.getShareByTokenHash(tokenHash);
    if (!record) {
      return c.json({ error: "Share link not found" }, 404, { "Cache-Control": "no-store" });
    }

    const status = computeFileShareStatus(record);
    if (status !== "active" || record.r2DeletedAt !== null) {
      const effectiveStatus = status !== "active" ? status : "revoked";
      return c.json(
        {
          error:
            effectiveStatus === "revoked"
              ? "This download link was expired by the sender."
              : "This download link has expired.",
          status: effectiveStatus,
        },
        410,
        { "Cache-Control": "no-store" },
      );
    }

    if (record.passcodeHash) {
      const suppliedPasscode = await extractSharePasscodeFromRequest(c);
      if (!suppliedPasscode) {
        return c.json({ error: "Passcode required", requiresPasscode: true }, 401, {
          "Cache-Control": "no-store",
        });
      }
      const valid = await verifySharePasscode(suppliedPasscode, record.passcodeHash);
      if (!valid) {
        return c.json({ error: "Incorrect passcode" }, 403, { "Cache-Control": "no-store" });
      }
    }

    const response = await streamR2MediaResponse(
      getRawMediaBucket(runtime),
      record.r2Key,
      c.req.raw,
      {
        filename: record.filename,
        mimeType: record.mimeType,
        inline: false,
        cacheControl: "no-store",
      },
    );

    if (response.status === 200 || response.status === 206) {
      await repos.fileShares.incrementDownloadCount(record.id);
    }

    return response;
  };

  app.get("/api/v1/shares/public/:token/download", handlePublicDownload);
  app.post("/api/v1/shares/public/:token/download", handlePublicDownload);
}
