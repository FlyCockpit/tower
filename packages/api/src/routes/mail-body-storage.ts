import { MAIL_LIMITS } from "@tower/contracts";
import { parseMimeMessage, sanitizeEmailHtml } from "@tower/core";
import {
  buildDraftBodyR2Key,
  buildMessageBodyR2Key,
  createId,
  type DraftRecord,
  exceedsInlineBodyLimit,
  isBodyOffloadR2Key,
  isMailboxBodyR2Key,
  type MailMessageRecord,
  utf8ByteLength,
} from "@tower/db";
import type { TowerRepositories, TowerRuntime } from "../context.ts";

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });

export class BodyStorageUnavailableError extends Error {
  readonly status = 503 as const;
  readonly code = "BODY_STORAGE_UNAVAILABLE" as const;

  constructor(
    message = "Encrypted body storage is unavailable; message body could not be stored.",
  ) {
    super(message);
    this.name = "BodyStorageUnavailableError";
  }
}

export interface OffloadedBodyPayload {
  v: 1;
  textBody: string;
  htmlBody: string | null;
}

export interface OffloadBodyOptions {
  /**
   * When true, allocates a unique immutable per-save versioned R2 key
   * (`mail/bodies/<mailboxId>/<entityId>/<bver>.json`) so concurrent or
   * rejected revisions can never overwrite an already-accepted object.
   */
  immutableVersion?: boolean;
}

export async function offloadBodyToR2IfNeeded(
  runtime: TowerRuntime,
  repos: TowerRepositories,
  mailboxId: string,
  entityId: string,
  textBody: string,
  htmlBody: string | null | undefined,
  options: OffloadBodyOptions = {},
): Promise<{ bodyR2Key: string | null; uploaded: boolean }> {
  if (!exceedsInlineBodyLimit(textBody, htmlBody)) {
    return { bodyR2Key: null, uploaded: false };
  }

  if (!runtime.hasConfiguredMailBucket()) {
    throw new BodyStorageUnavailableError(
      "Encrypted body storage is unavailable: MAIL_BUCKET binding is not configured.",
    );
  }

  const key = options.immutableVersion
    ? buildDraftBodyR2Key(mailboxId, entityId, createId("bver"))
    : buildMessageBodyR2Key(mailboxId, entityId);
  const payload: OffloadedBodyPayload = {
    v: 1,
    textBody,
    htmlBody: htmlBody ?? null,
  };

  try {
    const dek = await runtime.getOrCreateMailboxDek(repos, mailboxId);
    const stores = runtime.getObjectStores();
    const stored = await stores.mail.putEncryptedObject(
      mailboxId,
      dek,
      "body",
      JSON.stringify(payload),
      "application/json",
      {
        key,
        customMetadata: { entityId },
      },
    );
    return { bodyR2Key: stored.key, uploaded: true };
  } catch (err) {
    throw new BodyStorageUnavailableError(
      err instanceof Error
        ? `Encrypted body storage failed: ${err.message.slice(0, 200)}`
        : "Encrypted body storage failed.",
    );
  }
}

function parseOffloadedBodyJson(rawBytes: Uint8Array): OffloadedBodyPayload | null {
  try {
    const parsed = JSON.parse(utf8Decoder.decode(rawBytes)) as Partial<OffloadedBodyPayload>;
    if (typeof parsed.textBody !== "string") return null;
    if (
      parsed.htmlBody !== null &&
      parsed.htmlBody !== undefined &&
      typeof parsed.htmlBody !== "string"
    ) {
      return null;
    }
    return {
      v: 1,
      textBody: parsed.textBody,
      htmlBody: parsed.htmlBody ?? null,
    };
  } catch {
    return null;
  }
}

export async function hydrateMessageBodyFromR2(
  runtime: TowerRuntime,
  repos: TowerRepositories,
  mailboxId: string,
  msg: MailMessageRecord,
): Promise<MailMessageRecord> {
  if (!msg.bodyR2Key) return msg;

  if (isBodyOffloadR2Key(msg.bodyR2Key)) {
    // Strictly enforce mailbox ownership of the offloaded body key before reading R2.
    if (!isMailboxBodyR2Key(mailboxId, msg.bodyR2Key)) {
      throw new BodyStorageUnavailableError(
        "Offloaded message body key does not belong to this mailbox.",
      );
    }
    if (!runtime.hasConfiguredMailBucket()) {
      throw new BodyStorageUnavailableError(
        "Encrypted body storage is unavailable: MAIL_BUCKET binding is not configured.",
      );
    }
    try {
      const dek = await runtime.getOrCreateMailboxDek(repos, mailboxId);
      const stores = runtime.getObjectStores();
      const decrypted = await stores.mail.getEncryptedObject(mailboxId, dek, "body", msg.bodyR2Key);
      const body = parseOffloadedBodyJson(decrypted.bytes);
      if (!body) {
        throw new BodyStorageUnavailableError("Stored message body payload is malformed.");
      }
      return {
        ...msg,
        textBody: body.textBody,
        htmlBody: body.htmlBody,
      };
    } catch (err) {
      if (err instanceof BodyStorageUnavailableError) throw err;
      throw new BodyStorageUnavailableError(
        err instanceof Error
          ? `Unable to hydrate message body: ${err.message.slice(0, 200)}`
          : "Unable to hydrate message body.",
      );
    }
  }

  // Inbound raw MIME stored in body_r2_key: hydrate full body if inline columns were capped.
  const maybeCapped =
    msg.sizeBytes > MAIL_LIMITS.maxInlineBodyBytes ||
    utf8ByteLength(msg.textBody) >= MAIL_LIMITS.maxInlineBodyBytes - 4 ||
    (msg.htmlBody !== null && utf8ByteLength(msg.htmlBody) >= MAIL_LIMITS.maxInlineBodyBytes - 4);
  if (!maybeCapped) return msg;

  if (!runtime.hasConfiguredMailBucket()) {
    throw new BodyStorageUnavailableError(
      "Encrypted body storage is unavailable: MAIL_BUCKET binding is not configured.",
    );
  }
  try {
    const dek = await runtime.getOrCreateMailboxDek(repos, mailboxId);
    const stores = runtime.getObjectStores();
    const decrypted = await stores.mail.getEncryptedObject(
      mailboxId,
      dek,
      "raw_mime",
      msg.bodyR2Key,
    );
    const parsed = parseMimeMessage(decrypted.bytes);
    const sanitizedHtml = parsed.html ? sanitizeEmailHtml(parsed.html).html : null;
    return {
      ...msg,
      textBody: parsed.text || msg.textBody,
      htmlBody: sanitizedHtml ?? msg.htmlBody,
    };
  } catch (err) {
    if (err instanceof BodyStorageUnavailableError) throw err;
    throw new BodyStorageUnavailableError(
      err instanceof Error
        ? `Unable to hydrate raw message body: ${err.message.slice(0, 200)}`
        : "Unable to hydrate raw message body.",
    );
  }
}

export async function hydrateDraftBodyFromR2(
  runtime: TowerRuntime,
  repos: TowerRepositories,
  mailboxId: string,
  draft: DraftRecord,
): Promise<DraftRecord> {
  if (!draft.bodyR2Key) return draft;
  if (!isMailboxBodyR2Key(mailboxId, draft.bodyR2Key)) {
    throw new BodyStorageUnavailableError(
      "Offloaded draft body key does not belong to this mailbox.",
    );
  }
  if (!runtime.hasConfiguredMailBucket()) {
    throw new BodyStorageUnavailableError(
      "Encrypted body storage is unavailable: MAIL_BUCKET binding is not configured.",
    );
  }
  try {
    const dek = await runtime.getOrCreateMailboxDek(repos, mailboxId);
    const stores = runtime.getObjectStores();
    const decrypted = await stores.mail.getEncryptedObject(mailboxId, dek, "body", draft.bodyR2Key);
    const body = parseOffloadedBodyJson(decrypted.bytes);
    if (!body) {
      throw new BodyStorageUnavailableError("Stored draft body payload is malformed.");
    }
    return {
      ...draft,
      textBody: body.textBody,
      htmlBody: body.htmlBody,
    };
  } catch (err) {
    if (err instanceof BodyStorageUnavailableError) throw err;
    throw new BodyStorageUnavailableError(
      err instanceof Error
        ? `Unable to hydrate draft body: ${err.message.slice(0, 200)}`
        : "Unable to hydrate draft body.",
    );
  }
}

/**
 * Cleans up an unreferenced R2 body object (e.g. after a rolled-back D1 write,
 * draft revision conflict, or idempotent replay). First verifies in D1 that no
 * `mail_messages` or `mail_drafts` row references the key (failing safe without
 * deleting R2 if referenced or if the check fails), then attempts immediate R2
 * deletion and durably enqueues the key into `r2_cleanup_outbox` if deletion
 * fails or storage is unavailable (propagating any outbox persistence failure).
 */
export async function cleanupUnreferencedBodyKey(
  runtime: TowerRuntime,
  repos: TowerRepositories,
  r2Key: string | null | undefined,
  reason = "body_upload_rollback",
): Promise<void> {
  if (!r2Key) return;

  let referenced: boolean;
  try {
    referenced = await repos.mail.isBodyR2KeyReferenced(r2Key);
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "mail.body.cleanup_reference_check_failed",
        r2Key,
        reason,
        error: err instanceof Error ? err.message.slice(0, 200) : "Reference check failed",
      }),
    );
    return;
  }

  if (referenced) {
    console.info(
      JSON.stringify({
        event: "mail.body.cleanup_skipped_referenced",
        r2Key,
        reason,
      }),
    );
    return;
  }

  if (runtime.hasConfiguredMailBucket()) {
    try {
      await runtime.getObjectStores().mail.deleteEncryptedObject(r2Key);
      return;
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "mail.body.unreferenced_delete_deferred",
          r2Key,
          reason,
          error: err instanceof Error ? err.message.slice(0, 200) : "R2 delete failed",
        }),
      );
    }
  }

  try {
    await repos.mail.enqueueR2CleanupOutbox("mail", r2Key, reason);
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "mail.body.cleanup_outbox_enqueue_failed",
        r2Key,
        reason,
        error: err instanceof Error ? err.message.slice(0, 200) : "Outbox enqueue failed",
      }),
    );
    throw err;
  }
}

/**
 * Attempts immediate deletion of purged R2 keys AFTER D1 deletion has already
 * durably enqueued them into `r2_cleanup_outbox`. Only keys whose R2 delete
 * succeeds are cleared from `r2_cleanup_outbox`; any failure remains queued
 * for scheduled cron retry and is logged structurally.
 */
export async function cleanupPurgedR2Keys(
  runtime: TowerRuntime,
  repos: TowerRepositories,
  keys: string[],
): Promise<{ deletedKeys: string[]; deferredKeys: string[] }> {
  const uniqueKeys = Array.from(new Set(keys.filter((k) => Boolean(k))));
  if (uniqueKeys.length === 0) {
    return { deletedKeys: [], deferredKeys: [] };
  }
  if (!runtime.hasConfiguredMailBucket()) {
    return { deletedKeys: [], deferredKeys: uniqueKeys };
  }
  const stores = runtime.getObjectStores();
  const deletedKeys: string[] = [];
  const deferredKeys: string[] = [];

  for (const key of uniqueKeys) {
    try {
      await stores.mail.deleteEncryptedObject(key);
      deletedKeys.push(key);
    } catch (err) {
      deferredKeys.push(key);
      console.error(
        JSON.stringify({
          event: "mail.purge.r2_delete_deferred",
          r2Key: key,
          error: err instanceof Error ? err.message.slice(0, 200) : "R2 delete failed",
        }),
      );
    }
  }

  if (deletedKeys.length > 0) {
    await repos.mail.clearR2CleanupOutboxByKeys("mail", deletedKeys).catch(() => {});
  }

  return { deletedKeys, deferredKeys };
}

export function extractSenderDomainHostname(address: string): string {
  const trimmed = address.trim().toLowerCase();
  const angleMatch = trimmed.match(/<([^<>]+)>/);
  const email = (angleMatch?.[1] ?? trimmed).trim().toLowerCase();
  const atIdx = email.lastIndexOf("@");
  if (atIdx <= 0) return "";
  return email.slice(atIdx + 1).replace(/\.$/, "");
}

export async function checkOutboundSenderDomainAllowed(
  repos: TowerRepositories,
  fromAddress: string,
  options: {
    fallbackMailboxDomainId?: string;
    allowFallbackWhenDomainUnconfigured?: boolean;
  } = {},
): Promise<{ allowed: boolean; domainHostname: string }> {
  const domainHostname = extractSenderDomainHostname(fromAddress);
  if (domainHostname) {
    const senderDomain = await repos.mail.getDomainByHostname(domainHostname);
    if (senderDomain) {
      return {
        allowed: senderDomain.status === "active" && senderDomain.outboundEnabled,
        domainHostname,
      };
    }
  }

  if (options.allowFallbackWhenDomainUnconfigured && options.fallbackMailboxDomainId) {
    const fallbackDomain = await repos.mail.getDomainById(options.fallbackMailboxDomainId);
    if (fallbackDomain) {
      return {
        allowed: fallbackDomain.status === "active" && fallbackDomain.outboundEnabled,
        domainHostname: domainHostname || fallbackDomain.hostname,
      };
    }
  }

  return { allowed: false, domainHostname };
}
