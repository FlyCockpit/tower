import { describe, expect, it, vi } from "vitest";
import {
  buildObjectAad,
  createTowerObjectStores,
  EncryptedObjectIntegrityError,
  EncryptedObjectNotFoundError,
  EncryptedObjectStore,
  type ExportableMailMessage,
  exportMessageAsEml,
  exportMessagesAsMboxrd,
  generateStorageDek,
  MAIL_EXPORT_LIMITS,
  MailExportLimitError,
  MBOX_IMPORT_LIMITS,
  MboxImportLimitError,
  MemoryR2Bucket,
  parseMboxrd,
  WormDeleteForbiddenError,
  WormOverwriteForbiddenError,
} from "./index.ts";

describe("@tower/db — EncryptedObjectStore & MemoryR2Bucket", () => {
  it("encrypts and decrypts per-mailbox objects with opaque obj/<uuid> keys and SHA-256 integrity", async () => {
    const bucket = new MemoryR2Bucket();
    const store = new EncryptedObjectStore(bucket);
    const dek = generateStorageDek();
    const payload = new TextEncoder().encode(
      "From: alice@tower.test\r\nSubject: Secret\r\n\r\nHi!",
    );

    const putRes = await store.putEncryptedObject(
      "mbx_alice",
      dek,
      "raw_mime",
      payload,
      "message/rfc822",
    );

    expect(putRes.key).toMatch(/^obj\/[0-9a-f-]{36}$/);
    expect(putRes.plaintextBytes).toBe(payload.byteLength);
    expect(putRes.ciphertextBytes).toBe(payload.byteLength + 4 + 12 + 16);
    expect(putRes.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(await store.verifyObjectExists(putRes.key)).toBe(true);

    // Ensure ciphertext stored in R2 does NOT contain plaintext bytes
    const rawCipher = bucket.getRawBytesForTesting(putRes.key);
    expect(rawCipher).not.toBeNull();
    expect(new TextDecoder().decode(rawCipher ?? new Uint8Array())).not.toContain("Secret");

    const getRes = await store.getEncryptedObject("mbx_alice", dek, "raw_mime", putRes.key);
    expect(getRes.data).toEqual(payload);
    expect(getRes.contentType).toBe("message/rfc822");
    expect(getRes.sha256).toBe(putRes.sha256);
    expect(getRes.plaintextBytes).toBe(payload.byteLength);

    await store.deleteEncryptedObject(putRes.key);
    expect(await store.verifyObjectExists(putRes.key)).toBe(false);
    await expect(
      store.getEncryptedObject("mbx_alice", dek, "raw_mime", putRes.key),
    ).rejects.toThrow(EncryptedObjectNotFoundError);
  });

  it("rejects decryption on wrong mailboxId, wrong object kind, wrong DEK, or tampered ciphertext (AAD & GCM)", async () => {
    const bucket = new MemoryR2Bucket();
    const store = new EncryptedObjectStore(bucket);
    const dek = generateStorageDek();
    const otherDek = generateStorageDek();

    const putRes = await store.putEncryptedObject(
      "mbx_owner_1",
      dek,
      "attachment",
      "confidential-pdf-bytes",
      "application/pdf",
    );

    expect(buildObjectAad("mbx_owner_1", putRes.key, "attachment")).toBe(
      `mailbox:mbx_owner_1:key:${putRes.key}:kind:attachment`,
    );

    // Wrong mailboxId -> AAD mismatch
    await expect(
      store.getEncryptedObject("mbx_owner_2", dek, "attachment", putRes.key),
    ).rejects.toThrow(EncryptedObjectIntegrityError);

    // Wrong kind -> AAD mismatch
    await expect(store.getEncryptedObject("mbx_owner_1", dek, "draft", putRes.key)).rejects.toThrow(
      EncryptedObjectIntegrityError,
    );

    // Wrong DEK
    await expect(
      store.getEncryptedObject("mbx_owner_1", otherDek, "attachment", putRes.key),
    ).rejects.toThrow(EncryptedObjectIntegrityError);

    // Tampered ciphertext byte -> GCM auth tag failure
    const tampered = bucket.getRawBytesForTesting(putRes.key);
    expect(tampered).not.toBeNull();
    if (tampered) {
      const idx = tampered.length - 1;
      tampered[idx] = (tampered[idx] ?? 0) ^ 0xff;
      bucket.setRawBytesForTesting(putRes.key, tampered);
    }

    await expect(
      store.getEncryptedObject("mbx_owner_1", dek, "attachment", putRes.key),
    ).rejects.toThrow(EncryptedObjectIntegrityError);
  });

  it("enforces WORM immutability on ARCHIVE_BUCKET while allowing deletes on MAIL_BUCKET and BACKUP_BUCKET", async () => {
    const mailBucket = new MemoryR2Bucket();
    const archiveBucket = new MemoryR2Bucket();
    const backupBucket = new MemoryR2Bucket();
    const stores = createTowerObjectStores({
      MAIL_BUCKET: mailBucket,
      ARCHIVE_BUCKET: archiveBucket,
      BACKUP_BUCKET: backupBucket,
    });
    const dek = generateStorageDek();

    expect(stores.mail.isWorm).toBe(false);
    expect(stores.archive.isWorm).toBe(true);
    expect(stores.backup.isWorm).toBe(false);

    const archived = await stores.archive.putEncryptedObject(
      "mbx_legal",
      dek,
      "compliance_archive",
      "immutable-journal-record",
      "message/rfc822",
    );

    // WORM refuses delete AND preserves object
    await expect(stores.archive.deleteEncryptedObject(archived.key)).rejects.toThrow(
      WormDeleteForbiddenError,
    );
    expect(await stores.archive.verifyObjectExists(archived.key)).toBe(true);

    // WORM refuses overwriting an existing archive key
    await expect(
      stores.archive.putEncryptedObject(
        "mbx_legal",
        dek,
        "compliance_archive",
        "overwrite-attempt",
        "message/rfc822",
        { key: archived.key },
      ),
    ).rejects.toThrow(WormOverwriteForbiddenError);

    // Backup namespace allows encrypted round-trip + delete
    const backup = await stores.backup.putEncryptedObject(
      "org",
      dek,
      "backup",
      "encrypted-snapshot-manifest",
      "application/json",
    );
    const restoredBackup = await stores.backup.getEncryptedObject("org", dek, "backup", backup.key);
    expect(new TextDecoder().decode(restoredBackup.data)).toBe("encrypted-snapshot-manifest");
    await stores.backup.deleteEncryptedObject(backup.key);
    expect(await stores.backup.verifyObjectExists(backup.key)).toBe(false);
  });

  it("supports MemoryR2Bucket list pagination, prefix/delimiter filtering, and multipart upload", async () => {
    const bucket = new MemoryR2Bucket();
    await bucket.put("obj/a", "1");
    await bucket.put("obj/b", "2");
    await bucket.put("obj/c", "3");
    await bucket.put("other/x", "4");

    const page1 = await bucket.list({ prefix: "obj/", limit: 2 });
    expect(page1.objects.map((o) => o.key)).toEqual(["obj/a", "obj/b"]);
    expect(page1.truncated).toBe(true);

    if (page1.truncated) {
      const page2 = await bucket.list({ prefix: "obj/", limit: 2, cursor: page1.cursor });
      expect(page2.objects.map((o) => o.key)).toEqual(["obj/c"]);
      expect(page2.truncated).toBe(false);
    }

    const delimited = await bucket.list({ delimiter: "/" });
    expect(delimited.delimitedPrefixes).toEqual(["obj/", "other/"]);

    const upload = await bucket.createMultipartUpload("obj/multi");
    const p1 = await upload.uploadPart(1, "hello ");
    const p2 = await upload.uploadPart(2, "world");
    await upload.complete([p2, p1]);
    const multiObj = await bucket.get("obj/multi");
    expect(await multiObj?.text()).toBe("hello world");
  });

  it("reads decrypted bytes and customMetadata/etag/size in a single R2 GET without calling HEAD (COST-06)", async () => {
    const bucket = new MemoryR2Bucket();
    const store = new EncryptedObjectStore(bucket);
    const dek = generateStorageDek();
    const payload = new TextEncoder().encode("PDF-attachment-payload-bytes");

    const putRes = await store.putEncryptedObject(
      "mbx_single_get",
      dek,
      "attachment",
      payload,
      "application/pdf",
      { customMetadata: { filename: "invoice-2026.pdf" } },
    );

    const headSpy = vi.spyOn(bucket, "head");
    const getSpy = vi.spyOn(bucket, "get");

    const res = await store.getEncryptedObjectWithMetadata(
      "mbx_single_get",
      dek,
      "attachment",
      putRes.key,
    );

    expect(headSpy).not.toHaveBeenCalled();
    expect(getSpy).toHaveBeenCalledTimes(1);
    expect(res.data).toEqual(payload);
    expect(res.bytes).toEqual(payload);
    expect(res.contentType).toBe("application/pdf");
    expect(res.customMetadata.filename).toBe("invoice-2026.pdf");
    expect(res.etag.length).toBeGreaterThan(0);
    expect(res.size).toBe(putRes.ciphertextBytes);

    headSpy.mockRestore();
    getSpy.mockRestore();
  });
});

describe("@tower/db — EML & mboxrd Exporter and Importer", () => {
  const sampleMessage: ExportableMailMessage = {
    fromName: "Alice Founder",
    fromAddress: "alice@tower.test",
    to: ["bob@tower.test"],
    cc: ["carol@tower.test"],
    bcc: ["hidden-legal@tower.test", "secret-audit@tower.test"],
    subject: "Quarterly Plan",
    rfcMessageId: "<msg-001@tower.test>",
    date: "2026-11-28T21:00:00.000Z",
    textBody: "Hello team,\nFrom the desk of Alice\n>From earlier thread\n>>From oldest thread\n",
  };

  it("includes derived Bcc header ONLY when includePrivateBcc=true and strictly redacts Bcc for read-only delegates", () => {
    // Default (fail-closed) -> read-only delegate: NO Bcc
    const defaultExport = exportMessageAsEml(sampleMessage);
    expect(defaultExport.bccIncluded).toBe(false);
    expect(defaultExport.eml).not.toMatch(/^Bcc:/im);
    expect(defaultExport.eml).not.toContain("hidden-legal@tower.test");
    expect(defaultExport.eml).not.toContain("secret-audit@tower.test");

    // Explicit includePrivateBcc=false -> strictly redacted
    const delegateExport = exportMessageAsEml(sampleMessage, { includePrivateBcc: false });
    expect(delegateExport.bccIncluded).toBe(false);
    expect(delegateExport.eml).not.toMatch(/^Bcc:/im);
    expect(delegateExport.eml).not.toContain("hidden-legal@tower.test");

    // Owner / full_access delegate -> prepends derived Bcc header
    const ownerExport = exportMessageAsEml(sampleMessage, { includePrivateBcc: true });
    expect(ownerExport.bccIncluded).toBe(true);
    expect(
      ownerExport.eml.startsWith("Bcc: hidden-legal@tower.test, secret-audit@tower.test\r\n"),
    ).toBe(true);

    // Raw EML containing a folded Bcc header must ALSO be stripped for read-only delegates
    const rawWithFoldedBcc: ExportableMailMessage = {
      fromAddress: "alice@tower.test",
      bcc: ["hidden-legal@tower.test"],
      rawEml: [
        "From: alice@tower.test",
        "To: bob@tower.test",
        "Bcc: secret1@tower.test,",
        " secret2@tower.test",
        "Resent-Bcc: secret3@tower.test",
        "Subject: Raw Test",
        "",
        "Body text mentioning Bcc: stays intact.",
      ].join("\r\n"),
    };
    const redactedRaw = exportMessageAsEml(rawWithFoldedBcc, { includePrivateBcc: false });
    expect(redactedRaw.bccIncluded).toBe(false);
    expect(redactedRaw.eml).not.toContain("secret1@tower.test");
    expect(redactedRaw.eml).not.toContain("secret2@tower.test");
    expect(redactedRaw.eml).not.toContain("secret3@tower.test");
    expect(redactedRaw.eml).toContain("Body text mentioning Bcc: stays intact.");

    // Raw EML with includePrivateBcc=true replaces folded Bcc with clean derived Bcc header
    const ownerRaw = exportMessageAsEml(rawWithFoldedBcc, { includePrivateBcc: true });
    expect(ownerRaw.bccIncluded).toBe(true);
    expect(ownerRaw.eml.startsWith("Bcc: hidden-legal@tower.test\r\n")).toBe(true);
    expect(ownerRaw.eml).not.toContain("secret1@tower.test");
  });

  it("round-trips exportMessagesAsMboxrd and parseMboxrd preserving From_ lines and dedup SHA-256 receipts", async () => {
    const msg2: ExportableMailMessage = {
      fromName: "Bob",
      fromAddress: "bob@tower.test",
      to: ["alice@tower.test"],
      bcc: ["private@tower.test"],
      subject: "Re: Quarterly Plan",
      rfcMessageId: "<msg-002@tower.test>",
      inReplyTo: "<msg-001@tower.test>",
      references: ["<msg-001@tower.test>"],
      date: "2026-11-28T21:15:00.000Z",
      textBody: "From now on we ship clean-room MIT code.\n>>>From deep quote\n",
    };

    const exported = exportMessagesAsMboxrd([sampleMessage, msg2], { includePrivateBcc: false });
    expect(exported.messageCount).toBe(2);
    expect(exported.bccIncluded).toBe(false);
    expect(exported.mbox).not.toContain("hidden-legal@tower.test");
    expect(exported.mbox).not.toContain("private@tower.test");

    // Verify RFC-compliant mboxrd escaping in serialized mbox output
    expect(exported.mbox).toContain("\n>From the desk of Alice\n");
    expect(exported.mbox).toContain("\n>>From earlier thread\n");
    expect(exported.mbox).toContain("\n>>>From oldest thread\n");
    expect(exported.mbox).toContain("\n>From now on we ship clean-room MIT code.\n");
    expect(exported.mbox).toContain("\n>>>>From deep quote\n");

    const parsed = await parseMboxrd(exported.mbox);
    expect(parsed.errors).toEqual([]);
    expect(parsed.totalRecords).toBe(2);
    expect(parsed.messages).toHaveLength(2);
    expect(parsed.duplicateInBatchCount).toBe(0);

    const first = parsed.messages[0];
    const second = parsed.messages[1];
    expect(first?.subject).toBe("Quarterly Plan");
    expect(first?.body).toContain(
      "From the desk of Alice\n>From earlier thread\n>>From oldest thread",
    );
    expect(first?.sourceReceipt).toMatch(/^[0-9a-f]{64}$/);
    expect(first?.isDuplicateInBatch).toBe(false);

    expect(second?.subject).toBe("Re: Quarterly Plan");
    expect(second?.inReplyTo).toBe("<msg-001@tower.test>");
    expect(second?.references).toEqual(["<msg-001@tower.test>"]);
    expect(second?.body).toContain("From now on we ship clean-room MIT code.\n>>>From deep quote");
    expect(second?.sourceReceipt).toMatch(/^[0-9a-f]{64}$/);
    expect(second?.sourceReceipt).not.toBe(first?.sourceReceipt);

    // Re-importing the exact same messages produces identical SHA-256 receipts (idempotent dedup)
    const reParsed = await parseMboxrd(`${exported.mbox}${exported.mbox}`);
    expect(reParsed.errors).toEqual([]);
    expect(reParsed.messages).toHaveLength(4);
    expect(reParsed.duplicateInBatchCount).toBe(2);
    expect(reParsed.messages[2]?.sourceReceipt).toBe(first?.sourceReceipt);
    expect(reParsed.messages[2]?.isDuplicateInBatch).toBe(true);
    expect(reParsed.messages[3]?.sourceReceipt).toBe(second?.sourceReceipt);
    expect(reParsed.messages[3]?.isDuplicateInBatch).toBe(true);
  });

  it("quarantines malformed records into errors[] without aborting valid messages", async () => {
    const valid = exportMessagesAsMboxrd([sampleMessage], { includePrivateBcc: false }).mbox;
    const mixedMbox = [
      "GARBAGE PREAMBLE WITHOUT FROM LINE",
      "",
      valid.trimEnd(),
      "",
      "From broken-separator-without-date",
      "From: ignored@tower.test",
      "",
      "Bad separator body",
      "",
      "From bad@tower.test Sat Nov 28 21:20:00 2026",
      "NotAValidHeaderLineAtAll",
      "",
      "Corrupted headers",
      "",
      "From valid2@tower.test Sat Nov 28 21:30:00 2026",
      "From: valid2@tower.test",
      "To: alice@tower.test",
      "Subject: Survived Quarantine",
      "",
      "Still imported cleanly!",
      "",
    ].join("\n");

    const result = await parseMboxrd(mixedMbox);
    expect(result.messages).toHaveLength(2);
    expect(result.messages[0]?.subject).toBe("Quarterly Plan");
    expect(result.messages[1]?.subject).toBe("Survived Quarantine");
    expect(result.messages[1]?.body.trim()).toBe("Still imported cleanly!");

    // 3 malformed chunks quarantined: preamble, missing date in From_, invalid header line
    expect(result.errors).toHaveLength(3);
    expect(result.errors[0]?.reason).toContain("before first From_");
    expect(result.errors[1]?.reason).toContain("From_");
    expect(result.errors[2]?.reason).toContain("header");
  });

  it("enforces bounded export caps (500 messages / 256 MiB) and import caps (25 MiB / 10,000 records)", async () => {
    expect(MAIL_EXPORT_LIMITS.maxMessages).toBe(500);
    expect(MAIL_EXPORT_LIMITS.maxTotalBytes).toBe(256 * 1024 * 1024);
    expect(MBOX_IMPORT_LIMITS.maxInputBytes).toBe(25 * 1024 * 1024);
    expect(MBOX_IMPORT_LIMITS.maxRecords).toBe(10_000);

    // 501 messages -> rejected
    const tooMany: ExportableMailMessage[] = Array.from({ length: 501 }, (_, i) => ({
      fromAddress: `user${i}@tower.test`,
      to: ["inbox@tower.test"],
      subject: `Message ${i}`,
      textBody: "ok",
    }));
    expect(() => exportMessagesAsMboxrd(tooMany)).toThrow(MailExportLimitError);

    // Byte cap exceeded (verified using stricter option; hard cap is clamped at 256 MiB)
    expect(() => exportMessagesAsMboxrd([sampleMessage], { maxTotalBytes: 32 })).toThrow(
      MailExportLimitError,
    );

    // Import byte cap exceeded
    await expect(
      parseMboxrd("From a@b.test Sat Nov 28 21:00:00 2026\nFrom: a@b.test\n\nhello\n", {
        maxInputBytes: 16,
      }),
    ).rejects.toThrow(MboxImportLimitError);

    // Import record cap exceeded
    const twoRecords = exportMessagesAsMboxrd([sampleMessage, sampleMessage]).mbox;
    await expect(parseMboxrd(twoRecords, { maxRecords: 1 })).rejects.toThrow(MboxImportLimitError);
  });
});
