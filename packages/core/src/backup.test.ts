import { describe, expect, it } from "vitest";
import {
  createEncryptedBackupBundle,
  deriveBackupManifestMacKey,
  finalizeChunkedBackupManifest,
  importBackupAesKey,
  indexBackupChunkEnvelopes,
  MAX_BACKUP_CHUNK_PLAINTEXT_BYTES,
  openBackupChunk,
  replayDeletionLedger,
  sealBackupChunk,
  signBackupManifest,
  signDeletionLedger,
  verifyBackupManifestMac,
  verifyChunkedBackup,
  verifyDeletionLedger,
  verifyEncryptedBackupBundle,
  verifySingleBackupChunk,
} from "./backup.ts";
import { generateKey256 } from "./crypto.ts";

describe("@tower/core encrypted backups & deletion ledger replay", () => {
  it("strips sessions, raw tokens, and agent collection grants, encrypts multi-chunk AAD envelopes, and verifies integrity", async () => {
    const dek = generateKey256();
    const snapshot = {
      users: [
        { id: "usr_1", email: "alice@example.com", rawToken: "should-be-stripped" },
        { id: "usr_2", email: "bob@example.com", session_token: "strip-me-too" },
      ],
      mailboxes: [
        { id: "mb_1", ownerUserId: "usr_1", primaryAddress: "alice@example.com" },
        { id: "mb_2", ownerUserId: "usr_2", primaryAddress: "bob@example.com" },
      ],
      messages: [
        { id: "msg_1", mailboxId: "mb_1", subject: "Hello Alice ".repeat(40) },
        { id: "msg_2", mailboxId: "mb_2", subject: "Hello Bob ".repeat(40) },
      ],
      sessions: [{ id: "sess_1", userId: "usr_1", tokenHash: "abc" }],
      refresh_tokens: [{ id: "rt_1", userId: "usr_1", raw: "secret" }],
      agent_collection_grants: [{ id: "grant_1", agentId: "ag_1", collectionId: "cal_1" }],
      oauth_collection_grants: [{ id: "ogrant_1", clientId: "cli_1", collectionId: "book_1" }],
    };

    const bundle = await createEncryptedBackupBundle(snapshot, {
      backupId: "bkp_2026_11_28",
      dekB64: dek,
      kid: "backup-kek-v1",
      chunkSizeBytes: 300, // force multiple encrypted chunks
    });

    expect(bundle.manifest.includesAgentCollectionGrants).toBe(false);
    expect(bundle.manifest.chunkCount).toBeGreaterThan(2);
    expect(bundle.manifest.excludedTables).toEqual(
      expect.arrayContaining([
        "sessions",
        "refresh_tokens",
        "agent_collection_grants",
        "oauth_collection_grants",
      ]),
    );
    expect(bundle.manifest.includedTables).toEqual(["mailboxes", "messages", "users"]);

    const verified = await verifyEncryptedBackupBundle(bundle, dek);
    expect(verified.verified).toBe(true);
    if (!verified.verified) throw new Error("expected verified backup");

    expect(verified.tables.sessions).toBeUndefined();
    expect(verified.tables.refresh_tokens).toBeUndefined();
    expect(verified.tables.agent_collection_grants).toBeUndefined();
    expect(verified.tables.users).toEqual([
      { id: "usr_1", email: "alice@example.com" },
      { id: "usr_2", email: "bob@example.com" },
    ]);
    expect(verified.tables.messages).toHaveLength(2);
  });

  it("fails verification on tampered chunks, wrong DEK, swapped chunks, or modified manifest", async () => {
    const dek = generateKey256();
    const wrongDek = generateKey256();

    const bundle = await createEncryptedBackupBundle(
      {
        users: [{ id: "usr_1", email: "alice@example.com" }],
        messages: [{ id: "msg_1", mailboxId: "mb_1", body: "data ".repeat(120) }],
      },
      {
        backupId: "bkp_tamper_test",
        dekB64: dek,
        kid: "kek-1",
        chunkSizeBytes: 256,
      },
    );

    // 1. Wrong DEK
    const wrongKeyResult = await verifyEncryptedBackupBundle(bundle, wrongDek);
    expect(wrongKeyResult.verified).toBe(false);

    // 2. Tampered ciphertext in chunk 0
    const tamperedChunk = structuredClone(bundle);
    const firstChunk = tamperedChunk.chunks[0];
    if (firstChunk) {
      const replacementChar = firstChunk.envelope.ct.startsWith("A") ? "B" : "A";
      firstChunk.envelope.ct = `${replacementChar}${firstChunk.envelope.ct.slice(1)}`;
    }
    const tamperedChunkResult = await verifyEncryptedBackupBundle(tamperedChunk, dek);
    expect(tamperedChunkResult.verified).toBe(false);

    // 3. Swapped chunk envelopes (AAD + hash mismatch)
    const swapped = structuredClone(bundle);
    if (swapped.chunks[0] && swapped.chunks[1]) {
      const tmp = swapped.chunks[0].envelope;
      swapped.chunks[0].envelope = swapped.chunks[1].envelope;
      swapped.chunks[1].envelope = tmp;
    }
    const swappedResult = await verifyEncryptedBackupBundle(swapped, dek);
    expect(swappedResult.verified).toBe(false);

    // 4. Tampered manifest metadata
    const tamperedManifest = structuredClone(bundle);
    tamperedManifest.manifest.includedTables.push("sessions");
    const tamperedManifestResult = await verifyEncryptedBackupBundle(tamperedManifest, dek);
    expect(tamperedManifestResult.verified).toBe(false);
  });

  it("verifies and replays a signed post-cutover deletion ledger before restore activation", async () => {
    const ledgerSigningKey = "deletion-ledger-hmac-key-v1";
    const restoredTables = {
      users: [
        { id: "usr_1", email: "erased@example.com" },
        { id: "usr_2", email: "keep@example.com" },
      ],
      mailboxes: [
        { id: "mb_1", ownerUserId: "usr_1", primaryAddress: "erased@example.com" },
        { id: "mb_2", ownerUserId: "usr_2", primaryAddress: "keep@example.com" },
        { id: "mb_3", ownerUserId: "usr_2", primaryAddress: "deleted-shared@example.com" },
      ],
      messages: [
        { id: "msg_1", mailboxId: "mb_1", subject: "User 1 mail" },
        { id: "msg_2", mailboxId: "mb_2", subject: "Keep this mail" },
        { id: "msg_3", mailboxId: "mb_2", subject: "Purge this single message" },
        { id: "msg_4", mailboxId: "mb_3", subject: "Shared mailbox mail" },
      ],
      message_attachments: [
        { id: "att_1", messageId: "msg_1", filename: "erased-user.pdf" },
        { id: "att_2", messageId: "msg_2", filename: "keep.pdf" },
        { id: "att_3", messageId: "msg_3", filename: "purged-msg.pdf" },
      ],
    };

    const ledger = await signDeletionLedger(
      [
        {
          id: "del_1",
          entityType: "user",
          entityId: "usr_1",
          deletedAt: "2026-11-28T16:00:00Z",
          reason: "dsar_erasure",
          reservedAddressHash: "hmac_hash_erased_example_com",
        },
        {
          id: "del_2",
          entityType: "mailbox",
          entityId: "mb_3",
          deletedAt: "2026-11-28T16:05:00Z",
          reason: "admin_delete",
        },
        {
          id: "del_3",
          entityType: "message",
          entityId: "msg_3",
          deletedAt: "2026-11-28T16:10:00Z",
          reason: "purge",
        },
      ],
      ledgerSigningKey,
    );

    expect(await verifyDeletionLedger(ledger, ledgerSigningKey)).toBe(true);
    expect(await verifyDeletionLedger(ledger, "wrong-key")).toBe(false);

    // Refuses restore replay if signature is invalid
    await expect(
      replayDeletionLedger(
        restoredTables,
        { ...ledger, signature: "0".repeat(64) },
        ledgerSigningKey,
      ),
    ).rejects.toThrow(/signature verification failed/);

    const replayed = await replayDeletionLedger(restoredTables, ledger, ledgerSigningKey);

    expect(replayed.summary).toEqual({
      removedUsers: 1,
      removedMailboxes: 2, // mb_1 (cascaded from usr_1) + mb_3 (explicit)
      removedMessages: 3, // msg_1 (mb_1), msg_3 (explicit), msg_4 (mb_3)
      cascadedRowsRemoved: 2, // att_1 (msg_1) + att_3 (msg_3)
      reservationsApplied: 1,
    });

    expect(replayed.tables.users).toEqual([{ id: "usr_2", email: "keep@example.com" }]);
    expect(replayed.tables.mailboxes).toEqual([
      { id: "mb_2", ownerUserId: "usr_2", primaryAddress: "keep@example.com" },
    ]);
    expect(replayed.tables.messages).toEqual([
      { id: "msg_2", mailboxId: "mb_2", subject: "Keep this mail" },
    ]);
    expect(replayed.tables.message_attachments).toEqual([
      { id: "att_2", messageId: "msg_2", filename: "keep.pdf" },
    ]);
    expect(replayed.tables.address_reservations).toEqual([
      {
        id: "res_usr_1",
        addressHash: "hmac_hash_erased_example_com",
        reservedAt: "2026-11-28T16:00:00Z",
        reason: "dsar_erasure",
      },
    ]);

    // Input snapshot remains unmutated
    expect(restoredTables.users).toHaveLength(2);
    expect(restoredTables.messages).toHaveLength(4);
  });

  it("seals and verifies single-pass paged chunked backups with tamper detection (COST-07)", async () => {
    const dek = generateKey256();
    const wrongDek = generateKey256();
    const key = await importBackupAesKey(dek);
    const backupId = "bkp_stream_2026_11_28";
    const createdAt = "2026-11-28T17:30:00.000Z";

    // Refuses forbidden tables up front
    await expect(sealBackupChunk(0, "sessions", [{ id: "s1" }], key, backupId)).rejects.toThrow(
      /Forbidden table/,
    );
    await expect(
      sealBackupChunk(0, "agent_collection_grants", [{ id: "g1" }], key, backupId),
    ).rejects.toThrow(/Forbidden table/);

    // Seal 3 paged chunks in a single pass (users page 0, messages page 1, messages page 2)
    const chunk0 = await sealBackupChunk(
      0,
      "users",
      [
        { id: "usr_1", email: "alice@example.com", rawToken: "strip-me" },
        { id: "usr_2", email: "bob@example.com", refresh_token: "strip-me-too" },
      ],
      key,
      backupId,
    );
    const chunk1 = await sealBackupChunk(
      1,
      "messages",
      [{ id: "msg_1", mailboxId: "mb_1", subject: "Page 1" }],
      key,
      backupId,
    );
    const chunk2 = await sealBackupChunk(
      2,
      "messages",
      [{ id: "msg_2", mailboxId: "mb_1", subject: "Page 2" }],
      key,
      backupId,
    );

    expect(chunk0.rowCount).toBe(2);
    expect(chunk0.plaintextBytes).toBeGreaterThan(0);
    expect(chunk0.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(chunk0.envelope.v).toBe(1);

    // Individual chunk opens cleanly with stripped secret fields
    const opened0 = await openBackupChunk(chunk0, key, backupId);
    expect(opened0.rows).toEqual([
      { id: "usr_1", email: "alice@example.com" },
      { id: "usr_2", email: "bob@example.com" },
    ]);

    const manifest = await finalizeChunkedBackupManifest(
      backupId,
      [
        {
          chunkIndex: chunk0.chunkIndex,
          tableName: chunk0.tableName,
          rowCount: chunk0.rowCount,
          sha256: chunk0.sha256,
          ciphertextSha256: chunk0.ciphertextSha256,
          plaintextBytes: chunk0.plaintextBytes,
          aad: chunk0.aad,
        },
        {
          chunkIndex: chunk1.chunkIndex,
          tableName: chunk1.tableName,
          rowCount: chunk1.rowCount,
          sha256: chunk1.sha256,
          ciphertextSha256: chunk1.ciphertextSha256,
          plaintextBytes: chunk1.plaintextBytes,
          aad: chunk1.aad,
        },
        {
          chunkIndex: chunk2.chunkIndex,
          tableName: chunk2.tableName,
          rowCount: chunk2.rowCount,
          sha256: chunk2.sha256,
          ciphertextSha256: chunk2.ciphertextSha256,
          plaintextBytes: chunk2.plaintextBytes,
          aad: chunk2.aad,
        },
      ],
      createdAt,
      { excludedTables: ["sessions", "agent_collection_grants"] },
    );

    expect(manifest.version).toBe(2);
    expect(manifest.includesAgentCollectionGrants).toBe(false);
    expect(manifest.includedTables).toEqual(["messages", "users"]);
    expect(manifest.totalRows).toBe(4);
    expect(manifest.chunkCount).toBe(3);

    const verified = await verifyChunkedBackup(manifest, [chunk0, chunk1, chunk2], key);
    expect(verified.verified).toBe(true);
    if (!verified.verified) throw new Error("expected verified chunked backup");
    expect(verified.tables.users).toEqual([
      { id: "usr_1", email: "alice@example.com" },
      { id: "usr_2", email: "bob@example.com" },
    ]);
    expect(verified.tables.messages).toEqual([
      { id: "msg_1", mailboxId: "mb_1", subject: "Page 1" },
      { id: "msg_2", mailboxId: "mb_1", subject: "Page 2" },
    ]);

    // Tamper 1: Wrong key fails
    const badKey = await verifyChunkedBackup(manifest, [chunk0, chunk1, chunk2], wrongDek);
    expect(badKey.verified).toBe(false);

    // Tamper 2: Altered ciphertext fails
    const tamperedChunk1 = structuredClone(chunk1);
    const tamperChar = tamperedChunk1.envelope.ct.startsWith("A") ? "B" : "A";
    tamperedChunk1.envelope.ct = `${tamperChar}${tamperedChunk1.envelope.ct.slice(1)}`;
    const badCipher = await verifyChunkedBackup(manifest, [chunk0, tamperedChunk1, chunk2], key);
    expect(badCipher.verified).toBe(false);

    // Tamper 3: Swapped chunk envelopes fail AAD + hash checks
    const swapped1 = { ...chunk1, envelope: chunk2.envelope };
    const swapped2 = { ...chunk2, envelope: chunk1.envelope };
    const badSwap = await verifyChunkedBackup(manifest, [chunk0, swapped1, swapped2], key);
    expect(badSwap.verified).toBe(false);

    // Tamper 4: Altered manifest metadata fails hash check
    const badManifest = structuredClone(manifest);
    badManifest.totalRows = 999;
    const badManifestRes = await verifyChunkedBackup(badManifest, [chunk0, chunk1, chunk2], key);
    expect(badManifestRes.verified).toBe(false);
  });

  it("enforces keyed manifest MAC (rejects truncation & forged empty manifests) and verifies chunks incrementally (NEW-SEC-01 & COST-07)", async () => {
    const dek = generateKey256();
    const wrongDek = generateKey256();
    const aesKey = await importBackupAesKey(dek);
    const macKey = await deriveBackupManifestMacKey(dek);
    expect(macKey.algorithm.name).toBe("HMAC");

    const backupId = "bkp_mac_stream_2026_11_29";
    const createdAt = "2026-11-29T02:00:00.000Z";

    const chunk0 = await sealBackupChunk(
      0,
      "users",
      [
        { id: "usr_1", email: "alice@example.com" },
        { id: "usr_2", email: "bob@example.com" },
      ],
      aesKey,
      backupId,
    );
    const chunk1 = await sealBackupChunk(
      1,
      "messages",
      [{ id: "msg_1", mailboxId: "mb_1", subject: "Hello" }],
      aesKey,
      backupId,
    );
    const chunk2 = await sealBackupChunk(
      2,
      "messages",
      [{ id: "msg_2", mailboxId: "mb_1", subject: "World" }],
      aesKey,
      backupId,
    );

    const summaries = [chunk0, chunk1, chunk2].map((c) => ({
      chunkIndex: c.chunkIndex,
      tableName: c.tableName,
      rowCount: c.rowCount,
      sha256: c.sha256,
      ciphertextSha256: c.ciphertextSha256,
      plaintextBytes: c.plaintextBytes,
      aad: c.aad,
    }));

    // Sign manifest via finalizeChunkedBackupManifest(keyMaterial)
    const signedManifest = await finalizeChunkedBackupManifest(backupId, summaries, createdAt, {
      excludedTables: ["sessions"],
      keyMaterial: dek,
    });
    expect(signedManifest.manifestMac).toMatch(/^[0-9a-f]{64}$/);

    // Signing separately via signBackupManifest produces the exact same MAC
    const unsignedManifest = await finalizeChunkedBackupManifest(backupId, summaries, createdAt, {
      excludedTables: ["sessions"],
    });
    const separatelySigned = await signBackupManifest(unsignedManifest, dek);
    expect(separatelySigned.manifestMac).toBe(signedManifest.manifestMac);

    // 1. Valid manifest passes verifyBackupManifestMac
    expect(await verifyBackupManifestMac(signedManifest, dek)).toEqual({ valid: true });

    // 2. Wrong key fails verifyBackupManifestMac
    const wrongKeyMac = await verifyBackupManifestMac(signedManifest, wrongDek);
    expect(wrongKeyMac.valid).toBe(false);
    expect(wrongKeyMac.reason).toBe("manifest_mac_mismatch");

    // 3. Unsigned manifest (missing MAC) fails verifyBackupManifestMac
    const missingMac = await verifyBackupManifestMac(unsignedManifest, dek);
    expect(missingMac.valid).toBe(false);
    expect(missingMac.reason).toBe("missing_manifest_mac");

    // 4. Truncated manifest (dropping last chunk even with recomputed unkeyed manifestSha256) fails!
    const truncatedUnsigned = await finalizeChunkedBackupManifest(
      backupId,
      summaries.slice(0, 2),
      createdAt,
      { excludedTables: ["sessions"] },
    );
    const truncatedWithOldMac = {
      ...truncatedUnsigned,
      manifestMac: signedManifest.manifestMac,
    };
    const truncatedRes = await verifyBackupManifestMac(truncatedWithOldMac, dek);
    expect(truncatedRes.valid).toBe(false);
    expect(truncatedRes.reason).toBe("manifest_mac_mismatch");

    // 5. Modified chunkCount fails structurally
    const badChunkCount = structuredClone(signedManifest);
    badChunkCount.chunkCount = 2;
    const badCountRes = await verifyBackupManifestMac(badChunkCount, dek);
    expect(badCountRes.valid).toBe(false);
    expect(badCountRes.reason).toBe("chunk_count_mismatch");

    // 6. Modified totalRows fails structurally
    const badTotalRows = structuredClone(signedManifest);
    badTotalRows.totalRows = 99;
    const badRowsRes = await verifyBackupManifestMac(badTotalRows, dek);
    expect(badRowsRes.valid).toBe(false);
    expect(badRowsRes.reason).toBe("total_rows_mismatch");

    // 7. Non-contiguous chunkIndex fails structurally
    const badIndex = structuredClone(signedManifest);
    if (badIndex.chunks[1]) badIndex.chunks[1].chunkIndex = 5;
    const badIndexRes = await verifyBackupManifestMac(badIndex, dek);
    expect(badIndexRes.valid).toBe(false);
    expect(badIndexRes.reason).toBe("non_contiguous_chunk_index");

    // 8. Forged empty manifest fails verifyBackupManifestMac (even if signed or carrying a MAC)
    const emptyForged = await finalizeChunkedBackupManifest(backupId, [], createdAt, {
      keyMaterial: dek,
    });
    const emptyRes = await verifyBackupManifestMac(emptyForged, dek);
    expect(emptyRes.valid).toBe(false);
    expect(emptyRes.reason).toBe("empty_manifest_chunks");

    // 9. Incremental one-chunk-at-a-time verification loop (constant Worker RAM)
    const sealedByIndex = [chunk0, chunk1, chunk2];
    let verifiedRows = 0;
    for (const chunkMeta of signedManifest.chunks) {
      const sealed = sealedByIndex[chunkMeta.chunkIndex];
      if (!sealed) throw new Error("missing test chunk");
      const singleRes = await verifySingleBackupChunk(
        signedManifest,
        chunkMeta,
        sealed.envelope,
        aesKey,
      );
      expect(singleRes).toEqual({ valid: true, rowCount: chunkMeta.rowCount });
      verifiedRows += singleRes.rowCount;
    }
    expect(verifiedRows).toBe(signedManifest.totalRows);

    // 10. Tampered single chunk fails incremental verification
    const tamperedEnv = structuredClone(chunk1.envelope);
    tamperedEnv.ct = `${tamperedEnv.ct.startsWith("A") ? "B" : "A"}${tamperedEnv.ct.slice(1)}`;
    const chunkMeta1 = signedManifest.chunks[1];
    if (!chunkMeta1) throw new Error("missing chunkMeta1");
    const tamperedSingle = await verifySingleBackupChunk(
      signedManifest,
      chunkMeta1,
      tamperedEnv,
      aesKey,
    );
    expect(tamperedSingle.valid).toBe(false);
    expect(tamperedSingle.rowCount).toBe(0);

    // 11. O(1) Map chunk indexing helper & 2 MiB byte-bounded chunk constant (COST-07)
    expect(MAX_BACKUP_CHUNK_PLAINTEXT_BYTES).toBe(2 * 1024 * 1024);
    const { envelopesByIndex, duplicateIndices } = indexBackupChunkEnvelopes([
      chunk2,
      chunk0,
      chunk1,
    ]);
    expect(duplicateIndices).toEqual([]);
    expect(envelopesByIndex.size).toBe(3);
    expect(envelopesByIndex.get(0)).toBe(chunk0.envelope);
    expect(envelopesByIndex.get(1)).toBe(chunk1.envelope);
    expect(envelopesByIndex.get(2)).toBe(chunk2.envelope);

    const dupCheck = indexBackupChunkEnvelopes([chunk0, chunk1, chunk1]);
    expect(dupCheck.duplicateIndices).toEqual([1]);
  });
});
