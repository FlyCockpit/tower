import { describe, expect, it } from "vitest";
import {
  buildEdiscoveryNdjsonExport,
  computeAddressHmac,
  computeWormManifestHash,
  evaluateAnomalyThreshold,
  formatSiemNdjsonBatch,
  generateAuditCheckpointKeypair,
  generateKey256,
  isExcludedBackupTable,
  openAesGcmText,
  rewrapKeyEnvelope,
  type SealedEnvelope,
  sealAesGcm,
  sha256Hex,
  signAuditCheckpoint,
  signDeletionLedgerEntry,
  signSiemBatch,
  verifyAuditCheckpoint,
} from "./index.ts";

describe("@tower/core compliance operations", () => {
  it("formats NDJSON SIEM batches and signs them deterministically with HMAC-SHA256", async () => {
    expect(formatSiemNdjsonBatch([])).toBe("");

    const ndjson = formatSiemNdjsonBatch([
      { id: "evt_1", action: "auth.login", actor: "u_1" },
      { id: "evt_2", action: "mail.send", actor: "u_2" },
    ]);
    const lines = ndjson.trimEnd().split("\n");
    expect(lines).toHaveLength(2);
    expect(JSON.parse(lines[0] ?? "")).toEqual({ id: "evt_1", action: "auth.login", actor: "u_1" });

    const signedA = await signSiemBatch(ndjson, "siem-secret-1", 1_750_000_000);
    const signedB = await signSiemBatch(ndjson, "siem-secret-1", 1_750_000_000);
    const signedDifferentSecret = await signSiemBatch(ndjson, "siem-secret-2", 1_750_000_000);

    expect(signedA.timestamp).toBe("1750000000");
    expect(signedA.signatureHeader).toMatch(/^t=1750000000,v1=[0-9a-f]{64}$/);
    expect(signedA.signatureHeader).toBe(signedB.signatureHeader);
    expect(signedA.signatureHeader).not.toBe(signedDifferentSecret.signatureHeader);
  });

  it("computes tamper-evident WORM manifest hash chains", async () => {
    const genesis = "0".repeat(64);
    const h1 = await computeWormManifestHash(genesis, {
      direction: "inbound",
      mailboxId: "mb_1",
      messageId: "msg_1",
      contentSha256: await sha256Hex("hello"),
      createdAt: "2026-11-30T10:00:00.000Z",
    });
    const h2 = await computeWormManifestHash(h1, {
      direction: "outbound",
      mailboxId: "mb_1",
      messageId: "msg_2",
      contentSha256: await sha256Hex("world"),
      createdAt: "2026-11-30T10:05:00.000Z",
    });
    const h2Tampered = await computeWormManifestHash(h1, {
      direction: "outbound",
      mailboxId: "mb_1",
      messageId: "msg_2",
      contentSha256: await sha256Hex("tampered"),
      createdAt: "2026-11-30T10:05:00.000Z",
    });

    expect(h1).toMatch(/^[0-9a-f]{64}$/);
    expect(h2).toMatch(/^[0-9a-f]{64}$/);
    expect(h2).not.toBe(h1);
    expect(h2).not.toBe(h2Tampered);
  });

  it("normalizes emails for address HMAC and signs DSAR deletion ledger entries", async () => {
    const mac1 = await computeAddressHmac("  Alice.Smith@Example.COM ", "dsar-pepper");
    const mac2 = await computeAddressHmac("alice.smith@example.com", "dsar-pepper");
    const macOther = await computeAddressHmac("bob@example.com", "dsar-pepper");

    expect(mac1).toMatch(/^[0-9a-f]{64}$/);
    expect(mac1).toBe(mac2);
    expect(mac1).not.toBe(macOther);

    const entry = {
      id: "del_1",
      dsarRequestId: "dsar_42",
      entityType: "mailbox",
      entityId: "mb_99",
      addressHmac: mac1,
      reason: "gdpr_article_17",
      createdAt: "2026-11-30T12:00:00.000Z",
    };

    const sig1 = await signDeletionLedgerEntry(entry, "ledger-secret");
    const sig2 = await signDeletionLedgerEntry(entry, "ledger-secret");
    const sigModified = await signDeletionLedgerEntry(
      { ...entry, reason: "different_reason" },
      "ledger-secret",
    );

    expect(sig1).toMatch(/^[0-9a-f]{64}$/);
    expect(sig1).toBe(sig2);
    expect(sig1).not.toBe(sigModified);
  });

  it("evaluates anomaly thresholds accurately", () => {
    expect(evaluateAnomalyThreshold(5, 10)).toEqual({ triggered: false, ratio: 0.5 });
    expect(evaluateAnomalyThreshold(10, 10)).toEqual({ triggered: true, ratio: 1 });
    expect(evaluateAnomalyThreshold(25, 10)).toEqual({ triggered: true, ratio: 2.5 });
    expect(evaluateAnomalyThreshold(0, 10)).toEqual({ triggered: false, ratio: 0 });
    expect(evaluateAnomalyThreshold(5, 0)).toEqual({ triggered: false, ratio: 0 });
  });

  it("rewraps a mailbox DEK envelope from old KEK to new KEK preserving DEK and AAD binding", async () => {
    const oldKek = generateKey256();
    const newKek = generateKey256();
    const mailboxDek = generateKey256();
    const aad = "mailbox:mb_42:dek";

    const wrappedOld = await sealAesGcm(oldKek, "kek_v1", mailboxDek, aad);
    const wrappedOldJson = JSON.stringify(wrappedOld);

    const wrappedNewJson = await rewrapKeyEnvelope(wrappedOldJson, oldKek, newKek, aad);
    const wrappedNew = JSON.parse(wrappedNewJson) as SealedEnvelope;

    expect(wrappedNew.v).toBe(1);
    expect(wrappedNew.kid).toBe("kek_v2");
    expect(wrappedNew.iv).not.toBe(wrappedOld.iv);
    expect(wrappedNew.ct).not.toBe(wrappedOld.ct);

    // Opens with new KEK to the exact original DEK
    expect(await openAesGcmText(newKek, wrappedNew, aad)).toBe(mailboxDek);

    // Old KEK can no longer open the rewrapped envelope
    await expect(openAesGcmText(oldKek, wrappedNew, aad)).rejects.toThrow();

    // Wrong AAD fails rewrap
    await expect(rewrapKeyEnvelope(wrappedOldJson, oldKek, newKek, "wrong:aad")).rejects.toThrow();
  });

  it("builds eDiscovery NDJSON exports with exact UTF-8 size and SHA-256 digest", async () => {
    const result = await buildEdiscoveryNdjsonExport([
      { messageId: "m1", subject: "Café Budget 🚀" },
      { messageId: "m2", subject: "Q4 Audit" },
    ]);

    const expectedBytes = new TextEncoder().encode(result.ndjson);
    expect(result.sizeBytes).toBe(expectedBytes.byteLength);
    expect(result.sha256).toBe(await sha256Hex(expectedBytes));
    expect(result.ndjson.trimEnd().split("\n")).toHaveLength(2);
  });

  it("generates Ed25519 audit checkpoint keypairs, signs checkpoints, and rejects tampered payloads or wrong keys", async () => {
    const keypair = await generateAuditCheckpointKeypair();
    const otherKeypair = await generateAuditCheckpointKeypair();

    expect(keypair.algorithm).toBe("Ed25519");
    expect(keypair.publicKeyB64.length).toBeGreaterThan(20);
    expect(keypair.privateKeyB64.length).toBeGreaterThan(20);

    const payload = {
      lastSeq: 4201,
      chainHash: await sha256Hex("audit-tip-4201"),
      createdAt: "2026-11-30T21:00:00.000Z",
    };

    const signature = await signAuditCheckpoint(payload, keypair.privateKeyB64);
    expect(signature.length).toBeGreaterThan(40);

    // Valid signature verifies
    expect(await verifyAuditCheckpoint(payload, signature, keypair.publicKeyB64)).toBe(true);

    // Tampered sequence fails
    expect(
      await verifyAuditCheckpoint({ ...payload, lastSeq: 4202 }, signature, keypair.publicKeyB64),
    ).toBe(false);

    // Tampered chainHash fails
    expect(
      await verifyAuditCheckpoint(
        { ...payload, chainHash: "0".repeat(64) },
        signature,
        keypair.publicKeyB64,
      ),
    ).toBe(false);

    // Tampered createdAt fails
    expect(
      await verifyAuditCheckpoint(
        { ...payload, createdAt: "2026-11-30T21:00:01.000Z" },
        signature,
        keypair.publicKeyB64,
      ),
    ).toBe(false);

    // Wrong public key fails
    expect(await verifyAuditCheckpoint(payload, signature, otherKeypair.publicKeyB64)).toBe(false);

    // Corrupted / empty signature fails closed without throwing
    const flipped = `${signature.startsWith("A") ? "B" : "A"}${signature.slice(1)}`;
    expect(await verifyAuditCheckpoint(payload, flipped, keypair.publicKeyB64)).toBe(false);
    expect(await verifyAuditCheckpoint(payload, "", keypair.publicKeyB64)).toBe(false);
    expect(await verifyAuditCheckpoint(payload, "!!!not-base64!!!", keypair.publicKeyB64)).toBe(
      false,
    );
  });

  it("always excludes all volatile, credential, challenge, and token tables from backups", () => {
    const requiredExcludedTables = [
      "sessions",
      "login_tickets",
      "passkey_challenges",
      "email_otp_challenges",
      "saml_pending_requests",
      "idp_auth_codes",
      "idp_tokens",
      "scim_tokens",
      "api_keys",
      "agent_credentials",
      "transactional_credentials",
      "account_invites",
      "password_reset_tokens",
      "step_up_challenges",
      "upstream_sso_states",
      "backup_download_tickets",
      "mail_idempotency_keys",
      "push_subscriptions",
    ];

    for (const table of requiredExcludedTables) {
      expect(isExcludedBackupTable(table), `expected ${table} to be excluded`).toBe(true);
      expect(isExcludedBackupTable(table.toUpperCase())).toBe(true);
    }

    expect(isExcludedBackupTable("users")).toBe(false);
    expect(isExcludedBackupTable("mailboxes")).toBe(false);
    expect(isExcludedBackupTable("messages")).toBe(false);
  });
});
