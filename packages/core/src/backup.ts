/**
 * Clean-room encrypted backup builder, full-chunk integrity verifier, and
 * signed post-cutover deletion ledger replay engine.
 * Pure Web Crypto (zero Node-only runtime dependencies).
 */

import {
  constantTimeEqual,
  fromBase64Url,
  randomBytes,
  type SealedEnvelope,
  sha256Hex,
  toBase64Url,
} from "./crypto.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const DEFAULT_BACKUP_CHUNK_BYTES = 256 * 1024;
export const MIN_BACKUP_CHUNK_BYTES = 256;
export const MAX_BACKUP_CHUNK_BYTES = 4 * 1024 * 1024;
/** Maximum uncompressed plaintext payload bytes per v2 chunked backup page (2 MiB, COST-07). */
export const MAX_BACKUP_CHUNK_PLAINTEXT_BYTES = 2 * 1024 * 1024;

/**
 * Tables that must NEVER be persisted into backups:
 * - volatile sessions
 * - raw tokens / auth secrets / ephemeral challenges
 * - agent & OAuth collection grants (so restored environments fail closed for agents)
 */
const EXCLUDED_BACKUP_TABLES = new Set([
  "sessions",
  "user_sessions",
  "sso_sessions",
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
  "tokens",
  "raw_tokens",
  "access_tokens",
  "refresh_tokens",
  "oauth_tokens",
  "api_tokens",
  "device_passwords",
  "transactional_tokens",
  "email_otps",
  "webauthn_challenges",
  "agent_collection_grants",
  "oauth_collection_grants",
  "collection_grants",
]);

const EXCLUDED_ROW_FIELDS = new Set([
  "rawToken",
  "raw_token",
  "sessionToken",
  "session_token",
  "accessToken",
  "access_token",
  "refreshToken",
  "refresh_token",
]);

export type BackupTableRow = Record<string, unknown>;
export type BackupTablesSnapshot = Record<string, BackupTableRow[]>;

export interface BackupChunkManifestEntry {
  index: number;
  plaintextByteLength: number;
  plaintextSha256: string;
  ciphertextSha256: string;
  aad: string;
}

export interface EncryptedBackupChunk {
  index: number;
  aad: string;
  envelope: SealedEnvelope;
}

export interface BackupManifest {
  version: 1;
  backupId: string;
  kid: string;
  createdAt: string;
  includesAgentCollectionGrants: false;
  includedTables: string[];
  excludedTables: string[];
  totalPlaintextBytes: number;
  chunkCount: number;
  chunks: BackupChunkManifestEntry[];
  manifestSha256: string;
}

export interface EncryptedBackupBundle {
  manifest: BackupManifest;
  chunks: EncryptedBackupChunk[];
}

export interface CreateBackupOptions {
  backupId: string;
  dekB64: string;
  kid: string;
  createdAt?: string;
  chunkSizeBytes?: number;
}

export type VerifyBackupResult =
  | {
      verified: true;
      backupId: string;
      tables: BackupTablesSnapshot;
      manifestSha256: string;
      totalPlaintextBytes: number;
      chunkCount: number;
    }
  | {
      verified: false;
      errors: string[];
    };

export interface BackupChunkSummary {
  chunkIndex: number;
  tableName: string;
  rowCount: number;
  sha256: string;
  plaintextBytes: number;
  ciphertextSha256?: string;
  aad?: string;
}

export interface SealedBackupChunk {
  chunkIndex: number;
  tableName: string;
  rowCount: number;
  sha256: string;
  ciphertextSha256: string;
  plaintextBytes: number;
  aad: string;
  envelope: SealedEnvelope;
}

export interface ChunkedBackupManifest {
  version: 2;
  backupId: string;
  kid: string;
  createdAt: string;
  includesAgentCollectionGrants: false;
  includedTables: string[];
  excludedTables: string[];
  totalPlaintextBytes: number;
  totalRows: number;
  chunkCount: number;
  chunks: BackupChunkSummary[];
  manifestSha256: string;
  /** Domain-separated HMAC-SHA256 over the full v2 manifest metadata and ordered chunk summaries. */
  manifestMac?: string;
}

export type SignedChunkedBackupManifest = ChunkedBackupManifest & {
  manifestMac: string;
};

export interface ChunkedEncryptedBackupBundle {
  manifest: ChunkedBackupManifest;
  chunks: SealedBackupChunk[];
}

export interface FinalizeChunkedManifestOptions {
  kid?: string;
  excludedTables?: string[];
  /** Optional backup key material (base64url DEK or raw key bytes) to attach a keyed `manifestMac`. */
  keyMaterial?: Uint8Array | string;
}

export interface VerifyBackupManifestMacResult {
  valid: boolean;
  reason?: string;
}

export interface VerifySingleBackupChunkResult {
  valid: boolean;
  rowCount: number;
  reason?: string;
}

export function isExcludedBackupTable(tableName: string): boolean {
  const normalized = tableName.trim().toLowerCase();
  if (EXCLUDED_BACKUP_TABLES.has(normalized)) return true;
  if (normalized.endsWith("_sessions") || normalized.endsWith("_collection_grants")) return true;
  if (normalized.endsWith("_raw_tokens")) return true;
  return false;
}

function sanitizeTableRow(row: BackupTableRow): BackupTableRow {
  const cleaned: BackupTableRow = {};
  for (const key of Object.keys(row).sort()) {
    if (EXCLUDED_ROW_FIELDS.has(key)) continue;
    cleaned[key] = row[key];
  }
  return cleaned;
}

function sanitizeUnknownRow(row: unknown): unknown {
  if (row !== null && typeof row === "object" && !Array.isArray(row)) {
    return sanitizeTableRow(row as BackupTableRow);
  }
  return row;
}

/**
 * Imports a 256-bit base64url DEK into a reusable Web Crypto AES-256-GCM `CryptoKey`
 * so multi-chunk backup sealing/verification imports the key only once.
 */
export async function importBackupAesKey(
  dekB64: string,
  usages: KeyUsage[] = ["encrypt", "decrypt"],
): Promise<CryptoKey> {
  const raw = fromBase64Url(dekB64);
  if (raw.byteLength !== 32) {
    throw new Error("AES-256-GCM backup key must be exactly 32 bytes.");
  }
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, usages);
}

async function sealWithAesKey(
  key: CryptoKey,
  kid: string,
  plaintext: Uint8Array,
  aad: string,
): Promise<SealedEnvelope> {
  const iv = randomBytes(12);
  const data = new Uint8Array(new ArrayBuffer(plaintext.byteLength));
  data.set(plaintext);
  const cipher = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: encoder.encode(aad) },
      key,
      data,
    ),
  );
  return {
    v: 1,
    kid,
    iv: toBase64Url(iv),
    ct: toBase64Url(cipher),
  };
}

async function openWithAesKey(
  key: CryptoKey,
  envelope: SealedEnvelope,
  aad: string,
): Promise<Uint8Array> {
  if (envelope.v !== 1) {
    throw new Error("Unsupported envelope version");
  }
  const plain = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: fromBase64Url(envelope.iv),
      additionalData: encoder.encode(aad),
    },
    key,
    fromBase64Url(envelope.ct),
  );
  return new Uint8Array(plain);
}

function buildChunkAad(backupId: string, index: number, chunkCount: number, kid: string): string {
  return `tower-backup:v1:${backupId}:kid:${kid}:chunk:${index}/${chunkCount}`;
}

export function buildChunkedBackupAad(
  backupId: string,
  chunkIndex: number,
  tableName: string,
  kid = "kek_v1",
): string {
  return `tower-backup:v2:${backupId}:kid:${kid}:chunk:${chunkIndex}:table:${tableName}`;
}

async function computeEnvelopeHash(envelope: SealedEnvelope): Promise<string> {
  return sha256Hex(`${envelope.v}|${envelope.kid}|${envelope.iv}|${envelope.ct}`);
}

async function computeManifestHash(
  manifestWithoutHash: Omit<BackupManifest, "manifestSha256">,
): Promise<string> {
  return sha256Hex(JSON.stringify(manifestWithoutHash));
}

const BACKUP_MANIFEST_MAC_DOMAIN = encoder.encode("tower-backup-manifest-mac-v2:");

function toHexString(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Derives a domain-separated HMAC-SHA256 key from the backup AES key material:
 * `SHA-256("tower-backup-manifest-mac-v2:" || keyBytes)` -> Web Crypto HMAC-SHA256 key.
 */
export async function deriveBackupManifestMacKey(
  keyMaterial: Uint8Array | string,
): Promise<CryptoKey> {
  const keyBytes =
    typeof keyMaterial === "string" ? fromBase64Url(keyMaterial) : new Uint8Array(keyMaterial);
  if (keyBytes.byteLength === 0) {
    throw new Error("Backup manifest MAC key material must not be empty");
  }
  const domainInput = new Uint8Array(
    new ArrayBuffer(BACKUP_MANIFEST_MAC_DOMAIN.byteLength + keyBytes.byteLength),
  );
  domainInput.set(BACKUP_MANIFEST_MAC_DOMAIN, 0);
  domainInput.set(keyBytes, BACKUP_MANIFEST_MAC_DOMAIN.byteLength);
  const derivedKeyBytes = await crypto.subtle.digest("SHA-256", domainInput);
  return crypto.subtle.importKey("raw", derivedKeyBytes, { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
    "verify",
  ]);
}

function buildManifestMacCanonicalPayload(
  manifest: Omit<ChunkedBackupManifest, "manifestMac">,
): string {
  return JSON.stringify({
    version: manifest.version,
    backupId: manifest.backupId,
    kid: manifest.kid,
    createdAt: manifest.createdAt,
    includesAgentCollectionGrants: manifest.includesAgentCollectionGrants,
    totalChunks: manifest.chunkCount,
    totalRows: manifest.totalRows,
    totalPlaintextBytes: manifest.totalPlaintextBytes,
    tableNames: manifest.includedTables,
    excludedTables: manifest.excludedTables,
    chunks: manifest.chunks.map((c) => ({
      chunkIndex: c.chunkIndex,
      tableName: c.tableName,
      rowCount: c.rowCount,
      sha256: c.sha256,
      plaintextBytes: c.plaintextBytes,
      ...(c.ciphertextSha256 !== undefined ? { ciphertextSha256: c.ciphertextSha256 } : {}),
      ...(c.aad !== undefined ? { aad: c.aad } : {}),
    })),
  });
}

async function computeBackupManifestMacHex(
  manifest: Omit<ChunkedBackupManifest, "manifestMac">,
  keyMaterial: Uint8Array | string,
): Promise<string> {
  const macKey = await deriveBackupManifestMacKey(keyMaterial);
  const payloadBytes = encoder.encode(buildManifestMacCanonicalPayload(manifest));
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", macKey, payloadBytes));
  return toHexString(sig);
}

async function computeChunkedManifestHash(
  manifestWithoutHash: Omit<ChunkedBackupManifest, "manifestSha256" | "manifestMac">,
): Promise<string> {
  return sha256Hex(JSON.stringify(manifestWithoutHash));
}

/**
 * Signs a v2 chunked backup manifest with a domain-separated HMAC-SHA256 `manifestMac`
 * derived from the backup AES key material.
 */
export async function signBackupManifest(
  manifestWithoutMac: Omit<ChunkedBackupManifest, "manifestMac">,
  keyMaterial: Uint8Array | string,
): Promise<SignedChunkedBackupManifest> {
  const manifestMac = await computeBackupManifestMacHex(manifestWithoutMac, keyMaterial);
  return {
    ...manifestWithoutMac,
    manifestMac,
  };
}

/**
 * Verifies a v2 chunked backup manifest's structural invariants and keyed `manifestMac`
 * using constant-time comparison. Rejects missing/invalid MACs, truncated/empty manifests,
 * mismatched chunk/row counts, non-contiguous chunk indices, and forbidden tables.
 */
export async function verifyBackupManifestMac(
  manifest: ChunkedBackupManifest,
  keyMaterial: Uint8Array | string,
): Promise<VerifyBackupManifestMacResult> {
  if (!manifest || typeof manifest !== "object") {
    return { valid: false, reason: "invalid_manifest" };
  }
  if (manifest.version !== 2) {
    return { valid: false, reason: "unsupported_manifest_version" };
  }
  if (manifest.includesAgentCollectionGrants !== false) {
    return { valid: false, reason: "agent_collection_grants_forbidden" };
  }
  if (typeof manifest.backupId !== "string" || manifest.backupId.trim().length === 0) {
    return { valid: false, reason: "missing_backup_id" };
  }
  if (typeof manifest.createdAt !== "string" || manifest.createdAt.trim().length === 0) {
    return { valid: false, reason: "missing_created_at" };
  }
  if (typeof manifest.manifestMac !== "string" || manifest.manifestMac.trim().length === 0) {
    return { valid: false, reason: "missing_manifest_mac" };
  }
  if (!/^[0-9a-f]{64}$/i.test(manifest.manifestMac)) {
    return { valid: false, reason: "invalid_manifest_mac_format" };
  }
  if (!Array.isArray(manifest.chunks) || manifest.chunks.length === 0) {
    return { valid: false, reason: "empty_manifest_chunks" };
  }
  if (!Number.isInteger(manifest.chunkCount) || manifest.chunkCount !== manifest.chunks.length) {
    return { valid: false, reason: "chunk_count_mismatch" };
  }
  if (!Array.isArray(manifest.includedTables)) {
    return { valid: false, reason: "invalid_included_tables" };
  }
  for (const table of manifest.includedTables) {
    if (typeof table !== "string" || isExcludedBackupTable(table)) {
      return { valid: false, reason: "forbidden_table_in_manifest" };
    }
  }

  let sumRows = 0;
  let sumPlaintextBytes = 0;
  const seenTables = new Set<string>();

  for (let i = 0; i < manifest.chunks.length; i++) {
    const entry = manifest.chunks[i];
    if (!entry || typeof entry !== "object") {
      return { valid: false, reason: "invalid_chunk_entry" };
    }
    if (!Number.isInteger(entry.chunkIndex) || entry.chunkIndex !== i) {
      return { valid: false, reason: "non_contiguous_chunk_index" };
    }
    if (typeof entry.tableName !== "string" || entry.tableName.trim().length === 0) {
      return { valid: false, reason: "missing_chunk_table_name" };
    }
    if (isExcludedBackupTable(entry.tableName)) {
      return { valid: false, reason: "forbidden_table_in_manifest" };
    }
    if (!Number.isInteger(entry.rowCount) || entry.rowCount < 0) {
      return { valid: false, reason: "invalid_chunk_row_count" };
    }
    if (!Number.isInteger(entry.plaintextBytes) || entry.plaintextBytes < 0) {
      return { valid: false, reason: "invalid_chunk_plaintext_bytes" };
    }
    if (typeof entry.sha256 !== "string" || !/^[0-9a-f]{64}$/i.test(entry.sha256)) {
      return { valid: false, reason: "invalid_chunk_sha256" };
    }
    seenTables.add(entry.tableName);
    sumRows += entry.rowCount;
    sumPlaintextBytes += entry.plaintextBytes;
  }

  if (sumRows !== manifest.totalRows) {
    return { valid: false, reason: "total_rows_mismatch" };
  }
  if (sumPlaintextBytes !== manifest.totalPlaintextBytes) {
    return { valid: false, reason: "total_plaintext_bytes_mismatch" };
  }

  const expectedTables = Array.from(seenTables).sort();
  const declaredTables = [...manifest.includedTables].sort();
  if (
    expectedTables.length !== declaredTables.length ||
    expectedTables.some((t, idx) => t !== declaredTables[idx])
  ) {
    return { valid: false, reason: "table_names_mismatch" };
  }

  const { manifestSha256, manifestMac, ...baseManifest } = manifest;
  const expectedManifestHash = await computeChunkedManifestHash(baseManifest);
  if (
    typeof manifestSha256 !== "string" ||
    !constantTimeEqual(encoder.encode(manifestSha256), encoder.encode(expectedManifestHash))
  ) {
    return { valid: false, reason: "manifest_sha256_mismatch" };
  }

  let expectedMac: string;
  try {
    expectedMac = await computeBackupManifestMacHex(
      { ...baseManifest, manifestSha256 },
      keyMaterial,
    );
  } catch {
    return { valid: false, reason: "invalid_mac_key_material" };
  }

  if (
    !constantTimeEqual(
      encoder.encode(manifestMac.toLowerCase()),
      encoder.encode(expectedMac.toLowerCase()),
    )
  ) {
    return { valid: false, reason: "manifest_mac_mismatch" };
  }

  return { valid: true };
}

/**
 * Verifies a single encrypted R2 backup chunk incrementally against its v2 manifest entry
 * without buffering any other chunks in Worker RAM.
 */
export async function verifySingleBackupChunk(
  manifest: ChunkedBackupManifest,
  chunkMeta: BackupChunkSummary,
  envelope: SealedEnvelope,
  aesKeyOrDekB64: CryptoKey | string,
): Promise<VerifySingleBackupChunkResult> {
  if (manifest?.version !== 2) {
    return { valid: false, rowCount: 0, reason: "unsupported_manifest_version" };
  }
  if (typeof manifest.backupId !== "string" || manifest.backupId.trim().length === 0) {
    return { valid: false, rowCount: 0, reason: "missing_backup_id" };
  }
  if (!Number.isInteger(chunkMeta.chunkIndex) || chunkMeta.chunkIndex < 0) {
    return { valid: false, rowCount: 0, reason: "invalid_chunk_index" };
  }

  const manifestEntry = manifest.chunks[chunkMeta.chunkIndex];
  if (
    !manifestEntry ||
    manifestEntry.chunkIndex !== chunkMeta.chunkIndex ||
    manifestEntry.tableName !== chunkMeta.tableName ||
    manifestEntry.rowCount !== chunkMeta.rowCount ||
    manifestEntry.sha256 !== chunkMeta.sha256 ||
    manifestEntry.plaintextBytes !== chunkMeta.plaintextBytes ||
    manifestEntry.ciphertextSha256 !== chunkMeta.ciphertextSha256 ||
    manifestEntry.aad !== chunkMeta.aad
  ) {
    return { valid: false, rowCount: 0, reason: "chunk_manifest_entry_mismatch" };
  }

  if (isExcludedBackupTable(chunkMeta.tableName)) {
    return { valid: false, rowCount: 0, reason: "forbidden_table_in_chunk" };
  }
  if (envelope?.v !== 1 || envelope.kid !== manifest.kid) {
    return { valid: false, rowCount: 0, reason: "chunk_envelope_kid_mismatch" };
  }

  const expectedAad = buildChunkedBackupAad(
    manifest.backupId,
    chunkMeta.chunkIndex,
    chunkMeta.tableName,
    manifest.kid,
  );
  if (chunkMeta.aad !== undefined && chunkMeta.aad !== expectedAad) {
    return { valid: false, rowCount: 0, reason: "chunk_aad_mismatch" };
  }

  if (chunkMeta.ciphertextSha256 !== undefined) {
    const actualCipherHash = await computeEnvelopeHash(envelope);
    if (
      !constantTimeEqual(
        encoder.encode(actualCipherHash),
        encoder.encode(chunkMeta.ciphertextSha256),
      )
    ) {
      return { valid: false, rowCount: 0, reason: "chunk_ciphertext_sha256_mismatch" };
    }
  }

  let aesKey: CryptoKey;
  try {
    aesKey =
      typeof aesKeyOrDekB64 === "string"
        ? await importBackupAesKey(aesKeyOrDekB64, ["decrypt"])
        : aesKeyOrDekB64;
  } catch {
    return { valid: false, rowCount: 0, reason: "invalid_aes_key" };
  }

  let opened: {
    tableName: string;
    rows: BackupTableRow[];
    plaintextBytes: number;
    sha256: string;
  };
  try {
    opened = await openBackupChunk(
      {
        chunkIndex: chunkMeta.chunkIndex,
        tableName: chunkMeta.tableName,
        envelope,
        aad: expectedAad,
      },
      aesKey,
      manifest.backupId,
    );
  } catch {
    return { valid: false, rowCount: 0, reason: "chunk_decryption_or_aad_failed" };
  }

  if (opened.plaintextBytes !== chunkMeta.plaintextBytes) {
    return { valid: false, rowCount: 0, reason: "chunk_plaintext_bytes_mismatch" };
  }
  if (!constantTimeEqual(encoder.encode(opened.sha256), encoder.encode(chunkMeta.sha256))) {
    return { valid: false, rowCount: 0, reason: "chunk_plaintext_sha256_mismatch" };
  }
  if (opened.rows.length !== chunkMeta.rowCount) {
    return { valid: false, rowCount: 0, reason: "chunk_row_count_mismatch" };
  }

  return { valid: true, rowCount: opened.rows.length };
}

/**
 * Single-pass paged backup chunk sealer: sanitizes rows, serializes ONCE, hashes plaintext
 * ONCE, and encrypts ONCE with AES-256-GCM bound to `(backupId, kid, chunkIndex, tableName)`.
 */
export async function sealBackupChunk(
  chunkIndex: number,
  tableName: string,
  rows: unknown[],
  key: CryptoKey,
  backupId: string,
  kid = "kek_v1",
): Promise<SealedBackupChunk> {
  const cleanBackupId = backupId.trim();
  if (!cleanBackupId) {
    throw new Error("backupId must not be empty");
  }
  const cleanKid = kid.trim();
  if (!cleanKid) {
    throw new Error("kid must not be empty");
  }
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0) {
    throw new RangeError("chunkIndex must be a non-negative integer");
  }
  const cleanTable = tableName.trim();
  if (!cleanTable) {
    throw new Error("tableName must not be empty");
  }
  if (isExcludedBackupTable(cleanTable)) {
    throw new Error(`Forbidden table cannot be sealed into backup: ${cleanTable}`);
  }

  const sanitizedRows = rows.map(sanitizeUnknownRow);
  const plainBytes = encoder.encode(JSON.stringify({ table: cleanTable, rows: sanitizedRows }));
  const plaintextBytes = plainBytes.byteLength;
  const sha256 = await sha256Hex(plainBytes);
  const aad = buildChunkedBackupAad(cleanBackupId, chunkIndex, cleanTable, cleanKid);
  const envelope = await sealWithAesKey(key, cleanKid, plainBytes, aad);
  const ciphertextSha256 = await computeEnvelopeHash(envelope);

  return {
    chunkIndex,
    tableName: cleanTable,
    rowCount: sanitizedRows.length,
    sha256,
    ciphertextSha256,
    plaintextBytes,
    aad,
    envelope,
  };
}

/**
 * Decrypts and validates a single chunk sealed by `sealBackupChunk`.
 */
export async function openBackupChunk(
  chunk: Pick<SealedBackupChunk, "chunkIndex" | "tableName" | "envelope"> & { aad?: string },
  key: CryptoKey,
  backupId: string,
): Promise<{ tableName: string; rows: BackupTableRow[]; plaintextBytes: number; sha256: string }> {
  const expectedAad = buildChunkedBackupAad(
    backupId,
    chunk.chunkIndex,
    chunk.tableName,
    chunk.envelope.kid,
  );
  if (chunk.aad !== undefined && chunk.aad !== expectedAad) {
    throw new Error(`Chunk ${chunk.chunkIndex} AAD mismatch`);
  }
  const plainBytes = await openWithAesKey(key, chunk.envelope, expectedAad);
  const sha256 = await sha256Hex(plainBytes);
  const parsed = JSON.parse(decoder.decode(plainBytes)) as unknown;
  if (
    !parsed ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    (parsed as Record<string, unknown>).table !== chunk.tableName ||
    !Array.isArray((parsed as Record<string, unknown>).rows)
  ) {
    throw new Error(`Chunk ${chunk.chunkIndex} decrypted payload has invalid structure`);
  }
  const tableName = (parsed as { table: string }).table;
  if (isExcludedBackupTable(tableName)) {
    throw new Error(`Chunk ${chunk.chunkIndex} contains forbidden table: ${tableName}`);
  }
  return {
    tableName,
    rows: (parsed as { rows: BackupTableRow[] }).rows,
    plaintextBytes: plainBytes.byteLength,
    sha256,
  };
}

/**
 * Finalizes a tamper-evident v2 chunked backup manifest from per-chunk summaries
 * without re-serializing or re-encrypting any chunk data.
 */
export async function finalizeChunkedBackupManifest(
  backupId: string,
  chunks: BackupChunkSummary[],
  createdAt: string,
  options: FinalizeChunkedManifestOptions = {},
): Promise<ChunkedBackupManifest> {
  const cleanBackupId = backupId.trim();
  if (!cleanBackupId) {
    throw new Error("backupId must not be empty");
  }
  const cleanCreatedAt = createdAt.trim();
  if (!cleanCreatedAt) {
    throw new Error("createdAt must not be empty");
  }
  const kid = (options.kid ?? "kek_v1").trim();
  if (!kid) {
    throw new Error("kid must not be empty");
  }

  const sortedChunks = [...chunks].sort((a, b) => a.chunkIndex - b.chunkIndex);
  const includedTableSet = new Set<string>();
  let totalPlaintextBytes = 0;
  let totalRows = 0;

  const normalizedChunks: BackupChunkSummary[] = [];
  for (let i = 0; i < sortedChunks.length; i++) {
    const entry = sortedChunks[i];
    if (!entry) continue;
    if (entry.chunkIndex !== i) {
      throw new Error(
        `Chunk indices must be unique and contiguous starting at 0 (expected ${i}, got ${entry.chunkIndex})`,
      );
    }
    if (isExcludedBackupTable(entry.tableName)) {
      throw new Error(`Forbidden table cannot appear in backup manifest: ${entry.tableName}`);
    }
    includedTableSet.add(entry.tableName);
    totalPlaintextBytes += entry.plaintextBytes;
    totalRows += entry.rowCount;
    normalizedChunks.push({
      chunkIndex: entry.chunkIndex,
      tableName: entry.tableName,
      rowCount: entry.rowCount,
      sha256: entry.sha256,
      plaintextBytes: entry.plaintextBytes,
      ...(entry.ciphertextSha256 !== undefined ? { ciphertextSha256: entry.ciphertextSha256 } : {}),
      ...(entry.aad !== undefined ? { aad: entry.aad } : {}),
    });
  }

  const excludedTables = Array.from(new Set(options.excludedTables ?? [])).sort();
  const includedTables = Array.from(includedTableSet).sort();

  const baseManifest: Omit<ChunkedBackupManifest, "manifestSha256" | "manifestMac"> = {
    version: 2,
    backupId: cleanBackupId,
    kid,
    createdAt: cleanCreatedAt,
    includesAgentCollectionGrants: false,
    includedTables,
    excludedTables,
    totalPlaintextBytes,
    totalRows,
    chunkCount: normalizedChunks.length,
    chunks: normalizedChunks,
  };

  const manifestSha256 = await computeChunkedManifestHash(baseManifest);
  const manifestWithoutMac: Omit<ChunkedBackupManifest, "manifestMac"> = {
    ...baseManifest,
    manifestSha256,
  };

  if (options.keyMaterial !== undefined) {
    return signBackupManifest(manifestWithoutMac, options.keyMaterial);
  }
  return manifestWithoutMac;
}

/**
 * Indexes sealed backup chunks by `chunkIndex` in O(N) so inline verification
 * resolves each chunk's `SealedEnvelope` in O(1) via `Map<number, SealedEnvelope>`
 * instead of linear `.find()` O(N²) scans (COST-07).
 */
export function indexBackupChunkEnvelopes(
  chunks: ReadonlyArray<{ chunkIndex: number; envelope?: SealedEnvelope | null }>,
): { envelopesByIndex: Map<number, SealedEnvelope>; duplicateIndices: number[] } {
  const envelopesByIndex = new Map<number, SealedEnvelope>();
  const duplicateIndices: number[] = [];
  for (const chunk of chunks) {
    if (!chunk || !Number.isInteger(chunk.chunkIndex) || !chunk.envelope) continue;
    if (envelopesByIndex.has(chunk.chunkIndex)) {
      duplicateIndices.push(chunk.chunkIndex);
    } else {
      envelopesByIndex.set(chunk.chunkIndex, chunk.envelope);
    }
  }
  return { envelopesByIndex, duplicateIndices };
}

/**
 * Verifies every chunk hash, manifest hash, AES-256-GCM AAD tag, and security invariant
 * for a single-pass v2 chunked backup.
 */
export async function verifyChunkedBackup(
  manifest: ChunkedBackupManifest,
  chunks: ReadonlyArray<
    Pick<SealedBackupChunk, "chunkIndex" | "tableName" | "envelope"> & { aad?: string }
  >,
  keyOrDekB64: CryptoKey | string,
): Promise<VerifyBackupResult> {
  const errors: string[] = [];

  if (manifest.version !== 2) {
    errors.push(`Unsupported chunked backup manifest version: ${String(manifest.version)}`);
  }
  if (manifest.includesAgentCollectionGrants !== false) {
    errors.push("Backup manifest must guarantee includesAgentCollectionGrants === false");
  }
  for (const table of manifest.includedTables) {
    if (isExcludedBackupTable(table)) {
      errors.push(`Forbidden table present in backup manifest: ${table}`);
    }
  }
  if (manifest.chunks.length !== manifest.chunkCount || chunks.length !== manifest.chunkCount) {
    errors.push(
      `Chunk count mismatch: manifest declares ${manifest.chunkCount}, manifest entries=${manifest.chunks.length}, chunks=${chunks.length}`,
    );
  }

  const { manifestSha256, manifestMac, ...baseManifest } = manifest;
  const expectedManifestHash = await computeChunkedManifestHash(baseManifest);
  if (!constantTimeEqual(encoder.encode(manifestSha256), encoder.encode(expectedManifestHash))) {
    errors.push("Backup manifest SHA-256 hash mismatch");
  }

  if (manifestMac !== undefined && typeof keyOrDekB64 === "string") {
    const macResult = await verifyBackupManifestMac(manifest, keyOrDekB64);
    if (!macResult.valid) {
      errors.push(`Backup manifest MAC verification failed: ${macResult.reason ?? "invalid"}`);
    }
  }

  if (errors.length > 0) {
    return { verified: false, errors };
  }

  const key =
    typeof keyOrDekB64 === "string"
      ? await importBackupAesKey(keyOrDekB64, ["decrypt"])
      : keyOrDekB64;

  const chunkByIndex = new Map<
    number,
    Pick<SealedBackupChunk, "chunkIndex" | "tableName" | "envelope"> & { aad?: string }
  >();
  for (const chunk of chunks) {
    if (chunkByIndex.has(chunk.chunkIndex)) {
      errors.push(`Duplicate backup chunk index: ${chunk.chunkIndex}`);
    } else {
      chunkByIndex.set(chunk.chunkIndex, chunk);
    }
  }

  const tables: BackupTablesSnapshot = {};
  let totalPlaintextBytes = 0;

  for (let index = 0; index < manifest.chunkCount; index++) {
    const entry = manifest.chunks[index];
    const chunk = chunkByIndex.get(index);
    if (!entry || entry.chunkIndex !== index) {
      errors.push(`Missing or misordered manifest entry for chunk ${index}`);
      continue;
    }
    if (!chunk) {
      errors.push(`Missing encrypted chunk ${index}`);
      continue;
    }
    if (chunk.tableName !== entry.tableName) {
      errors.push(`Chunk ${index} tableName mismatch`);
      continue;
    }

    const expectedAad = buildChunkedBackupAad(
      manifest.backupId,
      index,
      entry.tableName,
      manifest.kid,
    );
    if (
      (entry.aad !== undefined && entry.aad !== expectedAad) ||
      (chunk.aad !== undefined && chunk.aad !== expectedAad)
    ) {
      errors.push(`Chunk ${index} AAD mismatch`);
      continue;
    }

    if (entry.ciphertextSha256 !== undefined) {
      const actualCipherHash = await computeEnvelopeHash(chunk.envelope);
      if (
        !constantTimeEqual(encoder.encode(actualCipherHash), encoder.encode(entry.ciphertextSha256))
      ) {
        errors.push(`Chunk ${index} ciphertext SHA-256 mismatch`);
        continue;
      }
    }

    let opened: {
      tableName: string;
      rows: BackupTableRow[];
      plaintextBytes: number;
      sha256: string;
    };
    try {
      opened = await openBackupChunk(
        {
          chunkIndex: index,
          tableName: entry.tableName,
          envelope: chunk.envelope,
          aad: expectedAad,
        },
        key,
        manifest.backupId,
      );
    } catch {
      errors.push(`Chunk ${index} AES-256-GCM decryption or AAD authentication failed`);
      continue;
    }

    if (opened.plaintextBytes !== entry.plaintextBytes) {
      errors.push(`Chunk ${index} decrypted byte length mismatch`);
      continue;
    }
    if (!constantTimeEqual(encoder.encode(opened.sha256), encoder.encode(entry.sha256))) {
      errors.push(`Chunk ${index} plaintext SHA-256 mismatch`);
      continue;
    }
    if (opened.rows.length !== entry.rowCount) {
      errors.push(`Chunk ${index} row count mismatch`);
      continue;
    }

    const bucket = tables[opened.tableName] ?? [];
    bucket.push(...opened.rows);
    tables[opened.tableName] = bucket;
    totalPlaintextBytes += opened.plaintextBytes;
  }

  if (errors.length > 0) {
    return { verified: false, errors };
  }

  if (totalPlaintextBytes !== manifest.totalPlaintextBytes) {
    return {
      verified: false,
      errors: [
        `Total decrypted size (${totalPlaintextBytes}) does not match manifest (${manifest.totalPlaintextBytes})`,
      ],
    };
  }

  return {
    verified: true,
    backupId: manifest.backupId,
    tables,
    manifestSha256,
    totalPlaintextBytes,
    chunkCount: manifest.chunkCount,
  };
}

/**
 * Serializes tables (stripping volatile sessions, raw tokens, and agent collection grants),
 * encrypts chunks with AES-256-GCM AAD-bound envelopes, and computes SHA-256 manifest hashes.
 */
export async function createEncryptedBackupBundle(
  tables: BackupTablesSnapshot,
  options: CreateBackupOptions,
): Promise<EncryptedBackupBundle> {
  const backupId = options.backupId.trim();
  if (!backupId) {
    throw new Error("backupId must not be empty");
  }
  const kid = options.kid.trim();
  if (!kid) {
    throw new Error("kid must not be empty");
  }

  const chunkSizeBytes = options.chunkSizeBytes ?? DEFAULT_BACKUP_CHUNK_BYTES;
  if (
    !Number.isInteger(chunkSizeBytes) ||
    chunkSizeBytes < MIN_BACKUP_CHUNK_BYTES ||
    chunkSizeBytes > MAX_BACKUP_CHUNK_BYTES
  ) {
    throw new RangeError(
      `chunkSizeBytes must be an integer between ${MIN_BACKUP_CHUNK_BYTES} and ${MAX_BACKUP_CHUNK_BYTES}`,
    );
  }

  const includedTables: string[] = [];
  const excludedTables: string[] = [];
  const sanitizedSnapshot: BackupTablesSnapshot = {};

  for (const tableName of Object.keys(tables).sort()) {
    if (isExcludedBackupTable(tableName)) {
      excludedTables.push(tableName);
      continue;
    }
    const rows = tables[tableName] ?? [];
    includedTables.push(tableName);
    sanitizedSnapshot[tableName] = rows.map(sanitizeTableRow);
  }

  const serializedBytes = encoder.encode(JSON.stringify({ version: 1, tables: sanitizedSnapshot }));
  const totalPlaintextBytes = serializedBytes.byteLength;
  const chunkCount = Math.max(1, Math.ceil(totalPlaintextBytes / chunkSizeBytes));
  const aesKey = await importBackupAesKey(options.dekB64, ["encrypt"]);

  const chunks: EncryptedBackupChunk[] = [];
  const chunkManifestEntries: BackupChunkManifestEntry[] = [];

  for (let index = 0; index < chunkCount; index++) {
    const start = index * chunkSizeBytes;
    const end = Math.min(start + chunkSizeBytes, totalPlaintextBytes);
    const slice = serializedBytes.subarray(start, end);
    const aad = buildChunkAad(backupId, index, chunkCount, kid);
    const plaintextSha256 = await sha256Hex(slice);
    const envelope = await sealWithAesKey(aesKey, kid, slice, aad);
    const ciphertextSha256 = await computeEnvelopeHash(envelope);

    chunks.push({ index, aad, envelope });
    chunkManifestEntries.push({
      index,
      plaintextByteLength: slice.byteLength,
      plaintextSha256,
      ciphertextSha256,
      aad,
    });
  }

  const createdAt = options.createdAt ?? new Date().toISOString();
  const baseManifest: Omit<BackupManifest, "manifestSha256"> = {
    version: 1,
    backupId,
    kid,
    createdAt,
    includesAgentCollectionGrants: false,
    includedTables,
    excludedTables,
    totalPlaintextBytes,
    chunkCount,
    chunks: chunkManifestEntries,
  };
  const manifestSha256 = await computeManifestHash(baseManifest);

  return {
    manifest: {
      ...baseManifest,
      manifestSha256,
    },
    chunks,
  };
}

/**
 * Verifies every chunk hash, manifest hash, AES-256-GCM AAD authentication tag, and
 * schema invariant before returning `verified: true` with decrypted tables.
 */
export async function verifyEncryptedBackupBundle(
  bundle: EncryptedBackupBundle,
  dekB64: string,
): Promise<VerifyBackupResult> {
  const errors: string[] = [];
  const { manifest, chunks } = bundle;

  if (manifest.version !== 1) {
    errors.push(`Unsupported backup manifest version: ${String(manifest.version)}`);
  }
  if (manifest.includesAgentCollectionGrants !== false) {
    errors.push("Backup manifest must guarantee includesAgentCollectionGrants === false");
  }

  for (const table of manifest.includedTables) {
    if (isExcludedBackupTable(table)) {
      errors.push(`Forbidden table present in backup manifest: ${table}`);
    }
  }

  if (manifest.chunks.length !== manifest.chunkCount || chunks.length !== manifest.chunkCount) {
    errors.push(
      `Chunk count mismatch: manifest declares ${manifest.chunkCount}, manifest entries=${manifest.chunks.length}, chunks=${chunks.length}`,
    );
  }

  const { manifestSha256, ...baseManifest } = manifest;
  const expectedManifestHash = await computeManifestHash(baseManifest);
  if (!constantTimeEqual(encoder.encode(manifestSha256), encoder.encode(expectedManifestHash))) {
    errors.push("Backup manifest SHA-256 hash mismatch");
  }

  if (errors.length > 0) {
    return { verified: false, errors };
  }

  const chunkByIndex = new Map<number, EncryptedBackupChunk>();
  for (const chunk of chunks) {
    if (chunkByIndex.has(chunk.index)) {
      errors.push(`Duplicate backup chunk index: ${chunk.index}`);
    } else {
      chunkByIndex.set(chunk.index, chunk);
    }
  }

  const aesKey = await importBackupAesKey(dekB64, ["decrypt"]);
  const decryptedPieces: Uint8Array[] = [];
  let reassembledBytes = 0;

  for (let index = 0; index < manifest.chunkCount; index++) {
    const manifestEntry = manifest.chunks[index];
    const chunk = chunkByIndex.get(index);
    if (!manifestEntry || manifestEntry.index !== index) {
      errors.push(`Missing or misordered manifest entry for chunk ${index}`);
      continue;
    }
    if (!chunk) {
      errors.push(`Missing encrypted chunk ${index}`);
      continue;
    }

    const expectedAad = buildChunkAad(manifest.backupId, index, manifest.chunkCount, manifest.kid);
    if (manifestEntry.aad !== expectedAad || chunk.aad !== expectedAad) {
      errors.push(`Chunk ${index} AAD mismatch`);
      continue;
    }

    const actualCipherHash = await computeEnvelopeHash(chunk.envelope);
    if (
      !constantTimeEqual(
        encoder.encode(actualCipherHash),
        encoder.encode(manifestEntry.ciphertextSha256),
      )
    ) {
      errors.push(`Chunk ${index} ciphertext SHA-256 mismatch`);
      continue;
    }

    let plainBytes: Uint8Array;
    try {
      plainBytes = await openWithAesKey(aesKey, chunk.envelope, expectedAad);
    } catch {
      errors.push(`Chunk ${index} AES-256-GCM decryption or AAD authentication failed`);
      continue;
    }

    if (plainBytes.byteLength !== manifestEntry.plaintextByteLength) {
      errors.push(`Chunk ${index} decrypted byte length mismatch`);
      continue;
    }

    const actualPlainHash = await sha256Hex(plainBytes);
    if (
      !constantTimeEqual(
        encoder.encode(actualPlainHash),
        encoder.encode(manifestEntry.plaintextSha256),
      )
    ) {
      errors.push(`Chunk ${index} plaintext SHA-256 mismatch`);
      continue;
    }

    decryptedPieces.push(plainBytes);
    reassembledBytes += plainBytes.byteLength;
  }

  if (errors.length > 0) {
    return { verified: false, errors };
  }

  if (reassembledBytes !== manifest.totalPlaintextBytes) {
    return {
      verified: false,
      errors: [
        `Total decrypted size (${reassembledBytes}) does not match manifest (${manifest.totalPlaintextBytes})`,
      ],
    };
  }

  const merged = new Uint8Array(reassembledBytes);
  let offset = 0;
  for (const piece of decryptedPieces) {
    merged.set(piece, offset);
    offset += piece.byteLength;
  }

  let parsedPayload: unknown;
  try {
    parsedPayload = JSON.parse(decoder.decode(merged));
  } catch {
    return { verified: false, errors: ["Decrypted backup payload is not valid JSON"] };
  }

  if (
    !parsedPayload ||
    typeof parsedPayload !== "object" ||
    Array.isArray(parsedPayload) ||
    (parsedPayload as Record<string, unknown>).version !== 1 ||
    typeof (parsedPayload as Record<string, unknown>).tables !== "object" ||
    (parsedPayload as Record<string, unknown>).tables === null ||
    Array.isArray((parsedPayload as Record<string, unknown>).tables)
  ) {
    return { verified: false, errors: ["Decrypted backup payload has invalid structure"] };
  }

  const tables = (parsedPayload as { tables: BackupTablesSnapshot }).tables;
  for (const tableName of Object.keys(tables)) {
    if (isExcludedBackupTable(tableName)) {
      return {
        verified: false,
        errors: [`Decrypted backup payload contains forbidden table: ${tableName}`],
      };
    }
  }

  return {
    verified: true,
    backupId: manifest.backupId,
    tables,
    manifestSha256,
    totalPlaintextBytes: reassembledBytes,
    chunkCount: manifest.chunkCount,
  };
}

// ---------------------------------------------------------------------------
// Signed Post-Cutover Deletion Ledger & Restore Replay
// ---------------------------------------------------------------------------

export type DeletionEntityType = "user" | "mailbox" | "message" | "address_reservation";

export interface DeletionLedgerEntry {
  id: string;
  entityType: DeletionEntityType;
  entityId: string;
  deletedAt: string;
  reason?: "dsar_erasure" | "purge" | "admin_delete" | "suppression";
  reservedAddressHash?: string;
}

export interface SignedDeletionLedger {
  version: 1;
  ledgerId: string;
  issuedAt: string;
  entries: DeletionLedgerEntry[];
  signature: string;
}

export interface DeletionReplaySummary {
  removedUsers: number;
  removedMailboxes: number;
  removedMessages: number;
  cascadedRowsRemoved: number;
  reservationsApplied: number;
}

export interface DeletionReplayResult {
  tables: BackupTablesSnapshot;
  summary: DeletionReplaySummary;
}

async function computeLedgerSignature(
  signingKey: string,
  payload: Omit<SignedDeletionLedger, "signature">,
): Promise<string> {
  const keyBytes = encoder.encode(signingKey);
  const rawKey = new Uint8Array(new ArrayBuffer(keyBytes.byteLength));
  rawKey.set(keyBytes);

  const key = await crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const msgBytes = encoder.encode(JSON.stringify(payload));
  const msgCopy = new Uint8Array(new ArrayBuffer(msgBytes.byteLength));
  msgCopy.set(msgBytes);

  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, msgCopy));
  return Array.from(sig)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Signs a post-cutover deletion ledger using HMAC-SHA256.
 */
export async function signDeletionLedger(
  entries: readonly DeletionLedgerEntry[],
  signingKey: string,
  options: { ledgerId?: string; issuedAt?: string } = {},
): Promise<SignedDeletionLedger> {
  if (!signingKey) {
    throw new Error("Deletion ledger signing key must not be empty");
  }
  const base: Omit<SignedDeletionLedger, "signature"> = {
    version: 1,
    ledgerId: options.ledgerId ?? `ledger-${Date.now()}`,
    issuedAt: options.issuedAt ?? new Date().toISOString(),
    entries: entries.map((e) => ({ ...e })),
  };
  const signature = await computeLedgerSignature(signingKey, base);
  return { ...base, signature };
}

/**
 * Verifies the cryptographic signature of a post-cutover deletion ledger.
 */
export async function verifyDeletionLedger(
  ledger: SignedDeletionLedger,
  signingKey: string,
): Promise<boolean> {
  if (!signingKey || ledger.version !== 1 || !ledger.signature) {
    return false;
  }
  const { signature, ...base } = ledger;
  const expected = await computeLedgerSignature(signingKey, base);
  return constantTimeEqual(encoder.encode(signature.toLowerCase()), encoder.encode(expected));
}

function matchesAnyIdField(
  row: BackupTableRow,
  fields: readonly string[],
  targetSet: ReadonlySet<string>,
): boolean {
  for (const field of fields) {
    const val = row[field];
    if (typeof val === "string" && targetSet.has(val)) {
      return true;
    }
  }
  return false;
}

/**
 * Verifies a signed post-cutover deletion ledger and replays all erasures
 * (users, mailboxes, messages, cascading dependent records, and DSAR address reservations)
 * against a restored backup snapshot BEFORE activation.
 */
export async function replayDeletionLedger(
  tables: BackupTablesSnapshot,
  ledger: SignedDeletionLedger,
  signingKey: string,
): Promise<DeletionReplayResult> {
  const valid = await verifyDeletionLedger(ledger, signingKey);
  if (!valid) {
    throw new Error("Deletion ledger signature verification failed; refusing restore activation");
  }

  const erasedUsers = new Set<string>();
  const erasedMailboxes = new Set<string>();
  const erasedMessages = new Set<string>();
  const reservations: Array<{ entityId: string; reservedAddressHash: string; deletedAt: string }> =
    [];

  for (const entry of ledger.entries) {
    if (entry.entityType === "user") {
      erasedUsers.add(entry.entityId);
    } else if (entry.entityType === "mailbox") {
      erasedMailboxes.add(entry.entityId);
    } else if (entry.entityType === "message") {
      erasedMessages.add(entry.entityId);
    }
    if (entry.reservedAddressHash) {
      reservations.push({
        entityId: entry.entityId,
        reservedAddressHash: entry.reservedAddressHash,
        deletedAt: entry.deletedAt,
      });
    }
  }

  // Deep-clone top-level table arrays/rows so input snapshot is never mutated
  const nextTables: BackupTablesSnapshot = {};
  for (const [name, rows] of Object.entries(tables)) {
    nextTables[name] = rows.map((row) => ({ ...row }));
  }

  // 1. Identify mailboxes owned by erased users so their messages also cascade cleanly
  if (nextTables.mailboxes && erasedUsers.size > 0) {
    for (const row of nextTables.mailboxes) {
      if (
        matchesAnyIdField(row, ["ownerUserId", "owner_user_id", "userId", "user_id"], erasedUsers)
      ) {
        if (typeof row.id === "string") {
          erasedMailboxes.add(row.id);
        }
      }
    }
  }

  // 2. Identify messages belonging to erased mailboxes or erased users so attachments/labels cascade
  if (nextTables.messages && (erasedMailboxes.size > 0 || erasedUsers.size > 0)) {
    for (const row of nextTables.messages) {
      if (
        matchesAnyIdField(row, ["mailboxId", "mailbox_id"], erasedMailboxes) ||
        matchesAnyIdField(row, ["userId", "user_id", "ownerUserId", "owner_user_id"], erasedUsers)
      ) {
        if (typeof row.id === "string") {
          erasedMessages.add(row.id);
        }
      }
    }
  }

  let removedUsers = 0;
  let removedMailboxes = 0;
  let removedMessages = 0;
  let cascadedRowsRemoved = 0;

  for (const [tableName, rows] of Object.entries(nextTables)) {
    const kept: BackupTableRow[] = [];

    for (const row of rows) {
      const rowId = typeof row.id === "string" ? row.id : undefined;

      if (tableName === "users" && rowId && erasedUsers.has(rowId)) {
        removedUsers += 1;
        continue;
      }
      if (tableName === "mailboxes" && rowId && erasedMailboxes.has(rowId)) {
        removedMailboxes += 1;
        continue;
      }
      if (tableName === "messages" && rowId && erasedMessages.has(rowId)) {
        removedMessages += 1;
        continue;
      }

      // Cascade foreign-key references across all other tables
      const referencesErasedUser =
        erasedUsers.size > 0 &&
        matchesAnyIdField(row, ["userId", "user_id", "ownerUserId", "owner_user_id"], erasedUsers);
      const referencesErasedMailbox =
        erasedMailboxes.size > 0 &&
        matchesAnyIdField(row, ["mailboxId", "mailbox_id"], erasedMailboxes);
      const referencesErasedMessage =
        erasedMessages.size > 0 &&
        matchesAnyIdField(row, ["messageId", "message_id"], erasedMessages);

      if (referencesErasedUser || referencesErasedMailbox || referencesErasedMessage) {
        cascadedRowsRemoved += 1;
        continue;
      }

      kept.push(row);
    }

    nextTables[tableName] = kept;
  }

  // 3. Re-enforce DSAR permanent keyed-hash address reservations
  let reservationsApplied = 0;
  if (reservations.length > 0) {
    const existing = nextTables.address_reservations ?? [];
    const existingHashes = new Set(
      existing
        .map((r) => (typeof r.addressHash === "string" ? r.addressHash : r.address_hash))
        .filter((h): h is string => typeof h === "string"),
    );

    for (const res of reservations) {
      if (!existingHashes.has(res.reservedAddressHash)) {
        existing.push({
          id: `res_${res.entityId}`,
          addressHash: res.reservedAddressHash,
          reservedAt: res.deletedAt,
          reason: "dsar_erasure",
        });
        existingHashes.add(res.reservedAddressHash);
        reservationsApplied += 1;
      }
    }
    nextTables.address_reservations = existing;
  }

  return {
    tables: nextTables,
    summary: {
      removedUsers,
      removedMailboxes,
      removedMessages,
      cascadedRowsRemoved,
      reservationsApplied,
    },
  };
}
