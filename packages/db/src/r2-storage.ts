/**
 * Clean-room R2 Encrypted Object Storage adapter & in-memory R2Bucket implementation.
 *
 * Pure Web Crypto (AES-256-GCM + SHA-256), zero external dependencies, compatible with
 * Cloudflare Workers runtime and Node.js/Vitest.
 *
 * Ciphertext wire format (v1):
 *   [4 bytes magic "TWE\x01"][12 bytes random IV][AES-256-GCM ciphertext + 16-byte auth tag]
 *
 * AAD binding (mandatory on every encrypt/decrypt):
 *   `mailbox:<mailboxId>:key:<objectKey>:kind:<kind>`
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const MAGIC_HEADER = new Uint8Array([0x54, 0x57, 0x45, 0x01]); // "TWE\x01"
const IV_LENGTH_BYTES = 12;
const GCM_TAG_LENGTH_BYTES = 16;
const MIN_CIPHERTEXT_BYTES = MAGIC_HEADER.length + IV_LENGTH_BYTES + GCM_TAG_LENGTH_BYTES;

export type EncryptedObjectKind =
  | "raw_mime"
  | "body"
  | "attachment"
  | "draft"
  | "ics"
  | "vcard"
  | "export"
  | "recording"
  | "chat_media"
  | "compliance_archive"
  | "backup";

export function buildMessageBodyR2Key(
  mailboxId: string,
  entityId: string,
  versionId?: string,
): string {
  if (versionId) {
    return `mail/bodies/${mailboxId}/${entityId}/${versionId}.json`;
  }
  return `mail/bodies/${mailboxId}/${entityId}.json`;
}

export function buildDraftBodyR2Key(mailboxId: string, draftId: string, versionId: string): string {
  return buildMessageBodyR2Key(mailboxId, draftId, versionId);
}

export function isBodyOffloadR2Key(key: string | null | undefined): key is string {
  return typeof key === "string" && key.startsWith("mail/bodies/");
}

export function isMailboxBodyR2Key(
  mailboxId: string,
  key: string | null | undefined,
): key is string {
  return (
    typeof key === "string" &&
    mailboxId.length > 0 &&
    !mailboxId.includes("/") &&
    key.startsWith(`mail/bodies/${mailboxId}/`) &&
    !key.includes("..") &&
    key.endsWith(".json")
  );
}

export type StorageNamespace = "mail" | "archive" | "backup";

export class EncryptedObjectError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EncryptedObjectError";
  }
}

export class EncryptedObjectNotFoundError extends EncryptedObjectError {
  readonly key: string;
  constructor(key: string) {
    super(`Encrypted object not found: ${key}`);
    this.name = "EncryptedObjectNotFoundError";
    this.key = key;
  }
}

export class EncryptedObjectIntegrityError extends EncryptedObjectError {
  constructor(message = "Encrypted object authentication or integrity verification failed.") {
    super(message);
    this.name = "EncryptedObjectIntegrityError";
  }
}

export class WormDeleteForbiddenError extends EncryptedObjectError {
  readonly key: string;
  constructor(key: string) {
    super(`Refused delete on WORM-protected compliance archive object: ${key}`);
    this.name = "WormDeleteForbiddenError";
    this.key = key;
  }
}

export class WormOverwriteForbiddenError extends EncryptedObjectError {
  readonly key: string;
  constructor(key: string) {
    super(`Refused overwrite of existing WORM-protected compliance archive object: ${key}`);
    this.name = "WormOverwriteForbiddenError";
    this.key = key;
  }
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Any(input: string): Uint8Array<ArrayBuffer> {
  const normalized = input.trim().replace(/-/g, "+").replace(/_/g, "/");
  const paddingNeeded = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(paddingNeeded);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new EncryptedObjectError("Invalid base64/base64url key encoding.");
  }
  const buffer = new ArrayBuffer(binary.length);
  const out = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(length);
  const bytes = new Uint8Array(buffer);
  crypto.getRandomValues(bytes);
  return bytes;
}

function copyToArrayBufferUint8(data: Uint8Array | ArrayBuffer | string): Uint8Array<ArrayBuffer> {
  if (typeof data === "string") {
    const encoded = textEncoder.encode(data);
    const buf = new ArrayBuffer(encoded.byteLength);
    const out = new Uint8Array(buf);
    out.set(encoded);
    return out;
  }
  if (data instanceof ArrayBuffer) {
    const buf = new ArrayBuffer(data.byteLength);
    const out = new Uint8Array(buf);
    out.set(new Uint8Array(data));
    return out;
  }
  const buf = new ArrayBuffer(data.byteLength);
  const out = new Uint8Array(buf);
  out.set(data);
  return out;
}

async function sha256DigestBuffer(bytes: Uint8Array<ArrayBuffer>): Promise<ArrayBuffer> {
  return crypto.subtle.digest("SHA-256", bytes);
}

function bufferToHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Generates a fresh 256-bit AES-GCM Data Encryption Key (DEK) encoded as base64url.
 */
export function generateStorageDek(): string {
  return toBase64Url(randomBytes(32));
}

/**
 * Builds the canonical AAD string binding ciphertext to mailbox, opaque object key, and object kind.
 */
export function buildObjectAad(
  mailboxId: string,
  objectKey: string,
  kind: EncryptedObjectKind,
): string {
  if (!mailboxId || mailboxId.includes("\0")) {
    throw new EncryptedObjectError("mailboxId must be a non-empty string without NUL bytes.");
  }
  if (!objectKey || objectKey.includes("\0")) {
    throw new EncryptedObjectError("objectKey must be a non-empty string without NUL bytes.");
  }
  return `mailbox:${mailboxId}:key:${objectKey}:kind:${kind}`;
}

async function importAes256GcmKey(dekB64: string, usages: KeyUsage[]): Promise<CryptoKey> {
  const raw = fromBase64Any(dekB64);
  if (raw.byteLength !== 32) {
    throw new EncryptedObjectError(
      `AES-256-GCM DEK must be exactly 32 bytes (received ${raw.byteLength}).`,
    );
  }
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, usages);
}

// =============================================================================
// Lightweight R2Bucket-compatible in-memory adapter for Vitest & local testing
// =============================================================================

interface MemoryR2Entry {
  key: string;
  version: string;
  bytes: Uint8Array<ArrayBuffer>;
  etag: string;
  sha256: ArrayBuffer;
  uploaded: Date;
  httpMetadata?: R2HTTPMetadata;
  customMetadata?: Record<string, string>;
  storageClass: string;
}

function extractHttpMetadata(
  input: R2HTTPMetadata | Headers | undefined,
): R2HTTPMetadata | undefined {
  if (!input) return undefined;
  if (input instanceof Headers) {
    const meta: R2HTTPMetadata = {};
    const contentType = input.get("content-type");
    const contentLanguage = input.get("content-language");
    const contentDisposition = input.get("content-disposition");
    const contentEncoding = input.get("content-encoding");
    const cacheControl = input.get("cache-control");
    if (contentType) meta.contentType = contentType;
    if (contentLanguage) meta.contentLanguage = contentLanguage;
    if (contentDisposition) meta.contentDisposition = contentDisposition;
    if (contentEncoding) meta.contentEncoding = contentEncoding;
    if (cacheControl) meta.cacheControl = cacheControl;
    return meta;
  }
  return { ...input };
}

async function normalizePutValue(
  value: ReadableStream | ArrayBuffer | ArrayBufferView | string | null | Blob,
): Promise<Uint8Array<ArrayBuffer>> {
  if (value === null) {
    return new Uint8Array(new ArrayBuffer(0));
  }
  if (typeof value === "string") {
    return copyToArrayBufferUint8(value);
  }
  if (value instanceof ArrayBuffer) {
    return copyToArrayBufferUint8(value);
  }
  if (ArrayBuffer.isView(value)) {
    const view = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    return copyToArrayBufferUint8(view);
  }
  if (typeof Blob !== "undefined" && value instanceof Blob) {
    return copyToArrayBufferUint8(await value.arrayBuffer());
  }
  // ReadableStream
  const reader = (value as ReadableStream<Uint8Array>).getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value: chunk } = await reader.read();
    if (done) break;
    if (chunk) {
      chunks.push(chunk);
      total += chunk.byteLength;
    }
  }
  const buffer = new ArrayBuffer(total);
  const out = new Uint8Array(buffer);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function makeR2Checksums(sha256: ArrayBuffer): R2Checksums {
  const sha256Hex = bufferToHex(sha256);
  return {
    sha256,
    toJSON(): R2StringChecksums {
      return { sha256: sha256Hex };
    },
  };
}

function makeR2Object(entry: MemoryR2Entry): R2Object {
  const httpMetadata = entry.httpMetadata ? { ...entry.httpMetadata } : undefined;
  const customMetadata = entry.customMetadata ? { ...entry.customMetadata } : undefined;
  return {
    key: entry.key,
    version: entry.version,
    size: entry.bytes.byteLength,
    etag: entry.etag,
    httpEtag: `"${entry.etag}"`,
    checksums: makeR2Checksums(entry.sha256.slice(0)),
    uploaded: new Date(entry.uploaded.getTime()),
    httpMetadata,
    customMetadata,
    storageClass: entry.storageClass,
    writeHttpMetadata(headers: Headers): void {
      if (!httpMetadata) return;
      if (httpMetadata.contentType) headers.set("content-type", httpMetadata.contentType);
      if (httpMetadata.contentLanguage) {
        headers.set("content-language", httpMetadata.contentLanguage);
      }
      if (httpMetadata.contentDisposition) {
        headers.set("content-disposition", httpMetadata.contentDisposition);
      }
      if (httpMetadata.contentEncoding) {
        headers.set("content-encoding", httpMetadata.contentEncoding);
      }
      if (httpMetadata.cacheControl) headers.set("cache-control", httpMetadata.cacheControl);
      if (httpMetadata.cacheExpiry) {
        headers.set("expires", httpMetadata.cacheExpiry.toUTCString());
      }
    },
  };
}

function makeR2ObjectBody(entry: MemoryR2Entry): R2ObjectBody {
  const base = makeR2Object(entry);
  let consumed = false;
  const cloneBytes = (): Uint8Array<ArrayBuffer> => {
    consumed = true;
    return copyToArrayBufferUint8(entry.bytes);
  };
  return {
    ...base,
    writeHttpMetadata: base.writeHttpMetadata,
    get body(): ReadableStream {
      const bytes = cloneBytes();
      return new ReadableStream({
        start(controller) {
          controller.enqueue(bytes);
          controller.close();
        },
      });
    },
    get bodyUsed(): boolean {
      return consumed;
    },
    async arrayBuffer(): Promise<ArrayBuffer> {
      return cloneBytes().buffer;
    },
    async bytes(): Promise<Uint8Array> {
      return cloneBytes();
    },
    async text(): Promise<string> {
      return textDecoder.decode(cloneBytes());
    },
    async json<T>(): Promise<T> {
      return JSON.parse(textDecoder.decode(cloneBytes())) as T;
    },
    async blob(): Promise<Blob> {
      return new Blob([cloneBytes()], {
        type: entry.httpMetadata?.contentType ?? "application/octet-stream",
      });
    },
  };
}

function matchesConditional(
  existing: MemoryR2Entry | undefined,
  onlyIf: R2Conditional | Headers | undefined,
): boolean {
  if (!onlyIf || onlyIf instanceof Headers) return true;
  if (onlyIf.etagMatches !== undefined) {
    if (!existing || existing.etag !== onlyIf.etagMatches.replace(/^"|"$/g, "")) {
      return false;
    }
  }
  if (onlyIf.etagDoesNotMatch !== undefined) {
    if (onlyIf.etagDoesNotMatch === "*" && existing) return false;
    if (existing && existing.etag === onlyIf.etagDoesNotMatch.replace(/^"|"$/g, "")) {
      return false;
    }
  }
  if (onlyIf.uploadedAfter && (!existing || existing.uploaded <= onlyIf.uploadedAfter)) {
    return false;
  }
  if (onlyIf.uploadedBefore && (!existing || existing.uploaded >= onlyIf.uploadedBefore)) {
    return false;
  }
  return true;
}

/**
 * Lightweight `R2Bucket`-compatible in-memory object store for Vitest and local development.
 */
export class MemoryR2Bucket implements R2Bucket {
  private readonly store = new Map<string, MemoryR2Entry>();
  private readonly uploads = new Map<
    string,
    {
      key: string;
      options?: R2MultipartOptions;
      parts: Map<number, { bytes: Uint8Array<ArrayBuffer>; etag: string }>;
    }
  >();

  /** Number of objects currently stored in memory (test convenience helper). */
  get objectCount(): number {
    return this.store.size;
  }

  /** Returns raw ciphertext bytes directly for tampering/integrity tests. */
  getRawBytesForTesting(key: string): Uint8Array | null {
    const entry = this.store.get(key);
    return entry ? copyToArrayBufferUint8(entry.bytes) : null;
  }

  /** Replaces raw stored bytes directly for tampering/integrity tests. */
  setRawBytesForTesting(key: string, bytes: Uint8Array): void {
    const entry = this.store.get(key);
    if (!entry) throw new Error(`Key not found: ${key}`);
    entry.bytes = copyToArrayBufferUint8(bytes);
  }

  async head(key: string): Promise<R2Object | null> {
    const entry = this.store.get(key);
    return entry ? makeR2Object(entry) : null;
  }

  get(
    key: string,
    options: R2GetOptions & { onlyIf: R2Conditional | Headers },
  ): Promise<R2ObjectBody | R2Object | null>;
  get(key: string, options?: R2GetOptions): Promise<R2ObjectBody | null>;
  async get(key: string, options?: R2GetOptions): Promise<R2ObjectBody | R2Object | null> {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (options?.onlyIf && !matchesConditional(entry, options.onlyIf)) {
      return makeR2Object(entry);
    }
    return makeR2ObjectBody(entry);
  }

  put(
    key: string,
    value: ReadableStream | ArrayBuffer | ArrayBufferView | string | null | Blob,
    options?: R2PutOptions & { onlyIf: R2Conditional | Headers },
  ): Promise<R2Object | null>;
  put(
    key: string,
    value: ReadableStream | ArrayBuffer | ArrayBufferView | string | null | Blob,
    options?: R2PutOptions,
  ): Promise<R2Object>;
  async put(
    key: string,
    value: ReadableStream | ArrayBuffer | ArrayBufferView | string | null | Blob,
    options?: R2PutOptions,
  ): Promise<R2Object | null> {
    const existing = this.store.get(key);
    if (options?.onlyIf && !matchesConditional(existing, options.onlyIf)) {
      return null;
    }
    const bytes = await normalizePutValue(value);
    const sha256 = await sha256DigestBuffer(bytes);
    const etag = bufferToHex(sha256).slice(0, 32);
    const entry: MemoryR2Entry = {
      key,
      version: crypto.randomUUID(),
      bytes,
      etag,
      sha256,
      uploaded: new Date(),
      httpMetadata: extractHttpMetadata(options?.httpMetadata),
      customMetadata: options?.customMetadata ? { ...options.customMetadata } : undefined,
      storageClass: options?.storageClass ?? "Standard",
    };
    this.store.set(key, entry);
    return makeR2Object(entry);
  }

  async delete(keys: string | string[]): Promise<void> {
    const list = Array.isArray(keys) ? keys : [keys];
    for (const key of list) {
      this.store.delete(key);
    }
  }

  async list(options?: R2ListOptions): Promise<R2Objects> {
    const prefix = options?.prefix ?? "";
    const delimiter = options?.delimiter;
    const limit = Math.max(1, Math.min(options?.limit ?? 1000, 1000));
    const startAfter = options?.cursor ?? options?.startAfter;

    const sortedKeys = Array.from(this.store.keys())
      .filter((k) => k.startsWith(prefix))
      .sort();

    const filteredKeys = startAfter ? sortedKeys.filter((k) => k > startAfter) : sortedKeys;

    const objects: R2Object[] = [];
    const prefixSet = new Set<string>();
    let lastIncludedKey: string | undefined;
    let truncated = false;

    for (const key of filteredKeys) {
      if (objects.length + prefixSet.size >= limit) {
        truncated = true;
        break;
      }
      if (delimiter) {
        const rest = key.slice(prefix.length);
        const delimIdx = rest.indexOf(delimiter);
        if (delimIdx >= 0) {
          prefixSet.add(prefix + rest.slice(0, delimIdx + delimiter.length));
          lastIncludedKey = key;
          continue;
        }
      }
      const entry = this.store.get(key);
      if (entry) {
        objects.push(makeR2Object(entry));
        lastIncludedKey = key;
      }
    }

    const delimitedPrefixes = Array.from(prefixSet).sort();
    if (truncated && lastIncludedKey) {
      return {
        objects,
        delimitedPrefixes,
        truncated: true,
        cursor: lastIncludedKey,
      };
    }
    return {
      objects,
      delimitedPrefixes,
      truncated: false,
    };
  }

  async createMultipartUpload(
    key: string,
    options?: R2MultipartOptions,
  ): Promise<R2MultipartUpload> {
    const uploadId = crypto.randomUUID();
    this.uploads.set(uploadId, { key, options, parts: new Map() });
    return this.resumeMultipartUpload(key, uploadId);
  }

  resumeMultipartUpload(key: string, uploadId: string): R2MultipartUpload {
    const bucket = this;
    return {
      key,
      uploadId,
      async uploadPart(partNumber, value): Promise<R2UploadedPart> {
        const state = bucket.uploads.get(uploadId);
        if (!state || state.key !== key) {
          throw new Error(`Multipart upload not found: ${uploadId}`);
        }
        const bytes = await normalizePutValue(value);
        const etag = bufferToHex(await sha256DigestBuffer(bytes)).slice(0, 32);
        state.parts.set(partNumber, { bytes, etag });
        return { partNumber, etag };
      },
      async abort(): Promise<void> {
        bucket.uploads.delete(uploadId);
      },
      async complete(uploadedParts: R2UploadedPart[]): Promise<R2Object> {
        const state = bucket.uploads.get(uploadId);
        if (!state || state.key !== key) {
          throw new Error(`Multipart upload not found: ${uploadId}`);
        }
        const ordered = [...uploadedParts].sort((a, b) => a.partNumber - b.partNumber);
        let total = 0;
        const buffers: Uint8Array[] = [];
        for (const part of ordered) {
          const stored = state.parts.get(part.partNumber);
          if (!stored || stored.etag !== part.etag) {
            throw new Error(`Missing or mismatched multipart part ${part.partNumber}`);
          }
          buffers.push(stored.bytes);
          total += stored.bytes.byteLength;
        }
        const combined = new Uint8Array(new ArrayBuffer(total));
        let offset = 0;
        for (const buf of buffers) {
          combined.set(buf, offset);
          offset += buf.byteLength;
        }
        bucket.uploads.delete(uploadId);
        return bucket.put(key, combined, {
          httpMetadata: state.options?.httpMetadata,
          customMetadata: state.options?.customMetadata,
          storageClass: state.options?.storageClass,
        });
      },
    };
  }
}

// =============================================================================
// EncryptedObjectStore (AES-256-GCM + AAD + Mail / Archive WORM / Backup)
// =============================================================================

export interface EncryptedObjectStoreOptions {
  /** Logical storage namespace. Defaults to `"mail"`. */
  namespace?: StorageNamespace;
  /**
   * Enables Write-Once-Read-Many (WORM) protection: refuses all deletes and overwrites.
   * Always enforced when `namespace === "archive"`.
   */
  worm?: boolean;
}

export interface PutEncryptedObjectOptions {
  /** Optional explicit key (mainly for deterministic archive/backup manifests); defaults to opaque `obj/<uuid>`. */
  key?: string;
  /** Additional non-secret custom metadata entries stored alongside the encrypted object. */
  customMetadata?: Record<string, string>;
}

export interface PutEncryptedObjectResult {
  key: string;
  sha256: string;
  plaintextBytes: number;
  ciphertextBytes: number;
}

export interface GetEncryptedObjectResult {
  key: string;
  data: Uint8Array;
  /** Alias for `data` for callers destructuring `{ bytes, contentType, customMetadata, etag, size }`. */
  bytes: Uint8Array;
  contentType: string;
  sha256: string;
  plaintextBytes: number;
  ciphertextBytes: number;
  customMetadata: Record<string, string>;
  etag: string;
  size: number;
}

/**
 * Per-mailbox AES-256-GCM encrypted R2 object store with opaque `obj/<uuid>` keys,
 * strict AAD binding (`mailbox:<mailboxId>:key:<objectKey>:kind:<kind>`),
 * SHA-256 plaintext integrity receipts, and WORM enforcement for compliance archives.
 */
export class EncryptedObjectStore {
  readonly namespace: StorageNamespace;
  readonly isWorm: boolean;
  private readonly bucket: R2Bucket;

  constructor(bucket: R2Bucket, options: EncryptedObjectStoreOptions = {}) {
    this.bucket = bucket;
    this.namespace = options.namespace ?? "mail";
    // Compliance archive namespace is ALWAYS WORM-protected.
    this.isWorm = this.namespace === "archive" || Boolean(options.worm);
  }

  /**
   * Encrypts `data` with AES-256-GCM bound to `(mailboxId, key, kind)` and stores it in R2.
   */
  async putEncryptedObject(
    mailboxId: string,
    dekB64: string,
    kind: EncryptedObjectKind,
    data: Uint8Array | ArrayBuffer | string,
    contentType = "application/octet-stream",
    options: PutEncryptedObjectOptions = {},
  ): Promise<PutEncryptedObjectResult> {
    const key = options.key ?? `obj/${crypto.randomUUID()}`;
    if (!key || key.includes("\0")) {
      throw new EncryptedObjectError("Object key must be a non-empty string without NUL bytes.");
    }

    if (this.isWorm) {
      const existing = await this.bucket.head(key);
      if (existing !== null) {
        throw new WormOverwriteForbiddenError(key);
      }
    }

    const plaintext = copyToArrayBufferUint8(data);
    const plaintextSha256 = bufferToHex(await sha256DigestBuffer(plaintext));
    const aad = textEncoder.encode(buildObjectAad(mailboxId, key, kind));
    const iv = randomBytes(IV_LENGTH_BYTES);
    const cryptoKey = await importAes256GcmKey(dekB64, ["encrypt"]);

    const encryptedBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      cryptoKey,
      plaintext,
    );
    const encryptedBytes = new Uint8Array(encryptedBuf);

    const wireBuffer = new ArrayBuffer(
      MAGIC_HEADER.byteLength + IV_LENGTH_BYTES + encryptedBytes.byteLength,
    );
    const wire = new Uint8Array(wireBuffer);
    wire.set(MAGIC_HEADER, 0);
    wire.set(iv, MAGIC_HEADER.byteLength);
    wire.set(encryptedBytes, MAGIC_HEADER.byteLength + IV_LENGTH_BYTES);

    const customMetadata: Record<string, string> = {
      ...(options.customMetadata ?? {}),
      v: "1",
      namespace: this.namespace,
      kind,
      contentType,
      sha256: plaintextSha256,
      plaintextBytes: String(plaintext.byteLength),
    };

    await this.bucket.put(key, wire, {
      httpMetadata: { contentType: "application/octet-stream" },
      customMetadata,
    });

    return {
      key,
      sha256: plaintextSha256,
      plaintextBytes: plaintext.byteLength,
      ciphertextBytes: wire.byteLength,
    };
  }

  /**
   * Fetches, verifies AAD & AES-256-GCM tag, checks SHA-256 integrity, and returns plaintext bytes.
   */
  async getEncryptedObject(
    mailboxId: string,
    dekB64: string,
    kind: EncryptedObjectKind,
    key: string,
  ): Promise<GetEncryptedObjectResult> {
    const obj = await this.bucket.get(key);
    if (!obj) {
      throw new EncryptedObjectNotFoundError(key);
    }

    const wire = copyToArrayBufferUint8(await obj.arrayBuffer());
    if (wire.byteLength < MIN_CIPHERTEXT_BYTES) {
      throw new EncryptedObjectIntegrityError("Stored object is truncated or corrupted.");
    }
    for (let i = 0; i < MAGIC_HEADER.length; i++) {
      if (wire[i] !== MAGIC_HEADER[i]) {
        throw new EncryptedObjectIntegrityError("Invalid encrypted object format header.");
      }
    }

    const iv = copyToArrayBufferUint8(
      wire.subarray(MAGIC_HEADER.length, MAGIC_HEADER.length + IV_LENGTH_BYTES),
    );
    const ciphertext = copyToArrayBufferUint8(wire.subarray(MAGIC_HEADER.length + IV_LENGTH_BYTES));
    const aad = textEncoder.encode(buildObjectAad(mailboxId, key, kind));
    const cryptoKey = await importAes256GcmKey(dekB64, ["decrypt"]);

    let decryptedBuf: ArrayBuffer;
    try {
      decryptedBuf = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: aad },
        cryptoKey,
        ciphertext,
      );
    } catch {
      throw new EncryptedObjectIntegrityError(
        "AES-256-GCM decryption failed (wrong key, mailbox, object kind, or tampered ciphertext).",
      );
    }

    const plaintext = new Uint8Array(decryptedBuf);
    const computedSha256 = bufferToHex(await sha256DigestBuffer(plaintext));
    const expectedSha256 = obj.customMetadata?.sha256;
    if (expectedSha256 && expectedSha256 !== computedSha256) {
      throw new EncryptedObjectIntegrityError(
        "Decrypted plaintext SHA-256 digest does not match stored object metadata.",
      );
    }

    return {
      key,
      data: plaintext,
      bytes: plaintext,
      contentType: obj.customMetadata?.contentType ?? "application/octet-stream",
      sha256: computedSha256,
      plaintextBytes: plaintext.byteLength,
      ciphertextBytes: wire.byteLength,
      customMetadata: obj.customMetadata ? { ...obj.customMetadata } : {},
      etag: obj.etag,
      size: obj.size,
    };
  }

  /**
   * Single-GET convenience alias returning decrypted bytes along with R2 metadata (`customMetadata`, `etag`, `size`).
   */
  async getEncryptedObjectWithMetadata(
    mailboxId: string,
    dekB64: string,
    kind: EncryptedObjectKind,
    key: string,
  ): Promise<GetEncryptedObjectResult> {
    return this.getEncryptedObject(mailboxId, dekB64, kind, key);
  }

  /**
   * Deletes an encrypted object from R2. Strictly refused on WORM-protected archive stores.
   */
  async deleteEncryptedObject(key: string): Promise<void> {
    if (this.isWorm) {
      throw new WormDeleteForbiddenError(key);
    }
    await this.bucket.delete(key);
  }

  /**
   * Verifies that an object exists in R2 without downloading or decrypting its body.
   */
  async verifyObjectExists(key: string): Promise<boolean> {
    const head = await this.bucket.head(key);
    return head !== null;
  }

  /**
   * Returns raw R2 object metadata if present.
   */
  async headEncryptedObject(key: string): Promise<R2Object | null> {
    return this.bucket.head(key);
  }

  /**
   * Lists keys stored in this bucket namespace.
   */
  async listObjects(options?: R2ListOptions): Promise<R2Objects> {
    return this.bucket.list(options);
  }
}

export interface TowerObjectStorageSet {
  mail: EncryptedObjectStore;
  archive: EncryptedObjectStore;
  backup: EncryptedObjectStore;
}

/**
 * Convenience factory wiring the three separated R2 buckets defined in `TowerEnvBindings`:
 * - `MAIL_BUCKET` (primary mailbox/chat/media objects)
 * - `ARCHIVE_BUCKET` (WORM-enforced compliance journal archive; deletes strictly refused)
 * - `BACKUP_BUCKET` (encrypted backup snapshots)
 */
export function createTowerObjectStores(bindings: {
  MAIL_BUCKET: R2Bucket;
  ARCHIVE_BUCKET: R2Bucket;
  BACKUP_BUCKET: R2Bucket;
}): TowerObjectStorageSet {
  return {
    mail: new EncryptedObjectStore(bindings.MAIL_BUCKET, { namespace: "mail", worm: false }),
    archive: new EncryptedObjectStore(bindings.ARCHIVE_BUCKET, {
      namespace: "archive",
      worm: true,
    }),
    backup: new EncryptedObjectStore(bindings.BACKUP_BUCKET, { namespace: "backup", worm: false }),
  };
}
