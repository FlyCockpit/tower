import type { ChatAttachmentKind, FileShareExpiryOption } from "@tower/contracts";
import { randomBytes, sha256Hex, toBase64Url } from "@tower/core";
import { MemoryR2Bucket } from "@tower/db";
import type { TowerRepositories, TowerRuntime } from "../context.ts";

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: false });

const PBKDF2_ITERATIONS = 100_000;
const PBKDF2_SALT_BYTES = 16;
const PBKDF2_HASH_BYTES = 32;

const fallbackMediaBuckets = new WeakMap<TowerRuntime, MemoryR2Bucket>();

export const INLINE_SAFE_MIME_TYPES = new Set<string>([
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
  "image/avif",
  "video/mp4",
  "video/webm",
  "video/quicktime",
  "audio/mpeg",
  "audio/ogg",
  "audio/wav",
  "audio/webm",
]);

const ACTIVE_DANGEROUS_MIMES = new Set<string>([
  "image/svg+xml",
  "text/html",
  "application/xhtml+xml",
  "text/javascript",
  "application/javascript",
  "application/x-javascript",
]);

const SAFE_PASSTHROUGH_FILE_MIMES = new Set<string>([
  "text/plain",
  "text/csv",
  "text/markdown",
  "application/json",
  "application/pdf",
  "application/zip",
  "application/gzip",
  "application/octet-stream",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation",
]);

export function getRawMediaBucket(runtime: TowerRuntime): R2Bucket {
  if (typeof runtime.getRawMailBucket === "function") {
    return runtime.getRawMailBucket();
  }
  const env = runtime.getEnv();
  if (env.MAIL_BUCKET) return env.MAIL_BUCKET;
  let fallback = fallbackMediaBuckets.get(runtime);
  if (!fallback) {
    fallback = new MemoryR2Bucket();
    fallbackMediaBuckets.set(runtime, fallback);
  }
  return fallback;
}

export async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesMatchAt(bytes: Uint8Array, offset: number, sig: readonly number[]): boolean {
  if (bytes.byteLength < offset + sig.length) return false;
  for (let i = 0; i < sig.length; i++) {
    if (bytes[offset + i] !== sig[i]) return false;
  }
  return true;
}

function asciiAt(bytes: Uint8Array, offset: number, length: number): string {
  if (bytes.byteLength < offset + length) return "";
  let out = "";
  for (let i = 0; i < length; i++) {
    out += String.fromCharCode(bytes[offset + i] ?? 0);
  }
  return out;
}

function normalizeMime(raw: string): string {
  return (raw.split(";", 1)[0] ?? "").trim().toLowerCase();
}

function getLowerExtension(filename: string): string {
  const cleaned = filename.trim().toLowerCase();
  const lastDot = cleaned.lastIndexOf(".");
  if (lastDot <= 0 || lastDot === cleaned.length - 1) return "";
  return cleaned.slice(lastDot + 1);
}

/**
 * Sniffs canonical MIME type and attachment kind from raw file magic bytes.
 * Never classifies SVG or HTML as inline-safe `"image"`; forces active markup to `kind: "file"`.
 */
export function sniffMediaMime(
  bytes: Uint8Array,
  claimedMime: string,
  filename: string,
): { mimeType: string; kind: ChatAttachmentKind } {
  const claimed = normalizeMime(claimedMime);
  const ext = getLowerExtension(filename);

  // 1. PNG: 89 50 4E 47 0D 0A 1A 0A
  if (bytesMatchAt(bytes, 0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
    return { mimeType: "image/png", kind: "image" };
  }

  // 2. JPEG: FF D8 FF
  if (bytesMatchAt(bytes, 0, [0xff, 0xd8, 0xff])) {
    return { mimeType: "image/jpeg", kind: "image" };
  }

  // 3. GIF87a / GIF89a
  if (
    bytesMatchAt(bytes, 0, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) ||
    bytesMatchAt(bytes, 0, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61])
  ) {
    return { mimeType: "image/gif", kind: "image" };
  }

  // 4. RIFF container: WebP (RIFF....WEBP) or WAV (RIFF....WAVE)
  if (bytes.byteLength >= 12 && asciiAt(bytes, 0, 4) === "RIFF") {
    const fourcc = asciiAt(bytes, 8, 4);
    if (fourcc === "WEBP") {
      return { mimeType: "image/webp", kind: "image" };
    }
    if (fourcc === "WAVE") {
      return { mimeType: "audio/wav", kind: "audio" };
    }
  }

  // 5. ISO BMFF (`ftyp` box at bytes 4..7): AVIF, MOV, MP4
  if (bytes.byteLength >= 12 && asciiAt(bytes, 4, 4) === "ftyp") {
    const majorBrand = asciiAt(bytes, 8, 4);
    if (majorBrand === "avif" || majorBrand === "avis") {
      return { mimeType: "image/avif", kind: "image" };
    }
    if (majorBrand === "qt  " || ext === "mov") {
      return { mimeType: "video/quicktime", kind: "video" };
    }
    return { mimeType: "video/mp4", kind: "video" };
  }

  // 6. WebM / EBML: 1A 45 DF A3
  if (bytesMatchAt(bytes, 0, [0x1a, 0x45, 0xdf, 0xa3])) {
    if (claimed === "audio/webm") {
      return { mimeType: "audio/webm", kind: "audio" };
    }
    return { mimeType: "video/webm", kind: "video" };
  }

  // 7. OGG: OggS
  if (bytesMatchAt(bytes, 0, [0x4f, 0x67, 0x67, 0x53])) {
    return { mimeType: "audio/ogg", kind: "audio" };
  }

  // 8. MP3: ID3 tag or MPEG audio frame sync (FF FB / FF F3 / FF F2)
  if (
    bytesMatchAt(bytes, 0, [0x49, 0x44, 0x33]) ||
    bytesMatchAt(bytes, 0, [0xff, 0xfb]) ||
    bytesMatchAt(bytes, 0, [0xff, 0xf3]) ||
    bytesMatchAt(bytes, 0, [0xff, 0xf2])
  ) {
    return { mimeType: "audio/mpeg", kind: "audio" };
  }

  // 9. PDF: %PDF-
  if (bytesMatchAt(bytes, 0, [0x25, 0x50, 0x44, 0x46, 0x2d])) {
    return { mimeType: "application/pdf", kind: "file" };
  }

  // 10. ZIP: PK\x03\x04
  if (bytesMatchAt(bytes, 0, [0x50, 0x4b, 0x03, 0x04])) {
    if (SAFE_PASSTHROUGH_FILE_MIMES.has(claimed)) {
      return { mimeType: claimed, kind: "file" };
    }
    return { mimeType: "application/zip", kind: "file" };
  }

  // 11. Active markup guard (SVG / HTML / XHTML) — ALWAYS forced to kind: "file", never inline-safe.
  const prefixText = utf8Decoder
    .decode(bytes.subarray(0, Math.min(bytes.byteLength, 512)))
    .replace(/^\uFEFF/, "")
    .trimStart()
    .toLowerCase();

  const looksLikeSvg =
    claimed === "image/svg+xml" ||
    ext === "svg" ||
    ext === "svgz" ||
    prefixText.startsWith("<svg") ||
    (prefixText.startsWith("<?xml") && prefixText.includes("<svg"));

  if (looksLikeSvg) {
    return { mimeType: "image/svg+xml", kind: "file" };
  }

  const looksLikeHtml =
    claimed === "text/html" ||
    claimed === "application/xhtml+xml" ||
    ext === "html" ||
    ext === "htm" ||
    ext === "xhtml" ||
    prefixText.startsWith("<!doctype html") ||
    prefixText.startsWith("<html") ||
    prefixText.startsWith("<script");

  if (looksLikeHtml) {
    return {
      mimeType: claimed === "application/xhtml+xml" ? "application/xhtml+xml" : "text/html",
      kind: "file",
    };
  }

  // 12. Fallback: never promote spoofed inline media claims without matching magic bytes
  if (ACTIVE_DANGEROUS_MIMES.has(claimed)) {
    return { mimeType: "application/octet-stream", kind: "file" };
  }
  if (SAFE_PASSTHROUGH_FILE_MIMES.has(claimed)) {
    return { mimeType: claimed, kind: "file" };
  }
  if (ext === "txt") return { mimeType: "text/plain", kind: "file" };
  if (ext === "csv") return { mimeType: "text/csv", kind: "file" };
  if (ext === "md") return { mimeType: "text/markdown", kind: "file" };
  if (ext === "json") return { mimeType: "application/json", kind: "file" };

  return { mimeType: "application/octet-stream", kind: "file" };
}

/**
 * Sanitizes a user-supplied filename for safe storage and HTTP Content-Disposition headers.
 */
export function sanitizeDownloadFilename(raw: string): string {
  let cleaned = "";
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) continue;
    const ch = raw[i] ?? "";
    if (ch === "/" || ch === "\\" || ch === '"' || ch === "'" || ch === ";") {
      cleaned += "_";
      continue;
    }
    cleaned += ch;
  }

  cleaned = cleaned.replace(/\.\.+/g, ".").replace(/\s+/g, " ").trim().replace(/^\.+/, "");

  if (!cleaned) {
    return "download";
  }

  const maxLen = 180;
  if (cleaned.length > maxLen) {
    const dotIdx = cleaned.lastIndexOf(".");
    if (dotIdx > 0 && cleaned.length - dotIdx <= 16) {
      const ext = cleaned.slice(dotIdx);
      cleaned = `${cleaned.slice(0, maxLen - ext.length)}${ext}`;
    } else {
      cleaned = cleaned.slice(0, maxLen);
    }
  }

  return cleaned || "download";
}

function encodeRfc5987Value(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

export function buildContentDisposition(
  disposition: "inline" | "attachment",
  rawFilename: string,
): string {
  const safe = sanitizeDownloadFilename(rawFilename);
  let asciiFallback = "";
  for (let i = 0; i < safe.length; i++) {
    const code = safe.charCodeAt(i);
    asciiFallback += code >= 0x20 && code <= 0x7e && safe[i] !== '"' ? safe[i] : "_";
  }
  const fallbackName = asciiFallback.trim() || "download";
  const encoded = encodeRfc5987Value(safe);
  return `${disposition}; filename="${fallbackName}"; filename*=UTF-8''${encoded}`;
}

/**
 * Parses a single HTTP `Range: bytes=...` header against a known total byte size.
 * Returns `null` when no header is provided, `"invalid"` for unsatisfiable/malformed ranges,
 * or `{ start, end }` (inclusive bounds).
 */
export function parseByteRangeHeader(
  rangeHeader: string | null,
  totalSize: number,
): { start: number; end: number } | "invalid" | null {
  if (!rangeHeader) return null;
  const trimmed = rangeHeader.trim();
  if (!trimmed) return null;
  if (totalSize <= 0) return "invalid";

  const match = /^bytes=(.+)$/i.exec(trimmed);
  if (!match) return "invalid";
  const spec = (match[1] ?? "").trim();
  if (!spec || spec.includes(",")) return "invalid";

  const dashIdx = spec.indexOf("-");
  if (dashIdx < 0) return "invalid";

  const startStr = spec.slice(0, dashIdx).trim();
  const endStr = spec.slice(dashIdx + 1).trim();

  if (startStr === "" && endStr === "") return "invalid";

  if (startStr === "") {
    if (!/^\d+$/.test(endStr)) return "invalid";
    const suffixLen = Number.parseInt(endStr, 10);
    if (!Number.isSafeInteger(suffixLen) || suffixLen <= 0) return "invalid";
    const start = Math.max(0, totalSize - suffixLen);
    return { start, end: totalSize - 1 };
  }

  if (!/^\d+$/.test(startStr)) return "invalid";
  const start = Number.parseInt(startStr, 10);
  if (!Number.isSafeInteger(start) || start < 0 || start >= totalSize) return "invalid";

  if (endStr === "") {
    return { start, end: totalSize - 1 };
  }

  if (!/^\d+$/.test(endStr)) return "invalid";
  const parsedEnd = Number.parseInt(endStr, 10);
  if (!Number.isSafeInteger(parsedEnd) || parsedEnd < start) return "invalid";

  const end = Math.min(parsedEnd, totalSize - 1);
  return { start, end };
}

export interface StreamR2MediaOptions {
  filename: string;
  mimeType: string;
  inline: boolean;
  cacheControl: string;
}

/**
 * Streams a raw binary object from R2 with full HTTP `206 Partial Content` Range support
 * (for `<video>` / `<audio>` seeking), strict inline allowlist defense-in-depth,
 * `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'; sandbox`.
 */
export async function streamR2MediaResponse(
  bucket: R2Bucket,
  r2Key: string,
  req: Request,
  opts: StreamR2MediaOptions,
): Promise<Response> {
  const safeInline = opts.inline && INLINE_SAFE_MIME_TYPES.has(opts.mimeType);
  const baseHeaders = new Headers({
    "Content-Type": opts.mimeType,
    "Content-Disposition": buildContentDisposition(
      safeInline ? "inline" : "attachment",
      opts.filename,
    ),
    "Accept-Ranges": "bytes",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; sandbox",
    "Cache-Control": opts.cacheControl,
  });

  const isHead = req.method.toUpperCase() === "HEAD";
  const rangeHeader = req.headers.get("range");

  if (rangeHeader) {
    const headObj = await bucket.head(r2Key);
    if (!headObj) {
      return new Response(JSON.stringify({ error: "File not found" }), {
        status: 404,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }

    const parsedRange = parseByteRangeHeader(rangeHeader, headObj.size);
    if (parsedRange === "invalid") {
      const headers416 = new Headers(baseHeaders);
      headers416.set("Content-Range", `bytes */${headObj.size}`);
      return new Response(null, { status: 416, headers: headers416 });
    }

    if (parsedRange) {
      const length = parsedRange.end - parsedRange.start + 1;
      baseHeaders.set(
        "Content-Range",
        `bytes ${parsedRange.start}-${parsedRange.end}/${headObj.size}`,
      );
      baseHeaders.set("Content-Length", String(length));

      if (isHead) {
        return new Response(null, { status: 206, headers: baseHeaders });
      }

      const obj = await bucket.get(r2Key, {
        range: { offset: parsedRange.start, length },
      });
      if (!obj) {
        return new Response(JSON.stringify({ error: "File not found" }), {
          status: 404,
          headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
        });
      }

      // Cloudflare R2 populates `obj.range` when returning a partial slice; MemoryR2Bucket ignores
      // `options.range` and returns the full object body with `obj.range === undefined`.
      const hasNativeRange = (obj as R2ObjectBody & { range?: unknown }).range !== undefined;
      if (hasNativeRange) {
        return new Response(obj.body, { status: 206, headers: baseHeaders });
      }

      const fullBytes = new Uint8Array(await obj.arrayBuffer());
      const slice = fullBytes.slice(parsedRange.start, parsedRange.end + 1);
      return new Response(slice, { status: 206, headers: baseHeaders });
    }
  }

  if (isHead) {
    const headObj = await bucket.head(r2Key);
    if (!headObj) {
      return new Response(JSON.stringify({ error: "File not found" }), {
        status: 404,
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }
    baseHeaders.set("Content-Length", String(headObj.size));
    return new Response(null, { status: 200, headers: baseHeaders });
  }

  const obj = await bucket.get(r2Key);
  if (!obj) {
    return new Response(JSON.stringify({ error: "File not found" }), {
      status: 404,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
    });
  }
  baseHeaders.set("Content-Length", String(obj.size));
  return new Response(obj.body, { status: 200, headers: baseHeaders });
}

function encodeBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

function decodeBase64(input: string): Uint8Array<ArrayBuffer> | null {
  try {
    const normalized = input.trim().replace(/-/g, "+").replace(/_/g, "/");
    const pad = (4 - (normalized.length % 4)) % 4;
    const binary = atob(normalized + "=".repeat(pad));
    const buf = new ArrayBuffer(binary.length);
    const out = new Uint8Array(buf);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Hashes an optional Mail Drop share passcode using Web Crypto PBKDF2-SHA256
 * (`pbkdf2_sha256$100000$<saltB64>$<hashB64>`).
 */
export async function hashSharePasscode(passcode: string): Promise<string> {
  const saltRaw = randomBytes(PBKDF2_SALT_BYTES);
  const salt = new Uint8Array(new ArrayBuffer(saltRaw.byteLength));
  salt.set(saltRaw);

  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    utf8Encoder.encode(passcode),
    { name: "PBKDF2" },
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations: PBKDF2_ITERATIONS,
    },
    keyMaterial,
    PBKDF2_HASH_BYTES * 8,
  );
  const derived = new Uint8Array(bits);
  return `pbkdf2_sha256$${PBKDF2_ITERATIONS}$${encodeBase64(salt)}$${encodeBase64(derived)}`;
}

/**
 * Verifies a Mail Drop share passcode against a stored PBKDF2-SHA256 hash using
 * constant-time byte comparison.
 */
export async function verifySharePasscode(passcode: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") {
    return false;
  }
  const iterations = Number.parseInt(parts[1] ?? "", 10);
  if (!Number.isSafeInteger(iterations) || iterations < 10_000 || iterations > 1_000_000) {
    return false;
  }
  const salt = decodeBase64(parts[2] ?? "");
  const expected = decodeBase64(parts[3] ?? "");
  if (!salt || !expected || salt.byteLength < 8 || expected.byteLength < 16) {
    return false;
  }

  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    utf8Encoder.encode(passcode),
    { name: "PBKDF2" },
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations,
    },
    keyMaterial,
    expected.byteLength * 8,
  );
  const actual = new Uint8Array(bits);
  return constantTimeEqualBytes(actual, expected);
}

const EXPIRY_MS_MAP: Record<Exclude<FileShareExpiryOption, "never">, number> = {
  "24h": 24 * 60 * 60 * 1000,
  "7d": 7 * 24 * 60 * 60 * 1000,
  "30d": 30 * 24 * 60 * 60 * 1000,
  "90d": 90 * 24 * 60 * 60 * 1000,
};

export function computeShareExpiresAt(
  option: FileShareExpiryOption,
  nowMs = Date.now(),
): string | null {
  if (option === "never") return null;
  const delta = EXPIRY_MS_MAP[option];
  return new Date(nowMs + delta).toISOString();
}

export async function generateShareToken(): Promise<{ token: string; tokenHash: string }> {
  const token = toBase64Url(randomBytes(32));
  const tokenHash = await sha256Hex(token);
  return { token, tokenHash };
}

/**
 * Pre-validates staged chat attachment IDs before creating a chat message so invalid IDs
 * fail cleanly with HTTP 400 without inserting an orphan message row.
 */
export async function validateStagedChatAttachments(
  repos: TowerRepositories,
  params: {
    attachmentIds: readonly string[];
    channelId: string;
    uploadedById: string;
  },
): Promise<{ ok: true } | { ok: false; error: string }> {
  const uniqueIds = Array.from(new Set(params.attachmentIds));
  if (uniqueIds.length === 0) return { ok: true };

  for (const id of uniqueIds) {
    const rec = await repos.chat.getChatAttachmentById(id);
    if (!rec) {
      return { ok: false, error: `Attachment not found: ${id}` };
    }
    if (rec.deletedAt !== null) {
      return { ok: false, error: `Attachment has been deleted: ${id}` };
    }
    if (rec.channelId !== params.channelId) {
      return { ok: false, error: `Attachment does not belong to channel: ${id}` };
    }
    if (rec.uploadedById !== params.uploadedById) {
      return { ok: false, error: `Attachment was uploaded by another actor: ${id}` };
    }
    if (rec.messageId !== null) {
      return { ok: false, error: `Attachment is already bound to a message: ${id}` };
    }
  }

  return { ok: true };
}
