import { MAIL_LIMITS } from "@tower/contracts";
import { randomBytes } from "./crypto.ts";
import { assertSafeHeaderValue } from "./mail-safety.ts";

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: false });

export const MIME_LIMITS = {
  maxRawBytes: MAIL_LIMITS.maxRawMessageBytes,
  maxHeaderBytes: 2 * 1024 * 1024,
  maxParts: 100,
  maxNestingDepth: 20,
  maxAttachments: MAIL_LIMITS.maxAttachments,
  maxAttachmentBytes: MAIL_LIMITS.maxAttachmentBytes,
  maxTotalAttachmentBytes: MAIL_LIMITS.maxTotalAttachmentsBytes,
  maxRecipients: MAIL_LIMITS.maxRecipients,
  maxReferences: 30,
  maxNonBase64Ratio: 0.25,
} as const;

export type MimeErrorCode =
  | "RAW_TOO_LARGE"
  | "HEADERS_TOO_LARGE"
  | "TOO_MANY_PARTS"
  | "MAX_DEPTH_EXCEEDED"
  | "INVALID_BASE64"
  | "TOO_MANY_ATTACHMENTS"
  | "ATTACHMENT_TOO_LARGE"
  | "ATTACHMENTS_TOTAL_TOO_LARGE"
  | "TOO_MANY_RECIPIENTS"
  | "MALFORMED_MIME";

export class MimeError extends Error {
  readonly code: MimeErrorCode;

  constructor(code: MimeErrorCode, message: string) {
    super(message);
    this.name = "MimeError";
    this.code = code;
  }
}

export interface ParsedAddress {
  name: string;
  address: string;
}

export interface ParsedAttachment {
  filename: string;
  contentType: string;
  contentId: string | null;
  disposition: "attachment" | "inline";
  sizeBytes: number;
  content: Uint8Array<ArrayBuffer>;
}

export interface ParsedMimeMessage {
  from: ParsedAddress | null;
  to: ParsedAddress[];
  cc: ParsedAddress[];
  bcc: ParsedAddress[];
  replyTo: ParsedAddress[];
  subject: string;
  date: string | null;
  messageId: string | null;
  inReplyTo: string | null;
  references: string[];
  listUnsubscribe: string[];
  text: string;
  html: string | null;
  attachments: ParsedAttachment[];
  headers: Record<string, string[]>;
  partCount: number;
  maxDepthSeen: number;
  headerBytes: number;
}

export interface ParseMimeOptions {
  maxRawBytes?: number;
  maxHeaderBytes?: number;
  maxParts?: number;
  maxNestingDepth?: number;
  maxAttachments?: number;
  maxAttachmentBytes?: number;
  maxTotalAttachmentBytes?: number;
}

function bytesToLatin1(bytes: Uint8Array): string {
  const chunks: string[] = [];
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    let s = "";
    for (let j = 0; j < slice.length; j++) {
      s += String.fromCharCode(slice[j] ?? 0);
    }
    chunks.push(s);
  }
  return chunks.join("");
}

function latin1ToBytes(str: string): Uint8Array<ArrayBuffer> {
  const buf = new ArrayBuffer(str.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < str.length; i++) {
    out[i] = str.charCodeAt(i) & 0xff;
  }
  return out;
}

function decodeWithCharset(bytes: Uint8Array, charset?: string): string {
  const normalized = (charset ?? "utf-8").trim().toLowerCase();
  try {
    return new TextDecoder(normalized, { fatal: false }).decode(bytes);
  } catch {
    return utf8Decoder.decode(bytes);
  }
}

function isBase64CharCode(code: number): boolean {
  return (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    (code >= 48 && code <= 57) || // 0-9
    code === 43 || // +
    code === 47 || // /
    code === 61 // =
  );
}

function isAsciiWhitespaceCode(code: number): boolean {
  return code === 32 || code === 9 || code === 10 || code === 13;
}

/**
 * Strict base64 decoder enforcing fail-closed validation when >25% of
 * non-whitespace characters are outside the base64 alphabet.
 */
export function decodeBase64Strict(input: string): Uint8Array<ArrayBuffer> {
  let nonWhitespaceCount = 0;
  let invalidCount = 0;
  const validChars: string[] = [];

  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (isAsciiWhitespaceCode(code)) continue;
    nonWhitespaceCount += 1;
    if (isBase64CharCode(code)) {
      validChars.push(input.charAt(i));
    } else {
      invalidCount += 1;
    }
  }

  if (nonWhitespaceCount === 0) {
    return new Uint8Array(new ArrayBuffer(0));
  }

  if (invalidCount / nonWhitespaceCount > MIME_LIMITS.maxNonBase64Ratio) {
    throw new MimeError(
      "INVALID_BASE64",
      `Base64 payload rejected: ${invalidCount}/${nonWhitespaceCount} non-base64 characters exceed 25% threshold`,
    );
  }

  let cleaned = validChars.join("").replace(/=+$/, "");
  if (cleaned.length % 4 === 1) {
    throw new MimeError("INVALID_BASE64", "Base64 payload has invalid length mod 4 === 1");
  }
  const padLen = (4 - (cleaned.length % 4)) % 4;
  cleaned += "=".repeat(padLen);

  let binary: string;
  try {
    binary = atob(cleaned);
  } catch {
    throw new MimeError("INVALID_BASE64", "Failed to decode base64 payload");
  }

  return latin1ToBytes(binary);
}

function encodeBase64(bytes: Uint8Array): string {
  const raw = btoa(bytesToLatin1(bytes));
  const lines: string[] = [];
  for (let i = 0; i < raw.length; i += 76) {
    lines.push(raw.slice(i, i + 76));
  }
  return lines.join("\r\n");
}

function decodeQuotedPrintableBytes(input: string, isHeaderQ = false): Uint8Array<ArrayBuffer> {
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i++) {
    const ch = input.charAt(i);
    if (isHeaderQ && ch === "_") {
      bytes.push(0x20);
      continue;
    }
    if (ch === "=") {
      const next1 = input.charAt(i + 1);
      const next2 = input.charAt(i + 2);
      if (!isHeaderQ && next1 === "\r" && next2 === "\n") {
        i += 2;
        continue;
      }
      if (!isHeaderQ && next1 === "\n") {
        i += 1;
        continue;
      }
      if (/^[0-9a-fA-F]{2}$/.test(next1 + next2)) {
        bytes.push(Number.parseInt(next1 + next2, 16));
        i += 2;
        continue;
      }
    }
    bytes.push(ch.charCodeAt(0) & 0xff);
  }
  const buf = new ArrayBuffer(bytes.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < bytes.length; i++) {
    out[i] = bytes[i] ?? 0;
  }
  return out;
}

/**
 * Strips NUL bytes and normalizes CR/LF sequences to single spaces so untrusted
 * decoded MIME header values cannot inject control characters into IMAP/MIME framing.
 */
function stripHeaderControlChars(value: string): string {
  return value.replace(/\0/g, "").replace(/[\r\n]+/g, " ");
}

/**
 * Decodes RFC 2047 encoded-words (`=?charset?B?...?=` and `=?charset?Q?...?=`).
 */
export function decodeRfc2047(value: string): string {
  if (!value.includes("=?")) return stripHeaderControlChars(value);
  // Collapse linear whitespace between adjacent encoded-words per RFC 2047 §6.2
  const collapsed = value.replace(/\?=[ \t]+=\?/g, "?==?");
  const decoded = collapsed.replace(
    /=\?([^?\s]+)\?([bBqQ])\?([^?]*)\?=/g,
    (full, charset: string, encoding: string, text: string) => {
      try {
        const enc = encoding.toUpperCase();
        const bytes =
          enc === "B" ? decodeBase64Strict(text) : decodeQuotedPrintableBytes(text, true);
        return decodeWithCharset(bytes, charset);
      } catch {
        return full;
      }
    },
  );
  return stripHeaderControlChars(decoded);
}

/**
 * Encodes a header value using RFC 2047 UTF-8 Base64 encoded-words when needed.
 */
export function encodeRfc2047(value: string): string {
  let needsEncoding = value.includes("=?");
  if (!needsEncoding) {
    for (let i = 0; i < value.length; i++) {
      const code = value.charCodeAt(i);
      if (code < 0x20 || code > 0x7e) {
        needsEncoding = true;
        break;
      }
    }
  }
  if (!needsEncoding) return value;

  // Split by UTF-8 characters so each encoded-word stays <= 75 chars:
  // "=?UTF-8?B?" (10) + base64 (<= 60, i.e., <= 45 bytes) + "?=" (2) = 72 chars.
  const words: string[] = [];
  let chunkBytes: number[] = [];

  for (const ch of value) {
    const encoded = utf8Encoder.encode(ch);
    if (chunkBytes.length + encoded.length > 45 && chunkBytes.length > 0) {
      const b64 = btoa(bytesToLatin1(new Uint8Array(chunkBytes)));
      words.push(`=?UTF-8?B?${b64}?=`);
      chunkBytes = [];
    }
    for (const b of encoded) {
      chunkBytes.push(b);
    }
  }
  if (chunkBytes.length > 0) {
    const b64 = btoa(bytesToLatin1(new Uint8Array(chunkBytes)));
    words.push(`=?UTF-8?B?${b64}?=`);
  }
  return words.join(" ");
}

function splitHeaderAndBody(raw: string): { headerBlock: string; body: string } {
  const crlfIdx = raw.indexOf("\r\n\r\n");
  const lfIdx = raw.indexOf("\n\n");
  if (crlfIdx === -1 && lfIdx === -1) {
    return { headerBlock: raw, body: "" };
  }
  if (crlfIdx !== -1 && (lfIdx === -1 || crlfIdx < lfIdx)) {
    return { headerBlock: raw.slice(0, crlfIdx), body: raw.slice(crlfIdx + 4) };
  }
  return { headerBlock: raw.slice(0, lfIdx), body: raw.slice(lfIdx + 2) };
}

function parseHeaderBlock(
  headerBlock: string,
  state: { headerBytes: number; maxHeaderBytes: number },
  wireByteLength?: number,
): Record<string, string[]> {
  // Charge the header region in original wire bytes when the caller knows
  // them: re-encoding a UTF-8-decoded header string inflates every
  // non-ASCII char to 2-4 bytes and rejects legitimate long headers,
  // while a latin1-carried string charges one byte per char (exactly its
  // wire length). Plain string input keeps the UTF-8 measurement, so the
  // cap charges identically on both input paths.
  state.headerBytes += wireByteLength ?? utf8Encoder.encode(headerBlock).byteLength;
  if (state.headerBytes > state.maxHeaderBytes) {
    throw new MimeError(
      "HEADERS_TOO_LARGE",
      `Cumulative MIME headers (${state.headerBytes} bytes) exceed limit of ${state.maxHeaderBytes} bytes`,
    );
  }

  const headers: Record<string, string[]> = {};
  const lines = headerBlock.replace(/\r\n/g, "\n").split("\n");
  let currentName: string | null = null;
  let currentValue = "";

  const flush = () => {
    if (currentName !== null) {
      const list = headers[currentName] ?? [];
      list.push(currentValue.trim());
      headers[currentName] = list;
    }
  };

  for (const line of lines) {
    if (line.length === 0) continue;
    if ((line.startsWith(" ") || line.startsWith("\t")) && currentName !== null) {
      currentValue += ` ${line.trim()}`;
      continue;
    }
    flush();
    const colon = line.indexOf(":");
    if (colon <= 0) {
      currentName = null;
      currentValue = "";
      continue;
    }
    currentName = line.slice(0, colon).trim().toLowerCase();
    currentValue = line.slice(colon + 1).trim();
  }
  flush();
  return headers;
}

interface ParsedHeaderParams {
  value: string;
  params: Record<string, string>;
}

function isAsciiHexDigit(ch: string): boolean {
  if (ch.length !== 1) return false;
  const code = ch.charCodeAt(0);
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

function decodeHeaderBytes(headerBytes: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(headerBytes);
  } catch {
    return bytesToLatin1(headerBytes);
  }
}

function findHeaderBodySeparatorBytes(bytes: Uint8Array): { index: number; separator: string } {
  for (let i = 0; i < bytes.length - 1; i++) {
    if (
      bytes[i] === 13 &&
      bytes[i + 1] === 10 &&
      i + 3 < bytes.length &&
      bytes[i + 2] === 13 &&
      bytes[i + 3] === 10
    ) {
      return { index: i, separator: "\r\n\r\n" };
    }
    if (bytes[i] === 10 && bytes[i + 1] === 10) {
      return { index: i, separator: "\n\n" };
    }
  }
  return { index: -1, separator: "" };
}

function decodeRfc2231Value(charset: string, percentEncoded: string): string {
  const bytes: number[] = [];
  for (let i = 0; i !== percentEncoded.length; i++) {
    const ch = percentEncoded.charAt(i);
    if (ch === "%") {
      if (i + 2 < percentEncoded.length) {
        const h1 = percentEncoded.charAt(i + 1);
        const h2 = percentEncoded.charAt(i + 2);
        if (isAsciiHexDigit(h1) && isAsciiHexDigit(h2)) {
          bytes.push(Number.parseInt(h1 + h2, 16));
          i += 2;
          continue;
        }
      }
      bytes.push(0x25);
      continue;
    }
    const code = ch.charCodeAt(0);
    if (code > 127) {
      for (const encoded of utf8Encoder.encode(ch)) bytes.push(encoded);
    } else {
      bytes.push(code);
    }
  }
  const byteArray = Uint8Array.from(bytes);
  if (charset) {
    try {
      return new TextDecoder(charset, { fatal: false }).decode(byteArray);
    } catch {
      try {
        return decodeURIComponent(percentEncoded);
      } catch {
        return utf8Decoder.decode(byteArray);
      }
    }
  }
  try {
    return decodeURIComponent(percentEncoded);
  } catch {
    return utf8Decoder.decode(byteArray);
  }
}

function parseParameterizedHeader(rawValue: string | undefined): ParsedHeaderParams {
  if (!rawValue) return { value: "", params: {} };
  const parts: string[] = [];
  let current = "";
  let inQuotes = false;
  let escaped = false;
  for (let i = 0; i < rawValue.length; i++) {
    const ch = rawValue.charAt(i);
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && inQuotes) {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      current += ch;
      continue;
    }
    if (ch === ";" && !inQuotes) {
      parts.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim().length > 0) parts.push(current.trim());

  const mainValue = (parts[0] ?? "").toLowerCase();
  const params: Record<string, string> = {};

  for (let i = 1; i < parts.length; i++) {
    const segment = parts[i] ?? "";
    const eq = segment.indexOf("=");
    if (eq <= 0) continue;
    const key = segment.slice(0, eq).trim().toLowerCase();
    let val = segment.slice(eq + 1).trim();
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
      val = val.slice(1, -1);
    }
    if (key.endsWith("*")) {
      // RFC 2231 extended parameter: charset'lang'percent-encoded
      const baseKey = key.slice(0, -1);
      const match = /^([^']*)'[^']*'(.*)$/.exec(val);
      if (match) {
        params[baseKey] = decodeRfc2231Value(match[1] ?? "", match[2] ?? "");
        continue;
      }
      params[baseKey] = val;
    } else {
      params[key] = decodeRfc2047(val);
    }
  }

  return { value: mainValue, params };
}

/**
 * Parses an RFC 5322 address list header (`From`, `To`, `Cc`, `Reply-To`).
 */
export function parseAddressList(raw: string | undefined): ParsedAddress[] {
  if (!raw || raw.trim().length === 0) return [];
  const entries: string[] = [];
  let current = "";
  let inQuotes = false;
  let angleDepth = 0;
  let escaped = false;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw.charAt(i);
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && inQuotes) {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      current += ch;
      continue;
    }
    if (!inQuotes) {
      if (ch === "<") angleDepth += 1;
      else if (ch === ">" && angleDepth > 0) angleDepth -= 1;
      else if (ch === "," && angleDepth === 0) {
        if (current.trim().length > 0) entries.push(current.trim());
        current = "";
        continue;
      }
    }
    current += ch;
  }
  if (current.trim().length > 0) entries.push(current.trim());

  const parsed: ParsedAddress[] = [];
  for (const entry of entries) {
    const angleMatch = /^(.*)<\s*([^<>\s]+@[^<>\s]+)\s*>$/.exec(entry);
    if (angleMatch) {
      let name = (angleMatch[1] ?? "").trim();
      if (name.startsWith('"') && name.endsWith('"') && name.length >= 2) {
        name = name.slice(1, -1);
      }
      parsed.push({
        name: stripHeaderControlChars(decodeRfc2047(name)).trim(),
        address: stripHeaderControlChars(angleMatch[2] ?? "")
          .trim()
          .toLowerCase(),
      });
      continue;
    }
    const bareMatch = /([^\s<>,;]+@[^\s<>,;]+)/.exec(entry);
    if (bareMatch?.[1]) {
      parsed.push({
        name: "",
        address: stripHeaderControlChars(bareMatch[1]).trim().toLowerCase(),
      });
    }
  }
  return parsed;
}

function extractAngleBracketTokens(rawValues: string[] | undefined): string[] {
  if (!rawValues || rawValues.length === 0) return [];
  const tokens: string[] = [];
  const joined = rawValues.join(" ");
  const regex = /<([^<>\s]+)>/g;
  for (const match of joined.matchAll(regex)) {
    const token = match[1]?.trim();
    if (token) tokens.push(`<${token}>`);
  }
  return tokens;
}

function extractListUnsubscribeUrls(rawValues: string[] | undefined): string[] {
  if (!rawValues || rawValues.length === 0) return [];
  const urls: string[] = [];
  const joined = rawValues.join(", ");
  const regex = /<([^<>]+)>/g;
  for (const match of joined.matchAll(regex)) {
    const uri = match[1]?.trim();
    if (uri && /^(https?:|mailto:)/i.test(uri)) {
      urls.push(uri);
    }
  }
  return urls;
}

function splitMultipartBody(body: string, boundary: string): string[] {
  const delimiter = `--${boundary}`;
  const closing = `--${boundary}--`;
  const parts: string[] = [];
  let inPart = false;
  let partStart = 0;
  let prevLineEnd = 0;
  let pos = 0;

  while (pos <= body.length) {
    const lfIdx = body.indexOf("\n", pos);
    const hasLf = lfIdx !== -1;
    const lineEndWithCr = hasLf ? lfIdx : body.length;
    const hasCr = lineEndWithCr > pos && body.charCodeAt(lineEndWithCr - 1) === 13;
    const lineContentEnd = hasCr ? lineEndWithCr - 1 : lineEndWithCr;
    const nextPos = hasLf ? lfIdx + 1 : body.length + 1;

    let trimmedEnd = lineContentEnd;
    while (
      trimmedEnd > pos &&
      (body.charCodeAt(trimmedEnd - 1) === 32 || body.charCodeAt(trimmedEnd - 1) === 9)
    ) {
      trimmedEnd -= 1;
    }
    const lineLen = trimmedEnd - pos;

    const isClosing = lineLen === closing.length && body.startsWith(closing, pos);
    const isDelimiter =
      !isClosing && lineLen === delimiter.length && body.startsWith(delimiter, pos);

    if (isClosing) {
      if (inPart) {
        parts.push(body.slice(partStart, Math.max(partStart, prevLineEnd)));
        inPart = false;
      }
      break;
    }
    if (isDelimiter) {
      if (inPart) {
        parts.push(body.slice(partStart, Math.max(partStart, prevLineEnd)));
      }
      inPart = true;
      partStart = nextPos;
      prevLineEnd = nextPos;
      pos = nextPos;
      continue;
    }

    prevLineEnd = lineContentEnd;
    pos = nextPos;
  }

  if (inPart && partStart < body.length) {
    parts.push(body.slice(partStart));
  }
  return parts;
}

function decodePartBody(body: string, transferEncoding: string): Uint8Array<ArrayBuffer> {
  const cte = transferEncoding.trim().toLowerCase();
  if (cte === "base64") {
    return decodeBase64Strict(body);
  }
  if (cte === "quoted-printable") {
    return decodeQuotedPrintableBytes(body, false);
  }
  return latin1ToBytes(body);
}

/**
 * Bounded RFC 5322 / MIME parser enforcing size, header, part-count,
 * nesting-depth, base64, and attachment caps.
 */
export function parseMimeMessage(
  rawInput: string | Uint8Array,
  options: ParseMimeOptions = {},
): ParsedMimeMessage {
  const maxRawBytes = options.maxRawBytes ?? MIME_LIMITS.maxRawBytes;
  const maxHeaderBytes = options.maxHeaderBytes ?? MIME_LIMITS.maxHeaderBytes;
  const maxParts = options.maxParts ?? MIME_LIMITS.maxParts;
  const maxNestingDepth = options.maxNestingDepth ?? MIME_LIMITS.maxNestingDepth;
  const maxAttachments = options.maxAttachments ?? MIME_LIMITS.maxAttachments;
  const maxAttachmentBytes = options.maxAttachmentBytes ?? MIME_LIMITS.maxAttachmentBytes;
  const maxTotalAttachmentBytes =
    options.maxTotalAttachmentBytes ?? MIME_LIMITS.maxTotalAttachmentBytes;

  const rawBytes = typeof rawInput === "string" ? utf8Encoder.encode(rawInput) : rawInput;
  if (rawBytes.byteLength > maxRawBytes) {
    throw new MimeError(
      "RAW_TOO_LARGE",
      `Raw MIME size (${rawBytes.byteLength} bytes) exceeds limit of ${maxRawBytes} bytes`,
    );
  }

  let rootHeaderBlock: string;
  let rootBody: string;
  let rootHeaderWireBytes: number | undefined;
  const inputWasBytes = typeof rawInput !== "string";
  if (typeof rawInput === "string") {
    const split = splitHeaderAndBody(rawInput);
    rootHeaderBlock = split.headerBlock;
    rootBody = split.body;
  } else {
    const { index: headerByteEnd, separator } = findHeaderBodySeparatorBytes(rawInput);
    const headerEnd = headerByteEnd === -1 ? rawInput.length : headerByteEnd;
    const headerBytes = rawInput.subarray(0, headerEnd);
    rootHeaderBlock = decodeHeaderBytes(headerBytes);
    // Charge the root header region in original wire bytes on both decode
    // outcomes: UTF-8 re-encoding inflates multi-byte chars, and latin1
    // fallback chars above U+007F would likewise re-encode to 2+ bytes.
    rootHeaderWireBytes = headerBytes.byteLength;
    const bodyByteStart = headerByteEnd === -1 ? rawInput.length : headerByteEnd + separator.length;
    rootBody = bytesToLatin1(rawInput.subarray(bodyByteStart));
  }

  const state = {
    headerBytes: 0,
    maxHeaderBytes,
    partCount: 0,
    maxDepthSeen: 0,
    totalAttachmentBytes: 0,
    textParts: [] as string[],
    htmlParts: [] as string[],
    attachments: [] as ParsedAttachment[],
  };

  const rootHeaders = parseHeaderBlock(rootHeaderBlock, state, rootHeaderWireBytes);

  function recordAttachment(
    content: Uint8Array<ArrayBuffer>,
    contentType: string,
    filename: string,
    contentId: string | null,
    disposition: "attachment" | "inline",
  ): void {
    if (state.attachments.length >= maxAttachments) {
      throw new MimeError(
        "TOO_MANY_ATTACHMENTS",
        `Attachment count exceeds limit of ${maxAttachments}`,
      );
    }
    if (content.byteLength > maxAttachmentBytes) {
      throw new MimeError(
        "ATTACHMENT_TOO_LARGE",
        `Attachment "${filename}" (${content.byteLength} bytes) exceeds limit of ${maxAttachmentBytes} bytes`,
      );
    }
    if (state.totalAttachmentBytes + content.byteLength > maxTotalAttachmentBytes) {
      throw new MimeError(
        "ATTACHMENTS_TOTAL_TOO_LARGE",
        `Total attachment bytes exceed limit of ${maxTotalAttachmentBytes} bytes`,
      );
    }
    state.totalAttachmentBytes += content.byteLength;
    state.attachments.push({
      filename,
      contentType,
      contentId,
      disposition,
      sizeBytes: content.byteLength,
      content,
    });
  }

  function walkEntity(headers: Record<string, string[]>, body: string, depth: number): void {
    if (depth > maxNestingDepth) {
      throw new MimeError(
        "MAX_DEPTH_EXCEEDED",
        `MIME nesting depth ${depth} exceeds limit of ${maxNestingDepth}`,
      );
    }
    if (depth > state.maxDepthSeen) {
      state.maxDepthSeen = depth;
    }

    state.partCount += 1;
    if (state.partCount > maxParts) {
      throw new MimeError("TOO_MANY_PARTS", `MIME part count exceeds limit of ${maxParts}`);
    }

    const ct = parseParameterizedHeader(
      headers["content-type"]?.[0] ?? "text/plain; charset=utf-8",
    );
    const cd = parseParameterizedHeader(headers["content-disposition"]?.[0]);
    const cte = headers["content-transfer-encoding"]?.[0] ?? "7bit";
    const rawCid = headers["content-id"]?.[0];
    const contentId = rawCid ? rawCid.replace(/^<|>$/g, "").trim() : null;
    const contentType = ct.value || "text/plain";

    // Encapsulated message/rfc822 is treated as an opaque attachment (never recursively parsed)
    if (contentType === "message/rfc822") {
      const content = decodePartBody(body, cte);
      const filename = cd.params.filename ?? ct.params.name ?? "message.eml";
      recordAttachment(content, contentType, filename, contentId, "attachment");
      return;
    }

    if (contentType.startsWith("multipart/")) {
      const boundary = ct.params.boundary;
      if (!boundary) {
        throw new MimeError("MALFORMED_MIME", `Multipart entity missing boundary parameter`);
      }
      const subParts = splitMultipartBody(body, boundary);
      for (const subPart of subParts) {
        const split = splitHeaderAndBody(subPart);
        // On the bytes path, sub-part header blocks ride in the latin1
        // body string where one char is exactly one wire byte; charge the
        // char length and apply strict UTF-8 decoding with latin1 fallback.
        const subHeaderBlock = inputWasBytes
          ? decodeHeaderBytes(latin1ToBytes(split.headerBlock))
          : split.headerBlock;
        const subHeaders = parseHeaderBlock(
          subHeaderBlock,
          state,
          inputWasBytes ? split.headerBlock.length : undefined,
        );
        walkEntity(subHeaders, split.body, depth + 1);
      }
      return;
    }

    const decodedBytes = decodePartBody(body, cte);
    const filename = cd.params.filename ?? ct.params.name;
    const isExplicitAttachment = cd.value === "attachment";
    const isInlineMedia =
      cd.value === "inline" && contentType !== "text/plain" && contentType !== "text/html";

    if (
      isExplicitAttachment ||
      isInlineMedia ||
      (filename && contentType !== "text/plain" && contentType !== "text/html") ||
      (contentType !== "text/plain" && contentType !== "text/html")
    ) {
      recordAttachment(
        decodedBytes,
        contentType,
        filename ?? `attachment-${state.attachments.length + 1}`,
        contentId,
        cd.value === "inline" ? "inline" : "attachment",
      );
      return;
    }

    const decodedText = decodeWithCharset(decodedBytes, ct.params.charset);
    if (contentType === "text/html") {
      state.htmlParts.push(decodedText);
    } else {
      state.textParts.push(decodedText);
    }
  }

  walkEntity(rootHeaders, rootBody, 1);

  const fromList = parseAddressList(rootHeaders.from?.join(", "));
  const to = parseAddressList(rootHeaders.to?.join(", "));
  const cc = parseAddressList(rootHeaders.cc?.join(", "));
  const bcc = parseAddressList(rootHeaders.bcc?.join(", "));
  const replyTo = parseAddressList(rootHeaders["reply-to"]?.join(", "));
  const subject = stripHeaderControlChars(decodeRfc2047(rootHeaders.subject?.[0] ?? "")).trim();
  const date = rootHeaders.date?.[0] ? stripHeaderControlChars(rootHeaders.date[0]).trim() : null;
  const messageIdTokens = extractAngleBracketTokens(rootHeaders["message-id"]);
  const inReplyToTokens = extractAngleBracketTokens(rootHeaders["in-reply-to"]);
  const references = extractAngleBracketTokens(rootHeaders.references).map((ref) =>
    stripHeaderControlChars(ref).trim(),
  );
  const listUnsubscribe = extractListUnsubscribeUrls(rootHeaders["list-unsubscribe"]);

  return {
    from: fromList[0] ?? null,
    to,
    cc,
    bcc,
    replyTo,
    subject,
    date,
    messageId: messageIdTokens[0]
      ? stripHeaderControlChars(messageIdTokens[0]).trim()
      : rootHeaders["message-id"]?.[0]
        ? stripHeaderControlChars(rootHeaders["message-id"][0]).trim()
        : null,
    inReplyTo: inReplyToTokens[0]
      ? stripHeaderControlChars(inReplyToTokens[0]).trim()
      : rootHeaders["in-reply-to"]?.[0]
        ? stripHeaderControlChars(rootHeaders["in-reply-to"][0]).trim()
        : null,
    references,
    listUnsubscribe,
    text: state.textParts.join("\n"),
    html: state.htmlParts.length > 0 ? state.htmlParts.join("\n") : null,
    attachments: state.attachments,
    headers: rootHeaders,
    partCount: state.partCount,
    maxDepthSeen: state.maxDepthSeen,
    headerBytes: state.headerBytes,
  };
}

/**
 * Maintains RFC 5322 thread References chain capped at `maxIds` (default 30),
 * preserving the root (first) ID plus the newest `maxIds - 1` IDs.
 */
export function buildReferencesChain(
  inReplyTo?: string | null,
  existingReferences: string[] = [],
  maxIds: number = MIME_LIMITS.maxReferences,
): string[] {
  const normalized: string[] = [];
  const seen = new Set<string>();

  const pushId = (raw: string | null | undefined) => {
    if (!raw) return;
    const trimmed = raw.trim();
    if (!trimmed) return;
    const wrapped = trimmed.startsWith("<") && trimmed.endsWith(">") ? trimmed : `<${trimmed}>`;
    if (seen.has(wrapped)) return;
    seen.add(wrapped);
    normalized.push(wrapped);
  };

  for (const ref of existingReferences) {
    pushId(ref);
  }
  pushId(inReplyTo);

  if (normalized.length <= maxIds) {
    return normalized;
  }
  const root = normalized[0];
  const tail = normalized.slice(normalized.length - (maxIds - 1));
  return root ? [root, ...tail] : tail;
}

export interface ComposeMimeAttachment {
  filename: string;
  contentType: string;
  content: Uint8Array;
  contentId?: string;
  disposition?: "attachment" | "inline";
}

export interface ComposeMimeInput {
  from: string | ParsedAddress;
  sender?: string | ParsedAddress;
  to: Array<string | ParsedAddress>;
  cc?: Array<string | ParsedAddress>;
  /** Envelope-only BCC recipients; NEVER emitted in RFC 5322 headers. */
  bcc?: Array<string | ParsedAddress>;
  replyTo?: string | ParsedAddress;
  subject: string;
  text: string;
  html?: string;
  messageId?: string;
  messageIdDomain?: string;
  date?: Date;
  inReplyTo?: string;
  references?: string[];
  attachments?: ComposeMimeAttachment[];
  extraHeaders?: Record<string, string>;
}

export interface ComposedMimeMessage {
  raw: string;
  messageId: string;
  envelopeRecipients: string[];
  references: string[];
}

function normalizeRecipient(input: string | ParsedAddress): ParsedAddress {
  if (typeof input === "string") {
    const parsed = parseAddressList(input);
    const first = parsed[0];
    if (first) return first;
    return { name: "", address: input.trim().toLowerCase() };
  }
  return { name: input.name.trim(), address: input.address.trim().toLowerCase() };
}

function formatAddress(addr: ParsedAddress): string {
  if (!addr.name) return addr.address;
  const encodedName = encodeRfc2047(addr.name);
  if (encodedName.includes("=?")) {
    return `${encodedName} <${addr.address}>`;
  }
  const safeName = encodedName.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  return `"${safeName}" <${addr.address}>`;
}

function generateBoundary(prefix: string): string {
  const bytes = randomBytes(12);
  let hex = "";
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, "0");
  }
  return `----=_Tower_${prefix}_${hex}`;
}

function generateMessageId(domain: string): string {
  const bytes = randomBytes(12);
  let hex = "";
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, "0");
  }
  const cleanDomain = domain.replace(/[^a-zA-Z0-9.-]/g, "") || "tower.local";
  return `<${Date.now().toString(36)}.${hex}@${cleanDomain}>`;
}

function sanitizeFilename(name: string): string {
  return name.replace(/[\r\n"\\]/g, "_").trim() || "attachment";
}

function formatHeaderLine(name: string, value: string): string {
  assertSafeHeaderValue(name, value);
  return `${name}: ${value}`;
}

function formatFoldedReferencesHeader(references: string[]): string {
  for (const ref of references) {
    assertSafeHeaderValue("References", ref);
  }
  const singleLine = references.join(" ");
  if (singleLine.length <= 980) {
    assertSafeHeaderValue("References", singleLine);
    return `References: ${singleLine}`;
  }
  // Fold cleanly across continuation lines keeping every physical line well under 998 octets
  const lines: string[] = [];
  let current = "";
  for (const ref of references) {
    if (current.length === 0) {
      current = ref;
    } else if (current.length + 1 + ref.length > 900) {
      assertSafeHeaderValue("References", current);
      lines.push(current);
      current = ref;
    } else {
      current += ` ${ref}`;
    }
  }
  if (current.length > 0) {
    assertSafeHeaderValue("References", current);
    lines.push(current);
  }
  return `References: ${lines.join("\r\n ")}`;
}

/**
 * Clean-room outbound RFC 5322 / MIME composer.
 * Guarantees header safety via `assertSafeHeaderValue`, zero `Bcc` header leakage,
 * 30-ID thread References chaining, RFC 2047 subject encoding, and UTF-8 base64 bodies.
 */
export function composeMimeMessage(input: ComposeMimeInput): ComposedMimeMessage {
  const from = normalizeRecipient(input.from);
  const to = input.to.map(normalizeRecipient);
  const cc = (input.cc ?? []).map(normalizeRecipient);
  const bcc = (input.bcc ?? []).map(normalizeRecipient);

  const totalRecipients = to.length + cc.length + bcc.length;
  if (totalRecipients === 0) {
    throw new MimeError("MALFORMED_MIME", "Outbound message requires at least one recipient");
  }
  if (totalRecipients > MIME_LIMITS.maxRecipients) {
    throw new MimeError(
      "TOO_MANY_RECIPIENTS",
      `Recipient count (${totalRecipients}) exceeds limit of ${MIME_LIMITS.maxRecipients}`,
    );
  }

  const attachments = input.attachments ?? [];
  if (attachments.length > MIME_LIMITS.maxAttachments) {
    throw new MimeError(
      "TOO_MANY_ATTACHMENTS",
      `Attachment count (${attachments.length}) exceeds limit of ${MIME_LIMITS.maxAttachments}`,
    );
  }
  let totalAttBytes = 0;
  for (const att of attachments) {
    if (att.content.byteLength > MIME_LIMITS.maxAttachmentBytes) {
      throw new MimeError(
        "ATTACHMENT_TOO_LARGE",
        `Attachment "${att.filename}" exceeds limit of ${MIME_LIMITS.maxAttachmentBytes} bytes`,
      );
    }
    totalAttBytes += att.content.byteLength;
  }
  if (totalAttBytes > MIME_LIMITS.maxTotalAttachmentBytes) {
    throw new MimeError(
      "ATTACHMENTS_TOTAL_TOO_LARGE",
      `Total attachments (${totalAttBytes} bytes) exceed limit of ${MIME_LIMITS.maxTotalAttachmentBytes} bytes`,
    );
  }

  const fromDomain = input.messageIdDomain ?? from.address.split("@")[1] ?? "tower.local";
  const messageId = input.messageId ? input.messageId.trim() : generateMessageId(fromDomain);
  const dateHeader = (input.date ?? new Date()).toUTCString();
  const encodedSubject = encodeRfc2047(input.subject);

  const headers: string[] = [
    formatHeaderLine("From", formatAddress(from)),
    ...(input.sender
      ? [formatHeaderLine("Sender", formatAddress(normalizeRecipient(input.sender)))]
      : []),
    ...(to.length > 0 ? [formatHeaderLine("To", to.map(formatAddress).join(", "))] : []),
    ...(cc.length > 0 ? [formatHeaderLine("Cc", cc.map(formatAddress).join(", "))] : []),
    ...(input.replyTo
      ? [formatHeaderLine("Reply-To", formatAddress(normalizeRecipient(input.replyTo)))]
      : []),
    formatHeaderLine("Subject", encodedSubject),
    formatHeaderLine("Date", dateHeader),
    formatHeaderLine("Message-ID", messageId),
    formatHeaderLine("MIME-Version", "1.0"),
  ];

  const references = buildReferencesChain(input.inReplyTo, input.references ?? []);
  if (input.inReplyTo) {
    const wrappedReply =
      input.inReplyTo.startsWith("<") && input.inReplyTo.endsWith(">")
        ? input.inReplyTo
        : `<${input.inReplyTo.trim()}>`;
    headers.push(formatHeaderLine("In-Reply-To", wrappedReply));
  }
  if (references.length > 0) {
    headers.push(formatFoldedReferencesHeader(references));
  }

  if (input.extraHeaders) {
    for (const [key, val] of Object.entries(input.extraHeaders)) {
      headers.push(formatHeaderLine(key, val));
    }
  }

  const textEncoded = encodeBase64(utf8Encoder.encode(input.text));
  const hasHtml = typeof input.html === "string" && input.html.length > 0;
  const htmlEncoded = hasHtml ? encodeBase64(utf8Encoder.encode(input.html ?? "")) : "";

  let bodySection = "";

  if (attachments.length > 0) {
    const mixedBoundary = generateBoundary("Mixed");
    headers.push(formatHeaderLine("Content-Type", `multipart/mixed; boundary="${mixedBoundary}"`));

    const mixedParts: string[] = [];
    if (hasHtml) {
      const altBoundary = generateBoundary("Alt");
      mixedParts.push(
        [
          `Content-Type: multipart/alternative; boundary="${altBoundary}"`,
          "",
          `--${altBoundary}`,
          'Content-Type: text/plain; charset="utf-8"',
          "Content-Transfer-Encoding: base64",
          "",
          textEncoded,
          `--${altBoundary}`,
          'Content-Type: text/html; charset="utf-8"',
          "Content-Transfer-Encoding: base64",
          "",
          htmlEncoded,
          `--${altBoundary}--`,
        ].join("\r\n"),
      );
    } else {
      mixedParts.push(
        [
          'Content-Type: text/plain; charset="utf-8"',
          "Content-Transfer-Encoding: base64",
          "",
          textEncoded,
        ].join("\r\n"),
      );
    }

    for (const att of attachments) {
      const safeName = sanitizeFilename(att.filename);
      const safeType = att.contentType.replace(/[\r\n;]/g, "").trim() || "application/octet-stream";
      const disp = att.disposition ?? "attachment";
      const partHeaders = [
        `Content-Type: ${safeType}; name="${safeName}"`,
        `Content-Disposition: ${disp}; filename="${safeName}"`,
        "Content-Transfer-Encoding: base64",
      ];
      if (att.contentId) {
        const cleanCid = att.contentId.replace(/[\r\n<>]/g, "").trim();
        if (cleanCid) {
          partHeaders.push(`Content-ID: <${cleanCid}>`);
        }
      }
      mixedParts.push(`${partHeaders.join("\r\n")}\r\n\r\n${encodeBase64(att.content)}`);
    }

    bodySection = `${mixedParts.map((p) => `--${mixedBoundary}\r\n${p}`).join("\r\n")}\r\n--${mixedBoundary}--\r\n`;
  } else if (hasHtml) {
    const altBoundary = generateBoundary("Alt");
    headers.push(
      formatHeaderLine("Content-Type", `multipart/alternative; boundary="${altBoundary}"`),
    );
    bodySection = [
      `--${altBoundary}`,
      'Content-Type: text/plain; charset="utf-8"',
      "Content-Transfer-Encoding: base64",
      "",
      textEncoded,
      `--${altBoundary}`,
      'Content-Type: text/html; charset="utf-8"',
      "Content-Transfer-Encoding: base64",
      "",
      htmlEncoded,
      `--${altBoundary}--`,
      "",
    ].join("\r\n");
  } else {
    headers.push(formatHeaderLine("Content-Type", 'text/plain; charset="utf-8"'));
    headers.push(formatHeaderLine("Content-Transfer-Encoding", "base64"));
    bodySection = `${textEncoded}\r\n`;
  }

  const envelopeSet = new Set<string>();
  for (const r of [...to, ...cc, ...bcc]) {
    envelopeSet.add(r.address);
  }

  return {
    raw: `${headers.join("\r\n")}\r\n\r\n${bodySection}`,
    messageId,
    envelopeRecipients: Array.from(envelopeSet),
    references,
  };
}

/**
 * Extracts a bounded non-quoted preview snippet (default <= 200 chars) from plain text or HTML.
 */
export function extractSnippet(text: string, html?: string | null, maxLength = 200): string {
  const source =
    text.trim().length > 0
      ? text
      : (html ?? "")
          .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
          .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
          .replace(/<[^>]+>/g, " ");
  const unquoted = source
    .replace(/\r\n/g, "\n")
    .split("\n")
    .filter((line) => !line.trimStart().startsWith(">"))
    .join(" ");
  const collapsed = unquoted.replace(/\s+/g, " ").trim();
  if (collapsed.length <= maxLength) return collapsed;
  return `${collapsed.slice(0, Math.max(0, maxLength - 1)).trimEnd()}…`;
}

export const MAX_DMARC_DECOMPRESSED_BYTES = 4 * 1024 * 1024; // 4 MiB zip-bomb cap

export interface OutboundMimeAttachmentInput {
  filename: string;
  mimeType: string;
  contentBase64: string;
  contentId?: string;
  isInline?: boolean;
}

export interface BuildOutboundMimeWithAttachmentsInput {
  from: string;
  to: string[];
  cc?: string[];
  subject: string;
  text: string;
  html?: string;
  inReplyTo?: string;
  references?: string[];
  messageId?: string;
  date?: string;
  attachments?: OutboundMimeAttachmentInput[];
  calendarIcs?: string;
}

/**
 * Constructs a complete RFC 5322 / MIME message string with optional HTML alternative,
 * optional `text/calendar; method=REQUEST` invite alternative, and optional base64
 * inline/attached files wrapped in `multipart/mixed`, enforcing strict header-injection checks.
 */
export function buildOutboundMimeWithAttachments(
  input: BuildOutboundMimeWithAttachmentsInput,
): string {
  assertSafeHeaderValue("From", input.from);
  for (const addr of input.to) {
    assertSafeHeaderValue("To", addr);
  }
  for (const addr of input.cc ?? []) {
    assertSafeHeaderValue("Cc", addr);
  }
  assertSafeHeaderValue("Subject", input.subject);
  if (input.inReplyTo !== undefined) {
    assertSafeHeaderValue("In-Reply-To", input.inReplyTo);
  }
  if (input.messageId !== undefined) {
    assertSafeHeaderValue("Message-ID", input.messageId);
  }
  if (input.date !== undefined) {
    assertSafeHeaderValue("Date", input.date);
  }

  const from = normalizeRecipient(input.from);
  const to = input.to.map(normalizeRecipient);
  const cc = (input.cc ?? []).map(normalizeRecipient);

  const totalRecipients = to.length + cc.length;
  if (totalRecipients === 0) {
    throw new MimeError("MALFORMED_MIME", "Outbound message requires at least one recipient");
  }
  if (totalRecipients > MIME_LIMITS.maxRecipients) {
    throw new MimeError(
      "TOO_MANY_RECIPIENTS",
      `Recipient count (${totalRecipients}) exceeds limit of ${MIME_LIMITS.maxRecipients}`,
    );
  }

  const rawAttachments = input.attachments ?? [];
  if (rawAttachments.length > MIME_LIMITS.maxAttachments) {
    throw new MimeError(
      "TOO_MANY_ATTACHMENTS",
      `Attachment count (${rawAttachments.length}) exceeds limit of ${MIME_LIMITS.maxAttachments}`,
    );
  }

  const decodedAttachments: Array<{
    filename: string;
    mimeType: string;
    bytes: Uint8Array<ArrayBuffer>;
    contentId?: string;
    isInline: boolean;
  }> = [];

  let totalAttachmentBytes = 0;
  for (const att of rawAttachments) {
    assertSafeHeaderValue("Content-Disposition", att.filename);
    assertSafeHeaderValue("Content-Type", att.mimeType);
    if (att.contentId !== undefined) {
      assertSafeHeaderValue("Content-ID", att.contentId);
    }

    const bytes = decodeBase64Strict(att.contentBase64);
    if (bytes.byteLength > MIME_LIMITS.maxAttachmentBytes) {
      throw new MimeError(
        "ATTACHMENT_TOO_LARGE",
        `Attachment "${att.filename}" exceeds limit of ${MIME_LIMITS.maxAttachmentBytes} bytes`,
      );
    }
    totalAttachmentBytes += bytes.byteLength;
    decodedAttachments.push({
      filename: att.filename,
      mimeType: att.mimeType,
      bytes,
      ...(att.contentId !== undefined ? { contentId: att.contentId } : {}),
      isInline: att.isInline === true,
    });
  }
  if (totalAttachmentBytes > MIME_LIMITS.maxTotalAttachmentBytes) {
    throw new MimeError(
      "ATTACHMENTS_TOTAL_TOO_LARGE",
      `Total attachments (${totalAttachmentBytes} bytes) exceed limit of ${MIME_LIMITS.maxTotalAttachmentBytes} bytes`,
    );
  }

  const fromDomain = from.address.split("@")[1] ?? "tower.local";
  const rawMessageId = input.messageId?.trim();
  const messageId = rawMessageId
    ? rawMessageId.startsWith("<") && rawMessageId.endsWith(">")
      ? rawMessageId
      : `<${rawMessageId}>`
    : generateMessageId(fromDomain);
  const dateHeader = input.date?.trim() || new Date().toUTCString();
  const encodedSubject = encodeRfc2047(input.subject);

  const headers: string[] = [
    formatHeaderLine("From", formatAddress(from)),
    ...(to.length > 0 ? [formatHeaderLine("To", to.map(formatAddress).join(", "))] : []),
    ...(cc.length > 0 ? [formatHeaderLine("Cc", cc.map(formatAddress).join(", "))] : []),
    formatHeaderLine("Subject", encodedSubject),
    formatHeaderLine("Date", dateHeader),
    formatHeaderLine("Message-ID", messageId),
    formatHeaderLine("MIME-Version", "1.0"),
  ];

  const references = buildReferencesChain(input.inReplyTo, input.references ?? []);
  if (input.inReplyTo && input.inReplyTo.trim().length > 0) {
    const trimmedReply = input.inReplyTo.trim();
    const wrappedReply =
      trimmedReply.startsWith("<") && trimmedReply.endsWith(">")
        ? trimmedReply
        : `<${trimmedReply}>`;
    headers.push(formatHeaderLine("In-Reply-To", wrappedReply));
  }
  if (references.length > 0) {
    headers.push(formatFoldedReferencesHeader(references));
  }

  const textEncoded = encodeBase64(utf8Encoder.encode(input.text));
  const hasHtml = typeof input.html === "string" && input.html.length > 0;
  const hasCalendar = typeof input.calendarIcs === "string" && input.calendarIcs.trim().length > 0;

  const altSubParts: string[] = [
    [
      'Content-Type: text/plain; charset="utf-8"',
      "Content-Transfer-Encoding: base64",
      "",
      textEncoded,
    ].join("\r\n"),
  ];
  if (hasHtml) {
    altSubParts.push(
      [
        'Content-Type: text/html; charset="utf-8"',
        "Content-Transfer-Encoding: base64",
        "",
        encodeBase64(utf8Encoder.encode(input.html ?? "")),
      ].join("\r\n"),
    );
  }
  if (hasCalendar) {
    altSubParts.push(
      [
        'Content-Type: text/calendar; charset="utf-8"; method=REQUEST',
        "Content-Transfer-Encoding: base64",
        "",
        encodeBase64(utf8Encoder.encode(input.calendarIcs ?? "")),
      ].join("\r\n"),
    );
  }

  let bodySection: string;

  if (decodedAttachments.length > 0) {
    const mixedBoundary = generateBoundary("Mixed");
    headers.push(formatHeaderLine("Content-Type", `multipart/mixed; boundary="${mixedBoundary}"`));

    const mixedParts: string[] = [];
    if (altSubParts.length > 1) {
      const altBoundary = generateBoundary("Alt");
      mixedParts.push(
        [
          `Content-Type: multipart/alternative; boundary="${altBoundary}"`,
          "",
          ...altSubParts.map((part) => `--${altBoundary}\r\n${part}`),
          `--${altBoundary}--`,
        ].join("\r\n"),
      );
    } else {
      mixedParts.push(altSubParts[0] ?? "");
    }

    for (const att of decodedAttachments) {
      const safeName = sanitizeFilename(att.filename);
      const safeType = att.mimeType.replace(/[\r\n;]/g, "").trim() || "application/octet-stream";
      const disposition = att.isInline ? "inline" : "attachment";
      const partHeaders = [
        `Content-Type: ${safeType}; name="${safeName}"`,
        `Content-Disposition: ${disposition}; filename="${safeName}"`,
        "Content-Transfer-Encoding: base64",
      ];
      if (att.contentId) {
        const cleanCid = att.contentId.replace(/[\r\n<>]/g, "").trim();
        if (cleanCid) {
          partHeaders.push(`Content-ID: <${cleanCid}>`);
        }
      }
      mixedParts.push(`${partHeaders.join("\r\n")}\r\n\r\n${encodeBase64(att.bytes)}`);
    }

    bodySection = `${mixedParts.map((p) => `--${mixedBoundary}\r\n${p}`).join("\r\n")}\r\n--${mixedBoundary}--\r\n`;
  } else if (altSubParts.length > 1) {
    const altBoundary = generateBoundary("Alt");
    headers.push(
      formatHeaderLine("Content-Type", `multipart/alternative; boundary="${altBoundary}"`),
    );
    bodySection = `${altSubParts.map((part) => `--${altBoundary}\r\n${part}`).join("\r\n")}\r\n--${altBoundary}--\r\n`;
  } else {
    headers.push(formatHeaderLine("Content-Type", 'text/plain; charset="utf-8"'));
    headers.push(formatHeaderLine("Content-Transfer-Encoding", "base64"));
    bodySection = `${textEncoded}\r\n`;
  }

  return `${headers.join("\r\n")}\r\n\r\n${bodySection}`;
}

async function decompressStreamWithCap(
  input: Uint8Array,
  format: "gzip" | "deflate-raw",
  maxBytes: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const ds = new DecompressionStream(format);
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  const copy = new Uint8Array(new ArrayBuffer(input.byteLength));
  copy.set(input);

  const writePromise = (async () => {
    try {
      await writer.write(copy);
      await writer.close();
    } catch {
      // Writer errors are expected if reader cancels early on zip-bomb overflow
    }
  })();

  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let overflowed = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        overflowed = true;
        await reader.cancel().catch(() => {});
        await writer.abort().catch(() => {});
        break;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
    await writePromise;
  }

  if (overflowed) {
    throw new MimeError(
      "ATTACHMENT_TOO_LARGE",
      `Decompressed DMARC attachment exceeds ${maxBytes} byte limit`,
    );
  }

  const out = new Uint8Array(new ArrayBuffer(totalBytes));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

interface ParsedZipEntry {
  filename: string;
  compressionMethod: number;
  compressedSize: number;
  uncompressedSize: number;
  data: Uint8Array;
}

function parseZipArchiveEntries(bytes: Uint8Array, maxEntries = 64): ParsedZipEntry[] {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const entries: ParsedZipEntry[] = [];

  // 1. Try End of Central Directory (handles standard ZIPs including data-descriptor flags)
  let eocdOffset = -1;
  const minEocdPos = Math.max(0, bytes.byteLength - 22 - 65_535);
  for (let pos = bytes.byteLength - 22; pos >= minEocdPos; pos--) {
    if (view.getUint32(pos, true) === 0x06054b50) {
      eocdOffset = pos;
      break;
    }
  }

  if (eocdOffset >= 0) {
    const entryCount = view.getUint16(eocdOffset + 10, true);
    const cdSize = view.getUint32(eocdOffset + 12, true);
    const cdOffset = view.getUint32(eocdOffset + 16, true);
    if (cdOffset + cdSize <= bytes.byteLength) {
      let cursor = cdOffset;
      const limit = Math.min(entryCount, maxEntries);
      for (let i = 0; i < limit && cursor + 46 <= cdOffset + cdSize; i++) {
        if (view.getUint32(cursor, true) !== 0x02014b50) break;
        const compressionMethod = view.getUint16(cursor + 10, true);
        const compressedSize = view.getUint32(cursor + 20, true);
        const uncompressedSize = view.getUint32(cursor + 24, true);
        const nameLen = view.getUint16(cursor + 28, true);
        const extraLen = view.getUint16(cursor + 30, true);
        const commentLen = view.getUint16(cursor + 32, true);
        const localHeaderOffset = view.getUint32(cursor + 42, true);

        const nameStart = cursor + 46;
        const nameEnd = nameStart + nameLen;
        if (nameEnd > bytes.byteLength) break;
        const filename = utf8Decoder.decode(bytes.subarray(nameStart, nameEnd));
        cursor = nameEnd + extraLen + commentLen;

        if (localHeaderOffset + 30 > bytes.byteLength) continue;
        if (view.getUint32(localHeaderOffset, true) !== 0x04034b50) continue;
        const localNameLen = view.getUint16(localHeaderOffset + 26, true);
        const localExtraLen = view.getUint16(localHeaderOffset + 28, true);
        const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
        const dataEnd = dataStart + compressedSize;
        if (dataEnd > bytes.byteLength) continue;

        entries.push({
          filename,
          compressionMethod,
          compressedSize,
          uncompressedSize,
          data: bytes.subarray(dataStart, dataEnd),
        });
      }
      if (entries.length > 0) {
        return entries;
      }
    }
  }

  // 2. Fallback: walk Local File Headers directly from offset 0
  let offset = 0;
  while (offset + 30 <= bytes.byteLength && entries.length < maxEntries) {
    if (view.getUint32(offset, true) !== 0x04034b50) break;
    const compressionMethod = view.getUint16(offset + 8, true);
    const compressedSize = view.getUint32(offset + 18, true);
    const uncompressedSize = view.getUint32(offset + 22, true);
    const nameLen = view.getUint16(offset + 26, true);
    const extraLen = view.getUint16(offset + 28, true);

    const nameStart = offset + 30;
    const nameEnd = nameStart + nameLen;
    const dataStart = nameEnd + extraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > bytes.byteLength) break;

    const filename = utf8Decoder.decode(bytes.subarray(nameStart, nameEnd));
    entries.push({
      filename,
      compressionMethod,
      compressedSize,
      uncompressedSize,
      data: bytes.subarray(dataStart, dataEnd),
    });
    offset = dataEnd;
  }

  return entries;
}

/**
 * Extracts DMARC aggregate report XML from a plain `.xml`, `.gz` (gzip), or `.zip`
 * (Store method 0 or Deflate method 8) email attachment using standard Web Streams
 * with a strict 4 MiB decompressed zip-bomb cap.
 */
export async function extractDmarcXmlFromAttachment(
  filename: string,
  mimeType: string,
  bytes: Uint8Array,
): Promise<string | null> {
  if (bytes.byteLength === 0) return null;

  const lowerName = filename.trim().toLowerCase();
  const lowerMime = (mimeType.split(";")[0] ?? "").trim().toLowerCase();

  const hasZipMagic =
    bytes.byteLength >= 4 &&
    bytes[0] === 0x50 &&
    bytes[1] === 0x4b &&
    bytes[2] === 0x03 &&
    bytes[3] === 0x04;
  const hasGzipMagic = bytes.byteLength >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;

  const isZip =
    hasZipMagic ||
    lowerName.endsWith(".zip") ||
    lowerMime === "application/zip" ||
    lowerMime === "application/x-zip-compressed";
  const isGzip =
    !isZip &&
    (hasGzipMagic ||
      lowerName.endsWith(".gz") ||
      lowerMime === "application/gzip" ||
      lowerMime === "application/x-gzip");
  const isXml =
    !isZip &&
    !isGzip &&
    (lowerName.endsWith(".xml") || lowerMime === "application/xml" || lowerMime === "text/xml");

  let xmlText: string | null = null;

  if (isZip) {
    const entries = parseZipArchiveEntries(bytes).filter((e) => !e.filename.endsWith("/"));
    if (entries.length === 0) return null;

    const target = entries.find((e) => e.filename.toLowerCase().endsWith(".xml")) ?? entries[0];
    if (!target) return null;

    if (target.uncompressedSize > MAX_DMARC_DECOMPRESSED_BYTES) {
      throw new MimeError(
        "ATTACHMENT_TOO_LARGE",
        `ZIP entry "${target.filename}" declares uncompressed size (${target.uncompressedSize} bytes) exceeding 4 MiB limit`,
      );
    }

    if (target.compressionMethod === 0) {
      if (target.data.byteLength > MAX_DMARC_DECOMPRESSED_BYTES) {
        throw new MimeError(
          "ATTACHMENT_TOO_LARGE",
          `ZIP entry "${target.filename}" exceeds 4 MiB limit`,
        );
      }
      xmlText = utf8Decoder.decode(target.data);
    } else if (target.compressionMethod === 8) {
      const inflated = await decompressStreamWithCap(
        target.data,
        "deflate-raw",
        MAX_DMARC_DECOMPRESSED_BYTES,
      );
      xmlText = utf8Decoder.decode(inflated);
    } else {
      throw new MimeError(
        "MALFORMED_MIME",
        `Unsupported ZIP compression method ${target.compressionMethod} for "${target.filename}"`,
      );
    }
  } else if (isGzip) {
    const inflated = await decompressStreamWithCap(bytes, "gzip", MAX_DMARC_DECOMPRESSED_BYTES);
    xmlText = utf8Decoder.decode(inflated);
  } else if (isXml) {
    if (bytes.byteLength > MAX_DMARC_DECOMPRESSED_BYTES) {
      throw new MimeError(
        "ATTACHMENT_TOO_LARGE",
        `DMARC XML attachment exceeds ${MAX_DMARC_DECOMPRESSED_BYTES} byte limit`,
      );
    }
    xmlText = utf8Decoder.decode(bytes);
  } else {
    return null;
  }

  const trimmed = xmlText.trim();
  if (!trimmed.startsWith("<")) {
    return null;
  }
  return xmlText;
}
