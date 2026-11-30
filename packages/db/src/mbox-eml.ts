/**
 * Clean-room EML & mboxrd Mail Export / Import Engine.
 *
 * Security & correctness invariants:
 * - Fail-closed Bcc privacy: `Bcc:` (and `Resent-Bcc:`) headers are strictly redacted
 *   unless `includePrivateBcc === true` (mailbox owners and `full_access` delegates only).
 * - Bounded export caps: max 500 messages and max 256 MiB total payload.
 * - Bounded import caps: max 25 MiB raw input and max 10,000 records.
 * - Lossless RFC-compliant `mboxrd` `>*From ` escaping (`/^>*From /gm` -> `>$&`) and
 *   unescaping (`/^>(>*From )/gm` -> `$1`).
 * - Quarantine-on-error parsing: malformed records are captured in `errors[]` without
 *   aborting valid messages.
 * - Deterministic per-message SHA-256 source receipts for idempotent re-import deduplication.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const MAIL_EXPORT_LIMITS = {
  maxMessages: 500,
  maxTotalBytes: 256 * 1024 * 1024, // 256 MiB
} as const;

export const MBOX_IMPORT_LIMITS = {
  maxInputBytes: 25 * 1024 * 1024, // 25 MiB
  maxRecords: 10_000,
} as const;

const RFC5322_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

export type MailExportLimitCode = "MAX_MESSAGES_EXCEEDED" | "MAX_BYTES_EXCEEDED";

export class MailExportLimitError extends Error {
  readonly code: MailExportLimitCode;
  constructor(code: MailExportLimitCode, message: string) {
    super(message);
    this.name = "MailExportLimitError";
    this.code = code;
  }
}

export type MboxImportLimitCode = "MAX_INPUT_BYTES_EXCEEDED" | "MAX_RECORDS_EXCEEDED";

export class MboxImportLimitError extends Error {
  readonly code: MboxImportLimitCode;
  constructor(code: MboxImportLimitCode, message: string) {
    super(message);
    this.name = "MboxImportLimitError";
    this.code = code;
  }
}

export interface ExportableMailMessage {
  /** Optional raw RFC 5322 message (from encrypted R2). Headers are sanitized for Bcc policy. */
  rawEml?: string | Uint8Array | null;
  fromName?: string | null;
  fromAddress: string;
  to?: readonly string[];
  cc?: readonly string[];
  bcc?: readonly string[];
  replyTo?: string | null;
  subject?: string | null;
  rfcMessageId?: string | null;
  inReplyTo?: string | null;
  references?: readonly string[];
  textBody?: string | null;
  htmlBody?: string | null;
  date?: string | Date | null;
  receivedAt?: string | null;
  createdAt?: string | null;
}

export interface ExportEmlOptions {
  /**
   * Include private `Bcc:` header. MUST be `true` only for mailbox owners or `full_access`
   * delegates. Defaults to `false` (strict redaction for read-only delegates).
   */
  includePrivateBcc?: boolean;
}

export interface ExportEmlResult {
  eml: string;
  bytes: Uint8Array;
  sizeBytes: number;
  bccIncluded: boolean;
}

export interface ExportMboxrdOptions extends ExportEmlOptions {
  /** Optional stricter message cap (clamped to `MAIL_EXPORT_LIMITS.maxMessages` = 500). */
  maxMessages?: number;
  /** Optional stricter total byte cap (clamped to `MAIL_EXPORT_LIMITS.maxTotalBytes` = 256 MiB). */
  maxTotalBytes?: number;
}

export interface ExportMboxrdResult {
  mbox: string;
  bytes: Uint8Array;
  sizeBytes: number;
  messageCount: number;
  bccIncluded: boolean;
}

function sanitizeHeaderValue(value: string): string {
  // Strip CR, LF, and NUL to strictly prevent RFC 5322 header injection.
  return value.replace(/[\r\n\0]+/g, " ").trim();
}

function sanitizeAddress(address: string): string {
  return sanitizeHeaderValue(address).replace(/[<>]/g, "");
}

function formatFromHeader(fromName: string | null | undefined, fromAddress: string): string {
  const cleanAddr = sanitizeAddress(fromAddress);
  const cleanName = fromName ? sanitizeHeaderValue(fromName) : "";
  if (!cleanName) return cleanAddr;
  const escapedName = cleanName.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  return `"${escapedName}" <${cleanAddr}>`;
}

function resolveDate(message: ExportableMailMessage): Date {
  const raw = message.date ?? message.receivedAt ?? message.createdAt;
  if (raw instanceof Date && !Number.isNaN(raw.getTime())) {
    return raw;
  }
  if (typeof raw === "string" && raw.trim().length > 0) {
    const parsed = new Date(raw);
    if (!Number.isNaN(parsed.getTime())) {
      return parsed;
    }
  }
  return new Date(0);
}

const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"] as const;
const MONTHS = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
] as const;

function formatRfc5322Date(date: Date): string {
  const dayName = WEEKDAYS[date.getUTCDay()] ?? "Thu";
  const day = String(date.getUTCDate()).padStart(2, "0");
  const month = MONTHS[date.getUTCMonth()] ?? "Jan";
  const year = date.getUTCFullYear();
  const hours = String(date.getUTCHours()).padStart(2, "0");
  const minutes = String(date.getUTCMinutes()).padStart(2, "0");
  const seconds = String(date.getUTCSeconds()).padStart(2, "0");
  return `${dayName}, ${day} ${month} ${year} ${hours}:${minutes}:${seconds} +0000`;
}

function formatMboxCtimeDate(date: Date): string {
  const dayName = WEEKDAYS[date.getUTCDay()] ?? "Thu";
  const month = MONTHS[date.getUTCMonth()] ?? "Jan";
  const day = String(date.getUTCDate()).padStart(2, " ");
  const hours = String(date.getUTCHours()).padStart(2, "0");
  const minutes = String(date.getUTCMinutes()).padStart(2, "0");
  const seconds = String(date.getUTCSeconds()).padStart(2, "0");
  const year = date.getUTCFullYear();
  return `${dayName} ${month} ${day} ${hours}:${minutes}:${seconds} ${year}`;
}

function normalizeToLf(text: string): string {
  return text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
}

function normalizeToCrlf(text: string): string {
  return normalizeToLf(text).replace(/\n/g, "\r\n");
}

/**
 * Strips all `Bcc:` and `Resent-Bcc:` headers (including folded continuation lines)
 * from the RFC 5322 header section without modifying the message body.
 */
function stripBccHeadersFromRawEml(rawLf: string): {
  headerSection: string;
  bodySection: string;
  hasBodySeparator: boolean;
} {
  const sepIdx = rawLf.indexOf("\n\n");
  const headerPart = sepIdx >= 0 ? rawLf.slice(0, sepIdx) : rawLf;
  const bodyPart = sepIdx >= 0 ? rawLf.slice(sepIdx + 2) : "";

  const lines = headerPart.split("\n");
  const kept: string[] = [];
  let skippingBcc = false;

  for (const line of lines) {
    if (line.startsWith(" ") || line.startsWith("\t")) {
      if (!skippingBcc) {
        kept.push(line);
      }
      continue;
    }
    const colonIdx = line.indexOf(":");
    const fieldName = colonIdx > 0 ? line.slice(0, colonIdx).trim().toLowerCase() : "";
    if (fieldName === "bcc" || fieldName === "resent-bcc") {
      skippingBcc = true;
      continue;
    }
    skippingBcc = false;
    kept.push(line);
  }

  return {
    headerSection: kept.join("\n"),
    bodySection: bodyPart,
    hasBodySeparator: sepIdx >= 0,
  };
}

function buildSafeBoundary(textBody: string, htmlBody: string): string {
  let attempt = 0;
  for (;;) {
    const candidate = `----=_TowerPart_${attempt}_${crypto.randomUUID().replace(/-/g, "")}`;
    if (!textBody.includes(candidate) && !htmlBody.includes(candidate)) {
      return candidate;
    }
    attempt += 1;
  }
}

/**
 * Exports a single message as RFC 5322 EML (`\r\n` line endings).
 *
 * - When `includePrivateBcc === true`, prepends a derived `Bcc:` header if private Bcc
 *   recipients exist (for owners and `full_access` delegates).
 * - When `includePrivateBcc === false` (default), strictly redacts any `Bcc:` / `Resent-Bcc:`
 *   header including folded continuation lines (for read-only delegates).
 */
export function exportMessageAsEml(
  message: ExportableMailMessage,
  options: ExportEmlOptions = {},
): ExportEmlResult {
  const includePrivateBcc = options.includePrivateBcc === true;
  const cleanBcc = (message.bcc ?? []).map(sanitizeAddress).filter((addr) => addr.length > 0);
  let bccIncluded = false;
  let emlLf: string;

  if (message.rawEml !== undefined && message.rawEml !== null) {
    const rawStr =
      typeof message.rawEml === "string" ? message.rawEml : textDecoder.decode(message.rawEml);
    const rawLf = normalizeToLf(rawStr);
    const stripped = stripBccHeadersFromRawEml(rawLf);

    let headerSection = stripped.headerSection;
    if (includePrivateBcc && cleanBcc.length > 0) {
      const bccLine = `Bcc: ${cleanBcc.join(", ")}`;
      headerSection = headerSection.length > 0 ? `${bccLine}\n${headerSection}` : bccLine;
      bccIncluded = true;
    }

    emlLf = stripped.hasBodySeparator
      ? `${headerSection}\n\n${stripped.bodySection}`
      : headerSection;
  } else {
    const headers: string[] = [];

    if (includePrivateBcc && cleanBcc.length > 0) {
      headers.push(`Bcc: ${cleanBcc.join(", ")}`);
      bccIncluded = true;
    }

    headers.push(`From: ${formatFromHeader(message.fromName, message.fromAddress)}`);

    const cleanTo = (message.to ?? []).map(sanitizeAddress).filter((a) => a.length > 0);
    if (cleanTo.length > 0) {
      headers.push(`To: ${cleanTo.join(", ")}`);
    }

    const cleanCc = (message.cc ?? []).map(sanitizeAddress).filter((a) => a.length > 0);
    if (cleanCc.length > 0) {
      headers.push(`Cc: ${cleanCc.join(", ")}`);
    }

    if (message.replyTo) {
      const cleanReplyTo = sanitizeHeaderValue(message.replyTo);
      if (cleanReplyTo.length > 0) {
        headers.push(`Reply-To: ${cleanReplyTo}`);
      }
    }

    headers.push(`Subject: ${sanitizeHeaderValue(message.subject ?? "")}`);
    headers.push(`Date: ${formatRfc5322Date(resolveDate(message))}`);

    if (message.rfcMessageId) {
      const cleanMsgId = sanitizeHeaderValue(message.rfcMessageId);
      if (cleanMsgId.length > 0) {
        headers.push(`Message-ID: ${cleanMsgId}`);
      }
    }

    if (message.inReplyTo) {
      const cleanInReplyTo = sanitizeHeaderValue(message.inReplyTo);
      if (cleanInReplyTo.length > 0) {
        headers.push(`In-Reply-To: ${cleanInReplyTo}`);
      }
    }

    const cleanRefs = (message.references ?? [])
      .map(sanitizeHeaderValue)
      .filter((r) => r.length > 0);
    if (cleanRefs.length > 0) {
      headers.push(`References: ${cleanRefs.join(" ")}`);
    }

    headers.push("MIME-Version: 1.0");

    const textBody = normalizeToLf(message.textBody ?? "");
    const htmlBody = message.htmlBody ? normalizeToLf(message.htmlBody) : null;

    let bodyLf: string;
    if (htmlBody !== null && htmlBody.length > 0) {
      const boundary = buildSafeBoundary(textBody, htmlBody);
      headers.push(`Content-Type: multipart/alternative; boundary="${boundary}"`);
      bodyLf = [
        `--${boundary}`,
        'Content-Type: text/plain; charset="utf-8"',
        "Content-Transfer-Encoding: 8bit",
        "",
        textBody,
        `--${boundary}`,
        'Content-Type: text/html; charset="utf-8"',
        "Content-Transfer-Encoding: 8bit",
        "",
        htmlBody,
        `--${boundary}--`,
        "",
      ].join("\n");
    } else {
      headers.push('Content-Type: text/plain; charset="utf-8"');
      headers.push("Content-Transfer-Encoding: 8bit");
      bodyLf = textBody.endsWith("\n") ? textBody : `${textBody}\n`;
    }

    emlLf = `${headers.join("\n")}\n\n${bodyLf}`;
  }

  const eml = normalizeToCrlf(emlLf);
  const bytes = textEncoder.encode(eml);
  return {
    eml,
    bytes,
    sizeBytes: bytes.byteLength,
    bccIncluded,
  };
}

/**
 * Escapes `From ` lines per RFC-compliant `mboxrd` (`/^>*From /gm` -> `>$&`).
 */
export function escapeMboxrdBody(lfMessage: string): string {
  return lfMessage.replace(/^>*From /gm, ">$&");
}

/**
 * Unescapes `mboxrd` `>*From ` lines (`/^>(>*From )/gm` -> `$1`), recovering the exact
 * original message lines losslessly.
 */
export function unescapeMboxrdBody(escapedMessage: string): string {
  return escapedMessage.replace(/^>(>*From )/gm, "$1");
}

/**
 * Exports up to 500 messages (max 256 MiB total) into RFC-compliant `mboxrd` format.
 */
export function exportMessagesAsMboxrd(
  messages: readonly ExportableMailMessage[],
  options: ExportMboxrdOptions = {},
): ExportMboxrdResult {
  const maxMessages = Math.min(
    options.maxMessages ?? MAIL_EXPORT_LIMITS.maxMessages,
    MAIL_EXPORT_LIMITS.maxMessages,
  );
  const maxTotalBytes = Math.min(
    options.maxTotalBytes ?? MAIL_EXPORT_LIMITS.maxTotalBytes,
    MAIL_EXPORT_LIMITS.maxTotalBytes,
  );

  if (messages.length > maxMessages) {
    throw new MailExportLimitError(
      "MAX_MESSAGES_EXCEEDED",
      `Export exceeds bounded message cap of ${maxMessages} messages (requested ${messages.length}).`,
    );
  }

  const includePrivateBcc = options.includePrivateBcc === true;
  const parts: string[] = [];
  let totalBytes = 0;
  let anyBccIncluded = false;

  for (const msg of messages) {
    const exported = exportMessageAsEml(msg, { includePrivateBcc });
    if (exported.bccIncluded) anyBccIncluded = true;

    const envelopeSender = sanitizeAddress(msg.fromAddress).replace(/\s+/g, "") || "MAILER-DAEMON";
    const envelopeDate = formatMboxCtimeDate(resolveDate(msg));
    const separatorLine = `From ${envelopeSender} ${envelopeDate}\n`;

    const lfPayload = normalizeToLf(exported.eml);
    const escaped = escapeMboxrdBody(lfPayload);
    const terminated = escaped.endsWith("\n") ? escaped : `${escaped}\n`;
    const record = `${separatorLine}${terminated}\n`;

    const recordByteLength = textEncoder.encode(record).byteLength;
    if (totalBytes + recordByteLength > maxTotalBytes) {
      throw new MailExportLimitError(
        "MAX_BYTES_EXCEEDED",
        `Export exceeds bounded size cap of ${maxTotalBytes} bytes.`,
      );
    }

    totalBytes += recordByteLength;
    parts.push(record);
  }

  const mbox = parts.join("");
  const bytes = textEncoder.encode(mbox);
  return {
    mbox,
    bytes,
    sizeBytes: bytes.byteLength,
    messageCount: messages.length,
    bccIncluded: anyBccIncluded,
  };
}

// =============================================================================
// Clean-room mboxrd Parser / Importer with quarantine & SHA-256 receipts
// =============================================================================

export interface ParseMboxrdOptions {
  /** Optional stricter input byte cap (clamped to `MBOX_IMPORT_LIMITS.maxInputBytes` = 25 MiB). */
  maxInputBytes?: number;
  /** Optional stricter record cap (clamped to `MBOX_IMPORT_LIMITS.maxRecords` = 10,000). */
  maxRecords?: number;
}

export interface ParsedMboxMessage {
  index: number;
  lineNumber: number;
  envelopeSender: string;
  envelopeDate: string;
  rawEml: string;
  sizeBytes: number;
  /** Deterministic SHA-256 hex receipt of the unescaped message payload for idempotent deduplication. */
  sourceReceipt: string;
  /** True when an earlier record in this same mbox batch produced the identical `sourceReceipt`. */
  isDuplicateInBatch: boolean;
  headers: Record<string, string>;
  from: string | null;
  to: string[];
  cc: string[];
  bcc: string[];
  subject: string | null;
  date: string | null;
  messageId: string | null;
  inReplyTo: string | null;
  references: string[];
  body: string;
}

export interface MboxImportErrorRecord {
  index: number;
  lineNumber: number;
  envelopeLine: string;
  reason: string;
  rawPreview: string;
}

export interface ParseMboxrdResult {
  messages: ParsedMboxMessage[];
  errors: MboxImportErrorRecord[];
  totalRecords: number;
  inputBytes: number;
  duplicateInBatchCount: number;
}

async function computeSha256Hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function splitAddressList(value: string | undefined): string[] {
  if (!value) return [];
  return value
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

function parseEnvelopeLine(line: string): { sender: string; date: string } | null {
  if (!line.startsWith("From ")) return null;
  const rest = line.slice(5).trim();
  if (rest.length === 0) return null;
  const firstSpace = rest.search(/\s+/);
  if (firstSpace < 0) {
    // Allow sender-only `From <addr>` if non-empty, or require date?
    // RFC 4155 requires both sender and timestamp; reject missing timestamp as malformed.
    return null;
  }
  const sender = rest.slice(0, firstSpace).trim();
  const date = rest.slice(firstSpace).trim();
  if (sender.length === 0 || date.length === 0) return null;
  return { sender, date };
}

function parseRfc5322HeadersAndBody(
  rawLf: string,
): { ok: true; headers: Record<string, string>; body: string } | { ok: false; reason: string } {
  if (rawLf.length === 0 || rawLf.trim().length === 0) {
    return { ok: false, reason: "Empty message record." };
  }
  if (rawLf.includes("\0")) {
    return { ok: false, reason: "Message contains forbidden NUL byte." };
  }

  const lines = rawLf.split("\n");
  const headers: Record<string, string> = {};
  let currentName: string | null = null;
  let bodyStartIdx = lines.length;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    if (line === "") {
      bodyStartIdx = i + 1;
      break;
    }
    if (line.startsWith(" ") || line.startsWith("\t")) {
      if (!currentName) {
        return { ok: false, reason: "Malformed folded header line before any header name." };
      }
      const prev = headers[currentName] ?? "";
      headers[currentName] = `${prev} ${line.trim()}`.trim();
      continue;
    }
    const colonIdx = line.indexOf(":");
    if (colonIdx <= 0) {
      return { ok: false, reason: `Malformed header line without colon: "${line.slice(0, 80)}"` };
    }
    const rawName = line.slice(0, colonIdx);
    if (!RFC5322_HEADER_NAME_RE.test(rawName)) {
      return { ok: false, reason: `Invalid RFC 5322 header field name: "${rawName.slice(0, 64)}"` };
    }
    const lowerName = rawName.toLowerCase();
    const value = line.slice(colonIdx + 1).trim();
    const existing = headers[lowerName];
    headers[lowerName] = existing !== undefined ? `${existing}, ${value}` : value;
    currentName = lowerName;
  }

  if (Object.keys(headers).length === 0) {
    return { ok: false, reason: "Message has no RFC 5322 headers." };
  }
  if (!headers.from) {
    return { ok: false, reason: "Message is missing required RFC 5322 From header." };
  }

  const body = bodyStartIdx < lines.length ? lines.slice(bodyStartIdx).join("\n") : "";
  return { ok: true, headers, body };
}

/**
 * Parses an `mboxrd` stream/string into validated messages and quarantined malformed records.
 *
 * - Enforces max 25 MiB input and max 10,000 records.
 * - Unescapes `>*From ` lines losslessly (`/^>(>*From )/gm` -> `$1`).
 * - Quarantines malformed records into `errors[]` without aborting valid messages.
 * - Computes deterministic per-message SHA-256 `sourceReceipt` for idempotent re-import.
 */
export async function parseMboxrd(
  input: string | Uint8Array,
  options: ParseMboxrdOptions = {},
): Promise<ParseMboxrdResult> {
  const maxInputBytes = Math.min(
    options.maxInputBytes ?? MBOX_IMPORT_LIMITS.maxInputBytes,
    MBOX_IMPORT_LIMITS.maxInputBytes,
  );
  const maxRecords = Math.min(
    options.maxRecords ?? MBOX_IMPORT_LIMITS.maxRecords,
    MBOX_IMPORT_LIMITS.maxRecords,
  );

  const inputBytes =
    typeof input === "string" ? textEncoder.encode(input).byteLength : input.byteLength;
  if (inputBytes > maxInputBytes) {
    throw new MboxImportLimitError(
      "MAX_INPUT_BYTES_EXCEEDED",
      `mboxrd input exceeds maximum size of ${maxInputBytes} bytes (received ${inputBytes}).`,
    );
  }

  const rawText = typeof input === "string" ? input : textDecoder.decode(input);
  if (rawText.trim().length === 0) {
    return {
      messages: [],
      errors: [],
      totalRecords: 0,
      inputBytes,
      duplicateInBatchCount: 0,
    };
  }

  const normalized = normalizeToLf(rawText);
  const lines = normalized.split("\n");

  interface RawChunk {
    index: number;
    lineNumber: number;
    envelopeLine: string | null;
    bodyLines: string[];
  }

  const chunks: RawChunk[] = [];
  let current: RawChunk | null = null;
  let preambleLines: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    if (line.startsWith("From ")) {
      if (chunks.length === 0 && preambleLines.some((l) => l.trim().length > 0)) {
        chunks.push({
          index: 0,
          lineNumber: 1,
          envelopeLine: null,
          bodyLines: preambleLines,
        });
        preambleLines = [];
      }
      if (current) {
        chunks.push(current);
      }
      if (chunks.length >= maxRecords) {
        throw new MboxImportLimitError(
          "MAX_RECORDS_EXCEEDED",
          `mboxrd input exceeds maximum record cap of ${maxRecords} records.`,
        );
      }
      current = {
        index: chunks.length,
        lineNumber: i + 1,
        envelopeLine: line,
        bodyLines: [],
      };
    } else if (current) {
      current.bodyLines.push(line);
    } else {
      preambleLines.push(line);
    }
  }

  if (current) {
    chunks.push(current);
  } else if (preambleLines.some((l) => l.trim().length > 0)) {
    chunks.push({
      index: 0,
      lineNumber: 1,
      envelopeLine: null,
      bodyLines: preambleLines,
    });
  }

  if (chunks.length > maxRecords) {
    throw new MboxImportLimitError(
      "MAX_RECORDS_EXCEEDED",
      `mboxrd input exceeds maximum record cap of ${maxRecords} records.`,
    );
  }

  const messages: ParsedMboxMessage[] = [];
  const errors: MboxImportErrorRecord[] = [];
  const seenReceipts = new Set<string>();
  let duplicateInBatchCount = 0;

  for (const chunk of chunks) {
    // Strip the single trailing mbox inter-record blank separator line(s) added by the split.
    const bodyLines = [...chunk.bodyLines];
    // When splitting a string ending in `\n\n`, the last chunk ends with two empty strings (`["", ""]`),
    // while intermediate chunks end with one empty string (`[""]`) representing the blank separator line.
    if (bodyLines.length > 0 && bodyLines[bodyLines.length - 1] === "") {
      bodyLines.pop();
    }
    if (
      chunk.index === chunks.length - 1 &&
      bodyLines.length > 0 &&
      bodyLines[bodyLines.length - 1] === ""
    ) {
      bodyLines.pop();
    }

    const joinedRaw = bodyLines.join("\n");
    const preview = joinedRaw.slice(0, 200);

    if (chunk.envelopeLine === null) {
      errors.push({
        index: chunk.index,
        lineNumber: chunk.lineNumber,
        envelopeLine: "",
        reason: "Malformed mbox data before first From_ separator line.",
        rawPreview: preview,
      });
      continue;
    }

    const envelope = parseEnvelopeLine(chunk.envelopeLine);
    if (!envelope) {
      errors.push({
        index: chunk.index,
        lineNumber: chunk.lineNumber,
        envelopeLine: chunk.envelopeLine.slice(0, 200),
        reason: "Malformed mbox From_ envelope separator line.",
        rawPreview: preview,
      });
      continue;
    }

    const unescapedLf = unescapeMboxrdBody(joinedRaw);
    const parsed = parseRfc5322HeadersAndBody(unescapedLf);
    if (!parsed.ok) {
      errors.push({
        index: chunk.index,
        lineNumber: chunk.lineNumber,
        envelopeLine: chunk.envelopeLine.slice(0, 200),
        reason: parsed.reason,
        rawPreview: preview,
      });
      continue;
    }

    const rawEml = unescapedLf.endsWith("\n") ? unescapedLf : `${unescapedLf}\n`;
    const encoded = textEncoder.encode(rawEml);
    const receiptBuf = new ArrayBuffer(encoded.byteLength);
    const receiptBytes = new Uint8Array(receiptBuf);
    receiptBytes.set(encoded);
    const sourceReceipt = await computeSha256Hex(receiptBytes);

    const isDuplicateInBatch = seenReceipts.has(sourceReceipt);
    if (isDuplicateInBatch) {
      duplicateInBatchCount += 1;
    } else {
      seenReceipts.add(sourceReceipt);
    }

    const references = parsed.headers.references
      ? parsed.headers.references
          .split(/\s+/)
          .map((r) => r.trim())
          .filter((r) => r.length > 0)
      : [];

    messages.push({
      index: chunk.index,
      lineNumber: chunk.lineNumber,
      envelopeSender: envelope.sender,
      envelopeDate: envelope.date,
      rawEml,
      sizeBytes: receiptBytes.byteLength,
      sourceReceipt,
      isDuplicateInBatch,
      headers: parsed.headers,
      from: parsed.headers.from ?? null,
      to: splitAddressList(parsed.headers.to),
      cc: splitAddressList(parsed.headers.cc),
      bcc: splitAddressList(parsed.headers.bcc),
      subject: parsed.headers.subject ?? null,
      date: parsed.headers.date ?? null,
      messageId: parsed.headers["message-id"] ?? null,
      inReplyTo: parsed.headers["in-reply-to"] ?? null,
      references,
      body: parsed.body,
    });
  }

  return {
    messages,
    errors,
    totalRecords: chunks.length,
    inputBytes,
    duplicateInBatchCount,
  };
}
