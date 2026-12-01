/**
 * Clean-room RFC 3464 Delivery Status Notification (DSN) and
 * RFC 5965 Abuse Reporting Format (ARF) inbound feedback report parser.
 * Pure Web standard APIs only (zero Node-only runtime dependencies).
 */

import { type ParsedMimeMessage, parseAddressList, parseMimeMessage } from "./mime.ts";

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });

export type InboundFeedbackReportKind = "dsn" | "arf";

export interface InboundFeedbackReport {
  kind: InboundFeedbackReportKind;
  recipientEmail: string;
  reporterEmail: string;
  action: string;
  statusCode: string;
  diagnostic: string;
  feedbackType: string;
  originalMessageId: string | null;
  originalMailFrom?: string;
  sourceIp?: string;
  reportedDomain?: string;
}

interface ParsedContentType {
  mediaType: string;
  params: Record<string, string>;
}

function parseContentTypeHeader(raw: string | undefined): ParsedContentType {
  if (!raw) return { mediaType: "", params: {} };
  const parts: string[] = [];
  let current = "";
  let inQuotes = false;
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
    if (ch === ";" && !inQuotes) {
      parts.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim().length > 0) parts.push(current.trim());

  const mediaType = (parts[0] ?? "").toLowerCase();
  const params: Record<string, string> = {};
  for (let i = 1; i < parts.length; i++) {
    const seg = parts[i] ?? "";
    const eq = seg.indexOf("=");
    if (eq <= 0) continue;
    const key = seg.slice(0, eq).trim().toLowerCase();
    let val = seg.slice(eq + 1).trim();
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
      val = val.slice(1, -1);
    }
    params[key] = val.toLowerCase();
  }
  return { mediaType, params };
}

function parseHeaderFieldsBlock(rawBlock: string): Record<string, string[]> {
  const fields: Record<string, string[]> = {};
  const lines = rawBlock.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  let currentName: string | null = null;
  let currentValue = "";

  const flush = () => {
    if (currentName !== null) {
      const list = fields[currentName] ?? [];
      list.push(currentValue.trim());
      fields[currentName] = list;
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
  return fields;
}

function splitFieldBlocks(rawText: string): Array<Record<string, string[]>> {
  const normalized = rawText.replace(/\r\n/g, "\n").replace(/\r/g, "\n").trim();
  if (!normalized) return [];
  return normalized
    .split(/\n[ \t]*\n+/)
    .map((block) => parseHeaderFieldsBlock(block))
    .filter((block) => Object.keys(block).length > 0);
}

function stripTypedPrefix(raw: string | undefined): string {
  if (!raw) return "";
  const trimmed = raw.trim();
  const semi = trimmed.indexOf(";");
  if (semi > 0) {
    const prefix = trimmed.slice(0, semi).trim();
    if (/^[a-z0-9][a-z0-9._-]*$/i.test(prefix)) {
      return trimmed.slice(semi + 1).trim();
    }
  }
  return trimmed;
}

function extractEmailAddress(raw: string | undefined): string {
  if (!raw) return "";
  const withoutType = stripTypedPrefix(raw);
  const parsed = parseAddressList(withoutType);
  if (parsed[0]?.address) {
    return parsed[0].address.trim().toLowerCase();
  }
  const stripped = withoutType
    .replace(/^<\s*|\s*>$/g, "")
    .trim()
    .toLowerCase();
  return stripped.includes("@") ? stripped : "";
}

function extractMessageId(raw: string | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const angleMatch = /<([^<>\s]+)>/.exec(trimmed);
  if (angleMatch?.[1]) {
    return `<${angleMatch[1].trim()}>`;
  }
  return trimmed;
}

function extractEncapsulatedHeaders(parsed: ParsedMimeMessage): Record<string, string[]> | null {
  const embedded = parsed.attachments.find(
    (att) =>
      att.contentType === "message/rfc822" ||
      att.contentType === "message/global" ||
      att.contentType === "text/rfc822-headers" ||
      att.contentType === "message/global-headers",
  );
  if (!embedded) return null;
  const text = utf8Decoder.decode(embedded.content).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const blankIdx = text.indexOf("\n\n");
  const headerPart = blankIdx >= 0 ? text.slice(0, blankIdx) : text;
  const headers = parseHeaderFieldsBlock(headerPart);
  return Object.keys(headers).length > 0 ? headers : null;
}

function extractStatusCode(raw: string | undefined): string {
  if (!raw) return "";
  const trimmed = raw.trim();
  const match = /\b([245]\.\d{1,3}\.\d{1,3})\b/.exec(trimmed);
  if (match?.[1]) return match[1];
  return trimmed.split(/\s+/)[0] ?? "";
}

function resolveReporterEmail(
  parsed: ParsedMimeMessage,
  reportFields: Record<string, string[]>,
): string {
  if (parsed.from?.address) {
    return parsed.from.address.trim().toLowerCase();
  }
  const reportingMta = stripTypedPrefix(reportFields["reporting-mta"]?.[0]);
  return reportingMta.toLowerCase();
}

function parseDsnBody(
  dsnText: string,
  parsed: ParsedMimeMessage,
  encapsulatedHeaders: Record<string, string[]> | null,
): InboundFeedbackReport {
  const blocks = splitFieldBlocks(dsnText);
  const mergedMessageFields: Record<string, string[]> = {};
  let recipientBlock: Record<string, string[]> | null = null;

  for (const block of blocks) {
    const hasRecipientKeys =
      "final-recipient" in block ||
      "original-recipient" in block ||
      "action" in block ||
      "status" in block ||
      "diagnostic-code" in block;
    if (hasRecipientKeys && recipientBlock === null) {
      recipientBlock = block;
    }
    for (const [k, v] of Object.entries(block)) {
      if (!(k in mergedMessageFields)) {
        mergedMessageFields[k] = v;
      }
    }
  }

  const target = recipientBlock ?? mergedMessageFields;

  const recipientEmail =
    extractEmailAddress(target["final-recipient"]?.[0]) ||
    extractEmailAddress(target["original-recipient"]?.[0]) ||
    extractEmailAddress(encapsulatedHeaders?.to?.[0]);

  const reporterEmail = resolveReporterEmail(parsed, mergedMessageFields);
  const action = (target.action?.[0] ?? "").trim().toLowerCase();
  const statusCode = extractStatusCode(target.status?.[0]);
  const diagnostic = stripTypedPrefix(target["diagnostic-code"]?.[0]);
  const originalMessageId =
    extractMessageId(encapsulatedHeaders?.["message-id"]?.[0]) ??
    extractMessageId(mergedMessageFields["original-message-id"]?.[0]);

  return {
    kind: "dsn",
    recipientEmail,
    reporterEmail,
    action,
    statusCode,
    diagnostic,
    feedbackType: "",
    originalMessageId,
  };
}

function parseArfBody(
  arfText: string,
  parsed: ParsedMimeMessage,
  encapsulatedHeaders: Record<string, string[]> | null,
): InboundFeedbackReport {
  const blocks = splitFieldBlocks(arfText);
  const fields: Record<string, string[]> = {};
  for (const block of blocks) {
    for (const [k, v] of Object.entries(block)) {
      const existing = fields[k] ?? [];
      fields[k] = [...existing, ...v];
    }
  }

  const feedbackType = (fields["feedback-type"]?.[0] ?? "").trim().toLowerCase();
  const recipientEmail =
    extractEmailAddress(fields["original-rcpt-to"]?.[0]) ||
    extractEmailAddress(encapsulatedHeaders?.to?.[0]);
  const originalMailFrom =
    extractEmailAddress(fields["original-mail-from"]?.[0]) ||
    extractEmailAddress(encapsulatedHeaders?.from?.[0]);
  const sourceIp = (fields["source-ip"]?.[0] ?? "").trim();
  const reportedDomain = (fields["reported-domain"]?.[0] ?? "").trim().toLowerCase();
  const reporterEmail = resolveReporterEmail(parsed, fields);
  const originalMessageId =
    extractMessageId(encapsulatedHeaders?.["message-id"]?.[0]) ??
    extractMessageId(fields["original-message-id"]?.[0]);

  const diagnosticParts: string[] = [];
  if (sourceIp) diagnosticParts.push(`Source-IP: ${sourceIp}`);
  if (reportedDomain) diagnosticParts.push(`Reported-Domain: ${reportedDomain}`);
  if (originalMailFrom) diagnosticParts.push(`Original-Mail-From: ${originalMailFrom}`);

  return {
    kind: "arf",
    recipientEmail,
    reporterEmail,
    action: "",
    statusCode: "",
    diagnostic: diagnosticParts.join("; "),
    feedbackType,
    originalMessageId,
    ...(originalMailFrom ? { originalMailFrom } : {}),
    ...(sourceIp ? { sourceIp } : {}),
    ...(reportedDomain ? { reportedDomain } : {}),
  };
}

/**
 * Parses an inbound RFC 3464 Delivery Status Notification (DSN) or
 * RFC 5965 Abuse Reporting Format (ARF) feedback report from raw MIME.
 * Returns `null` for ordinary non-report emails or malformed MIME payloads.
 */
export function parseInboundFeedbackReport(rawMime: string): InboundFeedbackReport | null {
  if (!rawMime || rawMime.trim().length === 0) {
    return null;
  }

  let parsed: ParsedMimeMessage;
  try {
    parsed = parseMimeMessage(rawMime);
  } catch {
    return null;
  }

  const rootCt = parseContentTypeHeader(parsed.headers["content-type"]?.[0]);
  const isMultipartReport = rootCt.mediaType === "multipart/report";
  const reportType = isMultipartReport ? (rootCt.params["report-type"] ?? "") : "";

  const dsnPart = parsed.attachments.find(
    (att) =>
      att.contentType === "message/delivery-status" ||
      att.contentType === "message/global-delivery-status",
  );
  const arfPart = parsed.attachments.find((att) => att.contentType === "message/feedback-report");

  const encapsulatedHeaders = extractEncapsulatedHeaders(parsed);

  if (dsnPart || reportType === "delivery-status") {
    const dsnText = dsnPart ? utf8Decoder.decode(dsnPart.content) : parsed.text;
    return parseDsnBody(dsnText, parsed, encapsulatedHeaders);
  }

  if (arfPart || reportType === "feedback-report") {
    const arfText = arfPart ? utf8Decoder.decode(arfPart.content) : parsed.text;
    return parseArfBody(arfText, parsed, encapsulatedHeaders);
  }

  return null;
}
