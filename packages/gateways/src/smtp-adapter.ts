/**
 * Clean-room SMTP submission envelope validator & Cloudflare Worker forwarder
 * for the strictly optional SMTP submission sidecar (ports 587 / 465 only).
 *
 * Enforces:
 *  - 256 KiB submission MIME validation budget (fail-closed)
 *  - Exact sender match (`MAIL FROM`, authorized sender, and RFC 5322 `From:` header)
 *  - Rejection of visible `To:` / `Cc:` addresses missing from `RCPT TO`
 *  - Derivation of private `Bcc` strictly from envelope-only `RCPT TO` recipients
 *  - Rejection of spoofed trace/auth/Bcc headers and >998-octet header lines
 *  - HMAC-SHA256 signed client-IP assertion forwarding to the Worker outbound pipeline
 */

import {
  buildGatewayAuthHeaders,
  GATEWAY_ASSERTION_HEADER,
  isValidClientIp,
} from "./gateway-auth.ts";

export const SMTP_VALIDATION_MAX_BYTES = 256 * 1024; // 256 KiB
export const SMTP_MAX_RECIPIENTS = 50;
export const SMTP_MAX_HEADER_LINE_OCTETS = 998;
/** Registered Tower outbound mail submission route (matches `packages/api/src/manifest.ts`). */
export const TOWER_MAIL_SUBMISSION_PATH = "/api/v1/mail/messages/send";

const FORBIDDEN_SUBMISSION_HEADERS = new Set([
  "bcc",
  "received",
  "return-path",
  "authentication-results",
  "dkim-signature",
]);

export type SmtpValidationErrorCode =
  | "size_limit_exceeded"
  | "invalid_address"
  | "sender_mismatch"
  | "missing_recipients"
  | "recipient_limit_exceeded"
  | "visible_recipient_missing_from_envelope"
  | "forbidden_header"
  | "malformed_mime";

export class SmtpValidationError extends Error {
  readonly code: SmtpValidationErrorCode;
  readonly smtpStatusCode: number;

  constructor(code: SmtpValidationErrorCode, message: string, smtpStatusCode = 550) {
    super(message);
    this.name = "SmtpValidationError";
    this.code = code;
    this.smtpStatusCode = smtpStatusCode;
  }
}

export interface SmtpSubmissionInput {
  /** SMTP `MAIL FROM` reverse-path address. */
  mailFrom: string;
  /** SMTP `RCPT TO` forward-path addresses. */
  rcptTo: string[];
  /** Authorized sender email address bound to the authenticated credential. */
  authorizedSender: string;
  /** Raw RFC 5322 message bytes or string from SMTP `DATA`. */
  rawMime: string | Uint8Array;
}

export interface ValidatedSmtpSubmission {
  from: string;
  to: string[];
  cc: string[];
  /** Private Bcc recipients derived solely from envelope-only `RCPT TO` entries. */
  bcc: string[];
  subject: string;
  messageId?: string;
  inReplyTo?: string;
  references?: string;
  headers: Record<string, string>;
  rawMimeBytes: Uint8Array;
  sizeBytes: number;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: false });

function normalizeEmailAddress(raw: string): string {
  const trimmed = raw.trim().replace(/^<|>$/g, "").trim();
  const at = trimmed.lastIndexOf("@");
  if (at <= 0 || at === trimmed.length - 1) {
    throw new SmtpValidationError("invalid_address", `Invalid email address "${raw}".`, 501);
  }
  const local = trimmed.slice(0, at);
  const domain = trimmed.slice(at + 1).toLowerCase();
  if (
    local.length > 64 ||
    domain.length > 255 ||
    /[\s<>(),;:\\"[\]\0\r\n]/.test(local) ||
    !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
      domain,
    )
  ) {
    throw new SmtpValidationError("invalid_address", `Invalid email address "${raw}".`, 501);
  }
  return `${local.toLowerCase()}@${domain}`;
}

/**
 * Extracts normalized email addresses from an RFC 5322 address-list header (`From`, `To`, `Cc`).
 */
function parseAddressHeader(headerValue: string): string[] {
  const addresses: string[] = [];
  let inQuotes = false;
  let depth = 0;
  let current = "";

  const pushPart = (part: string) => {
    const trimmed = part.trim();
    if (!trimmed) return;
    const angleMatch = trimmed.match(/<([^<>]+)>/);
    const candidate = angleMatch ? (angleMatch[1] ?? "") : trimmed;
    addresses.push(normalizeEmailAddress(candidate));
  };

  for (let i = 0; i < headerValue.length; i++) {
    const ch = headerValue[i];
    if (ch === '"' && headerValue[i - 1] !== "\\") {
      inQuotes = !inQuotes;
      current += ch;
    } else if (!inQuotes && ch === "(") {
      depth++;
    } else if (!inQuotes && ch === ")") {
      depth = Math.max(0, depth - 1);
    } else if (!inQuotes && depth === 0 && ch === ",") {
      pushPart(current);
      current = "";
    } else if (depth === 0) {
      current += ch ?? "";
    }
  }
  pushPart(current);
  return addresses;
}

function hasIllegalHeaderControl(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if ((code <= 0x1f && code !== 0x09) || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function isForbiddenHeaderName(lowerName: string): boolean {
  return (
    FORBIDDEN_SUBMISSION_HEADERS.has(lowerName) ||
    lowerName.startsWith("arc-") ||
    lowerName.startsWith("resent-") ||
    lowerName.startsWith("x-spam-")
  );
}

interface ParsedHeaders {
  single: Record<string, string>;
  multi: Map<string, string[]>;
}

function parseMimeHeaders(headerBlock: string): ParsedHeaders {
  const rawLines = headerBlock.split(/\r?\n/);
  const unfolded: string[] = [];

  for (const line of rawLines) {
    if (encoder.encode(line).byteLength > SMTP_MAX_HEADER_LINE_OCTETS) {
      throw new SmtpValidationError(
        "malformed_mime",
        `Header line exceeds RFC 5322 ${SMTP_MAX_HEADER_LINE_OCTETS}-octet limit.`,
        554,
      );
    }
    if (line.startsWith(" ") || line.startsWith("\t")) {
      if (unfolded.length === 0) {
        throw new SmtpValidationError(
          "malformed_mime",
          "MIME header block cannot begin with a folded continuation line.",
          554,
        );
      }
      const prev = unfolded[unfolded.length - 1] ?? "";
      unfolded[unfolded.length - 1] = `${prev} ${line.trim()}`;
    } else if (line.length > 0) {
      unfolded.push(line);
    }
  }

  const single: Record<string, string> = {};
  const multi = new Map<string, string[]>();

  for (const line of unfolded) {
    const colon = line.indexOf(":");
    if (colon <= 0) {
      throw new SmtpValidationError("malformed_mime", `Malformed MIME header line "${line}".`, 554);
    }
    const name = line.slice(0, colon).trim();
    const lower = name.toLowerCase();
    const value = line.slice(colon + 1).trim();

    if (!/^[A-Za-z0-9-]+$/.test(name)) {
      throw new SmtpValidationError("malformed_mime", `Invalid header name "${name}".`, 554);
    }
    if (isForbiddenHeaderName(lower)) {
      throw new SmtpValidationError(
        "forbidden_header",
        `Header "${name}" is forbidden in SMTP submission.`,
        554,
      );
    }
    if (hasIllegalHeaderControl(value)) {
      throw new SmtpValidationError(
        "forbidden_header",
        `Header "${name}" contains illegal control characters.`,
        554,
      );
    }

    const existing = multi.get(lower) ?? [];
    existing.push(value);
    multi.set(lower, existing);
    single[lower] = existing.join(", ");
  }

  return { single, multi };
}

/**
 * Validates an SMTP submission envelope and raw MIME message against Cockpit Tower's
 * strict submission rules, returning normalized recipients with envelope-derived `bcc`.
 */
export function validateSmtpSubmission(input: SmtpSubmissionInput): ValidatedSmtpSubmission {
  const rawMimeBytes =
    typeof input.rawMime === "string" ? encoder.encode(input.rawMime) : input.rawMime;

  if (rawMimeBytes.byteLength === 0) {
    throw new SmtpValidationError("malformed_mime", "Submitted MIME body is empty.", 554);
  }
  if (rawMimeBytes.byteLength > SMTP_VALIDATION_MAX_BYTES) {
    throw new SmtpValidationError(
      "size_limit_exceeded",
      `Submission exceeds ${SMTP_VALIDATION_MAX_BYTES}-byte (256 KiB) validation budget (${rawMimeBytes.byteLength} bytes).`,
      552,
    );
  }

  const authorized = normalizeEmailAddress(input.authorizedSender);
  const mailFrom = normalizeEmailAddress(input.mailFrom);
  if (mailFrom !== authorized) {
    throw new SmtpValidationError(
      "sender_mismatch",
      `MAIL FROM "${mailFrom}" does not match authorized sender "${authorized}".`,
      553,
    );
  }

  if (input.rcptTo.length === 0) {
    throw new SmtpValidationError("missing_recipients", "At least one RCPT TO is required.", 503);
  }

  const envelopeRecipients: string[] = [];
  const envelopeSet = new Set<string>();
  for (const rawRcpt of input.rcptTo) {
    const normalized = normalizeEmailAddress(rawRcpt);
    if (!envelopeSet.has(normalized)) {
      envelopeSet.add(normalized);
      envelopeRecipients.push(normalized);
    }
  }
  if (envelopeRecipients.length > SMTP_MAX_RECIPIENTS) {
    throw new SmtpValidationError(
      "recipient_limit_exceeded",
      `Submission exceeds maximum of ${SMTP_MAX_RECIPIENTS} recipients (${envelopeRecipients.length}).`,
      452,
    );
  }

  const rawText = decoder.decode(rawMimeBytes);
  const sepMatch = /\r?\n\r?\n/.exec(rawText);
  if (!sepMatch) {
    throw new SmtpValidationError(
      "malformed_mime",
      "MIME submission must contain a blank line separating headers from body.",
      554,
    );
  }

  const headerBlock = rawText.slice(0, sepMatch.index);
  const { single, multi } = parseMimeHeaders(headerBlock);

  const fromHeaders = multi.get("from") ?? [];
  if (fromHeaders.length !== 1) {
    throw new SmtpValidationError(
      "sender_mismatch",
      "MIME submission must contain exactly one From header.",
      554,
    );
  }
  const fromAddresses = parseAddressHeader(fromHeaders[0] ?? "");
  if (fromAddresses.length !== 1 || fromAddresses[0] !== authorized) {
    throw new SmtpValidationError(
      "sender_mismatch",
      `MIME From header "${fromAddresses.join(", ")}" must exactly match MAIL FROM "${authorized}".`,
      553,
    );
  }

  const toHeaderVal = single.to;
  const ccHeaderVal = single.cc;
  const to = toHeaderVal ? Array.from(new Set(parseAddressHeader(toHeaderVal))) : [];
  const cc = ccHeaderVal ? Array.from(new Set(parseAddressHeader(ccHeaderVal))) : [];

  const visibleSet = new Set<string>([...to, ...cc]);
  for (const visible of visibleSet) {
    if (!envelopeSet.has(visible)) {
      throw new SmtpValidationError(
        "visible_recipient_missing_from_envelope",
        `Visible header recipient "${visible}" is missing from SMTP RCPT TO envelope.`,
        550,
      );
    }
  }

  const bcc = envelopeRecipients.filter((rcpt) => !visibleSet.has(rcpt));

  return {
    from: authorized,
    to,
    cc,
    bcc,
    subject: single.subject ?? "",
    messageId: single["message-id"],
    inReplyTo: single["in-reply-to"],
    references: single.references,
    headers: single,
    rawMimeBytes,
    sizeBytes: rawMimeBytes.byteLength,
  };
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

export interface ForwardSmtpSubmissionOptions {
  workerBaseUrl: string;
  gatewayId: string;
  gatewayHmacSecret: string | Uint8Array;
  clientIp: string;
  /** Transient Authorization header value (e.g. `Bearer <transactional-token>` or `Basic <device-pw>`). */
  authorizationHeader: string;
  idempotencyKey?: string;
  submission: SmtpSubmissionInput;
  fetchImpl?: typeof fetch;
}

export interface ForwardSmtpSubmissionResult {
  ok: boolean;
  status: number;
  idempotencyKey: string;
  validated: ValidatedSmtpSubmission;
  responseBody: unknown;
}

function assertSafeWorkerUrl(rawUrl: string): URL {
  const url = new URL(rawUrl);
  const isLocal =
    url.hostname === "127.0.0.1" || url.hostname === "localhost" || url.hostname === "::1";
  if (url.protocol !== "https:" && !isLocal) {
    throw new Error("Worker URL must use HTTPS (except loopback localhost for local testing).");
  }
  return url;
}

/**
 * Validates an SMTP submission locally, signs the client-IP assertion with HMAC-SHA256,
 * and forwards the sanitized envelope to the Cloudflare Worker outbound submission API.
 */
export async function forwardSmtpSubmissionToWorker(
  options: ForwardSmtpSubmissionOptions,
): Promise<ForwardSmtpSubmissionResult> {
  if (!isValidClientIp(options.clientIp)) {
    throw new Error(`Invalid client IP "${options.clientIp}".`);
  }
  const baseUrl = assertSafeWorkerUrl(options.workerBaseUrl);
  const validated = validateSmtpSubmission(options.submission);

  const authHeaders = await buildGatewayAuthHeaders({
    secret: options.gatewayHmacSecret,
    protocol: "smtp",
    gatewayId: options.gatewayId,
    clientIp: options.clientIp,
    accountHint: validated.from,
  });

  const idempotencyKey = options.idempotencyKey ?? crypto.randomUUID();
  const endpoint = new URL(TOWER_MAIL_SUBMISSION_PATH, baseUrl);
  const fetchFn = options.fetchImpl ?? fetch;

  const response = await fetchFn(endpoint.toString(), {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: options.authorizationHeader,
      "idempotency-key": idempotencyKey,
      [GATEWAY_ASSERTION_HEADER]: authHeaders[GATEWAY_ASSERTION_HEADER] ?? "",
    },
    body: JSON.stringify({
      from: validated.from,
      to: validated.to,
      cc: validated.cc,
      bcc: validated.bcc,
      subject: validated.subject,
      messageId: validated.messageId,
      inReplyTo: validated.inReplyTo,
      references: validated.references,
      rawMimeBase64: toBase64(validated.rawMimeBytes),
      sizeBytes: validated.sizeBytes,
    }),
  });

  const text = await response.text();
  let responseBody: unknown = text;
  try {
    responseBody = text ? JSON.parse(text) : null;
  } catch {
    // Preserve raw text when Worker returns non-JSON response
  }

  return {
    ok: response.ok,
    status: response.status,
    idempotencyKey,
    validated,
    responseBody,
  };
}
