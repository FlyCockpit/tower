/**
 * Clean-room pluggable outbound email transports (Cloudflare Edge Email, AWS SES v2 SigV4, Resend REST).
 * Pure Web Crypto + standard fetch (zero Node-only runtime dependencies).
 */

import { MAIL_LIMITS } from "@tower/contracts";
import { sha256Hex } from "./crypto.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const TRANSPORT_TIMEOUT_MS = 15_000;
export const TRANSPORT_MAX_RESPONSE_BYTES = 16 * 1024;
export const TRANSPORT_MAX_RAW_MIME_BYTES = MAIL_LIMITS.maxRawMessageBytes; // 25 MiB

const AWS_REGION_PATTERN = /^[a-z]{2}(?:-[a-z]+)+-\d+$/;
const CF_ACCOUNT_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export type OutboundSendOutcome = "sent" | "retryable_failed" | "permanent_failed" | "unknown";

export interface OutboundAttachment {
  filename: string;
  contentType: string;
  content: Uint8Array | string;
}

export interface OutboundSendPayload {
  from: string;
  to: readonly string[];
  cc?: readonly string[];
  bcc?: readonly string[];
  /**
   * Actual SMTP/delivery recipients. When omitted, defaults to unique union of `to`, `cc`, and `bcc`.
   * May differ from visible recipients for distribution list expansion or forwarding.
   */
  envelopeRecipients?: readonly string[];
  replyTo?: string | readonly string[];
  subject?: string;
  text?: string;
  html?: string;
  rawMime?: string | Uint8Array;
  isSignedMime?: boolean;
  attachments?: readonly OutboundAttachment[];
  headers?: Record<string, string>;
  idempotencyKey?: string;
}

export interface OutboundSendResult {
  outcome: OutboundSendOutcome;
  providerMessageId?: string;
  errorCode?: string;
  errorMessage?: string;
  retryAfterSeconds?: number;
  httpStatus?: number;
}

export interface OutboundTransport {
  readonly kind: "edge" | "ses" | "resend";
  send(payload: OutboundSendPayload): Promise<OutboundSendResult>;
}

/**
 * Pure JS standard Base64 encoder (chunked to avoid call-stack limits on large MIME payloads).
 */
export function toBase64(bytes: Uint8Array): string {
  const chunkSize = 0x8000;
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    const slice = bytes.subarray(offset, Math.min(offset + chunkSize, bytes.length));
    let chunkStr = "";
    for (let i = 0; i < slice.length; i++) {
      chunkStr += String.fromCharCode(slice[i] ?? 0);
    }
    binary += chunkStr;
  }
  return btoa(binary);
}

function toBytes(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
  if (typeof input === "string") {
    const encoded = encoder.encode(input);
    const copy = new Uint8Array(new ArrayBuffer(encoded.byteLength));
    copy.set(encoded);
    return copy;
  }
  const copy = new Uint8Array(new ArrayBuffer(input.byteLength));
  copy.set(input);
  return copy;
}

function normalizeEmailAddress(address: string): string {
  const trimmed = address.trim();
  const angleMatch = /<([^<>]+)>/.exec(trimmed);
  return (angleMatch?.[1] ?? trimmed).trim().toLowerCase();
}

function collectVisibleRecipients(payload: OutboundSendPayload): string[] {
  const unique = new Set<string>();
  for (const list of [payload.to, payload.cc ?? [], payload.bcc ?? []]) {
    for (const addr of list) {
      const normalized = normalizeEmailAddress(addr);
      if (normalized.length > 0) {
        unique.add(normalized);
      }
    }
  }
  return [...unique];
}

function collectDeliveryRecipients(payload: OutboundSendPayload): string[] {
  if (!payload.envelopeRecipients) {
    return collectVisibleRecipients(payload);
  }
  const unique = new Set<string>();
  for (const addr of payload.envelopeRecipients) {
    const normalized = normalizeEmailAddress(addr);
    if (normalized.length > 0) {
      unique.add(normalized);
    }
  }
  return [...unique];
}

function assertFixedHttpsEndpoint(endpoint: string, expectedHost: string): URL {
  const parsed = new URL(endpoint);
  if (parsed.protocol !== "https:") {
    throw new Error(`Outbound transport endpoint must use HTTPS: ${endpoint}`);
  }
  if (parsed.hostname.toLowerCase() !== expectedHost.toLowerCase()) {
    throw new Error(`Unexpected outbound transport host "${parsed.hostname}"`);
  }
  if (parsed.username || parsed.password || parsed.port) {
    throw new Error("Outbound transport endpoint must not include credentials or custom port");
  }
  return parsed;
}

/**
 * Reads a response body up to `maxBytes` (default 16 KiB) to prevent memory exhaustion.
 */
async function readBoundedResponseText(
  response: Response,
  maxBytes = TRANSPORT_MAX_RESPONSE_BYTES,
): Promise<string> {
  if (!response.body) {
    const buf = await response.arrayBuffer();
    return decoder.decode(new Uint8Array(buf).subarray(0, maxBytes));
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const remaining = maxBytes - total;
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        total += remaining;
        await reader.cancel();
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return decoder.decode(merged);
}

function parseRetryAfterHeader(value: string | null): number | undefined {
  if (!value) return undefined;
  const trimmed = value.trim();
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number.parseInt(trimmed, 10);
    return Number.isFinite(seconds) && seconds >= 0 ? seconds : undefined;
  }
  const parsedDate = Date.parse(trimmed);
  if (Number.isFinite(parsedDate)) {
    const delta = Math.ceil((parsedDate - Date.now()) / 1000);
    return Math.max(delta, 0);
  }
  return undefined;
}

function safeParseJson(text: string): Record<string, unknown> | null {
  if (!text.trim()) return null;
  try {
    const parsed: unknown = JSON.parse(text);
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function classifyHttpError(
  status: number,
  retryAfterHeader: string | null,
  errorCode?: string,
  errorMessage?: string,
): OutboundSendResult {
  if (status === 429) {
    const retryAfterSeconds = parseRetryAfterHeader(retryAfterHeader);
    return {
      outcome: "retryable_failed",
      errorCode: errorCode ?? "rate_limited",
      ...(errorMessage ? { errorMessage } : {}),
      ...(retryAfterSeconds !== undefined ? { retryAfterSeconds } : {}),
      httpStatus: status,
    };
  }
  // 408 Request Timeout and all 5xx responses have ambiguous provider commit semantics.
  // Never blindly auto-retry ambiguous outcomes to avoid duplicate email delivery.
  if (status === 408 || status >= 500) {
    return {
      outcome: "unknown",
      errorCode: errorCode ?? `http_${status}`,
      ...(errorMessage ? { errorMessage } : {}),
      httpStatus: status,
    };
  }
  return {
    outcome: "permanent_failed",
    errorCode: errorCode ?? `http_${status}`,
    ...(errorMessage ? { errorMessage } : {}),
    httpStatus: status,
  };
}

function classifyNetworkException(err: unknown): OutboundSendResult {
  const message = err instanceof Error ? err.message : "Network or timeout error";
  const name = err instanceof Error ? err.name : "";
  const isTimeout = name === "TimeoutError" || name === "AbortError";
  return {
    outcome: "unknown",
    errorCode: isTimeout ? "request_timeout" : "network_error",
    errorMessage: message.slice(0, 256),
  };
}

// ---------------------------------------------------------------------------
// 1. Cloudflare Edge Email Adapter
// ---------------------------------------------------------------------------

export interface CloudflareEmailBindingMessage {
  from: string;
  to: string;
  raw: Uint8Array;
}

export interface CloudflareEmailStructuredMessage {
  from: string;
  to: string;
  subject: string;
  text?: string;
  html?: string;
  headers?: Record<string, string>;
}

export interface CloudflareEmailBinding {
  send(
    message: CloudflareEmailBindingMessage | CloudflareEmailStructuredMessage | unknown,
  ): Promise<unknown>;
}

export type CloudflareEdgeConfig =
  | {
      mode: "binding";
      binding: CloudflareEmailBinding;
      /** Wraps raw RFC 5322 MIME in Cloudflare's native `EmailMessage` from `cloudflare:email`. */
      buildRawEmailMessage?: (from: string, to: string, rawMime: string) => unknown;
      /** When true (and no `buildRawEmailMessage` is provided), sends Cloudflare Email Service structured objects. */
      preferStructured?: boolean;
      maxMessageBytes?: number;
    }
  | {
      mode: "api";
      accountId: string;
      apiToken: string;
      maxMessageBytes?: number;
      timeoutMs?: number;
      fetchImpl?: typeof fetch;
    };

/**
 * Sends raw RFC 5322 MIME (<= 25 MiB) via Cloudflare Email Sending binding or fixed HTTPS API.
 */
export async function sendViaCloudflareEdge(
  payload: OutboundSendPayload,
  config: CloudflareEdgeConfig,
): Promise<OutboundSendResult> {
  if (payload.rawMime === undefined) {
    return {
      outcome: "permanent_failed",
      errorCode: "missing_raw_mime",
      errorMessage: "Cloudflare Edge Email transport requires rawMime",
    };
  }
  const rawBytes = toBytes(payload.rawMime);
  const maxBytes = Math.min(
    config.maxMessageBytes ?? TRANSPORT_MAX_RAW_MIME_BYTES,
    TRANSPORT_MAX_RAW_MIME_BYTES,
  );
  if (rawBytes.byteLength === 0) {
    return {
      outcome: "permanent_failed",
      errorCode: "empty_raw_mime",
      errorMessage: "rawMime must not be empty",
    };
  }
  if (rawBytes.byteLength > maxBytes) {
    return {
      outcome: "permanent_failed",
      errorCode: "message_too_large",
      errorMessage: `rawMime exceeds ${maxBytes} byte limit`,
    };
  }

  const recipients = collectDeliveryRecipients(payload);
  if (recipients.length === 0 || recipients.length > MAIL_LIMITS.maxRecipients) {
    return {
      outcome: "permanent_failed",
      errorCode: "invalid_recipients",
      errorMessage: `Recipient count must be between 1 and ${MAIL_LIMITS.maxRecipients}`,
    };
  }

  if (config.mode === "binding") {
    const rawText =
      typeof payload.rawMime === "string" ? payload.rawMime : new TextDecoder().decode(rawBytes);
    const messageIds: string[] = [];
    let acceptedCount = 0;
    for (const recipient of recipients) {
      try {
        const messageArg = config.buildRawEmailMessage
          ? config.buildRawEmailMessage(payload.from, recipient, rawText)
          : config.preferStructured && payload.subject
            ? {
                from: payload.from,
                to: recipient,
                subject: payload.subject,
                ...(payload.text ? { text: payload.text } : {}),
                ...(payload.html ? { html: payload.html } : {}),
                ...(payload.headers ? { headers: payload.headers } : {}),
              }
            : {
                from: payload.from,
                to: recipient,
                raw: rawBytes,
              };
        const res = await config.binding.send(messageArg);
        acceptedCount += 1;
        if (
          res &&
          typeof res === "object" &&
          "messageId" in res &&
          typeof (res as { messageId?: unknown }).messageId === "string" &&
          (res as { messageId: string }).messageId.length > 0
        ) {
          messageIds.push((res as { messageId: string }).messageId);
        }
      } catch (err) {
        if (
          err &&
          typeof err === "object" &&
          "permanent" in err &&
          (err as { permanent?: unknown }).permanent === true
        ) {
          const permanentMessage =
            err instanceof Error ? err.message.slice(0, 256) : "Binding rejected";
          if (acceptedCount > 0) {
            return {
              outcome: "unknown",
              ...(messageIds.length > 0 ? { providerMessageId: messageIds.join(",") } : {}),
              errorCode: "binding_rejected",
              errorMessage: permanentMessage,
            };
          }
          return {
            outcome: "permanent_failed",
            errorCode: "binding_rejected",
            errorMessage: permanentMessage,
          };
        }
        if (
          err &&
          typeof err === "object" &&
          "retryable" in err &&
          (err as { retryable?: unknown }).retryable === true &&
          acceptedCount === 0
        ) {
          return {
            outcome: "retryable_failed",
            errorCode: "binding_temporary_error",
            errorMessage: err instanceof Error ? err.message.slice(0, 256) : "Temporary error",
          };
        }
        // Ambiguous or partial multi-recipient failure -> unknown (never blindly auto-retry)
        return classifyNetworkException(err);
      }
    }
    return {
      outcome: "sent",
      ...(messageIds.length > 0 ? { providerMessageId: messageIds.join(",") } : {}),
    };
  }

  if (!CF_ACCOUNT_ID_PATTERN.test(config.accountId)) {
    return {
      outcome: "permanent_failed",
      errorCode: "invalid_account_id",
      errorMessage: "Cloudflare accountId contains disallowed characters",
    };
  }

  const endpoint = `https://api.cloudflare.com/client/v4/accounts/${config.accountId}/email/send`;
  assertFixedHttpsEndpoint(endpoint, "api.cloudflare.com");

  const timeoutMs = Math.min(config.timeoutMs ?? TRANSPORT_TIMEOUT_MS, TRANSPORT_TIMEOUT_MS);
  const fetchImpl = config.fetchImpl ?? fetch;

  let response: Response;
  try {
    response = await fetchImpl(endpoint, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${config.apiToken}`,
        "Content-Type": "application/json",
        ...(payload.idempotencyKey ? { "Idempotency-Key": payload.idempotencyKey } : {}),
      },
      body: JSON.stringify({
        from: payload.from,
        to: recipients,
        raw: toBase64(rawBytes),
      }),
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    return classifyNetworkException(err);
  }

  const bodyText = await readBoundedResponseText(response);
  const json = safeParseJson(bodyText);

  if (response.ok) {
    const resultObj =
      json?.result && typeof json.result === "object" && !Array.isArray(json.result)
        ? (json.result as Record<string, unknown>)
        : null;
    const providerMessageId =
      (typeof resultObj?.id === "string" && resultObj.id) ||
      (typeof resultObj?.message_id === "string" && resultObj.message_id) ||
      (typeof json?.id === "string" && json.id) ||
      undefined;
    return {
      outcome: "sent",
      ...(providerMessageId ? { providerMessageId } : {}),
      httpStatus: response.status,
    };
  }

  const firstError =
    Array.isArray(json?.errors) && json.errors.length > 0 && typeof json.errors[0] === "object"
      ? (json.errors[0] as Record<string, unknown>)
      : null;
  const errorCode =
    firstError?.code !== undefined ? String(firstError.code) : `http_${response.status}`;
  const errorMessage =
    typeof firstError?.message === "string" ? firstError.message.slice(0, 256) : undefined;

  return classifyHttpError(
    response.status,
    response.headers.get("retry-after"),
    errorCode,
    errorMessage,
  );
}

// ---------------------------------------------------------------------------
// 2. AWS Signature Version 4 (Pure Web Crypto) + AWS SES v2 Adapter
// ---------------------------------------------------------------------------

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hmacSha256Raw(
  key: Uint8Array<ArrayBuffer>,
  message: string | Uint8Array<ArrayBuffer>,
): Promise<Uint8Array<ArrayBuffer>> {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const msgBytes = typeof message === "string" ? toBytes(message) : message;
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, msgBytes);
  return new Uint8Array(sig);
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function buildCanonicalUri(pathname: string): string {
  if (!pathname || pathname === "/") return "/";
  return pathname
    .split("/")
    .map((segment) => encodeRfc3986(decodeURIComponent(segment)))
    .join("/");
}

function buildCanonicalQueryString(searchParams: URLSearchParams): string {
  const pairs: Array<[string, string]> = [];
  searchParams.forEach((value, key) => {
    pairs.push([encodeRfc3986(key), encodeRfc3986(value)]);
  });
  pairs.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

function formatAmzDates(now: Date): { amzDate: string; dateStamp: string } {
  const iso = now.toISOString(); // YYYY-MM-DDTHH:mm:ss.sssZ
  const dateStamp = `${iso.slice(0, 4)}${iso.slice(5, 7)}${iso.slice(8, 10)}`;
  const timeStamp = `${iso.slice(11, 13)}${iso.slice(14, 16)}${iso.slice(17, 19)}`;
  return {
    amzDate: `${dateStamp}T${timeStamp}Z`,
    dateStamp,
  };
}

export interface AwsSigV4Params {
  method: string;
  url: string;
  region: string;
  service: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  headers?: Record<string, string>;
  body?: string | Uint8Array;
  now?: Date;
}

export interface AwsSigV4Result {
  authorization: string;
  amzDate: string;
  dateStamp: string;
  payloadHash: string;
  signedHeaders: string;
  canonicalRequest: string;
  stringToSign: string;
  signature: string;
  headers: Record<string, string>;
}

/**
 * Pure Web Crypto AWS Signature Version 4 request signer (HMAC-SHA256).
 */
export async function signAwsSigV4(params: AwsSigV4Params): Promise<AwsSigV4Result> {
  const parsedUrl = new URL(params.url);
  const method = params.method.toUpperCase();
  const { amzDate, dateStamp } = formatAmzDates(params.now ?? new Date());
  const bodyBytes = params.body === undefined ? new Uint8Array(0) : toBytes(params.body);
  const payloadHash = await sha256Hex(bodyBytes);

  const normalizedHeaders = new Map<string, string>();
  if (params.headers) {
    for (const [k, v] of Object.entries(params.headers)) {
      const lower = k.trim().toLowerCase();
      if (lower === "authorization") continue;
      normalizedHeaders.set(lower, v.trim().replace(/\s+/g, " "));
    }
  }
  normalizedHeaders.set("host", parsedUrl.host);
  normalizedHeaders.set("x-amz-date", amzDate);
  normalizedHeaders.set("x-amz-content-sha256", payloadHash);
  if (params.sessionToken) {
    normalizedHeaders.set("x-amz-security-token", params.sessionToken.trim());
  }

  const sortedHeaderNames = [...normalizedHeaders.keys()].sort();
  const canonicalHeaders = `${sortedHeaderNames
    .map((name) => `${name}:${normalizedHeaders.get(name) ?? ""}`)
    .join("\n")}\n`;
  const signedHeaders = sortedHeaderNames.join(";");

  const canonicalUri = buildCanonicalUri(parsedUrl.pathname);
  const canonicalQueryString = buildCanonicalQueryString(parsedUrl.searchParams);

  const canonicalRequest = [
    method,
    canonicalUri,
    canonicalQueryString,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const canonicalRequestHash = await sha256Hex(canonicalRequest);
  const credentialScope = `${dateStamp}/${params.region}/${params.service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, credentialScope, canonicalRequestHash].join(
    "\n",
  );

  const kDate = await hmacSha256Raw(toBytes(`AWS4${params.secretAccessKey}`), dateStamp);
  const kRegion = await hmacSha256Raw(kDate, params.region);
  const kService = await hmacSha256Raw(kRegion, params.service);
  const kSigning = await hmacSha256Raw(kService, "aws4_request");
  const signature = toHex(await hmacSha256Raw(kSigning, stringToSign));

  const authorization = `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const outHeaders: Record<string, string> = {};
  for (const [k, v] of normalizedHeaders.entries()) {
    outHeaders[k] = v;
  }
  outHeaders.authorization = authorization;

  return {
    authorization,
    amzDate,
    dateStamp,
    payloadHash,
    signedHeaders,
    canonicalRequest,
    stringToSign,
    signature,
    headers: outHeaders,
  };
}

export interface AwsSesV2Config {
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  configurationSetName?: string;
  timeoutMs?: number;
  now?: Date;
  fetchImpl?: typeof fetch;
}

/**
 * Sends raw RFC 5322 MIME via AWS SES v2 (`POST /v2/email/outbound-emails`) signed with SigV4.
 */
export async function sendViaAwsSesV2(
  payload: OutboundSendPayload,
  config: AwsSesV2Config,
): Promise<OutboundSendResult> {
  if (!AWS_REGION_PATTERN.test(config.region)) {
    return {
      outcome: "permanent_failed",
      errorCode: "invalid_aws_region",
      errorMessage: `Invalid AWS region: "${config.region}"`,
    };
  }
  if (payload.rawMime === undefined) {
    return {
      outcome: "permanent_failed",
      errorCode: "missing_raw_mime",
      errorMessage: "AWS SES v2 adapter requires rawMime",
    };
  }
  const rawBytes = toBytes(payload.rawMime);
  if (rawBytes.byteLength === 0) {
    return {
      outcome: "permanent_failed",
      errorCode: "empty_raw_mime",
      errorMessage: "rawMime must not be empty",
    };
  }
  if (rawBytes.byteLength > TRANSPORT_MAX_RAW_MIME_BYTES) {
    return {
      outcome: "permanent_failed",
      errorCode: "message_too_large",
      errorMessage: `rawMime exceeds ${TRANSPORT_MAX_RAW_MIME_BYTES} byte limit`,
    };
  }

  const deliveryRecipients = collectDeliveryRecipients(payload);
  if (deliveryRecipients.length === 0 || deliveryRecipients.length > MAIL_LIMITS.maxRecipients) {
    return {
      outcome: "permanent_failed",
      errorCode: "invalid_recipients",
      errorMessage: `Recipient count must be between 1 and ${MAIL_LIMITS.maxRecipients}`,
    };
  }

  const host = `email.${config.region}.amazonaws.com`;
  const endpoint = `https://${host}/v2/email/outbound-emails`;
  assertFixedHttpsEndpoint(endpoint, host);

  const destination = payload.envelopeRecipients
    ? { ToAddresses: deliveryRecipients }
    : {
        ToAddresses: [...payload.to],
        ...(payload.cc && payload.cc.length > 0 ? { CcAddresses: [...payload.cc] } : {}),
        ...(payload.bcc && payload.bcc.length > 0 ? { BccAddresses: [...payload.bcc] } : {}),
      };

  const requestBody = JSON.stringify({
    FromEmailAddress: payload.from,
    Destination: destination,
    Content: {
      Raw: {
        Data: toBase64(rawBytes),
      },
    },
    ...(config.configurationSetName ? { ConfigurationSetName: config.configurationSetName } : {}),
  });

  const signed = await signAwsSigV4({
    method: "POST",
    url: endpoint,
    region: config.region,
    service: "ses",
    accessKeyId: config.accessKeyId,
    secretAccessKey: config.secretAccessKey,
    ...(config.sessionToken ? { sessionToken: config.sessionToken } : {}),
    headers: {
      "content-type": "application/json",
    },
    body: requestBody,
    ...(config.now ? { now: config.now } : {}),
  });

  const timeoutMs = Math.min(config.timeoutMs ?? TRANSPORT_TIMEOUT_MS, TRANSPORT_TIMEOUT_MS);
  const fetchImpl = config.fetchImpl ?? fetch;

  let response: Response;
  try {
    response = await fetchImpl(endpoint, {
      method: "POST",
      headers: signed.headers,
      body: requestBody,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    return classifyNetworkException(err);
  }

  const bodyText = await readBoundedResponseText(response);
  const json = safeParseJson(bodyText);

  if (response.ok) {
    const providerMessageId =
      (typeof json?.MessageId === "string" && json.MessageId) ||
      response.headers.get("x-amzn-requestid") ||
      undefined;
    return {
      outcome: "sent",
      ...(providerMessageId ? { providerMessageId } : {}),
      httpStatus: response.status,
    };
  }

  const errorCode =
    response.headers.get("x-amzn-errortype")?.split(":")[0] ||
    (typeof json?.__type === "string" ? json.__type : undefined) ||
    `http_${response.status}`;
  const errorMessage =
    typeof json?.message === "string"
      ? json.message.slice(0, 256)
      : typeof json?.Message === "string"
        ? json.Message.slice(0, 256)
        : undefined;

  return classifyHttpError(
    response.status,
    response.headers.get("retry-after"),
    errorCode,
    errorMessage,
  );
}

// ---------------------------------------------------------------------------
// 3. Resend REST Adapter
// ---------------------------------------------------------------------------

export interface ResendTransportConfig {
  apiKey: string;
  dataResidencyDisclosureAccepted: boolean;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

const SIGNED_MIME_MARKERS = [
  /content-type\s*:\s*multipart\/signed/i,
  /content-type\s*:\s*application\/(?:x-)?pkcs7-(?:mime|signature)/i,
  /content-type\s*:\s*application\/pgp-signature/i,
  /^dkim-signature\s*:/im,
];

function containsSignedMime(rawMime: string | Uint8Array | undefined): boolean {
  if (rawMime === undefined) return false;
  const sample =
    typeof rawMime === "string"
      ? rawMime.slice(0, 64 * 1024)
      : decoder.decode(rawMime.subarray(0, 64 * 1024));
  return SIGNED_MIME_MARKERS.some((pattern) => pattern.test(sample));
}

function recipientsMatchVisibleEnvelope(payload: OutboundSendPayload): boolean {
  if (!payload.envelopeRecipients) return true;
  const visible = new Set(collectVisibleRecipients(payload));
  const delivery = new Set(collectDeliveryRecipients(payload));
  if (visible.size !== delivery.size) return false;
  for (const addr of delivery) {
    if (!visible.has(addr)) return false;
  }
  return true;
}

/**
 * Sends structured JSON email via Resend REST API (`https://api.resend.com/emails`).
 * Requires explicit `dataResidencyDisclosureAccepted === true`, rejects signed MIME,
 * and rejects envelopes whose delivery recipients differ from visible To/Cc/Bcc recipients.
 */
export async function sendViaResend(
  payload: OutboundSendPayload,
  config: ResendTransportConfig,
): Promise<OutboundSendResult> {
  if (config.dataResidencyDisclosureAccepted !== true) {
    return {
      outcome: "permanent_failed",
      errorCode: "data_residency_disclosure_required",
      errorMessage: "Resend transport requires explicit dataResidencyDisclosureAccepted === true",
    };
  }

  if (payload.isSignedMime === true || containsSignedMime(payload.rawMime)) {
    return {
      outcome: "permanent_failed",
      errorCode: "resend_unsupported_signed_mime",
      errorMessage: "Resend REST transport cannot send S/MIME, PGP, or pre-signed raw MIME",
    };
  }

  if (!recipientsMatchVisibleEnvelope(payload)) {
    return {
      outcome: "permanent_failed",
      errorCode: "resend_recipient_mismatch",
      errorMessage:
        "Resend REST transport rejects envelopes where delivery recipients differ from visible To/Cc/Bcc recipients",
    };
  }

  const visibleRecipients = collectVisibleRecipients(payload);
  if (visibleRecipients.length === 0 || visibleRecipients.length > MAIL_LIMITS.maxRecipients) {
    return {
      outcome: "permanent_failed",
      errorCode: "invalid_recipients",
      errorMessage: `Recipient count must be between 1 and ${MAIL_LIMITS.maxRecipients}`,
    };
  }

  if (payload.subject === undefined || (payload.text === undefined && payload.html === undefined)) {
    return {
      outcome: "permanent_failed",
      errorCode: "resend_requires_structured_payload",
      errorMessage: "Resend REST transport requires structured subject and text or html body",
    };
  }

  const endpoint = "https://api.resend.com/emails";
  assertFixedHttpsEndpoint(endpoint, "api.resend.com");

  const attachments = payload.attachments?.map((att) => ({
    filename: att.filename,
    content_type: att.contentType,
    content: toBase64(toBytes(att.content)),
  }));

  const requestBody = JSON.stringify({
    from: payload.from,
    to: [...payload.to],
    ...(payload.cc && payload.cc.length > 0 ? { cc: [...payload.cc] } : {}),
    ...(payload.bcc && payload.bcc.length > 0 ? { bcc: [...payload.bcc] } : {}),
    ...(payload.replyTo !== undefined
      ? { reply_to: Array.isArray(payload.replyTo) ? [...payload.replyTo] : payload.replyTo }
      : {}),
    subject: payload.subject,
    ...(payload.text !== undefined ? { text: payload.text } : {}),
    ...(payload.html !== undefined ? { html: payload.html } : {}),
    ...(payload.headers ? { headers: payload.headers } : {}),
    ...(attachments && attachments.length > 0 ? { attachments } : {}),
  });

  const timeoutMs = Math.min(config.timeoutMs ?? TRANSPORT_TIMEOUT_MS, TRANSPORT_TIMEOUT_MS);
  const fetchImpl = config.fetchImpl ?? fetch;

  let response: Response;
  try {
    response = await fetchImpl(endpoint, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${config.apiKey}`,
        "Content-Type": "application/json",
        ...(payload.idempotencyKey ? { "Idempotency-Key": payload.idempotencyKey } : {}),
      },
      body: requestBody,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    return classifyNetworkException(err);
  }

  const bodyText = await readBoundedResponseText(response);
  const json = safeParseJson(bodyText);

  if (response.ok) {
    const providerMessageId = typeof json?.id === "string" ? json.id : undefined;
    return {
      outcome: "sent",
      ...(providerMessageId ? { providerMessageId } : {}),
      httpStatus: response.status,
    };
  }

  const errorCode =
    (typeof json?.name === "string" && json.name) ||
    (typeof json?.code === "string" && json.code) ||
    `http_${response.status}`;
  const errorMessage = typeof json?.message === "string" ? json.message.slice(0, 256) : undefined;

  return classifyHttpError(
    response.status,
    response.headers.get("retry-after"),
    errorCode,
    errorMessage,
  );
}
