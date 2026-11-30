import { DurableObject } from "cloudflare:workers";
import { handle } from "@astrojs/cloudflare/handler";
import { isReservedBackendPath } from "@tower/api";
import { isSafeWebhookUrl, MAIL_LIMITS, type PushSubscriptionInput } from "@tower/contracts";
import {
  type AwsSesV2Config,
  assertTransition,
  type CloudflareEdgeConfig,
  type CloudflareEmailBinding,
  composeMimeMessage,
  MimeError,
  OUTBOUND_MAIL_MACHINE,
  type OutboundMailEvent,
  type OutboundMailState,
  type OutboundSendPayload,
  type OutboundSendResult,
  openAesGcmText,
  parseMimeMessage,
  parseTrustedAuthResults,
  type ResendTransportConfig,
  type SealedEnvelope,
  sanitizeEmailHtml,
  scoreSpam,
  sealAesGcm,
  sendViaAwsSesV2,
  sendViaCloudflareEdge,
  sendViaResend,
  sendWebPush,
  sha256Hex,
  signWebhookPayload,
  toBase64Url,
  transition,
  type WebhookSecretRing,
  type WebPushPayload,
} from "@tower/core";
import {
  AuthRepository,
  createId,
  createTowerObjectStores,
  generateStorageDek,
  IdpOpsRepository,
  MailRepository,
  normalizeCollisionKey,
  nowIso,
  type PutEncryptedObjectResult,
  type TowerEnvBindings,
} from "@tower/db";
import { getSharedTowerApi } from "./lib/tower-api-instance.ts";

const textEncoder = new TextEncoder();

const OUTBOUND_WEBHOOK_TIMEOUT_MS = 10_000;
const MIN_RETRY_DELAY_SECONDS = 5;
const MAX_RETRY_DELAY_SECONDS = 900;
const MAINTENANCE_PRUNE_BATCH_LIMIT = 500;
const STALE_SENDING_CLAIM_MS = 5 * 60_000;
const STALE_SENDING_UNKNOWN_ERROR =
  "Dispatch outcome unknown after Worker interruption; manual review required before retry";
const OUTBOX_SWEEP_BATCH_LIMIT = 50;
const OUTBOX_SWEEP_PER_STATUS_LIMIT = 25;
const ALL_RECIPIENTS_SUPPRESSED_ERROR = "All recipients suppressed prior to dispatch";
const SESSION_COOKIE_NAME = "tower_session";
const HOST_SESSION_COOKIE_NAME = "__Host-tower_session";
const MAX_WS_FRAME_BYTES = 16 * 1024;
const WS_CLOSE_SESSION_EXPIRED = 4001;
const SCHEDULED_PRUNE_TABLES = [
  "sessions",
  "email_otp_challenges",
  "mail_idempotency_keys",
  "idp_auth_codes",
  "login_tickets",
  "passkey_challenges",
  "saml_pending_requests",
] as const;

const OUTBOUND_MAIL_STATES_SET = new Set<string>(OUTBOUND_MAIL_MACHINE.states);
const CLAIMED_OUTBOUND_STATE = assertTransition(OUTBOUND_MAIL_MACHINE, "queued", "CLAIM_DISPATCH");
const INTERRUPTED_OUTBOUND_STATE = assertTransition(
  OUTBOUND_MAIL_MACHINE,
  CLAIMED_OUTBOUND_STATE,
  "WORKER_INTERRUPTED",
);

function isOutboundMailState(value: string): value is OutboundMailState {
  return OUTBOUND_MAIL_STATES_SET.has(value);
}

function extractNormalizedEmail(recipient: string): string {
  const trimmed = recipient.trim();
  const angleMatch = /<([^<>]+)>/.exec(trimmed);
  return (angleMatch?.[1] ?? trimmed).trim().toLowerCase();
}

type PersistedOutboundJobStatus = "sent" | "failed" | "unknown" | "retry_scheduled";
type PersistedOutboundMessageStatus = "sent" | "failed" | "unknown" | "queued";

function resolveOutboundOutcomeTransition(
  fromState: OutboundMailState,
  event: Extract<
    OutboundMailEvent,
    | "PROVIDER_ACCEPTED"
    | "PROVIDER_RETRYABLE_ERROR"
    | "PROVIDER_PERMANENT_ERROR"
    | "PROVIDER_AMBIGUOUS_ERROR"
    | "RECIPIENTS_SUPPRESSED"
    | "WORKER_INTERRUPTED"
  >,
): {
  jobStatus: PersistedOutboundJobStatus;
  messageStatus: PersistedOutboundMessageStatus;
} {
  const nextState = assertTransition(OUTBOUND_MAIL_MACHINE, fromState, event);
  switch (nextState) {
    case "sent":
      return { jobStatus: "sent", messageStatus: "sent" };
    case "retry_scheduled":
      return { jobStatus: "retry_scheduled", messageStatus: "queued" };
    case "failed":
      return { jobStatus: "failed", messageStatus: "failed" };
    case "unknown":
      return { jobStatus: "unknown", messageStatus: "unknown" };
    default:
      throw new Error(
        `Unexpected outbound mail outcome state "${nextState}" for event "${event}" from "${fromState}"`,
      );
  }
}

interface TowerRuntimeEnv extends TowerEnvBindings {
  SEND_EMAIL?: CloudflareEmailBinding;
  USER_REALTIME_HUB?: DurableObjectNamespace;
  CHAT_ROOM_HUB?: DurableObjectNamespace;
  DEPLOYMENT_COORDINATOR?: DurableObjectNamespace;
  MEETING_ROOM_HUB?: DurableObjectNamespace;
  TOWER_ENCRYPTION_KEY?: string;
  TOWER_BOOTSTRAP_SECRET?: string;
  TOWER_DEV_DEMO?: string;
  TOWER_STRICT_AUTH?: string;
  TOWER_TRUSTED_AUTHSERV_ID?: string;
  OUTBOUND_MAIL_QUEUE?: Queue;
  WEB_PUSH_QUEUE?: Queue;
  WEBHOOK_QUEUE?: Queue;
}

export interface WebPushQueueJob {
  type: "web_push";
  subscription: PushSubscriptionInput;
  payload: WebPushPayload;
}

export interface OutboundWebhookQueueJob {
  type: "outbound_webhook";
  url: string;
  event?: string;
  deliveryId?: string;
  payload: string | Record<string, unknown>;
  secret: string | WebhookSecretRing;
  timestampSeconds?: number;
  headers?: Record<string, string>;
}

export type OutboundMailTransportSpec =
  | {
      kind: "ses";
      config: Omit<AwsSesV2Config, "fetchImpl" | "now">;
    }
  | {
      kind: "resend";
      config: Omit<ResendTransportConfig, "fetchImpl">;
    }
  | {
      kind: "edge";
      config?:
        | {
            mode: "api";
            accountId: string;
            apiToken: string;
            maxMessageBytes?: number;
            timeoutMs?: number;
          }
        | {
            mode: "binding";
            binding?: CloudflareEmailBinding;
            maxMessageBytes?: number;
          };
    };

export interface OutboundMailIdsQueueJob {
  type: "outbound_mail";
  jobId: string;
  messageId: string;
  mailboxId: string;
}

export interface OutboundMailInlineQueueJob {
  type: "outbound_mail";
  jobId?: string;
  messageId?: string;
  mailboxId?: string;
  payload: OutboundSendPayload;
  transport: OutboundMailTransportSpec;
}

export type OutboundMailQueueJob = OutboundMailIdsQueueJob | OutboundMailInlineQueueJob;

export interface EmailOtpQueueJob {
  type: "email_otp";
  to: string;
  subject?: string;
  textBody?: string;
  code?: string;
  challengeId?: string;
  userId?: string;
  purpose?: string;
  expiresAt?: string;
}

export type TowerQueueJob =
  | WebPushQueueJob
  | OutboundWebhookQueueJob
  | OutboundMailQueueJob
  | EmailOtpQueueJob;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isWebhookSecret(value: unknown): value is string | WebhookSecretRing {
  if (typeof value === "string") {
    return value.length > 0;
  }
  if (!isRecord(value)) return false;
  return (
    typeof value.active === "string" &&
    value.active.length > 0 &&
    (value.previous === undefined || typeof value.previous === "string")
  );
}

function isWebPushQueueJob(value: unknown): value is WebPushQueueJob {
  if (!isRecord(value) || value.type !== "web_push") return false;
  const sub = isRecord(value.subscription) ? value.subscription : undefined;
  const keys = sub && isRecord(sub.keys) ? sub.keys : undefined;
  const payload = isRecord(value.payload) ? value.payload : undefined;
  return (
    typeof sub?.endpoint === "string" &&
    typeof keys?.p256dh === "string" &&
    typeof keys?.auth === "string" &&
    typeof payload?.title === "string" &&
    typeof payload?.body === "string"
  );
}

function isOutboundWebhookQueueJob(value: unknown): value is OutboundWebhookQueueJob {
  if (!isRecord(value) || value.type !== "outbound_webhook") return false;
  const hasValidPayload = typeof value.payload === "string" || isRecord(value.payload);
  return (
    typeof value.url === "string" &&
    hasValidPayload &&
    isWebhookSecret(value.secret) &&
    (value.event === undefined || typeof value.event === "string") &&
    (value.deliveryId === undefined || typeof value.deliveryId === "string") &&
    (value.timestampSeconds === undefined ||
      (typeof value.timestampSeconds === "number" &&
        Number.isInteger(value.timestampSeconds) &&
        value.timestampSeconds >= 0))
  );
}

function isOutboundMailTransportSpec(value: unknown): value is OutboundMailTransportSpec {
  if (!isRecord(value) || typeof value.kind !== "string") return false;
  if (value.kind === "ses") {
    return (
      isRecord(value.config) &&
      typeof value.config.region === "string" &&
      typeof value.config.accessKeyId === "string" &&
      typeof value.config.secretAccessKey === "string"
    );
  }
  if (value.kind === "resend") {
    return (
      isRecord(value.config) &&
      typeof value.config.apiKey === "string" &&
      typeof value.config.dataResidencyDisclosureAccepted === "boolean"
    );
  }
  if (value.kind === "edge") {
    if (value.config === undefined) return true;
    if (!isRecord(value.config)) return false;
    if (value.config.mode === "api") {
      return (
        typeof value.config.accountId === "string" && typeof value.config.apiToken === "string"
      );
    }
    if (value.config.mode === "binding") {
      return true;
    }
  }
  return false;
}

function isOutboundMailIdsQueueJob(value: unknown): value is OutboundMailIdsQueueJob {
  if (!isRecord(value) || value.type !== "outbound_mail") return false;
  return (
    value.payload === undefined &&
    value.transport === undefined &&
    typeof value.jobId === "string" &&
    value.jobId.length > 0 &&
    typeof value.messageId === "string" &&
    value.messageId.length > 0 &&
    typeof value.mailboxId === "string" &&
    value.mailboxId.length > 0
  );
}

function isOutboundMailInlineQueueJob(value: unknown): value is OutboundMailInlineQueueJob {
  if (!isRecord(value) || value.type !== "outbound_mail") return false;
  const payload = isRecord(value.payload) ? value.payload : undefined;
  return (
    payload !== undefined &&
    (value.jobId === undefined || typeof value.jobId === "string") &&
    (value.messageId === undefined || typeof value.messageId === "string") &&
    (value.mailboxId === undefined || typeof value.mailboxId === "string") &&
    typeof payload.from === "string" &&
    isStringArray(payload.to) &&
    isOutboundMailTransportSpec(value.transport)
  );
}

function isOutboundMailQueueJob(value: unknown): value is OutboundMailQueueJob {
  return isOutboundMailIdsQueueJob(value) || isOutboundMailInlineQueueJob(value);
}

function isEmailOtpQueueJob(value: unknown): value is EmailOtpQueueJob {
  if (!isRecord(value) || value.type !== "email_otp") return false;
  if (typeof value.to !== "string" || !value.to.trim().includes("@")) return false;
  const hasTextBody = typeof value.textBody === "string" && value.textBody.trim().length > 0;
  const hasCode = typeof value.code === "string" && value.code.trim().length > 0;
  return (
    (hasTextBody || hasCode) &&
    (value.subject === undefined || typeof value.subject === "string") &&
    (value.expiresAt === undefined || typeof value.expiresAt === "string") &&
    (value.challengeId === undefined || typeof value.challengeId === "string") &&
    (value.userId === undefined || typeof value.userId === "string") &&
    (value.purpose === undefined || typeof value.purpose === "string")
  );
}

function encodeToArrayBufferBytes(input: string): Uint8Array<ArrayBuffer> {
  const encoded = textEncoder.encode(input);
  const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  out.set(encoded);
  return out;
}

function computeBackoffSeconds(attempts: number | undefined): number {
  const step = Math.max(0, (attempts ?? 1) - 1);
  return Math.min(30 * 2 ** step, MAX_RETRY_DELAY_SECONDS);
}

function parseRetryAfterSeconds(headerValue: string | null): number | undefined {
  if (!headerValue) return undefined;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const parsed = Number.parseInt(trimmed, 10);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : undefined;
  }
  const timestamp = Date.parse(trimmed);
  if (Number.isFinite(timestamp)) {
    return Math.max(0, Math.ceil((timestamp - Date.now()) / 1000));
  }
  return undefined;
}

function clampRetryDelay(seconds: number): number {
  if (!Number.isFinite(seconds)) return 30;
  return Math.max(MIN_RETRY_DELAY_SECONDS, Math.min(Math.round(seconds), MAX_RETRY_DELAY_SECONDS));
}

interface InboundMailboxTarget {
  id: string;
  ownerUserId: string;
  domainId: string;
  localPart: string;
  collisionKey: string;
  displayName: string;
  wrappedDekJson: string;
}

/**
 * Resolves the deployment 256-bit AES-GCM KEK (base64url) from configured secret material
 * using the unified lookup precedence (`TOWER_ENCRYPTION_KEY` || `TOWER_KEK_PRIMARY` || `TOWER_AUTH_SECRET`).
 * Never generates an ephemeral random key when unconfigured.
 */
async function resolveDeploymentKek(env: TowerRuntimeEnv): Promise<string | null> {
  const seed =
    env.TOWER_ENCRYPTION_KEY?.trim() ||
    env.TOWER_KEK_PRIMARY?.trim() ||
    env.TOWER_AUTH_SECRET?.trim() ||
    "";
  if (seed.length < 16) {
    return null;
  }
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encodeToArrayBufferBytes(seed)),
  );
  return toBase64Url(digest);
}

/**
 * Unwraps an existing per-mailbox DEK or atomically claims a freshly wrapped DEK in D1.
 * Fails closed if an existing wrapped DEK cannot be decrypted under the configured KEK.
 */
async function getOrClaimMailboxDek(
  mailRepo: MailRepository,
  mailbox: InboundMailboxTarget,
  kekB64: string,
): Promise<string> {
  const aad = `mailbox_dek:${mailbox.id}`;
  const rawWrapped = mailbox.wrappedDekJson?.trim() ?? "";

  if (rawWrapped && rawWrapped !== "{}") {
    const envelope = JSON.parse(rawWrapped) as SealedEnvelope;
    if (!envelope || typeof envelope.ct !== "string" || typeof envelope.iv !== "string") {
      throw new Error("Invalid wrapped mailbox DEK envelope");
    }
    return openAesGcmText(kekB64, envelope, aad);
  }

  const candidateDek = generateStorageDek();
  const sealed = await sealAesGcm(kekB64, "kek_v1", candidateDek, aad);
  const claim = await mailRepo.claimMailboxDek(mailbox.id, JSON.stringify(sealed));
  if (claim.claimed) {
    return candidateDek;
  }
  if (!claim.wrappedDekJson || claim.wrappedDekJson === "{}") {
    throw new Error("Failed to claim or load wrapped mailbox DEK");
  }
  const winnerEnvelope = JSON.parse(claim.wrappedDekJson) as SealedEnvelope;
  return openAesGcmText(kekB64, winnerEnvelope, aad);
}

async function resolveInboundMailbox(
  db: D1Database,
  recipientAddress: string,
): Promise<InboundMailboxTarget | null> {
  const trimmed = recipientAddress.trim();
  const at = trimmed.lastIndexOf("@");
  if (at <= 0 || at >= trimmed.length - 1) {
    return null;
  }
  const localPart = trimmed.slice(0, at);
  const domain = trimmed.slice(at + 1);
  const collisionKey = normalizeCollisionKey(localPart, domain);

  type MailboxRow = {
    id: string;
    owner_user_id: string;
    domain_id: string;
    local_part: string;
    collision_key: string;
    display_name: string;
    wrapped_dek_json: string;
  };

  const direct = await db
    .prepare(
      `SELECT m.id, m.owner_user_id, m.domain_id, m.local_part, m.collision_key, m.display_name, m.wrapped_dek_json
       FROM mailboxes m
       INNER JOIN domains d ON d.id = m.domain_id
       WHERE m.collision_key = ? AND m.disabled = 0 AND d.status = 'active' AND d.inbound_enabled = 1
       LIMIT 1`,
    )
    .bind(collisionKey)
    .first<MailboxRow>();

  const matched =
    direct ??
    (await db
      .prepare(
        `SELECT m.id, m.owner_user_id, m.domain_id, m.local_part, m.collision_key, m.display_name, m.wrapped_dek_json
         FROM mailbox_aliases a
         INNER JOIN mailboxes m ON m.id = a.mailbox_id
         INNER JOIN domains d ON d.id = a.domain_id
         WHERE a.collision_key = ? AND m.disabled = 0 AND d.status = 'active' AND d.inbound_enabled = 1
         LIMIT 1`,
      )
      .bind(collisionKey)
      .first<MailboxRow>());

  if (!matched) {
    return null;
  }
  return {
    id: matched.id,
    ownerUserId: matched.owner_user_id,
    domainId: matched.domain_id,
    localPart: matched.local_part,
    collisionKey: matched.collision_key,
    displayName: matched.display_name,
    wrappedDekJson: matched.wrapped_dek_json,
  };
}

function normalizeAuthStatus(value: string): "pass" | "fail" | "none" {
  if (value === "pass") return "pass";
  if (value === "fail" || value === "softfail") return "fail";
  return "none";
}

interface RealtimeSessionIdentity {
  userId: string;
  sessionId: string;
  expiresAt: number;
}

interface UserSocketAttachment {
  userId: string;
  sessionId: string;
  expiresAt: number;
}

function isLocalLoopbackHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase();
  return (
    host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host.endsWith(".localhost")
  );
}

function extractSessionCookieFromRequest(request: Request): string | null {
  const raw = request.headers.get("Cookie");
  if (!raw) return null;

  let isHttps = true;
  let isLocalHttp = false;
  try {
    const url = new URL(request.url);
    isHttps = url.protocol === "https:";
    isLocalHttp = url.protocol === "http:" && isLocalLoopbackHost(url.hostname);
  } catch {
    isHttps = true;
  }

  let hostToken: string | null = null;
  let legacyToken: string | null = null;
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (!value) continue;
    if (name === HOST_SESSION_COOKIE_NAME) {
      try {
        hostToken = decodeURIComponent(value);
      } catch {
        return null;
      }
    } else if (name === SESSION_COOKIE_NAME) {
      try {
        legacyToken = decodeURIComponent(value);
      } catch {
        return null;
      }
    }
  }

  // SEC-16: On HTTPS requests, strictly read __Host-tower_session only (matching context.ts).
  if (isHttps) {
    return hostToken;
  }
  if (isLocalHttp) {
    return hostToken ?? legacyToken;
  }
  return hostToken;
}

async function resolveRealtimeSession(
  request: Request,
  env: TowerRuntimeEnv,
): Promise<RealtimeSessionIdentity | null> {
  const cookieToken = extractSessionCookieFromRequest(request);
  if (cookieToken) {
    if (!env.TOWER_DB) {
      return null;
    }
    const tokenHash = await sha256Hex(cookieToken);
    const authRepo = new AuthRepository(env.TOWER_DB);
    const found = await authRepo.getActiveSessionByTokenHash(tokenHash, nowIso());
    if (!found || found.user.disabled) {
      return null;
    }
    const parsedExpiry = Date.parse(found.session.expiresAt);
    const expiresAt = Number.isFinite(parsedExpiry)
      ? parsedExpiry
      : Date.now() + 30 * 24 * 60 * 60 * 1000;
    if (expiresAt <= Date.now()) {
      return null;
    }
    return {
      userId: found.user.id,
      sessionId: found.session.id,
      expiresAt,
    };
  }

  // SEC-01: TOWER_STRICT_AUTH strictly takes precedence over TOWER_DEV_DEMO.
  if (env.TOWER_STRICT_AUTH === "true") {
    return null;
  }

  // Demo mode is strictly opt-in and only allowed when no invalid cookie was presented.
  if (env.TOWER_DEV_DEMO === "true") {
    let userId = "usr_demo_admin";
    if (env.TOWER_DB) {
      const authRepo = new AuthRepository(env.TOWER_DB);
      const demoAdmin = await authRepo.getUserById("usr_demo_admin");
      if (demoAdmin && !demoAdmin.disabled) {
        userId = demoAdmin.id;
      }
    }
    return {
      userId,
      sessionId: "ses_demo",
      expiresAt: Date.now() + 24 * 60 * 60 * 1000,
    };
  }

  return null;
}

async function readStreamWithCap(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number,
): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel("Message exceeds maximum allowed size");
        throw new MimeError(
          "RAW_TOO_LARGE",
          `Inbound email size exceeds maximum limit of ${maxBytes} bytes`,
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

async function handleWebPushJob(
  msg: Message<unknown>,
  job: WebPushQueueJob,
  env: TowerEnvBindings,
): Promise<void> {
  if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY || !env.VAPID_SUBJECT) {
    msg.ack();
    return;
  }

  try {
    const result = await sendWebPush(job.subscription, job.payload, {
      publicKey: env.VAPID_PUBLIC_KEY,
      privateKey: env.VAPID_PRIVATE_KEY,
      subject: env.VAPID_SUBJECT,
    });

    if (result.ok || result.stale) {
      msg.ack();
    } else if (result.status === 429 || result.status >= 500) {
      msg.retry({ delaySeconds: clampRetryDelay(computeBackoffSeconds(msg.attempts)) });
    } else {
      msg.ack();
    }
  } catch (err) {
    const text = err instanceof Error ? err.message : "";
    if (text.includes("disallowed endpoint") || text.includes("Invalid")) {
      msg.ack();
    } else {
      msg.retry({ delaySeconds: clampRetryDelay(computeBackoffSeconds(msg.attempts)) });
    }
  }
}

async function handleOutboundWebhookJob(
  msg: Message<unknown>,
  job: OutboundWebhookQueueJob,
): Promise<void> {
  if (!isSafeWebhookUrl(job.url)) {
    console.warn(
      JSON.stringify({
        event: "queue.outbound_webhook.blocked_unsafe_url",
        deliveryId: job.deliveryId ?? null,
      }),
    );
    msg.ack();
    return;
  }

  const rawBody = typeof job.payload === "string" ? job.payload : JSON.stringify(job.payload);
  const payloadBytes = encodeToArrayBufferBytes(rawBody);

  let signed: Awaited<ReturnType<typeof signWebhookPayload>>;
  try {
    signed = await signWebhookPayload(payloadBytes, job.secret, job.timestampSeconds);
  } catch {
    msg.ack();
    return;
  }

  const headers = new Headers();
  if (job.headers) {
    for (const [key, value] of Object.entries(job.headers)) {
      const lower = key.toLowerCase();
      if (
        lower === "host" ||
        lower === "content-length" ||
        lower === "x-tower-signature" ||
        lower === "x-tower-timestamp"
      ) {
        continue;
      }
      headers.set(key, value);
    }
  }
  if (!headers.has("content-type")) {
    headers.set("content-type", "application/json; charset=utf-8");
  }
  headers.set("x-tower-signature", signed.headerValue);
  headers.set("x-tower-timestamp", String(signed.timestamp));
  if (job.event) {
    headers.set("x-tower-event", job.event);
  }
  if (job.deliveryId) {
    headers.set("x-tower-delivery", job.deliveryId);
  }

  try {
    const response = await fetch(job.url, {
      method: "POST",
      headers,
      body: payloadBytes,
      redirect: "error",
      signal: AbortSignal.timeout(OUTBOUND_WEBHOOK_TIMEOUT_MS),
    });

    if (response.ok) {
      msg.ack();
    } else if (response.status === 429 || response.status >= 500) {
      const retryAfter = parseRetryAfterSeconds(response.headers.get("retry-after"));
      msg.retry({
        delaySeconds: clampRetryDelay(retryAfter ?? computeBackoffSeconds(msg.attempts)),
      });
    } else {
      // Permanent 4xx failure (400/401/403/404/410/422 etc.)
      msg.ack();
    }
  } catch (err) {
    const message = err instanceof Error ? err.message.toLowerCase() : "";
    if (message.includes("redirect")) {
      // Redirects are strictly prohibited for outbound webhooks
      msg.ack();
    } else {
      msg.retry({ delaySeconds: clampRetryDelay(computeBackoffSeconds(msg.attempts)) });
    }
  }
}

function parseJsonStringArray(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    return isStringArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function parseJsonObject(raw: string | null | undefined): Record<string, unknown> {
  if (!raw) return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    return isRecord(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function readNonEmptyString(record: Record<string, unknown>, key: string): string | undefined {
  const value = record[key];
  if (typeof value === "string" && value.trim().length > 0) {
    return value.trim();
  }
  return undefined;
}

function readFirstNonEmptyString(
  record: Record<string, unknown>,
  keys: readonly string[],
): string | undefined {
  for (const key of keys) {
    const value = readNonEmptyString(record, key);
    if (value !== undefined) return value;
  }
  return undefined;
}

interface HydratedSendJobRow {
  id: string;
  mailbox_id: string;
  message_id: string | null;
  idempotency_key: string | null;
  status: string;
  transport_id: string | null;
  attempts: number;
  max_attempts: number;
}

interface HydratedMailMessageRow {
  id: string;
  mailbox_id: string;
  rfc_message_id: string | null;
  in_reply_to: string | null;
  references_json: string;
  from_name: string;
  from_address: string;
  to_json: string;
  cc_json: string;
  bcc_json: string;
  reply_to: string | null;
  subject: string;
  text_body: string;
  html_body: string | null;
}

interface HydratedMailboxRow {
  id: string;
  owner_user_id: string;
  domain_id: string;
  local_part: string;
  display_name: string;
  disabled: number;
  domain_hostname: string | null;
  default_transport_id: string | null;
}

interface HydratedOutboundTransportRow {
  id: string;
  name: string;
  kind: string;
  config_json: string;
  secret_ref: string | null;
  secret_envelope_json: string | null;
  is_default: number;
  enabled: number;
  data_residency_accepted: number;
}

async function unwrapTransportSecretEnvelope(
  transport: HydratedOutboundTransportRow,
  kekB64: string | null,
): Promise<Record<string, unknown>> {
  const rawEnvelope = transport.secret_envelope_json?.trim() ?? "";
  if (!rawEnvelope || rawEnvelope === "{}") {
    return {};
  }
  if (!kekB64) {
    throw new Error("Deployment encryption key is not configured to unwrap transport secrets");
  }
  const envelope = JSON.parse(rawEnvelope) as SealedEnvelope;
  if (!envelope || typeof envelope.ct !== "string" || typeof envelope.iv !== "string") {
    throw new Error("Invalid outbound transport secret envelope");
  }

  const candidateAads: string[] = [
    `transport:${transport.id}`,
    `outbound_transport:${transport.id}`,
    `outbound_transport:${transport.name}`,
    `transport:${transport.name}`,
    "",
  ];

  let decrypted: string | null = null;
  for (const aad of candidateAads) {
    try {
      decrypted = await openAesGcmText(kekB64, envelope, aad);
      break;
    } catch {
      // Try next AAD candidate
    }
  }
  if (decrypted === null) {
    throw new Error("Failed to decrypt outbound transport secret envelope");
  }

  try {
    const parsed: unknown = JSON.parse(decrypted);
    if (isRecord(parsed)) {
      return parsed;
    }
  } catch {
    // Plain string secret value
  }
  return { __rawSecret: decrypted };
}

async function resolveTransportSpecFromDb(
  db: D1Database,
  env: TowerRuntimeEnv,
  preferredTransportIds: Array<string | null | undefined>,
): Promise<
  | { ok: true; spec: OutboundMailTransportSpec }
  | { ok: false; errorCode: string; errorMessage: string }
> {
  let transportRow: HydratedOutboundTransportRow | null = null;

  for (const transportId of preferredTransportIds) {
    if (!transportId) continue;
    transportRow = await db
      .prepare("SELECT * FROM outbound_transports WHERE id = ? AND enabled = 1 LIMIT 1")
      .bind(transportId)
      .first<HydratedOutboundTransportRow>();
    if (transportRow) break;
  }

  if (!transportRow) {
    transportRow = await db
      .prepare(
        "SELECT * FROM outbound_transports WHERE enabled = 1 ORDER BY is_default DESC, created_at ASC LIMIT 1",
      )
      .first<HydratedOutboundTransportRow>();
  }

  if (!transportRow) {
    if (env.SEND_EMAIL) {
      return { ok: true, spec: { kind: "edge", config: { mode: "binding" } } };
    }
    return {
      ok: false,
      errorCode: "no_outbound_transport",
      errorMessage: "No enabled outbound transport is configured",
    };
  }

  const baseConfig = parseJsonObject(transportRow.config_json);
  let unwrappedSecrets: Record<string, unknown> = {};
  try {
    const kekB64 = await resolveDeploymentKek(env);
    unwrappedSecrets = await unwrapTransportSecretEnvelope(transportRow, kekB64);
  } catch (err) {
    return {
      ok: false,
      errorCode: "transport_secret_unwrap_failed",
      errorMessage:
        err instanceof Error ? err.message.slice(0, 256) : "Failed to unwrap transport secrets",
    };
  }

  // NEW-SEC-03: Merge unwrapped secrets (including apiToken & sessionToken) over base config,
  // ignoring empty placeholder strings so sealed credentials always win cleanly.
  const merged: Record<string, unknown> = { ...baseConfig };
  for (const [key, value] of Object.entries(unwrappedSecrets)) {
    if (
      value !== undefined &&
      value !== null &&
      (typeof value !== "string" || value.trim().length > 0)
    ) {
      merged[key] = value;
    }
  }
  const rawSecret = readNonEmptyString(merged, "__rawSecret");
  const normalizedKind = transportRow.kind.trim().toLowerCase();

  if (normalizedKind === "aws_ses" || normalizedKind === "ses") {
    const region = readFirstNonEmptyString(merged, ["region"]);
    const accessKeyId = readFirstNonEmptyString(merged, ["accessKeyId", "access_key_id"]);
    const secretAccessKey =
      readFirstNonEmptyString(merged, ["secretAccessKey", "secret_access_key"]) ?? rawSecret;
    const sessionToken = readFirstNonEmptyString(merged, ["sessionToken", "session_token"]);
    const configurationSetName = readFirstNonEmptyString(merged, [
      "configurationSetName",
      "configuration_set_name",
    ]);
    if (!region || !accessKeyId || !secretAccessKey) {
      return {
        ok: false,
        errorCode: "incomplete_ses_transport",
        errorMessage: "AWS SES transport is missing region, accessKeyId, or secretAccessKey",
      };
    }
    return {
      ok: true,
      spec: {
        kind: "ses",
        config: {
          region,
          accessKeyId,
          secretAccessKey,
          ...(sessionToken ? { sessionToken } : {}),
          ...(configurationSetName ? { configurationSetName } : {}),
        },
      },
    };
  }

  if (normalizedKind === "resend") {
    const apiKey = readFirstNonEmptyString(merged, ["apiKey", "api_key"]) ?? rawSecret;
    const disclosureAccepted = Boolean(
      transportRow.data_residency_accepted ||
        merged.dataResidencyDisclosureAccepted === true ||
        merged.dataResidencyAccepted === true,
    );
    if (!apiKey) {
      return {
        ok: false,
        errorCode: "incomplete_resend_transport",
        errorMessage: "Resend transport is missing apiKey",
      };
    }
    return {
      ok: true,
      spec: {
        kind: "resend",
        config: {
          apiKey,
          dataResidencyDisclosureAccepted: disclosureAccepted,
        },
      },
    };
  }

  if (normalizedKind === "edge_email" || normalizedKind === "edge") {
    const accountId = readFirstNonEmptyString(merged, ["accountId", "account_id"]);
    const apiToken = readFirstNonEmptyString(merged, ["apiToken", "api_token"]) ?? rawSecret;
    const maxMessageBytes =
      typeof merged.maxMessageBytes === "number" && Number.isFinite(merged.maxMessageBytes)
        ? merged.maxMessageBytes
        : undefined;
    if (merged.mode !== "binding" && accountId && apiToken) {
      return {
        ok: true,
        spec: {
          kind: "edge",
          config: {
            mode: "api",
            accountId,
            apiToken,
            ...(maxMessageBytes !== undefined ? { maxMessageBytes } : {}),
          },
        },
      };
    }
    return {
      ok: true,
      spec: {
        kind: "edge",
        config: {
          mode: "binding",
          ...(maxMessageBytes !== undefined ? { maxMessageBytes } : {}),
        },
      },
    };
  }

  return {
    ok: false,
    errorCode: "unsupported_transport_kind",
    errorMessage: `Unsupported outbound transport kind: ${transportRow.kind}`,
  };
}

async function dispatchOutboundMail(
  payload: OutboundSendPayload,
  transport: OutboundMailTransportSpec,
  env: TowerRuntimeEnv,
): Promise<OutboundSendResult> {
  switch (transport.kind) {
    case "ses":
      return sendViaAwsSesV2(payload, transport.config);
    case "resend":
      return sendViaResend(payload, transport.config);
    case "edge": {
      const cfg = transport.config;
      if (cfg?.mode === "api") {
        return sendViaCloudflareEdge(payload, cfg);
      }
      const binding = (cfg?.mode === "binding" ? cfg.binding : undefined) ?? env.SEND_EMAIL;
      if (!binding) {
        return {
          outcome: "permanent_failed",
          errorCode: "missing_edge_binding",
          errorMessage: "Cloudflare Edge Email binding is not configured",
        };
      }
      const edgeConfig: CloudflareEdgeConfig = {
        mode: "binding",
        binding,
        ...(cfg?.maxMessageBytes !== undefined ? { maxMessageBytes: cfg.maxMessageBytes } : {}),
      };
      return sendViaCloudflareEdge(payload, edgeConfig);
    }
  }
}

async function persistOutboundMailOutcome(
  db: D1Database | undefined,
  ids: { jobId?: string; messageId?: string | null },
  update: {
    jobStatus: "sent" | "failed" | "unknown" | "retry_scheduled";
    messageStatus: "sent" | "failed" | "unknown" | "queued";
    providerMessageId?: string | null;
    lastError?: string | null;
    nextAttemptAt?: string | null;
  },
): Promise<void> {
  if (!db) return;
  const now = nowIso();

  // COST-04: Update both mail_send_jobs and mail_messages atomically in ONE D1 db.batch()
  // so delivery job state and message status never drift apart.
  if (ids.jobId && ids.messageId) {
    try {
      const mailRepo = new MailRepository(db);
      await mailRepo.updateOutboundOutcomeAtomic({
        jobId: ids.jobId,
        messageId: ids.messageId,
        jobStatus: update.jobStatus,
        messageStatus: update.messageStatus,
        providerMessageId: update.providerMessageId ?? null,
        lastError: update.lastError ?? null,
        nextAttemptAt: update.nextAttemptAt ?? null,
        updatedAt: now,
      });
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "queue.outbound_mail.db_atomic_outcome_error",
          jobId: ids.jobId,
          messageId: ids.messageId,
          jobStatus: update.jobStatus,
          messageStatus: update.messageStatus,
          providerMessageId: update.providerMessageId ?? null,
          error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
        }),
      );
      throw err;
    }
    return;
  }

  if (ids.jobId) {
    try {
      await db
        .prepare(
          `UPDATE mail_send_jobs
           SET status = ?,
               provider_message_id = COALESCE(?, provider_message_id),
               last_error = ?,
               next_attempt_at = ?,
               updated_at = ?
           WHERE id = ?`,
        )
        .bind(
          update.jobStatus,
          update.providerMessageId ?? null,
          update.lastError ? update.lastError.slice(0, 500) : null,
          update.nextAttemptAt ?? null,
          now,
          ids.jobId,
        )
        .run();
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "queue.outbound_mail.db_job_update_error",
          jobId: ids.jobId,
          jobStatus: update.jobStatus,
          providerMessageId: update.providerMessageId ?? null,
          error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
        }),
      );
      throw err;
    }
  }

  if (ids.messageId) {
    try {
      await db
        .prepare(
          `UPDATE mail_messages
           SET status = ?, updated_at = ?, version = version + 1
           WHERE id = ? AND status != 'deleted'`,
        )
        .bind(update.messageStatus, now, ids.messageId)
        .run();
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "queue.outbound_mail.db_message_update_error",
          messageId: ids.messageId,
          messageStatus: update.messageStatus,
          providerMessageId: update.providerMessageId ?? null,
          error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
        }),
      );
      throw err;
    }
  }
}

async function persistNonSentOutcomeOrRetry(
  msg: Message<unknown>,
  db: D1Database | undefined,
  ids: { jobId?: string; messageId?: string | null },
  update: {
    jobStatus: "failed" | "retry_scheduled";
    messageStatus: "failed" | "queued";
    lastError?: string | null;
    nextAttemptAt?: string | null;
  },
  attemptsForBackoff: number | undefined,
): Promise<boolean> {
  try {
    await persistOutboundMailOutcome(db, ids, update);
    return true;
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "queue.outbound_mail.durable_outcome_retry",
        jobId: ids.jobId ?? null,
        messageId: ids.messageId ?? null,
        targetJobStatus: update.jobStatus,
        error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
      }),
    );
    msg.retry({ delaySeconds: clampRetryDelay(computeBackoffSeconds(attemptsForBackoff)) });
    return false;
  }
}

async function handleOutboundMailJob(
  msg: Message<unknown>,
  job: OutboundMailQueueJob,
  env: TowerRuntimeEnv,
): Promise<void> {
  let resolvedMessageId: string | null = job.messageId ?? null;
  let payload: OutboundSendPayload;
  let transport: OutboundMailTransportSpec;
  let currentAttempts = msg.attempts ?? 1;
  let maxAttempts = 5;
  let currentMailState: OutboundMailState = CLAIMED_OUTBOUND_STATE;
  let recomposeHydratedMime:
    | ((recipients: { to: string[]; cc: string[]; bcc: string[] }) => string)
    | null = null;

  // Verify both claimable statuses legally transition to CLAIMED_OUTBOUND_STATE via OUTBOUND_MAIL_MACHINE.
  const canClaimQueued = transition(OUTBOUND_MAIL_MACHINE, "queued", "CLAIM_DISPATCH").ok;
  const canClaimRetry = transition(OUTBOUND_MAIL_MACHINE, "retry_scheduled", "CLAIM_DISPATCH").ok;
  if (!canClaimQueued || !canClaimRetry) {
    throw new Error("OUTBOUND_MAIL_MACHINE claim transitions are misconfigured");
  }

  if (isOutboundMailIdsQueueJob(job)) {
    if (!env.TOWER_DB) {
      console.error(
        JSON.stringify({
          event: "queue.outbound_mail.missing_db_binding",
          jobId: job.jobId,
          messageId: job.messageId,
        }),
      );
      msg.ack();
      return;
    }

    // 1. Atomically claim dispatch in D1 ONLY when due (scheduled_at & next_attempt_at gated)
    // so future-scheduled emails are never dispatched early and concurrent deliveries cannot double-send.
    const claimNow = nowIso();
    const claimResult = await env.TOWER_DB.prepare(
      `UPDATE mail_send_jobs
       SET status = ?, attempts = attempts + 1, updated_at = ?
       WHERE id = ?
         AND status IN ('queued', 'retry_scheduled')
         AND (scheduled_at IS NULL OR scheduled_at <= ?)
         AND (next_attempt_at IS NULL OR next_attempt_at <= ?)`,
    )
      .bind(CLAIMED_OUTBOUND_STATE, claimNow, job.jobId, claimNow, claimNow)
      .run();

    if ((claimResult.meta?.changes ?? 0) !== 1) {
      // Leave future-scheduled (or already claimed/completed) jobs intact and ack cleanly;
      // the scheduled outbox sweep will enqueue due jobs once scheduled_at / next_attempt_at arrives.
      msg.ack();
      return;
    }

    // 2. Hydrate mail_send_jobs, mail_messages, mailboxes, and configured active outbound_transports.
    const [jobRow, messageRow, mailboxRow] = await Promise.all([
      env.TOWER_DB.prepare(
        `SELECT id, mailbox_id, message_id, idempotency_key, status, transport_id, attempts, max_attempts
         FROM mail_send_jobs WHERE id = ? LIMIT 1`,
      )
        .bind(job.jobId)
        .first<HydratedSendJobRow>(),
      env.TOWER_DB.prepare(
        `SELECT id, mailbox_id, rfc_message_id, in_reply_to, references_json,
                from_name, from_address, to_json, cc_json, bcc_json, reply_to,
                subject, text_body, html_body
         FROM mail_messages WHERE id = ? AND mailbox_id = ? AND status != 'deleted' LIMIT 1`,
      )
        .bind(job.messageId, job.mailboxId)
        .first<HydratedMailMessageRow>(),
      env.TOWER_DB.prepare(
        `SELECT m.id, m.owner_user_id, m.domain_id, m.local_part, m.display_name, m.disabled,
                d.hostname AS domain_hostname, d.default_transport_id
         FROM mailboxes m
         LEFT JOIN domains d ON d.id = m.domain_id
         WHERE m.id = ?
         LIMIT 1`,
      )
        .bind(job.mailboxId)
        .first<HydratedMailboxRow>(),
    ]);

    if (jobRow && isOutboundMailState(jobRow.status)) {
      currentMailState = jobRow.status;
    }

    if (!jobRow || !messageRow || !mailboxRow || mailboxRow.disabled === 1) {
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_PERMANENT_ERROR",
      );
      const persisted = await persistNonSentOutcomeOrRetry(
        msg,
        env.TOWER_DB,
        { jobId: job.jobId, messageId: job.messageId },
        {
          jobStatus: outcome.jobStatus as "failed",
          messageStatus: outcome.messageStatus as "failed",
          lastError:
            !mailboxRow || mailboxRow.disabled === 1
              ? "Mailbox is missing or disabled"
              : "Outbound message or send job record not found",
        },
        msg.attempts,
      );
      if (persisted) {
        msg.ack();
      }
      return;
    }

    if (currentMailState !== CLAIMED_OUTBOUND_STATE) {
      // Defensive guard: never dispatch or overwrite a job outside the claimed "sending" state.
      msg.ack();
      return;
    }

    resolvedMessageId = messageRow.id;
    currentAttempts = jobRow.attempts;
    maxAttempts = Math.max(1, jobRow.max_attempts || 5);

    const resolvedTransport = await resolveTransportSpecFromDb(env.TOWER_DB, env, [
      jobRow.transport_id,
      mailboxRow.default_transport_id,
    ]);
    if (!resolvedTransport.ok) {
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_PERMANENT_ERROR",
      );
      const persisted = await persistNonSentOutcomeOrRetry(
        msg,
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus as "failed",
          messageStatus: outcome.messageStatus as "failed",
          lastError: `${resolvedTransport.errorCode}: ${resolvedTransport.errorMessage}`,
        },
        currentAttempts,
      );
      if (persisted) {
        msg.ack();
      }
      return;
    }
    transport = resolvedTransport.spec;

    const to = parseJsonStringArray(messageRow.to_json);
    const cc = parseJsonStringArray(messageRow.cc_json);
    const bcc = parseJsonStringArray(messageRow.bcc_json);
    const references = parseJsonStringArray(messageRow.references_json);
    const fromAddress =
      messageRow.from_address.trim() ||
      `${mailboxRow.local_part}@${mailboxRow.domain_hostname ?? "tower.local"}`;
    const fromName = messageRow.from_name.trim() || mailboxRow.display_name.trim();

    recomposeHydratedMime = (recipients) =>
      composeMimeMessage({
        from: { name: fromName, address: fromAddress },
        to: recipients.to,
        cc: recipients.cc,
        bcc: recipients.bcc,
        ...(messageRow.reply_to ? { replyTo: messageRow.reply_to } : {}),
        subject: messageRow.subject,
        text: messageRow.text_body,
        ...(messageRow.html_body ? { html: messageRow.html_body } : {}),
        ...(messageRow.rfc_message_id ? { messageId: messageRow.rfc_message_id } : {}),
        ...(messageRow.in_reply_to ? { inReplyTo: messageRow.in_reply_to } : {}),
        references,
      }).raw;

    payload = {
      from: fromAddress,
      to,
      ...(cc.length > 0 ? { cc } : {}),
      ...(bcc.length > 0 ? { bcc } : {}),
      ...(messageRow.reply_to ? { replyTo: messageRow.reply_to } : {}),
      subject: messageRow.subject,
      text: messageRow.text_body,
      ...(messageRow.html_body ? { html: messageRow.html_body } : {}),
      ...(jobRow.idempotency_key ? { idempotencyKey: jobRow.idempotency_key } : {}),
    };
  } else {
    // Legacy inline payload path (kept for backwards compatibility with direct unit tests)
    payload = job.payload;
    transport = job.transport;

    if (env.TOWER_DB && job.jobId) {
      try {
        const claimNow = nowIso();
        const claimResult = await env.TOWER_DB.prepare(
          `UPDATE mail_send_jobs
           SET status = ?, attempts = attempts + 1, updated_at = ?
           WHERE id = ?
             AND status IN ('queued', 'retry_scheduled')
             AND (scheduled_at IS NULL OR scheduled_at <= ?)
             AND (next_attempt_at IS NULL OR next_attempt_at <= ?)`,
        )
          .bind(CLAIMED_OUTBOUND_STATE, claimNow, job.jobId, claimNow, claimNow)
          .run();

        const existing = await env.TOWER_DB.prepare(
          "SELECT id, message_id, status, attempts, max_attempts FROM mail_send_jobs WHERE id = ? LIMIT 1",
        )
          .bind(job.jobId)
          .first<{
            id: string;
            message_id: string | null;
            status: string;
            attempts: number;
            max_attempts: number;
          }>();

        if (existing) {
          if ((claimResult.meta?.changes ?? 0) !== 1) {
            msg.ack();
            return;
          }
          if (isOutboundMailState(existing.status)) {
            currentMailState = existing.status;
          }
          if (currentMailState !== CLAIMED_OUTBOUND_STATE) {
            msg.ack();
            return;
          }
          if (!resolvedMessageId && existing.message_id) {
            resolvedMessageId = existing.message_id;
          }
          currentAttempts = existing.attempts;
          maxAttempts = Math.max(1, existing.max_attempts || 5);
        }
      } catch (err) {
        console.error(
          JSON.stringify({
            event: "queue.outbound_mail.db_preflight_error",
            jobId: job.jobId,
            error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
          }),
        );
        msg.retry({ delaySeconds: clampRetryDelay(computeBackoffSeconds(msg.attempts)) });
        return;
      }
    }
  }

  // SEC-07: Dispatch-time suppression re-check right BEFORE calling any external mail transport.
  if (env.TOWER_DB) {
    const allRecipients = [
      ...payload.to,
      ...(payload.cc ?? []),
      ...(payload.bcc ?? []),
      ...(payload.envelopeRecipients ?? []),
    ];
    if (allRecipients.length > 0) {
      let suppressedEmails: Set<string>;
      try {
        const idpOpsRepo = new IdpOpsRepository(env.TOWER_DB);
        suppressedEmails = await idpOpsRepo.listActiveSuppressedEmails(
          allRecipients.map(extractNormalizedEmail),
        );
      } catch (err) {
        console.error(
          JSON.stringify({
            event: "queue.outbound_mail.suppression_check_error",
            jobId: job.jobId ?? null,
            messageId: resolvedMessageId,
            error: err instanceof Error ? err.message.slice(0, 200) : "Suppression lookup failed",
          }),
        );
        msg.retry({ delaySeconds: clampRetryDelay(computeBackoffSeconds(currentAttempts)) });
        return;
      }

      if (suppressedEmails.size > 0) {
        const filteredTo = payload.to.filter(
          (addr) => !suppressedEmails.has(extractNormalizedEmail(addr)),
        );
        const filteredCc = (payload.cc ?? []).filter(
          (addr) => !suppressedEmails.has(extractNormalizedEmail(addr)),
        );
        const filteredBcc = (payload.bcc ?? []).filter(
          (addr) => !suppressedEmails.has(extractNormalizedEmail(addr)),
        );
        const filteredEnvelope = payload.envelopeRecipients?.filter(
          (addr) => !suppressedEmails.has(extractNormalizedEmail(addr)),
        );
        const remainingCount =
          filteredEnvelope !== undefined
            ? filteredEnvelope.length
            : filteredTo.length + filteredCc.length + filteredBcc.length;

        if (remainingCount === 0) {
          const outcome = resolveOutboundOutcomeTransition(
            currentMailState,
            "RECIPIENTS_SUPPRESSED",
          );
          const persisted = await persistNonSentOutcomeOrRetry(
            msg,
            env.TOWER_DB,
            { jobId: job.jobId, messageId: resolvedMessageId },
            {
              jobStatus: outcome.jobStatus as "failed",
              messageStatus: outcome.messageStatus as "failed",
              lastError: ALL_RECIPIENTS_SUPPRESSED_ERROR,
              nextAttemptAt: null,
            },
            currentAttempts,
          );
          if (persisted) {
            console.info(
              JSON.stringify({
                event: "queue.outbound_mail.all_recipients_suppressed",
                jobId: job.jobId ?? null,
                messageId: resolvedMessageId,
                suppressedCount: suppressedEmails.size,
              }),
            );
            msg.ack();
          }
          return;
        }

        const { cc: _oldCc, bcc: _oldBcc, envelopeRecipients: _oldEnv, ...restPayload } = payload;
        payload = {
          ...restPayload,
          to: filteredTo,
          ...(filteredCc.length > 0 ? { cc: filteredCc } : {}),
          ...(filteredBcc.length > 0 ? { bcc: filteredBcc } : {}),
          ...(filteredEnvelope !== undefined ? { envelopeRecipients: filteredEnvelope } : {}),
        };
      }
    }
  }

  // Compose MIME after dispatch-time suppression filtering so raw headers & envelope match cleanly.
  if (recomposeHydratedMime) {
    try {
      const composedRaw = recomposeHydratedMime({
        to: [...payload.to],
        cc: [...(payload.cc ?? [])],
        bcc: [...(payload.bcc ?? [])],
      });
      payload = { ...payload, rawMime: composedRaw };
    } catch (err) {
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_PERMANENT_ERROR",
      );
      const persisted = await persistNonSentOutcomeOrRetry(
        msg,
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus as "failed",
          messageStatus: outcome.messageStatus as "failed",
          lastError:
            err instanceof Error
              ? `mime_compose_failed: ${err.message.slice(0, 256)}`
              : "mime_compose_failed",
        },
        currentAttempts,
      );
      if (persisted) {
        msg.ack();
      }
      return;
    }
  }

  let result: OutboundSendResult;
  try {
    result = await dispatchOutboundMail(payload, transport, env);
  } catch (err) {
    // Unexpected post-dispatch failure is ambiguous; never blindly auto-retry.
    const errorMessage =
      err instanceof Error ? err.message.slice(0, 200) : "Unknown transport error";
    const outcome = resolveOutboundOutcomeTransition(currentMailState, "PROVIDER_AMBIGUOUS_ERROR");
    await persistOutboundMailOutcome(
      env.TOWER_DB,
      { jobId: job.jobId, messageId: resolvedMessageId },
      {
        jobStatus: outcome.jobStatus,
        messageStatus: outcome.messageStatus,
        lastError: errorMessage,
      },
    );
    console.warn(
      JSON.stringify({
        event: "queue.outbound_mail.unknown_exception",
        jobId: job.jobId ?? null,
        messageId: resolvedMessageId,
        transport: transport.kind,
        error: errorMessage,
      }),
    );
    msg.ack();
    return;
  }

  switch (result.outcome) {
    case "sent": {
      const outcome = resolveOutboundOutcomeTransition(currentMailState, "PROVIDER_ACCEPTED");
      // Durable write: if D1 fails after provider acceptance, propagate the error instead of silently acking.
      await persistOutboundMailOutcome(
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus,
          messageStatus: outcome.messageStatus,
          providerMessageId: result.providerMessageId ?? null,
          lastError: null,
          nextAttemptAt: null,
        },
      );
      msg.ack();
      break;
    }
    case "permanent_failed": {
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_PERMANENT_ERROR",
      );
      const persisted = await persistNonSentOutcomeOrRetry(
        msg,
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus as "failed",
          messageStatus: outcome.messageStatus as "failed",
          lastError: result.errorMessage ?? result.errorCode ?? "Permanent delivery failure",
          nextAttemptAt: null,
        },
        currentAttempts,
      );
      if (persisted) {
        msg.ack();
      }
      break;
    }
    case "retryable_failed": {
      if (currentAttempts >= maxAttempts) {
        const outcome = resolveOutboundOutcomeTransition(
          currentMailState,
          "PROVIDER_PERMANENT_ERROR",
        );
        const persisted = await persistNonSentOutcomeOrRetry(
          msg,
          env.TOWER_DB,
          { jobId: job.jobId, messageId: resolvedMessageId },
          {
            jobStatus: outcome.jobStatus as "failed",
            messageStatus: outcome.messageStatus as "failed",
            lastError:
              result.errorMessage ??
              result.errorCode ??
              "Retry limit exhausted after transient delivery failure",
            nextAttemptAt: null,
          },
          currentAttempts,
        );
        if (persisted) {
          msg.ack();
        }
        break;
      }
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_RETRYABLE_ERROR",
      );
      const delaySeconds = clampRetryDelay(
        result.retryAfterSeconds ?? computeBackoffSeconds(currentAttempts),
      );
      const nextAttemptAt = new Date(Date.now() + delaySeconds * 1000).toISOString();
      const persisted = await persistNonSentOutcomeOrRetry(
        msg,
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus as "retry_scheduled",
          messageStatus: outcome.messageStatus as "queued",
          lastError: result.errorMessage ?? result.errorCode ?? "Retryable delivery failure",
          nextAttemptAt,
        },
        currentAttempts,
      );
      if (persisted) {
        msg.retry({ delaySeconds });
      }
      break;
    }
    case "unknown": {
      const outcome = resolveOutboundOutcomeTransition(
        currentMailState,
        "PROVIDER_AMBIGUOUS_ERROR",
      );
      // CRITICAL INVARIANT: Never blindly auto-retry ambiguous provider outcomes
      // (timeouts, 5xx, partial acceptance) to avoid duplicate email delivery.
      // Durable write: propagate D1 error instead of silently acking if outcome cannot be recorded.
      await persistOutboundMailOutcome(
        env.TOWER_DB,
        { jobId: job.jobId, messageId: resolvedMessageId },
        {
          jobStatus: outcome.jobStatus,
          messageStatus: outcome.messageStatus,
          lastError: result.errorMessage ?? result.errorCode ?? "Ambiguous provider outcome",
          nextAttemptAt: null,
        },
      );
      console.warn(
        JSON.stringify({
          event: "queue.outbound_mail.unknown_outcome",
          jobId: job.jobId ?? null,
          messageId: resolvedMessageId,
          transport: transport.kind,
          errorCode: result.errorCode ?? "unknown",
          httpStatus: result.httpStatus ?? null,
        }),
      );
      msg.ack();
      break;
    }
  }
}

async function resolveOtpSenderDomain(env: TowerRuntimeEnv): Promise<string> {
  const configured = env.TOWER_PRIMARY_DOMAIN?.trim();
  if (configured) {
    return configured;
  }
  if (env.TOWER_DB) {
    try {
      const domainRow = await env.TOWER_DB.prepare(
        "SELECT hostname FROM domains WHERE status = 'active' AND outbound_enabled = 1 ORDER BY created_at ASC LIMIT 1",
      ).first<{ hostname: string }>();
      if (domainRow?.hostname?.trim()) {
        return domainRow.hostname.trim();
      }
    } catch {
      // Fall back to default domain when lookup fails
    }
  }
  return "tower.local";
}

async function handleEmailOtpJob(
  msg: Message<unknown>,
  job: EmailOtpQueueJob,
  env: TowerRuntimeEnv,
): Promise<void> {
  if (job.expiresAt) {
    const expiryMs = Date.parse(job.expiresAt);
    if (Number.isFinite(expiryMs) && expiryMs <= Date.now()) {
      console.info(
        JSON.stringify({
          event: "queue.email_otp.expired_skipped",
          challengeId: job.challengeId ?? null,
        }),
      );
      msg.ack();
      return;
    }
  }

  let transportSpec: OutboundMailTransportSpec;
  if (env.TOWER_DB) {
    const resolved = await resolveTransportSpecFromDb(env.TOWER_DB, env, []);
    if (!resolved.ok) {
      // SEC-09: Never silently ack undeliverable email_otp messages when no outbound transport
      // is configured — retry with delay so queue max_retries surfaces the failure to DLQ.
      console.error(
        JSON.stringify({
          event: "queue.email_otp.transport_unavailable",
          challengeId: job.challengeId ?? null,
          attempts: msg.attempts ?? 1,
          errorCode: resolved.errorCode,
          errorMessage: resolved.errorMessage,
          action: "retry",
          delaySeconds: 60,
        }),
      );
      msg.retry({ delaySeconds: 60 });
      return;
    }
    transportSpec = resolved.spec;
  } else if (env.SEND_EMAIL) {
    transportSpec = { kind: "edge", config: { mode: "binding" } };
  } else {
    console.error(
      JSON.stringify({
        event: "queue.email_otp.no_transport_binding",
        challengeId: job.challengeId ?? null,
        attempts: msg.attempts ?? 1,
        action: "retry",
        delaySeconds: 60,
      }),
    );
    msg.retry({ delaySeconds: 60 });
    return;
  }

  const recipient = job.to.trim();
  const appName = env.TOWER_APP_NAME?.trim() || "Cockpit Tower";
  const senderDomain = await resolveOtpSenderDomain(env);
  const fromAddress = `no-reply@${senderDomain}`;
  const subject = job.subject?.trim() || `${appName} verification code`;
  const textBody =
    job.textBody?.trim() ||
    `Your ${appName} one-time verification code is ${job.code?.trim() ?? ""}. It expires in 10 minutes.`;

  let composedRaw: string;
  try {
    const composed = composeMimeMessage({
      from: { name: appName, address: fromAddress },
      to: [recipient],
      subject,
      text: textBody,
    });
    composedRaw = composed.raw;
  } catch (err) {
    console.error(
      JSON.stringify({
        event: "queue.email_otp.compose_failed",
        challengeId: job.challengeId ?? null,
        error: err instanceof Error ? err.message.slice(0, 200) : "MIME compose failed",
      }),
    );
    msg.ack();
    return;
  }

  const payload: OutboundSendPayload = {
    from: fromAddress,
    to: [recipient],
    subject,
    text: textBody,
    rawMime: composedRaw,
    ...(job.challengeId ? { idempotencyKey: `email_otp:${job.challengeId}` } : {}),
  };

  let result: OutboundSendResult;
  try {
    result = await dispatchOutboundMail(payload, transportSpec, env);
  } catch (err) {
    console.warn(
      JSON.stringify({
        event: "queue.email_otp.unknown_exception",
        challengeId: job.challengeId ?? null,
        transport: transportSpec.kind,
        error: err instanceof Error ? err.message.slice(0, 200) : "Unknown transport error",
      }),
    );
    msg.ack();
    return;
  }

  switch (result.outcome) {
    case "sent":
      console.info(
        JSON.stringify({
          event: "queue.email_otp.sent",
          challengeId: job.challengeId ?? null,
          transport: transportSpec.kind,
          providerMessageId: result.providerMessageId ?? null,
        }),
      );
      msg.ack();
      break;
    case "permanent_failed":
      console.error(
        JSON.stringify({
          event: "queue.email_otp.permanent_failed",
          challengeId: job.challengeId ?? null,
          transport: transportSpec.kind,
          errorCode: result.errorCode ?? "permanent_failed",
        }),
      );
      msg.ack();
      break;
    case "retryable_failed": {
      const attempts = msg.attempts ?? 1;
      if (attempts >= 5) {
        console.error(
          JSON.stringify({
            event: "queue.email_otp.retry_exhausted",
            challengeId: job.challengeId ?? null,
            transport: transportSpec.kind,
            errorCode: result.errorCode ?? "retryable_failed",
          }),
        );
        msg.ack();
      } else {
        const delaySeconds = clampRetryDelay(
          result.retryAfterSeconds ?? computeBackoffSeconds(attempts),
        );
        msg.retry({ delaySeconds });
      }
      break;
    }
    case "unknown":
      console.warn(
        JSON.stringify({
          event: "queue.email_otp.unknown_outcome",
          challengeId: job.challengeId ?? null,
          transport: transportSpec.kind,
          errorCode: result.errorCode ?? "unknown",
        }),
      );
      msg.ack();
      break;
  }
}

function broadcastJsonToSockets(
  sockets: WebSocket[],
  payload: unknown,
  exclude?: WebSocket,
): { delivered: number; failed: number } {
  const serialized = JSON.stringify(payload);
  let delivered = 0;
  let failed = 0;
  for (const socket of sockets) {
    if (exclude && socket === exclude) continue;
    try {
      socket.send(serialized);
      delivered += 1;
    } catch {
      failed += 1;
    }
  }
  return { delivered, failed };
}

function getWebSocketFrameByteLength(message: string | ArrayBuffer): number {
  return typeof message === "string" ? textEncoder.encode(message).byteLength : message.byteLength;
}

function readSocketAttachment(ws: WebSocket): Partial<UserSocketAttachment> | null {
  try {
    const raw = ws.deserializeAttachment();
    return isRecord(raw) ? (raw as Partial<UserSocketAttachment>) : null;
  } catch {
    return null;
  }
}

/**
 * SEC-16: Fail-closed session validation for hibernated UserRealtimeHub sockets.
 * Missing, unreadable, non-finite, or expired attachment metadata is treated as expired.
 */
function hasValidActiveSocketSession(ws: WebSocket, nowMs = Date.now()): boolean {
  const attachment = readSocketAttachment(ws);
  if (!attachment) return false;
  return (
    typeof attachment.expiresAt === "number" &&
    Number.isFinite(attachment.expiresAt) &&
    attachment.expiresAt > nowMs
  );
}

function handleHubSocketMessage(
  hubName: string,
  sockets: WebSocket[],
  ws: WebSocket,
  message: string | ArrayBuffer,
): void {
  if (getWebSocketFrameByteLength(message) > MAX_WS_FRAME_BYTES) {
    try {
      ws.close(1009, "Frame too large");
    } catch {
      // Socket already closed
    }
    return;
  }
  if (typeof message !== "string") {
    return;
  }
  if (message === "ping") {
    ws.send("pong");
    return;
  }
  try {
    const parsed = JSON.parse(message) as { type?: string; includeSelf?: boolean } & Record<
      string,
      unknown
    >;
    if (parsed.type === "ping") {
      ws.send(JSON.stringify({ type: "pong", hub: hubName, ts: new Date().toISOString() }));
      return;
    }
    const envelope = {
      ...parsed,
      hub: hubName,
      ts: new Date().toISOString(),
    };
    broadcastJsonToSockets(sockets, envelope, parsed.includeSelf ? undefined : ws);
  } catch {
    ws.send(JSON.stringify({ type: "error", code: "invalid_json", hub: hubName }));
  }
}

async function handleHubHttpRequest(
  hubName: string,
  ctx: DurableObjectState,
  request: Request,
  extraStatusFields?: Record<string, unknown>,
): Promise<Response> {
  const url = new URL(request.url);

  if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
    ctx.acceptWebSocket(server);
    return new Response(null, { status: 101, webSocket: client });
  }

  if (request.method === "POST" && url.pathname.endsWith("/broadcast")) {
    let payload: unknown;
    try {
      payload = await request.json();
    } catch {
      return Response.json({ error: "Invalid JSON broadcast payload" }, { status: 400 });
    }
    const result = broadcastJsonToSockets(ctx.getWebSockets(), {
      hub: hubName,
      ts: new Date().toISOString(),
      event: payload,
    });
    return Response.json({ ok: true, hub: hubName, ...result });
  }

  // Default / GET /status
  const activeSockets = ctx.getWebSockets().length;
  return Response.json({
    hub: hubName,
    activeSockets,
    ...extraStatusFields,
    timestamp: new Date().toISOString(),
  });
}

/**
 * Per-user realtime WebSocket hub (presence, active-tab push suppression, ordered replay).
 */
export class UserRealtimeHub extends DurableObject<TowerEnvBindings> {
  constructor(ctx: DurableObjectState, env: TowerEnvBindings) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      const userId = request.headers.get("X-Tower-User-Id")?.trim() ?? "";
      const sessionId = request.headers.get("X-Tower-Session-Id")?.trim() ?? "";
      const rawExpiresAt = request.headers.get("X-Tower-Session-Expires-At")?.trim() ?? "";
      const parsedExpiresAt = /^\d+$/.test(rawExpiresAt)
        ? Number.parseInt(rawExpiresAt, 10)
        : Date.parse(rawExpiresAt);

      if (!userId || !sessionId || !Number.isFinite(parsedExpiresAt)) {
        return Response.json(
          { error: "Missing internal session metadata for WebSocket upgrade" },
          { status: 401 },
        );
      }
      if (parsedExpiresAt <= Date.now()) {
        return Response.json({ error: "Session expired" }, { status: 401 });
      }

      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
      this.ctx.acceptWebSocket(server);
      const attachment: UserSocketAttachment = {
        userId,
        sessionId,
        expiresAt: parsedExpiresAt,
      };
      server.serializeAttachment(attachment);
      return new Response(null, { status: 101, webSocket: client });
    }

    if (request.method === "POST" && url.pathname.endsWith("/revoke-session")) {
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return Response.json({ error: "Invalid JSON revoke-session payload" }, { status: 400 });
      }
      const sessionId =
        isRecord(body) && typeof body.sessionId === "string" ? body.sessionId.trim() : "";
      if (!sessionId) {
        return Response.json({ error: "sessionId is required" }, { status: 400 });
      }
      let revokedSockets = 0;
      for (const socket of this.ctx.getWebSockets()) {
        const attachment = readSocketAttachment(socket);
        if (attachment?.sessionId === sessionId) {
          try {
            socket.close(WS_CLOSE_SESSION_EXPIRED, "Session revoked");
          } catch {
            // Socket already closed
          }
          revokedSockets += 1;
        }
      }
      return Response.json({
        ok: true,
        hub: "UserRealtimeHub",
        sessionId,
        revokedSockets,
      });
    }

    if (request.method === "POST" && url.pathname.endsWith("/broadcast")) {
      let payload: unknown;
      try {
        payload = await request.json();
      } catch {
        return Response.json({ error: "Invalid JSON broadcast payload" }, { status: 400 });
      }
      // SEC-16: Fail-closed session expiry enforcement on every connected socket before broadcasting.
      const nowMs = Date.now();
      const activeSockets: WebSocket[] = [];
      let expiredClosed = 0;
      for (const socket of this.ctx.getWebSockets()) {
        if (!hasValidActiveSocketSession(socket, nowMs)) {
          try {
            socket.close(WS_CLOSE_SESSION_EXPIRED, "Session expired");
          } catch {
            // Socket already closed
          }
          expiredClosed += 1;
          continue;
        }
        activeSockets.push(socket);
      }
      const result = broadcastJsonToSockets(activeSockets, {
        hub: "UserRealtimeHub",
        ts: new Date().toISOString(),
        event: payload,
      });
      return Response.json({ ok: true, hub: "UserRealtimeHub", ...result, expiredClosed });
    }

    return handleHubHttpRequest("UserRealtimeHub", this.ctx, request);
  }

  override webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): void {
    // SEC-16 / COST-09: Fail-closed session validation on every incoming client frame.
    if (!hasValidActiveSocketSession(ws)) {
      try {
        ws.close(WS_CLOSE_SESSION_EXPIRED, "Session expired");
      } catch {
        // Socket already closed
      }
      return;
    }

    // Reject oversized frames (> 16 KiB) immediately.
    if (getWebSocketFrameByteLength(message) > MAX_WS_FRAME_BYTES) {
      try {
        ws.close(1009, "Frame too large");
      } catch {
        // Socket already closed
      }
      return;
    }

    // Only control ping frames are handled on UserRealtimeHub; ignore non-control payloads safely.
    if (typeof message !== "string") {
      return;
    }
    if (message === "ping") {
      try {
        ws.send("pong");
      } catch {
        // Socket closed
      }
      return;
    }
    try {
      const parsed: unknown = JSON.parse(message);
      if (isRecord(parsed) && parsed.type === "ping") {
        ws.send(
          JSON.stringify({
            type: "pong",
            hub: "UserRealtimeHub",
            ts: new Date().toISOString(),
          }),
        );
      }
    } catch {
      // Ignore malformed or non-control payloads safely without broadcasting
    }
  }

  override webSocketClose(ws: WebSocket, code: number, reason: string): void {
    try {
      ws.close(code, reason);
    } catch {
      // Socket already closed
    }
  }

  override webSocketError(ws: WebSocket): void {
    try {
      ws.close(1011, "WebSocket error");
    } catch {
      // Socket already closed
    }
  }
}

/**
 * Per-channel / per-DM Durable Object for real-time team messaging & agent presence.
 */
export class ChatRoomHub extends DurableObject<TowerEnvBindings> {
  constructor(ctx: DurableObjectState, env: TowerEnvBindings) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  override async fetch(request: Request): Promise<Response> {
    return handleHubHttpRequest("ChatRoomHub", this.ctx, request);
  }

  override webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): void {
    handleHubSocketMessage("ChatRoomHub", this.ctx.getWebSockets(), ws, message);
  }

  override webSocketClose(ws: WebSocket, code: number, reason: string): void {
    try {
      ws.close(code, reason);
    } catch {
      // Socket already closed
    }
    broadcastJsonToSockets(this.ctx.getWebSockets(), {
      type: "presence.update",
      hub: "ChatRoomHub",
      activeSockets: this.ctx.getWebSockets().length,
      ts: new Date().toISOString(),
    });
  }

  override webSocketError(ws: WebSocket): void {
    try {
      ws.close(1011, "WebSocket error");
    } catch {
      // Socket already closed
    }
  }
}

/**
 * Singleton coordinator for rate-limit buckets, cron minute dedup, and quota reservations.
 */
export class DeploymentCoordinator extends DurableObject<TowerEnvBindings> {
  override async fetch(): Promise<Response> {
    return Response.json({
      coordinator: "DeploymentCoordinator",
      ok: true,
      timestamp: new Date().toISOString(),
    });
  }
}

/**
 * Per-meeting Durable Object coordinating Cloudflare RealtimeKit / SFU rooms and waiting rooms.
 */
export class MeetingRoomHub extends DurableObject<TowerEnvBindings> {
  constructor(ctx: DurableObjectState, env: TowerEnvBindings) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  override async fetch(request: Request): Promise<Response> {
    const participants = this.ctx.getWebSockets().length;
    return handleHubHttpRequest("MeetingRoomHub", this.ctx, request, { participants });
  }

  override webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): void {
    handleHubSocketMessage("MeetingRoomHub", this.ctx.getWebSockets(), ws, message);
  }

  override webSocketClose(ws: WebSocket, code: number, reason: string): void {
    try {
      ws.close(code, reason);
    } catch {
      // Socket already closed
    }
    broadcastJsonToSockets(this.ctx.getWebSockets(), {
      type: "meeting.participants",
      hub: "MeetingRoomHub",
      participants: this.ctx.getWebSockets().length,
      ts: new Date().toISOString(),
    });
  }

  override webSocketError(ws: WebSocket): void {
    try {
      ws.close(1011, "WebSocket error");
    } catch {
      // Socket already closed
    }
  }
}

export default {
  async fetch(request: Request, env: TowerEnvBindings, ctx: ExecutionContext): Promise<Response> {
    const runtimeEnv = env as TowerRuntimeEnv;
    const url = new URL(request.url);

    // Intercept authenticated WebSocket upgrades to /ws/user BEFORE Hono/Astro.
    if (
      url.pathname === "/ws/user" &&
      request.headers.get("Upgrade")?.toLowerCase() === "websocket"
    ) {
      if (!runtimeEnv.USER_REALTIME_HUB) {
        return Response.json({ error: "Realtime WebSocket hub is not bound" }, { status: 503 });
      }

      const origin = request.headers.get("Origin");
      if (origin) {
        try {
          if (new URL(origin).origin !== url.origin) {
            return Response.json({ error: "Cross-origin WebSocket rejected" }, { status: 403 });
          }
        } catch {
          return Response.json({ error: "Invalid Origin header" }, { status: 403 });
        }
      }

      const session = await resolveRealtimeSession(request, runtimeEnv);
      if (!session) {
        return Response.json(
          { error: "Authentication required", code: "AUTH_REQUIRED" },
          { status: 401 },
        );
      }

      const stub = runtimeEnv.USER_REALTIME_HUB.get(
        runtimeEnv.USER_REALTIME_HUB.idFromName(session.userId),
      );
      const internalHeaders = new Headers(request.headers);
      internalHeaders.set("X-Tower-User-Id", session.userId);
      internalHeaders.set("X-Tower-Session-Id", session.sessionId);
      internalHeaders.set("X-Tower-Session-Expires-At", String(session.expiresAt));
      return stub.fetch(
        new Request(request.url, {
          method: request.method,
          headers: internalHeaders,
        }),
      );
    }

    if (isReservedBackendPath(url.pathname)) {
      const api = getSharedTowerApi(env);
      return api.fetch(request, env, ctx);
    }
    return handle(request, env, ctx);
  },

  async email(message: ForwardableEmailMessage, env: TowerEnvBindings): Promise<void> {
    const runtimeEnv = env as TowerRuntimeEnv;

    if (!message.to?.includes("@")) {
      message.setReject("550 5.1.1 Missing or invalid recipient address");
      return;
    }

    if (typeof message.rawSize === "number" && message.rawSize > MAIL_LIMITS.maxRawMessageBytes) {
      message.setReject("552 5.3.4 Message exceeds maximum allowed size of 25 MiB");
      return;
    }

    if (!runtimeEnv.TOWER_DB) {
      message.setReject("451 4.3.0 Mail database temporarily unavailable");
      return;
    }

    // Resolve recipient mailbox in D1 FIRST before reading raw stream, parsing MIME, or touching R2.
    const mailbox = await resolveInboundMailbox(runtimeEnv.TOWER_DB, message.to);
    if (!mailbox) {
      message.setReject("550 5.1.1 Mailbox not found");
      return;
    }

    let rawBytes: Uint8Array;
    let parsed: ReturnType<typeof parseMimeMessage>;
    let sanitized: ReturnType<typeof sanitizeEmailHtml> | null;
    let auth: ReturnType<typeof parseTrustedAuthResults>;
    let spam: ReturnType<typeof scoreSpam>;

    try {
      rawBytes = await readStreamWithCap(message.raw, MAIL_LIMITS.maxRawMessageBytes);
      parsed = parseMimeMessage(rawBytes, {
        maxRawBytes: MAIL_LIMITS.maxRawMessageBytes,
      });

      sanitized = parsed.html ? sanitizeEmailHtml(parsed.html) : null;
      // NEW-SEC-02: Strict fail-closed Authentication-Results provenance. Default to
      // trustedSource: false unless TOWER_TRUSTED_AUTHSERV_ID is explicitly configured
      // and matches the edge header's authserv-id.
      const configuredTrustedAuthservIds = (runtimeEnv.TOWER_TRUSTED_AUTHSERV_ID ?? "")
        .split(",")
        .map((entry) => entry.trim().toLowerCase())
        .filter(Boolean);
      const edgeAuthHeader = message.headers.get("authentication-results");
      auth =
        edgeAuthHeader && configuredTrustedAuthservIds.length > 0
          ? parseTrustedAuthResults(edgeAuthHeader, {
              trustedSource: true,
              trustedAuthservId: configuredTrustedAuthservIds,
            })
          : parseTrustedAuthResults(
              edgeAuthHeader ?? parsed.headers["authentication-results"]?.[0] ?? null,
              {
                trustedSource: false,
              },
            );

      spam = scoreSpam({
        fromAddress: parsed.from?.address || message.from,
        replyToAddress: parsed.replyTo[0]?.address ?? null,
        subject: parsed.subject,
        text: parsed.text,
        html: sanitized?.html ?? null,
        attachmentFilenames: parsed.attachments.map((att) => att.filename),
        auth,
      });
    } catch (err) {
      if (err instanceof MimeError) {
        if (
          err.code === "RAW_TOO_LARGE" ||
          err.code === "ATTACHMENT_TOO_LARGE" ||
          err.code === "ATTACHMENTS_TOTAL_TOO_LARGE"
        ) {
          message.setReject(`552 5.3.4 ${err.message}`);
          return;
        }
        message.setReject(`550 5.6.0 Rejected malformed MIME message (${err.code})`);
        return;
      }
      message.setReject("550 5.6.0 Unable to process malformed inbound message");
      return;
    }

    const rfcMessageId =
      parsed.messageId?.trim() || message.headers.get("message-id")?.trim() || null;
    const rawSha256 = await sha256Hex(rawBytes);
    const dedupSeed = rfcMessageId ? `rfc:${rfcMessageId}` : `sha:${rawSha256}`;
    const dedupDigest = await sha256Hex(`${mailbox.id}:${dedupSeed}`);
    const messageId = `msg_in_${dedupDigest.slice(0, 24)}`;
    const deterministicRawKey = `obj/raw_${dedupDigest.slice(0, 32)}`;

    const mailRepo = new MailRepository(runtimeEnv.TOWER_DB);

    // NEW-COST-02: Single batched indexed lookup on idx_mail_messages_mailbox_rfc_id for
    // both inbound RFC Message-ID deduplication and parent thread resolution.
    const parentRefIds = [
      ...(parsed.inReplyTo ? [parsed.inReplyTo.trim()] : []),
      ...parsed.references.map((ref) => ref.trim()),
    ]
      .filter(Boolean)
      .slice(0, 10);
    const rfcLookupIds = [...(rfcMessageId ? [rfcMessageId] : []), ...parentRefIds];
    const matchedByRfc =
      rfcLookupIds.length > 0
        ? await mailRepo.findThreadStubsByRfcMessageIds(mailbox.id, rfcLookupIds)
        : [];

    const duplicateByRfc = rfcMessageId
      ? matchedByRfc.find((row) => row.rfcMessageId === rfcMessageId)
      : undefined;

    // Retry-safe idempotency check: skip duplicate R2 write & D1 insert if already persisted.
    const existingRow =
      duplicateByRfc !== undefined
        ? { id: duplicateByRfc.id, body_r2_key: duplicateByRfc.bodyR2Key }
        : await runtimeEnv.TOWER_DB.prepare(
            "SELECT id, body_r2_key FROM mail_messages WHERE id = ? LIMIT 1",
          )
            .bind(messageId)
            .first<{ id: string; body_r2_key: string | null }>();

    if (existingRow) {
      console.info(
        JSON.stringify({
          event: "email.inbound.duplicate_skipped",
          mailboxId: mailbox.id,
          messageId: existingRow.id,
          rfcMessageId,
          rawR2Key: existingRow.body_r2_key,
        }),
      );
      return;
    }

    const kekB64 = await resolveDeploymentKek(runtimeEnv);

    let storedRaw: PutEncryptedObjectResult | null = null;
    if (runtimeEnv.MAIL_BUCKET) {
      if (!kekB64) {
        message.setReject("451 4.3.0 Mail encryption key not configured");
        return;
      }
      let dekB64: string;
      try {
        dekB64 = await getOrClaimMailboxDek(mailRepo, mailbox, kekB64);
      } catch (err) {
        console.error(
          JSON.stringify({
            event: "email.inbound.dek_error",
            mailboxId: mailbox.id,
            error: err instanceof Error ? err.message.slice(0, 200) : "DEK resolution failed",
          }),
        );
        message.setReject("451 4.3.0 Unable to decrypt mailbox storage key");
        return;
      }

      const stores = createTowerObjectStores({
        MAIL_BUCKET: runtimeEnv.MAIL_BUCKET,
        ARCHIVE_BUCKET: runtimeEnv.ARCHIVE_BUCKET ?? runtimeEnv.MAIL_BUCKET,
        BACKUP_BUCKET: runtimeEnv.BACKUP_BUCKET ?? runtimeEnv.MAIL_BUCKET,
      });
      storedRaw = await stores.mail.putEncryptedObject(
        mailbox.id,
        dekB64,
        "raw_mime",
        rawBytes,
        "message/rfc822",
        {
          key: deterministicRawKey,
          customMetadata: {
            spamVerdict: spam.verdict,
            ...(rfcMessageId ? { messageId: rfcMessageId.slice(0, 256) } : {}),
          },
        },
      );
    }

    // Resolve thread from batched RFC parent lookup results (In-Reply-To prioritized over References).
    const rfcToThread = new Map<string, string>();
    for (const candidate of matchedByRfc) {
      if (candidate.rfcMessageId && !rfcToThread.has(candidate.rfcMessageId)) {
        rfcToThread.set(candidate.rfcMessageId, candidate.threadId);
      }
    }
    let threadId: string | undefined;
    for (const refId of parentRefIds) {
      const parentThreadId = rfcToThread.get(refId);
      if (parentThreadId) {
        threadId = parentThreadId;
        break;
      }
    }

    const fromAddress = (parsed.from?.address || message.from || "").trim().toLowerCase();
    const fromName = (parsed.from?.name || fromAddress.split("@")[0] || "Unknown Sender").trim();
    const toList =
      parsed.to.length > 0 ? parsed.to.map((addr) => addr.address) : [message.to.trim()];
    const ccList = parsed.cc.map((addr) => addr.address);
    const subject = parsed.subject || "(No subject)";
    const textBody = parsed.text || "";
    const status = spam.verdict === "spam" ? "spam" : "received";

    try {
      await mailRepo.insertMessage({
        id: messageId,
        mailboxId: mailbox.id,
        threadId: threadId ?? createId("thr"),
        rfcMessageId,
        inReplyTo: parsed.inReplyTo ?? null,
        references: parsed.references,
        direction: "inbound",
        status,
        fromName,
        fromAddress,
        to: toList,
        cc: ccList,
        replyTo: parsed.replyTo[0]?.address ?? null,
        subject,
        textBody,
        htmlBody: sanitized?.html ?? null,
        hasRemoteImages: sanitized?.hasRemoteImages ?? false,
        read: false,
        spamScore: spam.score,
        spamVerdict: spam.verdict,
        authSpf: normalizeAuthStatus(auth.spf),
        authDkim: normalizeAuthStatus(auth.dkim),
        authDmarc: normalizeAuthStatus(auth.dmarc),
      });

      if (storedRaw) {
        await runtimeEnv.TOWER_DB.prepare(
          "UPDATE mail_messages SET body_r2_key = ?, size_bytes = ?, updated_at = ? WHERE id = ?",
        )
          .bind(storedRaw.key, rawBytes.byteLength, nowIso(), messageId)
          .run();
      }
    } catch (err) {
      const errText = err instanceof Error ? err.message : "";
      if (errText.includes("UNIQUE")) {
        // Concurrent retry already persisted this exact deterministic message ID.
        return;
      }
      throw err;
    }

    // Best-effort realtime notification to connected tabs for the mailbox owner.
    if (runtimeEnv.USER_REALTIME_HUB) {
      try {
        const stub = runtimeEnv.USER_REALTIME_HUB.get(
          runtimeEnv.USER_REALTIME_HUB.idFromName(mailbox.ownerUserId),
        );
        await stub.fetch("https://user-hub.internal/broadcast", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            type: "mail.received",
            mailboxId: mailbox.id,
            messageId,
          }),
        });
      } catch {
        // Non-fatal: message is already durably persisted in D1/R2.
      }
    }

    console.info(
      JSON.stringify({
        event: "email.inbound.persisted",
        mailboxId: mailbox.id,
        messageId,
        rfcMessageId,
        verdict: spam.verdict,
        score: spam.score,
        attachments: parsed.attachments.length,
        strippedTrackingPixels: sanitized?.strippedTrackingPixels ?? 0,
        encryptedRawKey: storedRaw?.key ?? null,
        encryptedRawSha256: storedRaw?.sha256 ?? null,
      }),
    );
  },

  async queue(batch: MessageBatch<unknown>, env: TowerEnvBindings): Promise<void> {
    const runtimeEnv = env as TowerRuntimeEnv;
    const batchErrors: unknown[] = [];

    for (const msg of batch.messages) {
      try {
        if (isWebPushQueueJob(msg.body)) {
          await handleWebPushJob(msg, msg.body, env);
          continue;
        }

        if (isOutboundWebhookQueueJob(msg.body)) {
          await handleOutboundWebhookJob(msg, msg.body);
          continue;
        }

        if (isEmailOtpQueueJob(msg.body)) {
          await handleEmailOtpJob(msg, msg.body, runtimeEnv);
          continue;
        }

        if (isOutboundMailQueueJob(msg.body)) {
          await handleOutboundMailJob(msg, msg.body, runtimeEnv);
          continue;
        }

        // Unrecognized job payload: ack to avoid infinite poison-pill retries.
        msg.ack();
      } catch (err) {
        batchErrors.push(err);
      }
    }

    if (batchErrors.length === 1) {
      throw batchErrors[0];
    }
    if (batchErrors.length > 1) {
      throw new AggregateError(
        batchErrors,
        `Queue batch encountered ${batchErrors.length} durable processing errors`,
      );
    }
  },

  async scheduled(controller: ScheduledController, env: TowerEnvBindings): Promise<void> {
    const runtimeEnv = env as TowerRuntimeEnv;
    if (!runtimeEnv.TOWER_DB) {
      return;
    }

    const nowMs = controller.scheduledTime || Date.now();
    const cutoffIso = new Date(nowMs).toISOString();
    const prunedByTable: Record<string, number> = {};
    let totalPruned = 0;

    // NEW-COST-07: Bounded per-table pruning (LIMIT 500) across all expiring auth/idempotency tables.
    for (const table of SCHEDULED_PRUNE_TABLES) {
      try {
        const res = await runtimeEnv.TOWER_DB.prepare(
          `DELETE FROM ${table} WHERE id IN (SELECT id FROM ${table} WHERE expires_at < ? ORDER BY expires_at ASC LIMIT ?)`,
        )
          .bind(cutoffIso, MAINTENANCE_PRUNE_BATCH_LIMIT)
          .run();
        const pruned = res.meta?.changes ?? 0;
        prunedByTable[table] = pruned;
        totalPruned += pruned;
      } catch (err) {
        console.error(
          JSON.stringify({
            event: `scheduled.prune_${table}.error`,
            error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
          }),
        );
      }
    }

    if (totalPruned > 0) {
      console.info(
        JSON.stringify({
          event: "scheduled.maintenance.pruned",
          cron: controller.cron,
          cutoffIso,
          totalPruned,
          prunedByTable,
        }),
      );
    }

    // COST-04: 1. Transition stale 'sending' claims (5-minute cutoff, bounded LIMIT 50)
    // via OUTBOUND_MAIL_MACHINE (WORKER_INTERRUPTED -> 'unknown') on both mail_send_jobs and
    // mail_messages instead of blindly re-queuing to retry_scheduled, eliminating duplicate sends.
    const staleCutoffIso = new Date(nowMs - STALE_SENDING_CLAIM_MS).toISOString();
    let recoveredStaleClaims = 0;
    try {
      const staleClaims = await runtimeEnv.TOWER_DB.prepare(
        `SELECT id, message_id
         FROM mail_send_jobs
         WHERE status = ?
           AND provider_message_id IS NULL
           AND updated_at < ?
         ORDER BY updated_at ASC
         LIMIT ?`,
      )
        .bind(CLAIMED_OUTBOUND_STATE, staleCutoffIso, OUTBOX_SWEEP_BATCH_LIMIT)
        .all<{ id: string; message_id: string | null }>();

      if (staleClaims.results.length > 0) {
        const interruptedOutcome = resolveOutboundOutcomeTransition(
          CLAIMED_OUTBOUND_STATE,
          "WORKER_INTERRUPTED",
        );
        const statements: D1PreparedStatement[] = [];
        const jobStatementIndices: number[] = [];

        for (const row of staleClaims.results) {
          jobStatementIndices.push(statements.length);
          statements.push(
            runtimeEnv.TOWER_DB.prepare(
              `UPDATE mail_send_jobs
               SET status = ?,
                   last_error = ?,
                   next_attempt_at = NULL,
                   updated_at = ?
               WHERE id = ?
                 AND status = ?
                 AND provider_message_id IS NULL
                 AND updated_at < ?`,
            ).bind(
              interruptedOutcome.jobStatus,
              STALE_SENDING_UNKNOWN_ERROR,
              cutoffIso,
              row.id,
              CLAIMED_OUTBOUND_STATE,
              staleCutoffIso,
            ),
          );

          if (row.message_id) {
            statements.push(
              runtimeEnv.TOWER_DB.prepare(
                `UPDATE mail_messages
                 SET status = ?,
                     updated_at = ?,
                     version = version + 1
                 WHERE id = ?
                   AND status != 'deleted'
                   AND EXISTS (
                     SELECT 1
                     FROM mail_send_jobs
                     WHERE id = ?
                       AND status = ?
                       AND updated_at = ?
                   )`,
              ).bind(
                interruptedOutcome.messageStatus,
                cutoffIso,
                row.message_id,
                row.id,
                INTERRUPTED_OUTBOUND_STATE,
                cutoffIso,
              ),
            );
          }
        }

        const batchResults = await runtimeEnv.TOWER_DB.batch(statements);
        for (const idx of jobStatementIndices) {
          recoveredStaleClaims += batchResults[idx]?.meta?.changes ?? 0;
        }
      }
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "scheduled.outbox.stale_claim_recovery_error",
          error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
        }),
      );
    }

    // COST-04 / Pass 5: 2. Enqueue due retry_scheduled and queued jobs via two index-backed queries
    // against idx_mail_send_jobs_status_due (status, next_attempt_at, scheduled_at) with zero temp B-tree.
    let sweptJobs = 0;
    if (runtimeEnv.OUTBOUND_MAIL_QUEUE) {
      try {
        type DueJobRow = { id: string; message_id: string | null; mailbox_id: string };
        const [retryDue, queuedDue] = await Promise.all([
          runtimeEnv.TOWER_DB.prepare(
            `SELECT id, message_id, mailbox_id
             FROM mail_send_jobs
             WHERE status = 'retry_scheduled'
               AND next_attempt_at <= ?
             ORDER BY next_attempt_at ASC
             LIMIT ?`,
          )
            .bind(cutoffIso, OUTBOX_SWEEP_PER_STATUS_LIMIT)
            .all<DueJobRow>(),
          runtimeEnv.TOWER_DB.prepare(
            `SELECT id, message_id, mailbox_id
             FROM mail_send_jobs
             WHERE status = 'queued'
               AND next_attempt_at IS NULL
               AND (scheduled_at IS NULL OR scheduled_at <= ?)
             ORDER BY scheduled_at ASC
             LIMIT ?`,
          )
            .bind(cutoffIso, OUTBOX_SWEEP_PER_STATUS_LIMIT)
            .all<DueJobRow>(),
        ]);

        const dueJobs = [...retryDue.results, ...queuedDue.results];
        for (const row of dueJobs) {
          if (!row.message_id) continue;
          try {
            await runtimeEnv.OUTBOUND_MAIL_QUEUE.send({
              type: "outbound_mail",
              jobId: row.id,
              messageId: row.message_id,
              mailboxId: row.mailbox_id,
            });
            sweptJobs += 1;
          } catch (err) {
            console.error(
              JSON.stringify({
                event: "scheduled.outbox.enqueue_error",
                jobId: row.id,
                messageId: row.message_id,
                error: err instanceof Error ? err.message.slice(0, 200) : "Queue enqueue failed",
              }),
            );
          }
        }
      } catch (err) {
        console.error(
          JSON.stringify({
            event: "scheduled.outbox.sweep_query_error",
            error: err instanceof Error ? err.message.slice(0, 200) : "Unknown database error",
          }),
        );
      }
    }

    if (recoveredStaleClaims > 0 || sweptJobs > 0) {
      console.info(
        JSON.stringify({
          event: "scheduled.outbox.sweep",
          cron: controller.cron,
          cutoffIso,
          recoveredStaleClaims,
          sweptJobs,
        }),
      );
    }
  },
} satisfies ExportedHandler<TowerEnvBindings>;
