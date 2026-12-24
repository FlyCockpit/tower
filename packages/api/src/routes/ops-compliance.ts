import {
  addSuppressionSchema,
  createAnomalyRuleSchema,
  createBackupDownloadTicketSchema,
  createCalendarEventSchema,
  createDsarRequestSchema,
  createEdiscoveryCaseSchema,
  createEdiscoveryExportSchema,
  createEdiscoverySnapshotSchema,
  createMeetingSchema,
  createSiemDestinationSchema,
  createTransactionalCredentialSchema,
  freeBusyQuerySchema,
  isSafeHttpsUrl,
  isSafeWebhookUrl,
  moderateMeetingSchema,
  pruneCalendarRevisionsSchema,
  pushSubscriptionSchema,
  resolveFeedbackQuarantineSchema,
  resolveUnknownSendSchema,
  rsvpResponseSchema,
  transactionalSendSchema,
  updateBackupScheduleSchema,
  updateOutboundTransportSchema,
  updateWorkspaceSettingsSchema,
} from "@tower/contracts";
import {
  assertTransition,
  type BackupChunkSummary,
  type BackupTablesSnapshot,
  buildEdiscoveryNdjsonExport,
  type ChunkedBackupManifest,
  type CloudflareEmailBinding,
  canIssueParticipantMediaToken,
  compileSafeRegex,
  composeMimeMessage,
  computeAddressHmac,
  createItipCancel,
  createItipInvitation,
  createRealtimeKitProvider,
  type DeletionLedgerEntry,
  DLP_LIMITS,
  DLP_REVIEW_MACHINE,
  type DlpPolicy,
  type DlpReviewState,
  type DlpRule,
  type DlpVerdict,
  type DmarcAggregateReport,
  DmarcXmlError,
  deriveCanonicalWebhookEventId,
  deriveKekKey,
  type EncryptedBackupBundle,
  expandRruleOccurrences,
  exportDmarcCsv,
  finalizeChunkedBackupManifest,
  formatSiemNdjsonBatch,
  generateAuditCheckpointKeypair,
  generateIcalendar,
  hashPassword,
  type IcalRrule,
  importBackupAesKey,
  indexBackupChunkEnvelopes,
  isExcludedBackupTable,
  kickRealtimeParticipant,
  MAX_BACKUP_CHUNK_PLAINTEXT_BYTES,
  MEETING_ROOM_MACHINE,
  type MeetingRoomState,
  OUTBOUND_MAIL_MACHINE,
  openAesGcmText,
  openBackupChunk,
  PARTICIPANT_ADMISSION_MACHINE,
  type ParseProviderFeedbackOptions,
  type ParticipantAdmissionEvent,
  type ParticipantAdmissionState,
  parseDmarcAggregateXml,
  parseIcalendar,
  type RealtimeKitProviderConfig,
  replayDeletionLedger,
  resolveKekRing,
  rewrapKeyEnvelope,
  type SealedBackupChunk,
  type SealedEnvelope,
  SOFT_BOUNCE_SUPPRESSION_THRESHOLD,
  SOFT_BOUNCE_WINDOW_HOURS,
  scanOutboundDlp,
  sealAesGcm,
  sealBackupChunk,
  sendViaAwsSesV2,
  sendViaCloudflareEdge,
  sendViaResend,
  sha256Hex,
  signAuditCheckpoint,
  signBackupManifest,
  signDeletionLedger,
  signDeletionLedgerEntry,
  signSiemBatch,
  signWebhookPayload,
  startRealtimeRecording,
  stopRealtimeRecording,
  transcribeAudioWithWhisper,
  transition,
  UnsafeRegexError,
  verifyAndParseProviderFeedback,
  verifyAuditCheckpoint,
  verifyBackupManifestMac,
  verifyEncryptedBackupBundle,
  verifyPassword,
  verifyRealtimeKitWebhookSignature,
  verifySingleBackupChunk,
  WHISPER_MAX_AUDIO_BYTES,
  WHISPER_TRANSCRIPTION_MODEL,
} from "@tower/core";
import {
  type CalendarEventRecord,
  createId,
  type DlpPolicyRecord,
  DlpSelfApprovalError,
  EncryptedObjectIntegrityError,
  EncryptedObjectNotFoundError,
  EncryptedObjectStore,
  exportMessageAsEml,
  exportMessagesAsMboxrd,
  generateStorageDek,
  type IdpApplicationRecord,
  type MeetingRecordingRecord,
  type MeetingRoomRecord,
  type MeetingRoomWithParticipants,
  MemoryR2Bucket,
  nowIso,
  type OutboundTransportRecord,
  ProtectedAccountErasureError,
  PushEndpointOwnershipError,
  SendRateLimitExceededError,
  sanitizeDlqPayloadJson,
  type TowerEnvBindings,
} from "@tower/db";
import type { Context, Hono } from "hono";
import { z } from "zod";
import { authorizeChannelAccess } from "../chat-policy.ts";
import {
  type ActorContext,
  extractTrustedClientIp,
  generateOpaqueToken,
  getRoleRank,
  hasScope,
  isAdminOrOwner,
  isClientIpAllowed,
  mapAgentToView,
  mapChannelToView,
  mapChatMessageToView,
  mapEventToView,
  mapMailMessageToView,
  mapMeetingToView,
  readRequestTextWithLimit,
  requireInteractiveAdmin,
  requireInteractiveSession,
  resolveAuthorizedMailbox,
  TowerHttpError,
  type TowerRepositories,
  type TowerRuntime,
  unauthorizedResponse,
} from "../context.ts";
import { buildMemoryFallbackWorkspace } from "../fallback-preview.ts";
import { enforceAppPolicyForActor, serializeIdpAppView } from "./idp-scim.ts";
import {
  BodyStorageUnavailableError,
  checkOutboundSenderDomainAllowed,
  cleanupUnreferencedBodyKey,
  offloadBodyToR2IfNeeded,
} from "./mail-body-storage.ts";

const createDlpPolicyBodySchema = z.object({
  name: z.string().trim().min(1).max(120),
  scopeType: z.enum(["org", "domain", "mailbox"]).default("org"),
  scopeId: z.string().max(64).default(""),
  verdict: z.enum(["block", "require-approval", "warn", "allow"]).default("block"),
  priority: z.number().int().min(0).max(1000).default(100),
  rules: z.array(z.record(z.string(), z.unknown())).min(1).max(16),
});

const decideDlpReviewBodySchema = z.object({
  decision: z.enum(["approve", "approved", "reject", "rejected"]),
  reason: z.string().max(500).optional(),
  note: z.string().max(500).optional(),
});

const createRetentionBodySchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    scopeType: z.enum(["org", "domain", "mailbox"]).default("org"),
    scopeId: z.string().max(64).default(""),
    targetKind: z.enum(["general", "spam_trash", "all_mail", "spam_and_trash"]).default("general"),
    retainDays: z.number().int().min(1).max(36_500),
    enabled: z.boolean().default(true),
  })
  .superRefine((data, ctx) => {
    const isGeneral = data.targetKind === "general" || data.targetKind === "all_mail";
    if (isGeneral && data.retainDays < 30) {
      ctx.addIssue({
        code: "custom",
        message: "General mail retention rules must retain messages for at least 30 days",
        path: ["retainDays"],
      });
    }
  });

const createLegalHoldBodySchema = z.object({
  name: z.string().trim().min(1).max(160),
  scopeType: z.enum(["org", "mailbox", "query", "message"]).default("mailbox"),
  scopeId: z.string().max(128).default(""),
  queryText: z.string().max(4096).nullable().optional(),
  reason: z.string().trim().min(3).max(1000),
});

const createTransportBodySchema = z.object({
  name: z.string().trim().min(1).max(120),
  kind: z.enum(["edge_email", "aws_ses", "resend", "edge", "ses"]),
  config: z.record(z.string(), z.unknown()).default({}),
  secretRef: z.string().max(128).nullable().optional(),
  isDefault: z.boolean().default(false),
  dataResidencyAccepted: z.boolean().default(false),
});

const createWebhookBodySchema = z.object({
  url: z.string().url().max(2048),
  events: z.array(z.string().min(1).max(64)).min(1).max(16),
  includeBody: z.boolean().default(false),
  mailboxId: z.string().max(64).nullable().optional(),
});

const extendedCreateMeetingSchema = createMeetingSchema.extend({
  passcode: z.string().trim().min(1).max(128).optional(),
  transcriptionEnabled: z.boolean().optional(),
  scheduledEndAt: z.string().trim().min(1).max(64).nullable().optional(),
});

const extendedModerateMeetingSchema = z.union([
  moderateMeetingSchema,
  z.object({
    action: z.enum(["enable_transcription", "disable_transcription"]),
    targetParticipantId: z.string().min(1).max(128).optional(),
    reason: z.string().max(200).optional(),
  }),
]);

const transcribeRecordingBodySchema = z.object({
  language: z.string().trim().min(2).max(16).optional(),
  prompt: z.string().trim().max(500).optional(),
});

const leaveMeetingBodySchema = z.object({
  participantId: z.string().trim().min(1).max(128).optional(),
  guestToken: z.string().trim().min(10).max(256).optional(),
});

const mintMeetingTokenBodySchema = z.object({
  displayName: z.string().trim().min(1).max(120).optional(),
  role: z.enum(["host", "cohost", "participant", "guest"]).optional(),
  passcode: z.string().max(128).optional(),
  audioMuted: z.boolean().optional(),
  videoMuted: z.boolean().optional(),
});

const guestJoinMeetingBodySchema = z.object({
  displayName: z.string().trim().min(2, "Display name must be at least 2 characters").max(80),
  audioMuted: z.boolean().default(false),
  videoMuted: z.boolean().default(false),
  passcode: z.string().max(128).optional(),
  guestToken: z.string().min(10).max(256).optional(),
});

const verifyBackupBodySchema = z
  .object({
    backupId: z.string().min(1).max(128).optional(),
    key: z.string().min(1).max(256).optional(),
    bundle: z.record(z.string(), z.unknown()).optional(),
  })
  .refine((data) => Boolean(data.backupId || data.key || data.bundle), {
    message: "Provide backupId, key, or bundle to verify",
  });

const createCalendarBodySchema = z.object({
  mailboxId: z.string().min(1).max(64).nullable().optional(),
  name: z.string().trim().min(1).max(120),
  color: z
    .string()
    .regex(/^#[0-9a-fA-F]{6}$/)
    .default("#4f46e5"),
  timezone: z.string().trim().min(1).max(64).default("UTC"),
  defaultPrivacy: z.enum(["default", "public", "private", "busy-only"]).default("default"),
});

const updateCalendarBodySchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  color: z
    .string()
    .regex(/^#[0-9a-fA-F]{6}$/)
    .optional(),
  timezone: z.string().trim().min(1).max(64).optional(),
  defaultPrivacy: z.enum(["default", "public", "private", "busy-only"]).optional(),
});

const upsertCalendarGrantBodySchema = z.object({
  granteeType: z.enum(["user", "group"]).default("user"),
  granteeId: z.string().trim().min(1).max(64),
  permission: z.enum(["freebusy", "read", "write"]),
});

const extendedCreateCalendarEventSchema = createCalendarEventSchema.extend({
  calendarId: z.string().min(1).max(64).optional(),
  allDay: z.boolean().default(false),
  timezone: z.string().trim().min(1).max(64).default("UTC"),
  rrule: z.string().max(512).nullable().optional(),
  recurrenceRule: z.string().max(512).nullable().optional(),
  privacy: z.enum(["default", "public", "private", "busy-only"]).default("default"),
  hideGuestList: z.boolean().default(false),
});

const patchCalendarEventBodySchema = z.object({
  etag: z.string().min(1).max(128).optional(),
  title: z.string().trim().min(1).max(160).optional(),
  startsAt: z.string().min(1).max(64).optional(),
  endsAt: z.string().min(1).max(64).optional(),
  allDay: z.boolean().optional(),
  timezone: z.string().trim().min(1).max(64).optional(),
  rrule: z.string().max(512).nullable().optional(),
  recurrenceRule: z.string().max(512).nullable().optional(),
  location: z.string().max(240).optional(),
  description: z.string().max(4000).optional(),
  privacy: z.enum(["default", "public", "private", "busy-only"]).optional(),
  attendees: z
    .array(
      z.union([
        z.string().email(),
        z.object({
          email: z.string().email(),
          status: z.enum(["accepted", "tentative", "declined", "pending"]).default("pending"),
        }),
      ]),
    )
    .max(50)
    .optional(),
  hideGuestList: z.boolean().optional(),
  exdates: z.array(z.string().min(1).max(64)).max(200).optional(),
  attachVideoMeeting: z.boolean().optional(),
});

const testTransportBodySchema = z.object({
  to: z.string().email().max(254).optional(),
  dryRun: z.boolean().default(true),
});

const releaseSuppressionBodySchema = z.object({
  justification: z.string().trim().min(3).max(500),
  optInConfirmed: z.boolean().optional(),
});

const reviewDmarcQuarantineBodySchema = z.object({
  status: z.enum(["rejected", "accepted"]).optional(),
  decision: z.enum(["reject", "accept", "rejected", "accepted"]).optional(),
});

const createTransactionalAccountBodySchema = z.object({
  name: z.string().trim().min(1).max(120),
  ownerUserId: z.string().min(1).max(64).optional(),
  approvedFrom: z.array(z.string().email().max(254)).max(50).optional(),
  approvedFromAddresses: z.array(z.string().email().max(254)).max(50).optional(),
  transportId: z.string().min(1).max(64).nullable().optional(),
  transportOverrideId: z.string().min(1).max(64).nullable().optional(),
  rateLimitPerMinute: z.number().int().min(1).max(100_000).optional(),
  perMinuteRecipientQuota: z.number().int().min(1).max(100_000).optional(),
  dailyQuota: z.number().int().min(1).max(10_000_000).optional(),
  dailyRecipientQuota: z.number().int().min(1).max(10_000_000).optional(),
  disabled: z.boolean().optional(),
});

const updateTransactionalAccountBodySchema = createTransactionalAccountBodySchema
  .omit({ ownerUserId: true })
  .partial()
  .extend({
    status: z.enum(["active", "suspended"]).optional(),
  });

const updateWebhookBodySchema = z.object({
  url: z.string().url().max(2048).optional(),
  events: z.array(z.string().min(1).max(64)).min(1).max(16).optional(),
  includeBody: z.boolean().optional(),
  mailboxId: z.string().max(64).nullable().optional(),
  enabled: z.boolean().optional(),
});

const releaseHoldBodySchema = z.object({
  disposition: z.string().trim().min(1).max(500).optional(),
  reason: z.string().trim().min(1).max(1000).optional(),
});

const rotateKekBodySchema = z.object({
  fromVersion: z.string().trim().min(1).max(64).optional(),
  toVersion: z.string().trim().min(1).max(64).optional(),
});

const updateEdiscoveryCaseBodySchema = z.object({
  status: z.enum(["open", "sealed", "closed"]),
});

const updateSecurityAlertBodySchema = z.object({
  status: z.enum(["open", "acknowledged", "resolved"]),
});

const restoreBackupBodySchema = z
  .object({
    backupId: z.string().min(1).max(128).optional(),
    key: z.string().min(1).max(256).optional(),
    mode: z.enum(["dry_run", "isolated"]).default("dry_run"),
  })
  .refine((data) => Boolean(data.backupId || data.key), {
    message: "Provide backupId or key to restore",
  });

const MAX_BRANDING_LOGO_BYTES = 2 * 1024 * 1024;
const BRANDING_LOGO_SANDBOX_CSP = "default-src 'none'; sandbox";

const SUPPORTED_FEEDBACK_PROVIDERS = new Set([
  "ses",
  "aws_ses",
  "sns",
  "resend",
  "svix",
  "standard_webhooks",
]);

const SAFE_SQLITE_TABLE_NAME = /^[a-z][a-z0-9_]*$/;
const BACKUP_EXPORT_DEFAULT_PAGE_SIZE = 250;
const BACKUP_EXPORT_TABLE_PAGE_SIZES: Readonly<Record<string, number>> = {
  mail_messages: 25,
  mail_attachments: 100,
};

function getBackupExportPageSize(tableName: string): number {
  return BACKUP_EXPORT_TABLE_PAGE_SIZES[tableName] ?? BACKUP_EXPORT_DEFAULT_PAGE_SIZE;
}

const PROVIDER_WEBHOOK_MAX_BYTES = 262_144;
const WORKSPACE_DIRECTORY_LIMIT = 50;

const TRANSPORT_SECRET_KEYS = new Set([
  "webhookSecret",
  "apiKey",
  "apiToken",
  "secretAccessKey",
  "sessionToken",
  "password",
  "webhook_secret",
  "api_key",
  "api_token",
  "secret_access_key",
  "session_token",
]);

const TRANSPORT_SECRET_KEYS_LOWER = new Set([
  "webhooksecret",
  "webhook_secret",
  "apikey",
  "api_key",
  "apitoken",
  "api_token",
  "secretaccesskey",
  "secret_access_key",
  "sessiontoken",
  "session_token",
  "password",
]);

const TRANSPORT_CREDENTIAL_KEYS_LOWER = new Set([
  "apikey",
  "api_key",
  "apitoken",
  "api_token",
  "secretaccesskey",
  "secret_access_key",
  "sessiontoken",
  "session_token",
  "password",
]);

const TRANSPORT_WEBHOOK_SECRET_KEYS_LOWER = new Set(["webhooksecret", "webhook_secret"]);

function isTransportSecretKey(key: string): boolean {
  return TRANSPORT_SECRET_KEYS.has(key) || TRANSPORT_SECRET_KEYS_LOWER.has(key.toLowerCase());
}

function splitTransportConfigAndSecrets(config: Record<string, unknown>): {
  cleanConfig: Record<string, unknown>;
  secrets: Record<string, string>;
} {
  const cleanConfig: Record<string, unknown> = {};
  const secrets: Record<string, string> = {};
  for (const [key, value] of Object.entries(config)) {
    if (isTransportSecretKey(key)) {
      if (typeof value === "string" && value.trim().length > 0) {
        secrets[key] = value.trim();
      }
      continue;
    }
    cleanConfig[key] = value;
  }
  return { cleanConfig, secrets };
}

async function unwrapTransportSecrets(
  runtime: TowerRuntime,
  transport: OutboundTransportRecord,
): Promise<Record<string, string>> {
  const secrets: Record<string, string> = {};
  for (const [key, value] of Object.entries(transport.config)) {
    if (isTransportSecretKey(key) && typeof value === "string" && value.trim().length > 0) {
      secrets[key] = value.trim();
    }
  }
  if (transport.secretEnvelopeJson && transport.secretEnvelopeJson.trim().length > 0) {
    try {
      const encKey = await runtime.getEncryptionKey();
      const envelope = JSON.parse(transport.secretEnvelopeJson) as SealedEnvelope;
      const plaintext = await openAesGcmText(encKey, envelope, `transport:${transport.id}`);
      const parsed = JSON.parse(plaintext) as Record<string, unknown>;
      for (const [key, value] of Object.entries(parsed)) {
        if (typeof value === "string" && value.trim().length > 0) {
          secrets[key] = value.trim();
        }
      }
    } catch {
      // Ignore undecryptable envelope during non-critical metadata inspection
    }
  }
  return secrets;
}

async function redactTransportForResponse(
  runtime: TowerRuntime,
  transport: OutboundTransportRecord,
) {
  const { cleanConfig } = splitTransportConfigAndSecrets(transport.config);
  const secrets = await unwrapTransportSecrets(runtime, transport);
  const hasWebhookSecret = Object.entries(secrets).some(
    ([k, v]) => TRANSPORT_WEBHOOK_SECRET_KEYS_LOWER.has(k.toLowerCase()) && v.length > 0,
  );
  const hasCredentials =
    Boolean(transport.secretRef && transport.secretRef.trim().length > 0) ||
    Object.entries(secrets).some(
      ([k, v]) => TRANSPORT_CREDENTIAL_KEYS_LOWER.has(k.toLowerCase()) && v.length > 0,
    );

  return {
    id: transport.id,
    name: transport.name,
    kind: transport.kind,
    config: cleanConfig,
    secretRef: transport.secretRef,
    hasWebhookSecret,
    hasCredentials,
    isDefault: transport.isDefault,
    enabled: transport.enabled,
    dataResidencyAccepted: transport.dataResidencyAccepted,
    createdAt: transport.createdAt,
    updatedAt: transport.updatedAt,
  };
}

async function listVisibleMeetingRooms(
  repos: TowerRepositories,
  actor: ActorContext,
  limit: number,
): Promise<MeetingRoomWithParticipants[]> {
  if (isAdminOrOwner(actor)) {
    return repos.cal.listMeetingRooms({ limit });
  }
  const safeLimit = Math.min(Math.max(limit, 1), 100);
  const { results } = await repos.db
    .prepare(
      `SELECT DISTINCT m.id
       FROM meeting_rooms m
       LEFT JOIN meeting_participants p
         ON p.meeting_id = m.id AND p.user_id = ? AND p.left_at IS NULL
       WHERE m.host_user_id = ? OR p.id IS NOT NULL
       ORDER BY m.created_at DESC
       LIMIT ?`,
    )
    .bind(actor.user.id, actor.user.id, safeLimit)
    .all<{ id: string }>();

  const rooms: MeetingRoomWithParticipants[] = [];
  for (const row of results) {
    const full = await repos.cal.getMeetingRoomById(row.id);
    if (full) rooms.push(full);
  }
  return rooms;
}

interface OutboundMailQueueBinding {
  send(message: {
    type: "outbound_mail";
    jobId: string;
    messageId: string;
    mailboxId: string;
  }): Promise<void>;
}

function getOutboundMailQueue(env: TowerEnvBindings): OutboundMailQueueBinding | null {
  const candidate = (env as Record<string, unknown>).OUTBOUND_MAIL_QUEUE;
  if (
    candidate &&
    typeof candidate === "object" &&
    "send" in candidate &&
    typeof (candidate as { send?: unknown }).send === "function"
  ) {
    return candidate as OutboundMailQueueBinding;
  }
  return null;
}

function sendRateLimitRetryAfter(window: "minute" | "hour" | "day"): string {
  return window === "minute" ? "60" : window === "hour" ? "3600" : "86400";
}

interface QueueSendBinding {
  send(message: unknown): Promise<void>;
}

function getQueueBinding(env: TowerEnvBindings, name: string): QueueSendBinding | null {
  const candidate = (env as Record<string, unknown>)[name];
  if (
    candidate &&
    typeof candidate === "object" &&
    "send" in candidate &&
    typeof (candidate as { send?: unknown }).send === "function"
  ) {
    return candidate as QueueSendBinding;
  }
  return null;
}

function getWebhookQueue(env: TowerEnvBindings): QueueSendBinding | null {
  return getQueueBinding(env, "WEBHOOK_QUEUE");
}

function readEnvString(env: TowerEnvBindings, key: string): string | undefined {
  const value = (env as Record<string, unknown>)[key];
  if (typeof value === "string" && value.trim().length > 0) {
    return value.trim();
  }
  return undefined;
}

const fallbackBackupBuckets = new WeakMap<TowerRuntime, R2Bucket>();
const fallbackMailBuckets = new WeakMap<TowerRuntime, R2Bucket>();

/**
 * Returns the raw R2 backup bucket, failing closed (`null`) when `TOWER_DB` is bound
 * in production without an explicit `BACKUP_BUCKET` binding (NEW-SEC-01).
 */
function getRawBackupBucket(runtime: TowerRuntime): R2Bucket | null {
  const env = runtime.getEnv();
  if (env.BACKUP_BUCKET) return env.BACKUP_BUCKET;
  if (env.TOWER_DB) {
    return null;
  }
  let fallback = fallbackBackupBuckets.get(runtime);
  if (!fallback) {
    fallback = new MemoryR2Bucket();
    fallbackBackupBuckets.set(runtime, fallback);
  }
  return fallback;
}

function getRawMailBucket(runtime: TowerRuntime): R2Bucket | null {
  const env = runtime.getEnv();
  if (env.MAIL_BUCKET) return env.MAIL_BUCKET;
  if (env.TOWER_DB) {
    return null;
  }
  let fallback = fallbackMailBuckets.get(runtime);
  if (!fallback) {
    fallback = new MemoryR2Bucket();
    fallbackMailBuckets.set(runtime, fallback);
  }
  return fallback;
}

function sniffRasterImageMime(
  bytes: Uint8Array,
): "image/png" | "image/jpeg" | "image/gif" | "image/webp" | null {
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    return "image/png";
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "image/jpeg";
  }
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38
  ) {
    return "image/gif";
  }
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return "image/webp";
  }
  return null;
}

function normalizeCalendarPrivacy(
  value: "default" | "public" | "private" | "busy-only" | undefined,
): "default" | "public" | "private" | undefined {
  if (value === undefined) return undefined;
  return value === "busy-only" ? "default" : value;
}

type CalendarEffectiveAccess = "owner" | "write" | "read" | "freebusy" | "none";

function rankCalendarAccess(perm: string): number {
  if (perm === "owner") return 4;
  if (perm === "write") return 3;
  if (perm === "read") return 2;
  if (perm === "freebusy") return 1;
  return 0;
}

function hasCalendarCollectionGrant(
  actor: ActorContext,
  calendarId: string,
  required: "read" | "write",
): boolean {
  if (actor.collectionGrants === null) return true;
  const candidateKeys = [calendarId, `calendar:${calendarId}`];
  for (const key of candidateKeys) {
    const grant = actor.collectionGrants[key];
    if (required === "read" && (grant === "read" || grant === "write")) {
      return true;
    }
    if (required === "write" && grant === "write") {
      return true;
    }
  }
  return false;
}

function getCalendarCollectionGrantCap(
  actor: ActorContext,
  calendarId: string,
): CalendarEffectiveAccess | null {
  if (actor.collectionGrants === null) return null;
  const candidateKeys = [calendarId, `calendar:${calendarId}`];
  let best: CalendarEffectiveAccess = "none";
  for (const key of candidateKeys) {
    const grant = actor.collectionGrants[key];
    if (grant === "write") return "write";
    if (grant === "read") best = "read";
  }
  return best;
}

async function resolveCalendarAccessLevel(
  repos: TowerRepositories,
  actor: ActorContext,
  calendarId: string,
): Promise<CalendarEffectiveAccess> {
  const cal = await repos.cal.getCalendarById(calendarId);
  if (!cal) return "none";

  let dbLevel: CalendarEffectiveAccess = "none";
  if (cal.ownerUserId === actor.user.id) {
    dbLevel = "owner";
  } else {
    const grants = await repos.cal.listCalendarGrants(calendarId);
    let bestRank = 0;
    const pickBetter = (perm: string) => {
      if (perm === "write" || perm === "read" || perm === "freebusy") {
        const r = rankCalendarAccess(perm);
        if (r > bestRank) {
          bestRank = r;
          dbLevel = perm;
        }
      }
    };

    for (const grant of grants) {
      if (grant.granteeType === "user" && grant.granteeId === actor.user.id) {
        pickBetter(grant.permission);
      }
    }

    const groupGrants = grants.filter((g) => g.granteeType === "group");
    if (groupGrants.length > 0 && bestRank < rankCalendarAccess("write")) {
      const { results } = await repos.db
        .prepare("SELECT group_id FROM scim_group_members WHERE user_id = ?")
        .bind(actor.user.id)
        .all<{ group_id: string }>();
      const memberGroupIds = new Set(results.map((r) => r.group_id));
      for (const grant of groupGrants) {
        if (memberGroupIds.has(grant.granteeId)) {
          pickBetter(grant.permission);
        }
      }
    }
  }

  const grantCap = getCalendarCollectionGrantCap(actor, calendarId);
  if (grantCap !== null) {
    if (grantCap === "none") return "none";
    if (dbLevel === "none") return "none";
    return rankCalendarAccess(dbLevel) <= rankCalendarAccess(grantCap) ? dbLevel : grantCap;
  }

  return dbLevel;
}

function parseRruleStringToIcal(rrule: string | null | undefined): IcalRrule | undefined {
  const trimmed = rrule?.trim().replace(/^RRULE:/i, "") ?? "";
  if (!trimmed) return undefined;
  try {
    const synthetic = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "BEGIN:VEVENT",
      "UID:parse-rrule@tower.local",
      "DTSTART:20260101T000000Z",
      "DTEND:20260101T010000Z",
      `RRULE:${trimmed}`,
      "END:VEVENT",
      "END:VCALENDAR",
    ].join("\r\n");
    return parseIcalendar(synthetic).events[0]?.rrule;
  } catch {
    return undefined;
  }
}

function computeRsvpExpiresAt(eventEndsAt: string): string {
  const endMs = Date.parse(eventEndsAt);
  if (Number.isFinite(endMs)) {
    return new Date(endMs + 30 * 86_400_000).toISOString();
  }
  return new Date(Date.now() + 90 * 86_400_000).toISOString();
}

function buildCalendarEventRevisionIcs(
  event: CalendarEventRecord,
  options: { sequence?: number; status?: "CONFIRMED" | "TENTATIVE" | "CANCELLED" } = {},
): string {
  const rrule = parseRruleStringToIcal(event.rrule);
  return generateIcalendar({
    events: [
      {
        uid: event.uid,
        summary: event.title,
        description: event.description,
        location: event.location,
        dtstart: event.startsAt,
        dtend: event.endsAt,
        allDay: event.allDay,
        tzid: event.timezone || "UTC",
        sequence: options.sequence ?? 0,
        status: options.status ?? "CONFIRMED",
        ...(rrule ? { rrule } : {}),
        ...(event.exdates.length > 0 ? { exdates: event.exdates } : {}),
        attendees: event.attendees.map((att) => ({
          email: att.email,
          partstat:
            att.status === "accepted"
              ? "ACCEPTED"
              : att.status === "declined"
                ? "DECLINED"
                : att.status === "tentative"
                  ? "TENTATIVE"
                  : "NEEDS-ACTION",
        })),
      },
    ],
  });
}

function isSuperAdminOrOwner(actor: ActorContext): boolean {
  const role = actor.user.role as string;
  return role === "super_admin" || role === "owner";
}

function canInvestigateEdiscoveryCase(
  actor: ActorContext,
  edCase: { investigatorUserIds: string[] },
): boolean {
  if (edCase.investigatorUserIds.length === 0) return true;
  if (isSuperAdminOrOwner(actor)) return true;
  return edCase.investigatorUserIds.includes(actor.user.id);
}

function redactThirdPartyEmailsInString(text: string, subjectEmail: string): string {
  const normalizedSubject = subjectEmail.trim().toLowerCase();
  return text.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, (match) =>
    match.toLowerCase() === normalizedSubject ? match : "[redacted-third-party]",
  );
}

function redactThirdPartyEmailsInRecord(
  record: Record<string, unknown>,
  subjectEmail: string,
): Record<string, unknown> {
  const normalizedSubject = subjectEmail.trim().toLowerCase();
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    if (typeof value === "string") {
      if (key === "from_address" || key === "email") {
        out[key] =
          value.trim().toLowerCase() === normalizedSubject ? value : "[redacted-third-party]";
      } else if (key === "to_json" || key === "cc_json") {
        try {
          const arr = JSON.parse(value) as unknown;
          if (Array.isArray(arr)) {
            out[key] = JSON.stringify(
              arr.map((entry) =>
                typeof entry === "string" && entry.trim().toLowerCase() !== normalizedSubject
                  ? "[redacted-third-party]"
                  : entry,
              ),
            );
          } else {
            out[key] = redactThirdPartyEmailsInString(value, normalizedSubject);
          }
        } catch {
          out[key] = redactThirdPartyEmailsInString(value, normalizedSubject);
        }
      } else {
        out[key] = redactThirdPartyEmailsInString(value, normalizedSubject);
      }
    } else if (Array.isArray(value)) {
      out[key] = value.map((item) =>
        typeof item === "string" ? redactThirdPartyEmailsInString(item, normalizedSubject) : item,
      );
    } else {
      out[key] = value;
    }
  }
  return out;
}

async function getOrCreateAuditCheckpointKeypair(
  runtime: TowerRuntime,
  repos: TowerRepositories,
): Promise<{ kid: string; publicKeyB64: string; privateKeyB64: string }> {
  const encKey = await runtime.getEncryptionKey();
  const row = await repos.db
    .prepare(
      `SELECT kid, public_jwk_json, private_key_envelope_json
       FROM idp_signing_keys
       WHERE use = 'audit_checkpoint' AND status = 'active'
       ORDER BY created_at DESC LIMIT 1`,
    )
    .first<{
      kid: string;
      public_jwk_json: string;
      private_key_envelope_json: string;
    }>();

  if (row) {
    try {
      const envObj = JSON.parse(row.private_key_envelope_json) as SealedEnvelope;
      const privateKeyB64 = await openAesGcmText(encKey, envObj, `audit_checkpoint_key:${row.kid}`);
      const pubMeta = JSON.parse(row.public_jwk_json) as { publicKeyB64?: string };
      if (pubMeta.publicKeyB64 && privateKeyB64) {
        return { kid: row.kid, publicKeyB64: pubMeta.publicKeyB64, privateKeyB64 };
      }
    } catch {
      // KEK rotated or key unreadable; generate a fresh checkpoint signing keypair
    }
  }

  const generated = await generateAuditCheckpointKeypair();
  const kid = createId("ack");
  const sealed = await sealAesGcm(
    encKey,
    "kek_v1",
    generated.privateKeyB64,
    `audit_checkpoint_key:${kid}`,
  );
  const now = nowIso();
  await repos.db
    .prepare(
      `INSERT INTO idp_signing_keys (
        id, kid, use, algorithm, public_jwk_json, private_key_envelope_json,
        status, not_before, created_at
      ) VALUES (?, ?, 'audit_checkpoint', ?, ?, ?, 'active', ?, ?)`,
    )
    .bind(
      createId("isk"),
      kid,
      generated.algorithm,
      JSON.stringify({ publicKeyB64: generated.publicKeyB64, algorithm: generated.algorithm }),
      JSON.stringify(sealed),
      now,
      now,
    )
    .run();

  return {
    kid,
    publicKeyB64: generated.publicKeyB64,
    privateKeyB64: generated.privateKeyB64,
  };
}

async function computeHmacHex(secret: string, data: Uint8Array): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const copy = new Uint8Array(new ArrayBuffer(data.byteLength));
  copy.set(data);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, copy));
  return Array.from(sig)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function canAccessCalendar(
  repos: TowerRepositories,
  actor: ActorContext,
  calendarId: string,
  required: "freebusy" | "read" | "write",
): Promise<boolean> {
  const level = await resolveCalendarAccessLevel(repos, actor, calendarId);
  return rankCalendarAccess(level) >= rankCalendarAccess(required);
}

function projectCalendarEventForViewer(
  evt: CalendarEventRecord,
  actor: ActorContext,
  options: { isOwnerOrOrganizer: boolean; isReadOnlyGrantee: boolean },
) {
  const view = mapEventToView(evt);
  if (evt.privacy === "private" && options.isReadOnlyGrantee) {
    return {
      ...view,
      title: "Private event",
      location: "",
      description: "",
      attendees: [],
      meetingId: null,
      meetingUrl: null,
    };
  }
  if (evt.hideGuestList && !options.isOwnerOrOrganizer) {
    const viewerEmail = actor.user.email.trim().toLowerCase();
    return {
      ...view,
      attendees: view.attendees.filter((a) => a.email.trim().toLowerCase() === viewerEmail),
    };
  }
  return view;
}

function adaptStoredDlpPoliciesForCalendar(records: DlpPolicyRecord[]): DlpPolicy[] {
  const adapted: DlpPolicy[] = [];
  for (const rec of records) {
    if (!rec.enabled) continue;
    const rules: DlpRule[] = [];
    for (let i = 0; i < rec.rules.length; i++) {
      const raw = rec.rules[i] as Record<string, unknown> | null;
      if (!raw || typeof raw !== "object") continue;
      const id = String(raw.id ?? `${rec.id}_r${i}`);
      const verdict = (raw.action ?? raw.verdict ?? rec.verdict) as DlpVerdict;
      const kind = String(raw.type ?? raw.matcher ?? "");

      if (kind === "credit_card" || kind === "luhn_credit_card") {
        rules.push({ id, type: "credit_card", action: verdict });
      } else if (kind === "iban") {
        rules.push({ id, type: "iban", action: verdict });
      } else if (kind === "literal" && typeof raw.pattern === "string") {
        rules.push({
          id,
          type: "literal",
          pattern: raw.pattern,
          caseSensitive: Boolean(raw.caseSensitive),
          action: verdict,
        });
      } else if (
        (kind === "regex" || kind === "bounded_regex") &&
        typeof raw.pattern === "string"
      ) {
        rules.push({ id, type: "regex", pattern: raw.pattern, action: verdict });
      } else if (kind === "recipient_domain") {
        const domains = Array.isArray(raw.domains)
          ? raw.domains.map(String)
          : typeof raw.pattern === "string"
            ? raw.pattern
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean)
            : [];
        if (domains.length > 0) {
          rules.push({ id, type: "recipient_domain", domains, action: verdict });
        }
      } else if (kind === "attachment_extension" || kind === "extension") {
        const extensions = Array.isArray(raw.extensions)
          ? raw.extensions.map(String)
          : typeof raw.pattern === "string"
            ? raw.pattern
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean)
            : [];
        if (extensions.length > 0) {
          rules.push({ id, type: "attachment_extension", extensions, action: verdict });
        }
      }
    }
    if (rules.length > 0) {
      adapted.push({
        id: rec.id,
        name: rec.name,
        enabled: true,
        rules,
      });
    }
  }
  return adapted;
}

async function revokeMeetingHubUser(
  env: TowerEnvBindings,
  meetingId: string,
  userId: string | null | undefined,
): Promise<void> {
  if (!userId) return;
  const hub = (env as Record<string, unknown>).MEETING_ROOM_HUB as
    | DurableObjectNamespace
    | undefined;
  if (!hub || typeof hub.idFromName !== "function" || typeof hub.get !== "function") {
    return;
  }
  try {
    const stub = hub.get(hub.idFromName(meetingId));
    await stub.fetch("https://meeting-hub.internal/revoke-user", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ userId }),
    });
  } catch {
    // Best-effort realtime revocation; D1 participant state is already updated
  }
}

async function broadcastMeetingHubEvent(
  env: TowerEnvBindings,
  meetingId: string,
  payload: Record<string, unknown>,
): Promise<void> {
  const hub = (env as Record<string, unknown>).MEETING_ROOM_HUB as
    | DurableObjectNamespace
    | undefined;
  if (!hub || typeof hub.idFromName !== "function" || typeof hub.get !== "function") {
    return;
  }
  try {
    const stub = hub.get(hub.idFromName(meetingId));
    await stub.fetch("https://meeting-hub.internal/broadcast", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        meetingId,
        ...payload,
      }),
    });
  } catch {
    // Best-effort realtime broadcast; D1 state is already persisted
  }
}

async function broadcastChatHubEvent(
  env: TowerEnvBindings,
  channelId: string,
  payload: Record<string, unknown>,
): Promise<void> {
  const hub = (env as Record<string, unknown>).CHAT_ROOM_HUB as DurableObjectNamespace | undefined;
  if (!hub || typeof hub.idFromName !== "function" || typeof hub.get !== "function") {
    return;
  }
  try {
    const stub = hub.get(hub.idFromName(channelId));
    await stub.fetch("https://chat-room-hub.internal/broadcast", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    });
  } catch {
    // Best-effort realtime broadcast; D1 state is already persisted
  }
}

const postMeetingMessageBodySchema = z.object({
  body: z.string().trim().min(1).max(4000),
  guestToken: z.string().trim().min(16).max(256).optional(),
});

function summarizeMeetingChatChannel(channel: {
  id: string;
  slug: string;
  name: string;
  kind: "public" | "private" | "dm";
}) {
  return {
    id: channel.id,
    slug: channel.slug,
    name: channel.name,
    kind: channel.kind,
  };
}

function collectMeetingChatScope(
  room: MeetingRoomWithParticipants,
  extraWorkspaceUserId?: string | null,
  callerIsGuest = false,
): { workspaceUserIds: string[]; hasGuest: boolean } {
  const workspaceSet = new Set<string>();
  if (room.hostUserId) {
    workspaceSet.add(room.hostUserId);
  }
  let hasGuest = callerIsGuest;
  for (const participant of room.participants) {
    if (participant.admissionState !== "admitted" && participant.admissionState !== "left") {
      continue;
    }
    if (participant.userId) {
      workspaceSet.add(participant.userId);
    } else if (participant.role === "guest") {
      hasGuest = true;
    }
  }
  if (extraWorkspaceUserId) {
    workspaceSet.add(extraWorkspaceUserId);
  }
  return {
    workspaceUserIds: [...workspaceSet],
    hasGuest,
  };
}

async function isDmChannelSafeForMeeting(
  repos: TowerRepositories,
  channelId: string,
  workspaceUserIds: string[],
  hasGuest: boolean,
): Promise<boolean> {
  if (hasGuest) return false;
  const memberIds = new Set(await repos.chat.listChannelMemberUserIds(channelId));
  if (memberIds.size !== 2) return false;
  return workspaceUserIds.every((uid) => memberIds.has(uid));
}

async function createDedicatedMeetingChatChannel(
  repos: TowerRepositories,
  room: MeetingRoomWithParticipants,
  workspaceUserIds: string[],
) {
  const baseSlugPart =
    room.id
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 36) || "room";
  let slug = `meeting-${baseSlugPart}`;
  if (await repos.chat.getChannelBySlug(slug)) {
    const suffix = generateOpaqueToken("m", 4)
      .replace(/[^a-z0-9]/gi, "")
      .slice(0, 6)
      .toLowerCase();
    slug = `meeting-${baseSlugPart}-${suffix}`;
  }
  const channelName = room.title.trim().slice(0, 80) || "Meeting Chat";
  const created = await repos.chat.createChannel({
    slug,
    name: channelName,
    kind: "private",
    topic: `Meeting chat · ${channelName}`,
    description: `Persistent conversation for meeting "${channelName}".`,
    createdBy: room.hostUserId,
  });
  for (const uid of workspaceUserIds) {
    if (uid === room.hostUserId) continue;
    await repos.chat.addChannelMember(created.id, uid, "member");
  }
  return created;
}

async function findOrCreateDirectMessageForMeeting(
  repos: TowerRepositories,
  room: MeetingRoomWithParticipants,
  userAId: string,
  userBId: string,
) {
  const existing = await repos.chat.findDirectMessageChannelBetween(userAId, userBId);
  if (existing) return existing;

  const [userA, userB] = await Promise.all([
    repos.auth.getUserById(userAId),
    repos.auth.getUserById(userBId),
  ]);
  const sortedIds = [userAId, userBId].sort();
  const pairHash = (await sha256Hex(`${sortedIds[0]}:${sortedIds[1]}`)).slice(0, 12);
  let slug = `dm-${pairHash}`;
  if (await repos.chat.getChannelBySlug(slug)) {
    const suffix = generateOpaqueToken("d", 4)
      .replace(/[^a-z0-9]/gi, "")
      .slice(0, 6)
      .toLowerCase();
    slug = `dm-${pairHash}-${suffix}`;
  }
  const dmName =
    `${userA?.displayName?.trim() || "Member"} & ${userB?.displayName?.trim() || "Member"}`.slice(
      0,
      80,
    );
  const created = await repos.chat.createChannel({
    slug,
    name: dmName,
    kind: "dm",
    topic: "",
    description: "",
    createdBy: room.hostUserId,
  });
  for (const uid of sortedIds) {
    if (uid === room.hostUserId) continue;
    await repos.chat.addChannelMember(created.id, uid, "member");
  }
  return created;
}

async function syncMeetingChannelMemberForAdmittedUser(
  repos: TowerRepositories,
  room: Pick<MeetingRoomRecord, "channelId" | "hostUserId">,
  userId: string | null | undefined,
): Promise<void> {
  if (!room.channelId || !userId) return;
  const channel = await repos.chat.getChannelById(room.channelId);
  if (!channel || channel.archived) return;
  // Auto-add admitted workspace participants only to dedicated private meeting channels (never mutate DMs)
  if (channel.kind === "private" && channel.slug.startsWith("meeting-")) {
    await repos.chat.addChannelMember(
      channel.id,
      userId,
      userId === room.hostUserId ? "owner" : "member",
    );
  }
}

async function ensureMeetingChatChannel(
  repos: TowerRepositories,
  room: MeetingRoomWithParticipants,
  extraWorkspaceUserId?: string | null,
  callerIsGuest = false,
) {
  const { workspaceUserIds, hasGuest } = collectMeetingChatScope(
    room,
    extraWorkspaceUserId,
    callerIsGuest,
  );

  if (room.channelId) {
    const existing = await repos.chat.getChannelById(room.channelId);
    if (existing && !existing.archived) {
      if (existing.kind === "dm") {
        const dmSafe = await isDmChannelSafeForMeeting(
          repos,
          existing.id,
          workspaceUserIds,
          hasGuest,
        );
        if (dmSafe) {
          return existing;
        }
        // DM privacy guard: a 3rd workspace user or external guest is now part of this meeting.
        // Never leak prior DM history — switch this meeting to a dedicated private meeting channel.
        const dedicated = await createDedicatedMeetingChatChannel(repos, room, workspaceUserIds);
        const swapped = await repos.cal.setMeetingRoomChannelId(room.id, dedicated.id, {
          onlyIfCurrentChannelId: existing.id,
        });
        if (!swapped.updated && swapped.channelId && swapped.channelId !== dedicated.id) {
          const winner = await repos.chat.getChannelById(swapped.channelId);
          if (winner && winner.kind !== "dm") {
            if (winner.kind === "private" && winner.slug.startsWith("meeting-")) {
              for (const uid of workspaceUserIds) {
                await repos.chat.addChannelMember(
                  winner.id,
                  uid,
                  uid === room.hostUserId ? "owner" : "member",
                );
              }
            }
            return winner;
          }
        }
        return dedicated;
      }

      if (existing.kind === "private" && existing.slug.startsWith("meeting-")) {
        for (const uid of workspaceUserIds) {
          await repos.chat.addChannelMember(
            existing.id,
            uid,
            uid === room.hostUserId ? "owner" : "member",
          );
        }
      }
      return existing;
    }
  }

  // Lazy creation on first message: reuse/create 1:1 DM for 2-user workspace-only meetings;
  // otherwise create a dedicated private meeting channel.
  let candidate =
    !hasGuest && workspaceUserIds.length === 2 && workspaceUserIds[0] && workspaceUserIds[1]
      ? await findOrCreateDirectMessageForMeeting(
          repos,
          room,
          workspaceUserIds[0],
          workspaceUserIds[1],
        )
      : await createDedicatedMeetingChatChannel(repos, room, workspaceUserIds);

  const claimed = await repos.cal.setMeetingRoomChannelId(room.id, candidate.id, {
    onlyIfCurrentChannelId: room.channelId ?? null,
  });
  if (!claimed.updated && claimed.channelId && claimed.channelId !== candidate.id) {
    const winner = await repos.chat.getChannelById(claimed.channelId);
    if (winner && !winner.archived) {
      if (winner.kind === "dm") {
        const winnerSafe = await isDmChannelSafeForMeeting(
          repos,
          winner.id,
          workspaceUserIds,
          hasGuest,
        );
        if (winnerSafe) {
          candidate = winner;
        }
      } else {
        if (winner.kind === "private" && winner.slug.startsWith("meeting-")) {
          for (const uid of workspaceUserIds) {
            await repos.chat.addChannelMember(
              winner.id,
              uid,
              uid === room.hostUserId ? "owner" : "member",
            );
          }
        }
        candidate = winner;
      }
    }
  }

  return candidate;
}

async function loadOutboundTransportById(
  repos: TowerRepositories,
  id: string,
): Promise<OutboundTransportRecord | null> {
  const all = await repos.ops.listOutboundTransports();
  return all.find((t) => t.id === id) ?? null;
}

function canReviewDlp(actor: ActorContext): boolean {
  return (
    isAdminOrOwner(actor) ||
    actor.user.role === "dlp_reviewer" ||
    actor.user.role === "compliance_manager"
  );
}

function canManageCompliance(actor: ActorContext): boolean {
  return isAdminOrOwner(actor) || actor.user.role === "compliance_manager";
}

function canManageHolds(actor: ActorContext): boolean {
  return (
    isAdminOrOwner(actor) ||
    actor.user.role === "compliance_manager" ||
    actor.user.role === "hold_manager"
  );
}

function canManageDsar(actor: ActorContext): boolean {
  return (
    isAdminOrOwner(actor) ||
    actor.user.role === "compliance_manager" ||
    actor.user.role === "dsar_operator"
  );
}

function hasDsarWriteScope(actor: ActorContext): boolean {
  const rawScopes = actor.scopes as Set<string>;
  return (
    rawScopes.has("compliance:write") ||
    hasScope(actor, "compliance:review") ||
    (actor.user.role === "dsar_operator" && requireInteractiveSession(actor))
  );
}

function canExecuteDsarErasure(actor: ActorContext): boolean {
  if (!requireInteractiveSession(actor)) return false;
  const roleOk =
    isSuperAdminOrOwner(actor) ||
    actor.user.role === "compliance_manager" ||
    actor.user.role === "dsar_operator";
  if (!roleOk) return false;
  return hasDsarWriteScope(actor);
}

async function checkProtectedDsarErasureTarget(
  repos: TowerRepositories,
  actor: ActorContext,
  targetEmail: string,
  targetUserId?: string | null,
): Promise<{ allowed: true } | { allowed: false; reason: string; error: string }> {
  let resolvedUserId = targetUserId ?? null;
  if (!resolvedUserId) {
    const row = await repos.db
      .prepare("SELECT id FROM users WHERE lower(email) = ?")
      .bind(targetEmail.trim().toLowerCase())
      .first<{ id: string }>();
    resolvedUserId = row?.id ?? null;
  }
  if (!resolvedUserId) return { allowed: true };

  const targetUser = await repos.db
    .prepare("SELECT id, role, disabled, is_bootstrap_admin FROM users WHERE id = ?")
    .bind(resolvedUserId)
    .first<{
      id: string;
      role: string;
      disabled: number;
      is_bootstrap_admin: number;
    }>();
  if (!targetUser) return { allowed: true };

  if (targetUser.is_bootstrap_admin === 1) {
    return {
      allowed: false,
      reason: "bootstrap_admin_protected",
      error: "Bootstrap administrator account cannot be erased via DSAR",
    };
  }

  if (
    (targetUser.role === "super_admin" || targetUser.role === "owner") &&
    targetUser.disabled === 0
  ) {
    const activeSuperAdmins = await repos.db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM users WHERE role IN ('super_admin', 'owner') AND disabled = 0",
      )
      .first<{ cnt: number }>();
    if (Number(activeSuperAdmins?.cnt ?? 0) <= 1) {
      return {
        allowed: false,
        reason: "last_super_admin_protected",
        error: "Cannot erase the last active super_admin account via DSAR",
      };
    }
  }

  const callerRank = getRoleRank(actor.user.role);
  const targetRank = getRoleRank(targetUser.role);
  if (callerRank < targetRank) {
    return {
      allowed: false,
      reason: "caller_rank_below_target",
      error: "Caller role rank is lower than target user role rank",
    };
  }

  return { allowed: true };
}

const MAX_MEETING_PARTICIPANTS = 100;
const GUEST_JOIN_RATE_WINDOW_MS = 5 * 60 * 1000;
const GUEST_JOIN_RATE_MAX_ATTEMPTS = 20;
const MAX_BUFFERED_BACKUP_DOWNLOAD_BYTES = 32 * 1024 * 1024;

const createBackupDownloadTicketBodySchema = createBackupDownloadTicketSchema.extend({
  password: z.string().min(1).max(256).optional(),
});

function encodeBackupTicketMeta(sessionId: string, authGeneration: number): string {
  const bytes = new TextEncoder().encode(`${sessionId}:${authGeneration}`);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decodeBackupTicketMeta(
  rawTicket: string,
): { sessionId: string; authGeneration: number } | null {
  if (!rawTicket.startsWith("bdt_")) return null;
  const dotIdx = rawTicket.indexOf(".");
  if (dotIdx <= 4) return null;
  const encoded = rawTicket.slice(4, dotIdx);
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) return null;
  try {
    const pad = encoded.length % 4 === 0 ? "" : "=".repeat(4 - (encoded.length % 4));
    const binary = atob(encoded.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    const decoded = new TextDecoder().decode(bytes);
    const sep = decoded.lastIndexOf(":");
    if (sep < 0) return null;
    const sessionId = decoded.slice(0, sep);
    const authGeneration = Number.parseInt(decoded.slice(sep + 1), 10);
    if (!Number.isSafeInteger(authGeneration) || authGeneration < 0) return null;
    return { sessionId, authGeneration };
  } catch {
    return null;
  }
}

function canManageTransactional(actor: ActorContext): boolean {
  return isAdminOrOwner(actor) || actor.user.role === "mail_admin";
}

function nextKekVersionLabel(current: string): string {
  const match = /^(.*?)(\d+)$/.exec(current.trim());
  if (match?.[1] !== undefined && match[2] !== undefined) {
    const num = Number.parseInt(match[2], 10);
    if (Number.isSafeInteger(num)) {
      return `${match[1]}${num + 1}`;
    }
  }
  return `${current.trim() || "kek_v"}_2`;
}

function decodeBase64ToBytes(raw: string): Uint8Array<ArrayBuffer> | null {
  try {
    const cleaned = raw.replace(/^data:[^;]+;base64,/, "").replace(/\s+/g, "");
    const binary = atob(cleaned);
    const out = new Uint8Array(new ArrayBuffer(binary.length));
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

async function readBrandingLogoBytes(
  c: Context,
): Promise<
  { ok: true; bytes: Uint8Array<ArrayBuffer> } | { ok: false; status: 400 | 413; error: string }
> {
  const declaredLen = c.req.header("content-length");
  if (declaredLen) {
    const parsedLen = Number.parseInt(declaredLen, 10);
    // Allow small overhead for multipart/JSON wrapper
    if (Number.isFinite(parsedLen) && parsedLen > MAX_BRANDING_LOGO_BYTES * 2) {
      return { ok: false, status: 413, error: "Logo payload exceeds 2 MiB limit" };
    }
  }

  const contentType = (c.req.header("content-type") ?? "").toLowerCase();
  if (contentType.includes("multipart/form-data")) {
    const form = await c.req.formData().catch(() => null);
    if (!form) return { ok: false, status: 400, error: "Invalid multipart form data" };
    const file = form.get("file") ?? form.get("logo");
    if (!file || typeof file === "string") {
      return { ok: false, status: 400, error: "Missing logo file upload field" };
    }
    if (file.size > MAX_BRANDING_LOGO_BYTES) {
      return { ok: false, status: 413, error: "Logo exceeds maximum size of 2 MiB" };
    }
    const buf = await file.arrayBuffer();
    if (buf.byteLength === 0) {
      return { ok: false, status: 400, error: "Logo file is empty" };
    }
    const bytes = new Uint8Array(new ArrayBuffer(buf.byteLength));
    bytes.set(new Uint8Array(buf));
    return { ok: true, bytes };
  }

  if (contentType.includes("application/json")) {
    const body = (await c.req.json().catch(() => null)) as {
      dataBase64?: unknown;
      base64?: unknown;
      logoBase64?: unknown;
    } | null;
    const rawB64 =
      typeof body?.dataBase64 === "string"
        ? body.dataBase64
        : typeof body?.base64 === "string"
          ? body.base64
          : typeof body?.logoBase64 === "string"
            ? body.logoBase64
            : null;
    if (!rawB64) {
      return { ok: false, status: 400, error: "Missing base64 image payload (dataBase64)" };
    }
    const decoded = decodeBase64ToBytes(rawB64);
    if (!decoded || decoded.byteLength === 0) {
      return { ok: false, status: 400, error: "Invalid base64 image payload" };
    }
    if (decoded.byteLength > MAX_BRANDING_LOGO_BYTES) {
      return { ok: false, status: 413, error: "Logo exceeds maximum size of 2 MiB" };
    }
    return { ok: true, bytes: decoded };
  }

  const rawBuf = await c.req.arrayBuffer().catch(() => null);
  if (!rawBuf || rawBuf.byteLength === 0) {
    return { ok: false, status: 400, error: "Logo image body is empty" };
  }
  if (rawBuf.byteLength > MAX_BRANDING_LOGO_BYTES) {
    return { ok: false, status: 413, error: "Logo exceeds maximum size of 2 MiB" };
  }
  const bytes = new Uint8Array(new ArrayBuffer(rawBuf.byteLength));
  bytes.set(new Uint8Array(rawBuf));
  return { ok: true, bytes };
}

type AdmitMeetingParticipantResult =
  | {
      ok: true;
      admissionState: "admitted" | "waiting";
      role: "host" | "cohost" | "participant" | "guest";
      participantId: string;
      isHost: boolean;
      guestToken?: string;
    }
  | {
      ok: false;
      status: 403 | 409 | 429;
      error: string;
      code?: string;
    };

/**
 * Unified meeting admission policy shared by BOTH authenticated `/meetings/:id/token`
 * and session-less `/meetings/:id/guest-join`: enforces `MEETING_ROOM_MACHINE`,
 * `PARTICIPANT_ADMISSION_MACHINE`, room lock, passcode verification, host/existing admission,
 * per-participant guest tokens (no display-name admission inheritance), and waiting-room gating (SEC-08).
 */
async function admitMeetingParticipant(input: {
  repos: TowerRepositories;
  room: MeetingRoomRecord & { participants?: MeetingRoomWithParticipants["participants"] };
  actor: ActorContext | null;
  displayName: string;
  requestedRole?: "host" | "cohost" | "participant" | "guest";
  passcode?: string;
  guestToken?: string;
  audioMuted?: boolean;
  videoMuted?: boolean;
}): Promise<AdmitMeetingParticipantResult> {
  const { repos, room, actor } = input;
  if (room.status !== "live") {
    const startTransition = transition(
      MEETING_ROOM_MACHINE,
      room.status as MeetingRoomState,
      "START",
    );
    if (!startTransition.ok) {
      return { ok: false, status: 409, error: "Meeting has already ended" };
    }
  }

  if (!actor && !room.allowGuests) {
    return { ok: false, status: 403, error: "Guest access is disabled for this room" };
  }

  // SEC-08: Guest rejoin/poll strictly by per-participant opaque guestToken hash (NEVER displayName)
  if (!actor && input.guestToken) {
    const tokenHash = await sha256Hex(input.guestToken);
    const existingGuest = await repos.cal.findParticipantByGuestTokenHash(room.id, tokenHash);
    if (!existingGuest || existingGuest.leftAt !== null) {
      return { ok: false, status: 403, error: "Invalid or expired guest admission token" };
    }
    const guestJoinEvent: ParticipantAdmissionEvent =
      existingGuest.admissionState === "admitted"
        ? "JOIN_DIRECT"
        : room.waitingRoomEnabled || existingGuest.admissionState === "waiting"
          ? "JOIN_LOBBY"
          : "JOIN_DIRECT";
    const guestTransition = transition(
      PARTICIPANT_ADMISSION_MACHINE,
      existingGuest.admissionState as ParticipantAdmissionState,
      guestJoinEvent,
    );
    if (!guestTransition.ok) {
      return { ok: false, status: 403, error: "Participant has been denied entry to this room" };
    }
    // SEC-08: Never overwrite host denial; re-read persisted admissionState from D1
    const persistedGuest = await repos.cal.upsertMeetingParticipantRespectingDenial({
      id: existingGuest.id,
      meetingId: room.id,
      userId: null,
      displayName: existingGuest.displayName,
      role: "guest",
      audioMuted: input.audioMuted ?? existingGuest.audioMuted,
      videoMuted: input.videoMuted ?? existingGuest.videoMuted,
    });
    const postGuestTransition = transition(
      PARTICIPANT_ADMISSION_MACHINE,
      persistedGuest.admissionState as ParticipantAdmissionState,
      persistedGuest.admissionState === "admitted" ? "JOIN_DIRECT" : "JOIN_LOBBY",
    );
    if (!postGuestTransition.ok) {
      return { ok: false, status: 403, error: "Participant has been denied entry to this room" };
    }
    const effectiveState: "admitted" | "waiting" =
      postGuestTransition.to === "admitted" ? "admitted" : "waiting";
    return {
      ok: true,
      admissionState: effectiveState,
      role: "guest",
      participantId: persistedGuest.id,
      isHost: false,
      guestToken: input.guestToken,
    };
  }

  const isHost = Boolean(actor && room.hostUserId === actor.user.id);
  const existingAuthParticipant = actor
    ? (room.participants ?? []).find((p) => p.userId === actor.user.id && p.leftAt === null)
    : undefined;

  if (existingAuthParticipant) {
    const authJoinEvent: ParticipantAdmissionEvent =
      existingAuthParticipant.admissionState === "admitted"
        ? "JOIN_DIRECT"
        : isHost
          ? "HOST_ADMIT"
          : room.waitingRoomEnabled || existingAuthParticipant.admissionState === "waiting"
            ? "JOIN_LOBBY"
            : "JOIN_DIRECT";
    const authTransition = transition(
      PARTICIPANT_ADMISSION_MACHINE,
      existingAuthParticipant.admissionState as ParticipantAdmissionState,
      authJoinEvent,
    );
    if (!authTransition.ok) {
      return { ok: false, status: 403, error: "Participant has been denied entry to this room" };
    }
  }

  const alreadyAdmitted = existingAuthParticipant?.admissionState === "admitted";

  if (room.locked && !isHost && !alreadyAdmitted) {
    return { ok: false, status: 403, error: "Meeting room is locked" };
  }

  // Passcode enforcement for all non-host, non-pre-admitted joiners (authenticated and guest)
  if (!isHost && !alreadyAdmitted) {
    const passcodeRow = await repos.db
      .prepare("SELECT passcode_hash FROM meeting_rooms WHERE id = ?")
      .bind(room.id)
      .first<{ passcode_hash: string | null }>();
    if (passcodeRow?.passcode_hash) {
      const provided = input.passcode ?? "";
      if (!provided) {
        return { ok: false, status: 403, error: "Meeting passcode is required" };
      }
      const validPasscode = passcodeRow.passcode_hash.startsWith("pbkdf2_sha256$")
        ? await verifyPassword(provided, passcodeRow.passcode_hash)
        : (await sha256Hex(provided)) === passcodeRow.passcode_hash;
      if (!validPasscode) {
        return { ok: false, status: 403, error: "Invalid meeting passcode" };
      }
    }
  }

  const role: "host" | "cohost" | "participant" | "guest" = !actor
    ? "guest"
    : isHost
      ? (input.requestedRole ?? "host")
      : existingAuthParticipant?.role === "cohost"
        ? "cohost"
        : input.requestedRole === "guest"
          ? "guest"
          : "participant";

  const initialJoinEvent: ParticipantAdmissionEvent =
    isHost || alreadyAdmitted || !room.waitingRoomEnabled ? "JOIN_DIRECT" : "JOIN_LOBBY";
  const computedAdmissionState = assertTransition(
    PARTICIPANT_ADMISSION_MACHINE,
    "left",
    initialJoinEvent,
  );
  const admissionState: "admitted" | "waiting" =
    computedAdmissionState === "admitted" ? "admitted" : "waiting";

  if (actor) {
    if (!existingAuthParticipant && !isHost) {
      const currentOccupancy = await repos.cal.countActiveOrWaitingParticipants(room.id);
      if (currentOccupancy >= MAX_MEETING_PARTICIPANTS) {
        return {
          ok: false,
          status: 429,
          error: "Meeting room is at capacity",
          code: "ROOM_AT_CAPACITY",
        };
      }
    }
    // SEC-08: Atomically upsert without ever overwriting a concurrent host 'denied' verdict,
    // and always inspect the persisted returned row's admissionState before returning.
    const persisted = await repos.cal.upsertMeetingParticipantRespectingDenial({
      ...(existingAuthParticipant ? { id: existingAuthParticipant.id } : {}),
      meetingId: room.id,
      userId: actor.user.id,
      displayName: input.displayName,
      role,
      admissionState: existingAuthParticipant
        ? admissionState === "admitted"
          ? "admitted"
          : undefined
        : admissionState,
      audioMuted: input.audioMuted ?? existingAuthParticipant?.audioMuted ?? false,
      videoMuted: input.videoMuted ?? existingAuthParticipant?.videoMuted ?? false,
    });
    const postAuthTransition = transition(
      PARTICIPANT_ADMISSION_MACHINE,
      persisted.admissionState as ParticipantAdmissionState,
      persisted.admissionState === "admitted" ? "JOIN_DIRECT" : "JOIN_LOBBY",
    );
    if (!postAuthTransition.ok) {
      return { ok: false, status: 403, error: "Participant has been denied entry to this room" };
    }
    const effectiveState: "admitted" | "waiting" =
      postAuthTransition.to === "admitted" ? "admitted" : "waiting";
    return {
      ok: true,
      admissionState: effectiveState,
      role,
      participantId: persisted.id,
      isHost,
    };
  }

  // SEC-08: Every new guest join mints a fresh 256-bit per-participant guestToken (zero displayName matching)
  // AND enforces a hard atomic per-room capacity cap on active + waiting participants.
  const freshGuestToken = generateOpaqueToken("gtok", 32);
  const freshGuestTokenHash = await sha256Hex(freshGuestToken);
  const persisted = await repos.cal.insertMeetingParticipantIfUnderCapacity(
    {
      meetingId: room.id,
      userId: null,
      displayName: input.displayName,
      role: "guest",
      admissionState,
      guestTokenHash: freshGuestTokenHash,
      audioMuted: Boolean(input.audioMuted),
      videoMuted: Boolean(input.videoMuted),
    },
    MAX_MEETING_PARTICIPANTS,
  );
  if (!persisted) {
    return {
      ok: false,
      status: 429,
      error: "Meeting room is at capacity",
      code: "ROOM_AT_CAPACITY",
    };
  }
  const postGuestInsertTransition = transition(
    PARTICIPANT_ADMISSION_MACHINE,
    persisted.admissionState as ParticipantAdmissionState,
    persisted.admissionState === "admitted" ? "JOIN_DIRECT" : "JOIN_LOBBY",
  );
  if (!postGuestInsertTransition.ok) {
    return { ok: false, status: 403, error: "Participant has been denied entry to this room" };
  }
  const effectiveGuestState: "admitted" | "waiting" =
    postGuestInsertTransition.to === "admitted" ? "admitted" : "waiting";
  return {
    ok: true,
    admissionState: effectiveGuestState,
    role: "guest",
    participantId: persisted.id,
    isHost: false,
    guestToken: freshGuestToken,
  };
}

function isDefiniteRealtime4xxError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const match = /\(HTTP (\d{3})\)/.exec(err.message);
  if (!match?.[1]) return false;
  const status = Number.parseInt(match[1], 10);
  // 408 Request Timeout is ambiguous; other 4xx statuses definitely did not provision an upstream room
  return status >= 400 && status < 500 && status !== 408;
}

function buildRealtimeKitProviderConfig(
  env: TowerEnvBindings,
  fetchImpl?: typeof fetch,
): RealtimeKitProviderConfig | null {
  const appId = env.CF_REALTIME_APP_ID?.trim();
  const apiToken = env.CF_REALTIME_API_TOKEN?.trim();
  if (!appId || !apiToken) {
    return null;
  }
  const accountId = env.CF_ACCOUNT_ID?.trim();
  if (accountId) {
    return {
      auth: {
        kind: "bearer",
        apiToken,
      },
      accountId,
      appId,
      ...(fetchImpl ? { fetchImpl } : {}),
    };
  }
  return {
    auth: {
      kind: "basic",
      organizationId: appId,
      apiKey: apiToken,
    },
    ...(fetchImpl ? { fetchImpl } : {}),
  };
}

async function createAndFinalizeRealtimeRoom(
  repos: TowerRepositories,
  room: MeetingRoomRecord,
  provider: ReturnType<typeof createRealtimeKitProvider>,
  leaseToken: string,
): Promise<string> {
  try {
    const created = await provider.createMeeting({
      title: room.title,
      recordOnStart: room.recordingEnabled,
    });
    const finalized = await repos.cal.finalizeRealtimeRoomClaim(
      room.id,
      leaseToken,
      created.meetingId,
      { markLive: true },
    );
    return finalized.providerMeetingId ?? created.meetingId;
  } catch (err) {
    // COST-08: Release lease immediately ONLY on definite 4xx rejection;
    // on ambiguous network/timeout/5xx errors, keep the short-lived lease to prevent duplicate upstream rooms.
    if (isDefiniteRealtime4xxError(err)) {
      await repos.cal.releaseRealtimeRoomLease(room.id, leaseToken).catch(() => {});
      throw err;
    }
    throw new TowerHttpError(
      503,
      "Meeting room provisioning encountered an ambiguous upstream error; retry shortly",
      "REALTIME_ROOM_CLAIM_AMBIGUOUS",
    );
  }
}

/**
 * Acquires a D1 provisioning lease BEFORE calling RealtimeKit `createMeeting()` so concurrent
 * first joins do not double-provision upstream rooms (COST-08).
 */
async function ensureRealtimeProviderRoomId(
  repos: TowerRepositories,
  room: MeetingRoomRecord,
  provider: ReturnType<typeof createRealtimeKitProvider>,
): Promise<string> {
  if (room.providerMeetingId && !room.providerMeetingId.startsWith("claiming:")) {
    return room.providerMeetingId;
  }

  const leaseToken = generateOpaqueToken("lease", 16);
  const lease = await repos.cal.acquireRealtimeRoomLease(room.id, leaseToken, 30);

  if (!lease.acquired) {
    if (lease.existingRoomId && !lease.existingRoomId.startsWith("claiming:")) {
      return lease.existingRoomId;
    }

    // Another isolate currently holds the short-lived lease; poll lightweight room row only (zero participant roster queries)
    for (let attempt = 0; attempt < 20; attempt++) {
      await new Promise((resolve) => setTimeout(resolve, 25));
      const refreshed = await repos.cal.getMeetingRoomRowOnly(room.id);
      if (refreshed?.providerMeetingId && !refreshed.providerMeetingId.startsWith("claiming:")) {
        return refreshed.providerMeetingId;
      }
      if (!refreshed?.providerMeetingId) {
        const retryLease = await repos.cal.acquireRealtimeRoomLease(room.id, leaseToken, 30);
        if (retryLease.existingRoomId && !retryLease.existingRoomId.startsWith("claiming:")) {
          return retryLease.existingRoomId;
        }
        if (retryLease.acquired) {
          return createAndFinalizeRealtimeRoom(repos, room, provider, leaseToken);
        }
      }
    }

    throw new TowerHttpError(
      503,
      "Meeting room provisioning is currently in progress; retry shortly",
      "REALTIME_ROOM_CLAIM_PENDING",
    );
  }

  return createAndFinalizeRealtimeRoom(repos, room, provider, leaseToken);
}

const MEETING_IDLE_TIMEOUT_MINUTES = 15;
const RECORDING_MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024;
const RECORDING_DOWNLOAD_TIMEOUT_MS = 30_000;
const SAFE_RECORDING_MIME_TYPES = new Set([
  "video/mp4",
  "video/webm",
  "audio/mp4",
  "audio/x-m4a",
  "audio/mpeg",
  "audio/mp3",
  "audio/webm",
  "audio/ogg",
  "audio/wav",
  "audio/x-wav",
  "audio/flac",
  "application/octet-stream",
]);

/**
 * Strict opt-in deployment gate for AI meeting transcription.
 * Returns `true` ONLY when `TOWER_ENABLE_TRANSCRIPTION === "true"`.
 */
function isTranscriptionGloballyEnabled(env: TowerEnvBindings): boolean {
  return env.TOWER_ENABLE_TRANSCRIPTION === "true";
}

function getRecordingArchiveStore(runtime: TowerRuntime): EncryptedObjectStore {
  const env = runtime.getEnv();
  const envRec = env as Record<string, unknown>;
  if (!env.ARCHIVE_BUCKET && envRec.TOWER_ARCHIVE && typeof envRec.TOWER_ARCHIVE === "object") {
    return new EncryptedObjectStore(envRec.TOWER_ARCHIVE as R2Bucket, {
      namespace: "archive",
      worm: true,
    });
  }
  return runtime.getObjectStores().archive;
}

function normalizeRecordingMimeType(raw: string | null | undefined): string {
  const mediaType = (raw ?? "").split(";", 1)[0]?.trim().toLowerCase() ?? "";
  if (SAFE_RECORDING_MIME_TYPES.has(mediaType)) {
    return mediaType;
  }
  return "video/mp4";
}

function recordingFileExtensionForMime(mimeType: string): string {
  switch (mimeType) {
    case "video/webm":
    case "audio/webm":
      return "webm";
    case "audio/mp4":
    case "audio/x-m4a":
      return "m4a";
    case "audio/mpeg":
    case "audio/mp3":
      return "mp3";
    case "audio/ogg":
      return "ogg";
    case "audio/wav":
    case "audio/x-wav":
      return "wav";
    case "audio/flac":
      return "flac";
    default:
      return "mp4";
  }
}

async function readStreamBytesWithLimit(
  stream: ReadableStream<Uint8Array> | null,
  fallbackArrayBuffer: () => Promise<ArrayBuffer>,
  maxBytes: number,
): Promise<{ ok: true; bytes: Uint8Array<ArrayBuffer> } | { ok: false }> {
  if (!stream) {
    const rawBuf = await fallbackArrayBuffer();
    if (rawBuf.byteLength > maxBytes) {
      return { ok: false };
    }
    const bytes = new Uint8Array(new ArrayBuffer(rawBuf.byteLength));
    bytes.set(new Uint8Array(rawBuf));
    return { ok: true, bytes };
  }

  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (total + value.byteLength > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false };
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes };
}

async function unwrapMeetingKeyWithRing(
  keys: readonly string[],
  wrappedJson: string,
  aad: string,
): Promise<string> {
  let envelope: SealedEnvelope;
  try {
    envelope = JSON.parse(wrappedJson) as SealedEnvelope;
    if (envelope?.v !== 1 || typeof envelope.ct !== "string" || typeof envelope.iv !== "string") {
      throw new Error("Invalid key envelope");
    }
  } catch {
    throw new TowerHttpError(503, "Invalid encrypted key envelope", "INVALID_KEY_ENVELOPE");
  }

  for (const kek of keys) {
    try {
      return await openAesGcmText(kek, envelope, aad);
    } catch {
      // Try next KEK in ring
    }
  }
  throw new TowerHttpError(503, "Failed to unwrap encrypted key envelope", "KEY_UNWRAP_FAILED");
}

function mapMeetingRecordingToView(rec: MeetingRecordingRecord) {
  return {
    id: rec.id,
    meetingId: rec.meetingId,
    providerRecordingId: rec.providerRecordingId,
    status: rec.status,
    sizeBytes: rec.sizeBytes,
    durationSeconds: rec.durationSeconds,
    mimeType: rec.mimeType,
    hasDownload: Boolean(rec.r2ObjectKey && rec.dekWrapped && rec.status === "ready"),
    transcriptStatus: rec.transcriptStatus,
    hasTranscript: Boolean(rec.transcriptStatus === "ready" && rec.transcriptTextEncrypted),
    transcriptLanguage: rec.transcriptLanguage,
    transcriptError: rec.transcriptError,
    createdByUserId: rec.createdByUserId,
    startedAt: rec.startedAt,
    endedAt: rec.endedAt,
    createdAt: rec.createdAt,
    updatedAt: rec.updatedAt,
  };
}

function isMeetingModerator(room: MeetingRoomWithParticipants, actor: ActorContext): boolean {
  if (isAdminOrOwner(actor) || room.hostUserId === actor.user.id) {
    return true;
  }
  return room.participants.some(
    (p) => p.userId === actor.user.id && p.role === "cohost" && p.admissionState === "admitted",
  );
}

async function canAccessMeetingArtifacts(
  repos: TowerRepositories,
  room: MeetingRoomRecord,
  actor: ActorContext,
): Promise<boolean> {
  if (isAdminOrOwner(actor) || room.hostUserId === actor.user.id) {
    return true;
  }
  const participant = await repos.db
    .prepare(
      `SELECT id
       FROM meeting_participants
       WHERE meeting_id = ?
         AND user_id = ?
         AND admission_state IN ('admitted', 'left')
       LIMIT 1`,
    )
    .bind(room.id, actor.user.id)
    .first<{ id: string }>();
  return Boolean(participant);
}

async function encryptAndStoreMeetingRecording(
  runtime: TowerRuntime,
  meetingId: string,
  recordingId: string,
  mediaBytes: Uint8Array,
  mimeType: string,
): Promise<{ r2ObjectKey: string; dekWrapped: string }> {
  const kekRing = await runtime.getEncryptionKeyRing();
  const recordingDek = generateStorageDek();
  const wrappedDek = await sealAesGcm(
    kekRing.primary,
    "kek_v1",
    recordingDek,
    `meeting_recording_dek:${meetingId}:${recordingId}`,
  );
  const r2ObjectKey = `recordings/${meetingId}/${recordingId}.bin`;
  const archiveStore = getRecordingArchiveStore(runtime);
  await archiveStore.putEncryptedObject(
    `meeting:${meetingId}`,
    recordingDek,
    "recording",
    mediaBytes,
    mimeType,
    {
      key: r2ObjectKey,
      customMetadata: {
        meetingId,
        recordingId,
      },
    },
  );
  return {
    r2ObjectKey,
    dekWrapped: JSON.stringify(wrappedDek),
  };
}

async function decryptMeetingRecordingBytes(
  runtime: TowerRuntime,
  recording: MeetingRecordingRecord,
): Promise<{ bytes: Uint8Array<ArrayBuffer>; contentType: string }> {
  if (!recording.r2ObjectKey || !recording.dekWrapped) {
    throw new TowerHttpError(
      404,
      "Recording media archive is not available",
      "RECORDING_NOT_FOUND",
    );
  }
  const kekRing = await runtime.getEncryptionKeyRing();
  const recordingDek = await unwrapMeetingKeyWithRing(
    kekRing.keys,
    recording.dekWrapped,
    `meeting_recording_dek:${recording.meetingId}:${recording.id}`,
  );
  const archiveStore = getRecordingArchiveStore(runtime);
  const stored = await archiveStore.getEncryptedObject(
    `meeting:${recording.meetingId}`,
    recordingDek,
    "recording",
    recording.r2ObjectKey,
  );
  const copy = new Uint8Array(new ArrayBuffer(stored.data.byteLength));
  copy.set(stored.data);
  return {
    bytes: copy,
    contentType: recording.mimeType || stored.contentType || "video/mp4",
  };
}

async function encryptMeetingTranscriptPayload(
  runtime: TowerRuntime,
  meetingId: string,
  recordingId: string,
  text: string,
  summary: string | null = null,
): Promise<{
  transcriptTextEncrypted: string;
  transcriptDekWrapped: string;
  transcriptSummaryEncrypted: string | null;
}> {
  const kekRing = await runtime.getEncryptionKeyRing();
  const transcriptDek = generateStorageDek();
  const wrappedDek = await sealAesGcm(
    kekRing.primary,
    "kek_v1",
    transcriptDek,
    `meeting_transcript_dek:${meetingId}:${recordingId}`,
  );
  const sealedText = await sealAesGcm(
    transcriptDek,
    "tdek_v1",
    text,
    `meeting_transcript_text:${meetingId}:${recordingId}`,
  );
  const sealedSummary =
    summary !== null
      ? await sealAesGcm(
          transcriptDek,
          "tdek_v1",
          summary,
          `meeting_transcript_summary:${meetingId}:${recordingId}`,
        )
      : null;
  return {
    transcriptTextEncrypted: JSON.stringify(sealedText),
    transcriptDekWrapped: JSON.stringify(wrappedDek),
    transcriptSummaryEncrypted: sealedSummary ? JSON.stringify(sealedSummary) : null,
  };
}

async function decryptMeetingTranscriptPayload(
  runtime: TowerRuntime,
  recording: MeetingRecordingRecord,
): Promise<{ text: string | null; summary: string | null }> {
  if (!recording.transcriptTextEncrypted) {
    return { text: null, summary: null };
  }
  const kekRing = await runtime.getEncryptionKeyRing();
  const textAad = `meeting_transcript_text:${recording.meetingId}:${recording.id}`;
  const summaryAad = `meeting_transcript_summary:${recording.meetingId}:${recording.id}`;

  let decryptKeys: string[];
  if (recording.transcriptDekWrapped) {
    const transcriptDek = await unwrapMeetingKeyWithRing(
      kekRing.keys,
      recording.transcriptDekWrapped,
      `meeting_transcript_dek:${recording.meetingId}:${recording.id}`,
    );
    decryptKeys = [transcriptDek];
  } else {
    decryptKeys = kekRing.keys;
  }

  const text = await unwrapMeetingKeyWithRing(
    decryptKeys,
    recording.transcriptTextEncrypted,
    textAad,
  );
  const summary = recording.transcriptSummaryEncrypted
    ? await unwrapMeetingKeyWithRing(decryptKeys, recording.transcriptSummaryEncrypted, summaryAad)
    : null;
  return { text, summary };
}

async function resolveMeetingRoomByProviderId(
  repos: TowerRepositories,
  providerMeetingId: string,
): Promise<MeetingRoomRecord | null> {
  const trimmed = providerMeetingId.trim();
  if (!trimmed) return null;
  const row = await repos.db
    .prepare("SELECT id FROM meeting_rooms WHERE provider_meeting_id = ? LIMIT 1")
    .bind(trimmed)
    .first<{ id: string }>();
  if (row) {
    return repos.cal.getMeetingRoomRowOnly(row.id);
  }
  return repos.cal.getMeetingRoomRowOnly(trimmed);
}

export function registerOpsComplianceRoutes(app: Hono, runtime: TowerRuntime): void {
  const guestJoinAttempts = new Map<string, number[]>();
  const isGuestJoinRateLimited = (roomId: string, clientIp: string): boolean => {
    const nowMs = Date.now();
    const cutoff = nowMs - GUEST_JOIN_RATE_WINDOW_MS;
    const key = `${roomId}:${clientIp}`;
    if (guestJoinAttempts.size > 5000) {
      for (const [k, timestamps] of guestJoinAttempts.entries()) {
        const fresh = timestamps.filter((ts) => ts > cutoff);
        if (fresh.length === 0) guestJoinAttempts.delete(k);
        else guestJoinAttempts.set(k, fresh);
      }
    }
    const recent = (guestJoinAttempts.get(key) ?? []).filter((ts) => ts > cutoff);
    if (recent.length >= GUEST_JOIN_RATE_MAX_ATTEMPTS) {
      guestJoinAttempts.set(key, recent);
      return true;
    }
    recent.push(nowMs);
    guestJoinAttempts.set(key, recent);
    return false;
  };
  // ============================================================================
  // Health & Aggregated Workspace Bootstrap Snapshot
  // ============================================================================

  app.get("/api/health", async (c) => {
    const env = runtime.getEnv();
    const repos = await runtime.getRepos();
    return c.json({
      status: "ok",
      service: "flycockpit-tower",
      runtime: "cloudflare-workers",
      d1Bound: Boolean(env.TOWER_DB || repos),
      d1Mode: runtime.d1Mode,
      r2MailBound: Boolean(env.MAIL_BUCKET),
      vapidConfigured: Boolean(env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY && env.VAPID_SUBJECT),
      realtimeConfigured: Boolean(env.CF_REALTIME_APP_ID),
      transcriptionGloballyEnabled: isTranscriptionGloballyEnabled(env),
      optionalGateways: {
        imapEnabled: Boolean(env.IMAP_GATEWAY_HOST),
        smtpEnabled: Boolean(env.SMTP_GATEWAY_HOST),
      },
      timestamp: nowIso(),
    });
  });

  app.get("/api/v1/workspace", async (c) => {
    const env = runtime.getEnv();
    const envRec = env as Record<string, unknown>;
    const capabilities = {
      realtimeWs: Boolean(envRec.USER_REALTIME_HUB),
      transcriptionGloballyEnabled: isTranscriptionGloballyEnabled(env),
    };
    const repos = await runtime.getRepos();
    if (!repos) {
      if (runtime.isStrictAuth()) return unauthorizedResponse(c);
      return c.json({
        ...buildMemoryFallbackWorkspace(env),
        capabilities,
      });
    }

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor)) {
      return c.json({ error: "Interactive browser session required for workspace snapshot" }, 403);
    }

    const domains = (await repos.mail.listDomains()).slice(0, WORKSPACE_DIRECTORY_LIMIT);
    // SEC-04: Never select send_as / send_on_behalf-only mailboxes as readable workspace mailboxes
    const mailboxes = await repos.mail.listReadableMailboxesForUser(actor.user.id);
    const primaryMailbox = mailboxes[0] ?? null;

    // COST-02: Lightweight mail list (includeBody: false, limit: 40); bodies fetched lazily via GET /mail/messages/:id
    const folders = primaryMailbox ? await repos.mail.getFolderSummaries(primaryMailbox.id) : [];
    const mailPage = primaryMailbox
      ? await repos.mail.listMessages({
          mailboxId: primaryMailbox.id,
          limit: 40,
          includeBody: false,
        })
      : { items: [] };
    const labels = primaryMailbox
      ? (await repos.mail.listLabels(primaryMailbox.id)).slice(0, WORKSPACE_DIRECTORY_LIMIT)
      : [];
    const rules = primaryMailbox
      ? (await repos.mail.listMailRules(primaryMailbox.id)).slice(0, WORKSPACE_DIRECTORY_LIMIT)
      : [];
    const templates = primaryMailbox
      ? (await repos.mail.listTemplates(primaryMailbox.id)).slice(0, WORKSPACE_DIRECTORY_LIMIT)
      : [];

    // COST-02: Bound workspace directory lists to <= 50 and only hydrate messages for the active channel (limit: 25)
    const allVisibleChannels = await repos.chat.listChannelsForUser(actor.user.id);
    const visibleChannelIds = new Set(allVisibleChannels.map((ch) => ch.id));
    const channels = allVisibleChannels.slice(0, WORKSPACE_DIRECTORY_LIMIT);
    const messagesByChannel: Record<string, ReturnType<typeof mapChatMessageToView>[]> = {};
    const activeChannel = channels[0];
    if (activeChannel) {
      const msgs = await repos.chat.listMessages(activeChannel.id, { limit: 25 });
      messagesByChannel[activeChannel.id] = msgs.map((m) => mapChatMessageToView(m, actor.user.id));
    }

    const agents = (await repos.chat.listAgentIdentities()).slice(0, WORKSPACE_DIRECTORY_LIMIT);
    const sponsorIds = Array.from(new Set(agents.map((a) => a.sponsorUserId)));
    const userNameMap = new Map<string, string>();
    if (sponsorIds.length > 0) {
      const placeholders = sponsorIds.map(() => "?").join(",");
      const { results: sponsorRows } = await repos.db
        .prepare(`SELECT id, display_name FROM users WHERE id IN (${placeholders})`)
        .bind(...sponsorIds)
        .all<{ id: string; display_name: string }>();
      for (const row of sponsorRows) {
        userNameMap.set(row.id, row.display_name);
      }
    }
    const events = await repos.cal.listEvents(actor.user.id, { limit: 30 });
    const meetings = await listVisibleMeetingRooms(repos, actor, 25);
    const allIdpApps = await repos.ops.listIdpApps();
    const pushSubs = await repos.ops.listPushSubscriptions(actor.user.id);
    const sessions = (await repos.auth.listActiveSessions(actor.user.id)).slice(
      0,
      WORKSPACE_DIRECTORY_LIMIT,
    );
    const apiKeys = (await repos.auth.listApiKeys(actor.user.id)).slice(
      0,
      WORKSPACE_DIRECTORY_LIMIT,
    );

    // SEC-05: Only expose admin compliance/audit/DLP/legal-hold collections to admin/owner sessions
    const adminView = isAdminOrOwner(actor);
    let idpApps: IdpApplicationRecord[];
    if (adminView) {
      idpApps = allIdpApps.slice(0, WORKSPACE_DIRECTORY_LIMIT);
    } else {
      idpApps = [];
      for (const a of allIdpApps) {
        if (idpApps.length >= WORKSPACE_DIRECTORY_LIMIT) break;
        if (a.disabled) continue;
        if (a.accessPolicy !== "restricted" && a.assignedGroups.length === 0) {
          idpApps.push(a);
          continue;
        }
        const policy = await enforceAppPolicyForActor(repos, actor, {
          ...a,
          mfaPolicy: "optional",
        });
        if (policy.ok) idpApps.push(a);
      }
    }
    const retentionPolicies = adminView
      ? (await repos.ops.listRetentionPolicies()).slice(0, WORKSPACE_DIRECTORY_LIMIT)
      : [];
    const legalHolds = adminView
      ? (await repos.ops.listActiveLegalHolds()).slice(0, WORKSPACE_DIRECTORY_LIMIT)
      : [];
    const auditEntries = adminView ? await repos.ops.listAuditLogs({ limit: 20 }) : [];
    const dlpReviewRows = adminView
      ? (
          await repos.db
            .prepare("SELECT * FROM dlp_reviews ORDER BY created_at DESC LIMIT 50")
            .all<Record<string, unknown>>()
        ).results
      : [];

    const totp = await repos.auth.getTotp(actor.user.id);
    const passkeys = await repos.auth.listPasskeys(actor.user.id);
    const mfaMethods: string[] = [];
    if (passkeys.length > 0) mfaMethods.push("passkey");
    if (totp?.enabled) mfaMethods.push("totp");
    if (actor.user.recoveryEmailVerified) mfaMethods.push("email_otp");

    return c.json({
      appName: env.TOWER_APP_NAME || "Cockpit Tower",
      primaryDomain: env.TOWER_PRIMARY_DOMAIN || domains[0]?.hostname || "tower.local",
      capabilities,
      user: {
        id: actor.user.id,
        displayName: actor.user.displayName,
        email: actor.user.email,
        role: actor.user.role,
        mfaMethods: mfaMethods.length > 0 ? mfaMethods : ["email_otp"],
      },
      mail: {
        folders,
        messages: mailPage.items.map(mapMailMessageToView),
      },
      chat: {
        channels: channels.map(mapChannelToView),
        messagesByChannel,
      },
      agents: agents.map((a) =>
        mapAgentToView(
          {
            ...a,
            joinedChannels: a.joinedChannels.filter((jc) => visibleChannelIds.has(jc.channelId)),
          },
          userNameMap.get(a.sponsorUserId) ?? actor.user.displayName,
        ),
      ),
      calendarEvents: events.map(mapEventToView),
      meetings: meetings.map(mapMeetingToView),
      idpApps: idpApps.map(serializeIdpAppView),
      push: {
        configured: Boolean(env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY && env.VAPID_SUBJECT),
        vapidPublicKey: env.VAPID_PUBLIC_KEY ?? null,
        subscriptionCount: pushSubs.length,
      },
      optionalGateways: {
        imapHost: env.IMAP_GATEWAY_HOST ?? null,
        smtpHost: env.SMTP_GATEWAY_HOST ?? null,
      },
      auditLog: auditEntries.map((e) => ({
        seq: e.seq,
        actor: e.actorPseudonym,
        actorPseudonym: e.actorPseudonym,
        agentId: e.agentId,
        action: e.action,
        target: e.target,
        outcome: e.outcome,
        chainHash: e.chainHash,
        createdAt: e.createdAt,
      })),
      // Extended Wave 2 workspace collections
      sessions: sessions.map((s) => ({
        id: s.id,
        userAgent: s.userAgent,
        ipAddress: s.ipAddress,
        mfaMethods: s.mfaMethods,
        current: s.id === actor.session?.id,
        createdAt: s.createdAt,
        lastActiveAt: s.lastSeenAt,
        expiresAt: s.expiresAt,
      })),
      apiKeys: apiKeys.map((k) => ({
        id: k.id,
        name: k.name,
        kind: k.kind,
        prefix: k.prefix,
        scopes: k.scopes,
        mailboxAllowlist: k.mailboxAllowlist,
        expiresAt: k.expiresAt,
        revokedAt: k.revokedAt,
        createdAt: k.createdAt,
      })),
      domains,
      dlpReviews: dlpReviewRows,
      templates,
      rules,
      labels,
      retentionPolicies,
      legalHolds,
    });
  });

  // ============================================================================
  // Admin Overview & Hash-Chained Audit Log (O(1) Checkpoint Reads + Explicit Verify)
  // ============================================================================

  app.get("/api/v1/admin/overview", async (c) => {
    const env = runtime.getEnv();
    const repos = await runtime.getRepos();
    if (!repos && runtime.isStrictAuth()) {
      return unauthorizedResponse(c);
    }
    if (repos) {
      const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
      if (!actor) return unauthorizedResponse(c);
      if (!requireInteractiveSession(actor)) {
        return c.json({ error: "Interactive session required for admin overview" }, 403);
      }
      if (!isAdminOrOwner(actor)) {
        return c.json({ error: "Admin role required" }, 403);
      }
    }

    // COST-01: Read O(1) audit checkpoint instead of scanning the entire audit_log table
    const checkpoint = repos ? await repos.ops.getAuditCheckpoint() : null;
    const auditEntries = repos ? await repos.ops.listAuditLogs({ limit: 20 }) : [];

    const chainValid = checkpoint ? checkpoint.chainValid : true;
    const lastVerifiedSeq = checkpoint?.lastVerifiedSeq ?? 0;
    const entryCount = checkpoint?.entryCount ?? 0;
    const verifiedAt = checkpoint?.verifiedAt ?? null;
    const auditChain = {
      valid: chainValid,
      chainValid,
      count: entryCount,
      entryCount,
      lastVerifiedSeq,
      verifiedAt,
    };

    return c.json({
      checks: [
        {
          id: "d1",
          label: "Cloudflare D1 Database",
          status: repos ? "ok" : "degraded",
          detail:
            runtime.d1Mode === "bound"
              ? "Bound Cloudflare D1 active"
              : runtime.d1Mode === "injected" || runtime.d1Mode === "local_sqlite"
                ? "Local SQLite D1 adapter active"
                : "In-memory preview fallback mode",
        },
        {
          id: "audit_chain",
          label: "Immutable Audit Hash-Chain",
          status: chainValid ? "ok" : "degraded",
          detail: checkpoint
            ? chainValid
              ? `Checkpoint verified (${entryCount} entries, seq ${lastVerifiedSeq})`
              : `Integrity break detected after seq ${lastVerifiedSeq}`
            : "Pending scheduled or on-demand verification",
        },
        {
          id: "r2",
          label: "R2 Encrypted Mail Storage",
          status: env.MAIL_BUCKET ? "ok" : "degraded",
          detail: env.MAIL_BUCKET
            ? "AES-256-GCM envelope active"
            : "Run provision:cf to bind R2 buckets",
        },
        {
          id: "vapid",
          label: "PWA Web Push (VAPID)",
          status: env.VAPID_PUBLIC_KEY ? "ok" : "degraded",
          detail: env.VAPID_PUBLIC_KEY
            ? "Pure Web Crypto RFC 8291/8292 active"
            : "Run setup:client to generate VAPID keys",
        },
        {
          id: "realtime",
          label: "Cloudflare Realtime Video",
          status: env.CF_REALTIME_APP_ID ? "ok" : "degraded",
          detail: env.CF_REALTIME_APP_ID
            ? "RealtimeKit + Anycast TURN ready"
            : "Optional — configure CF_REALTIME_APP_ID",
        },
        {
          id: "gateways",
          label: "Optional IMAP / SMTP Sidecars",
          status: "ok",
          detail: env.IMAP_GATEWAY_HOST
            ? `IMAP enabled (${env.IMAP_GATEWAY_HOST})`
            : "Disabled (100% serverless Cloudflare mode)",
        },
      ],
      chainValid,
      lastVerifiedSeq,
      entryCount,
      verifiedAt,
      transcriptionGloballyEnabled: isTranscriptionGloballyEnabled(env),
      auditChain,
      auditLog: auditEntries.map((e) => ({
        seq: e.seq,
        actor: e.actorPseudonym,
        agentId: e.agentId,
        action: e.action,
        target: e.target,
        outcome: e.outcome,
        chainHash: e.chainHash,
        createdAt: e.createdAt,
      })),
    });
  });

  app.get("/api/v1/admin/audit", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) {
      return c.json({
        entries: [],
        chainValid: true,
        lastVerifiedSeq: 0,
        entryCount: 0,
        verifiedAt: null,
        count: 0,
      });
    }

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "Admin role and compliance:read scope required" }, 403);
    }

    const limitParam = Number.parseInt(c.req.query("limit") || "100", 10);
    const afterSeqParam = c.req.query("afterSeq");
    const limit = Number.isFinite(limitParam) ? Math.min(Math.max(limitParam, 1), 500) : 100;
    const afterSeq = afterSeqParam ? Number.parseInt(afterSeqParam, 10) : undefined;

    // COST-01: Read O(1) audit checkpoint rather than running full O(N) verification on routine reads
    const [entries, checkpoint] = await Promise.all([
      repos.ops.listAuditLogs({
        limit,
        afterSeq: Number.isFinite(afterSeq) ? afterSeq : undefined,
      }),
      repos.ops.getAuditCheckpoint(),
    ]);

    return c.json({
      entries,
      chainValid: checkpoint ? checkpoint.chainValid : true,
      lastVerifiedSeq: checkpoint?.lastVerifiedSeq ?? 0,
      entryCount: checkpoint?.entryCount ?? 0,
      verifiedAt: checkpoint?.verifiedAt ?? null,
      count: checkpoint ? checkpoint.entryCount : entries.length,
    });
  });

  // POST /api/v1/admin/audit/verify (explicit admin-only O(N) audit hash-chain verification + checkpoint update)
  app.post("/api/v1/admin/audit/verify", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "Admin role and compliance:read scope required" }, 403);
    }

    const result = await repos.ops.verifyAuditChain();
    const checkpoint = await repos.ops.getAuditCheckpoint();

    return c.json({
      valid: result.valid,
      chainValid: result.valid,
      count: result.count,
      entryCount: checkpoint?.entryCount ?? result.count,
      lastVerifiedSeq: checkpoint?.lastVerifiedSeq ?? 0,
      verifiedAt: checkpoint?.verifiedAt ?? nowIso(),
      ...(result.brokenAtSeq !== undefined ? { brokenAtSeq: result.brokenAtSeq } : {}),
    });
  });

  // GET /api/v1/admin/audit/checkpoints (Ed25519 signed audit checkpoints)
  app.get("/api/v1/admin/audit/checkpoints", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ checkpoints: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "Admin role and compliance:read scope required" }, 403);
    }

    const limitParam = Number.parseInt(c.req.query("limit") || "50", 10);
    const limit = Number.isFinite(limitParam) ? Math.min(Math.max(limitParam, 1), 200) : 50;
    const checkpoints = await repos.ops.listAuditEd25519Checkpoints(limit);
    return c.json({ checkpoints });
  });

  // POST /api/v1/admin/audit/checkpoints/sign (signs + verifies Ed25519 checkpoint over audit chain head)
  app.post("/api/v1/admin/audit/checkpoints/sign", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "Admin role and compliance:read scope required" }, 403);
    }

    const head = await repos.ops.getLatestAuditLogHead();
    const keypair = await getOrCreateAuditCheckpointKeypair(runtime, repos);
    const createdAt = nowIso();
    const payload = {
      lastSeq: head.seq,
      chainHash: head.chainHash,
      createdAt,
    };
    const signatureB64 = await signAuditCheckpoint(payload, keypair.privateKeyB64);
    const verified = await verifyAuditCheckpoint(payload, signatureB64, keypair.publicKeyB64);
    if (!verified) {
      return c.json({ error: "Generated audit checkpoint failed signature verification" }, 500);
    }

    const checkpointId = createId("acp");
    let r2Key = "";
    const env = runtime.getEnv();
    if (env.ARCHIVE_BUCKET) {
      r2Key = `audit-checkpoints/${checkpointId}.json`;
      const docBytes = new TextEncoder().encode(
        JSON.stringify({
          id: checkpointId,
          ...payload,
          publicKeyB64: keypair.publicKeyB64,
          signatureB64,
        }),
      );
      await env.ARCHIVE_BUCKET.put(r2Key, docBytes, {
        httpMetadata: { contentType: "application/json" },
      }).catch(() => {
        r2Key = "";
      });
    }

    const checkpoint = await repos.ops.recordAuditEd25519Checkpoint({
      id: checkpointId,
      lastSeq: head.seq,
      chainHash: head.chainHash,
      publicKeyB64: keypair.publicKeyB64,
      signatureB64,
      r2Key,
      createdAt,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "admin.audit.checkpoints.sign",
      `audit_checkpoint:${checkpoint.id}`,
      "ok",
      { lastSeq: head.seq, chainHash: head.chainHash, r2Key },
    );

    return c.json({ checkpoint, verified }, 201);
  });

  // ============================================================================
  // Calendar Full CRUD, Sharing, Free/Busy, iMIP Invites & Cloudflare Realtime Meetings
  // ============================================================================

  app.get("/api/v1/calendar/calendars", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ calendars: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:read")) {
      return c.json({ error: "Missing calendar:read scope" }, 403);
    }

    const calendars = (await repos.cal.listCalendarsForUser(actor.user.id)).filter((cal) =>
      hasCalendarCollectionGrant(actor, cal.id, "read"),
    );
    return c.json({ calendars });
  });

  app.post("/api/v1/calendar/calendars", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:write")) {
      return c.json({ error: "Missing calendar:write scope" }, 403);
    }
    if (actor.collectionGrants !== null) {
      return c.json({ error: "Scoped credentials cannot create new calendar collections" }, 403);
    }

    const parsed = createCalendarBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid calendar payload", details: parsed.error.flatten() }, 400);
    }

    const calendar = await repos.cal.createCalendar({
      mailboxId: parsed.data.mailboxId ?? null,
      ownerUserId: actor.user.id,
      name: parsed.data.name,
      color: parsed.data.color,
      timezone: parsed.data.timezone,
      defaultPrivacy: normalizeCalendarPrivacy(parsed.data.defaultPrivacy) ?? "default",
    });

    await runtime.appendAudit(repos, actor, "calendar.calendars.create", `calendar:${calendar.id}`);
    return c.json({ calendar }, 201);
  });

  app.patch("/api/v1/calendar/calendars/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:write")) {
      return c.json({ error: "Missing calendar:write scope" }, 403);
    }

    const calendarId = (c.req.param("id") ?? "").trim();
    const existing = await repos.cal.getCalendarById(calendarId);
    if (!existing) return c.json({ error: "Calendar not found" }, 404);
    if (!hasCalendarCollectionGrant(actor, calendarId, "write")) {
      return c.json({ error: "Credential lacks write collection grant for this calendar" }, 403);
    }
    if (existing.ownerUserId !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json({ error: "Only the calendar owner or an admin can update this calendar" }, 403);
    }

    const parsed = updateCalendarBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid calendar update", details: parsed.error.flatten() }, 400);
    }

    const updated = await repos.cal.updateCalendar(calendarId, {
      name: parsed.data.name,
      color: parsed.data.color,
      timezone: parsed.data.timezone,
      defaultPrivacy: normalizeCalendarPrivacy(parsed.data.defaultPrivacy),
    });
    if (!updated) return c.json({ error: "Calendar not found" }, 404);

    await runtime.appendAudit(repos, actor, "calendar.calendars.update", `calendar:${calendarId}`);
    return c.json({ calendar: updated });
  });

  app.delete("/api/v1/calendar/calendars/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:write")) {
      return c.json({ error: "Missing calendar:write scope" }, 403);
    }

    const calendarId = (c.req.param("id") ?? "").trim();
    const existing = await repos.cal.getCalendarById(calendarId);
    if (!existing) return c.json({ error: "Calendar not found" }, 404);
    if (!hasCalendarCollectionGrant(actor, calendarId, "write")) {
      return c.json({ error: "Credential lacks write collection grant for this calendar" }, 403);
    }
    if (existing.ownerUserId !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json({ error: "Only the calendar owner or an admin can delete this calendar" }, 403);
    }

    const deleted = await repos.cal.deleteCalendar(calendarId);
    if (!deleted) return c.json({ error: "Calendar not found" }, 404);

    await runtime.appendAudit(repos, actor, "calendar.calendars.delete", `calendar:${calendarId}`);
    return c.json({ ok: true, id: calendarId });
  });

  app.post("/api/v1/calendar/calendars/:id/prune-revisions", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:write")) {
      return c.json({ error: "Missing calendar:write scope" }, 403);
    }

    const calendarId = (c.req.param("id") ?? "").trim();
    const existing = await repos.cal.getCalendarById(calendarId);
    if (!existing) return c.json({ error: "Calendar not found" }, 404);
    if (!(await canAccessCalendar(repos, actor, calendarId, "write"))) {
      return c.json({ error: "Write permission required to prune calendar revisions" }, 403);
    }

    const parsed = pruneCalendarRevisionsSchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid prune-revisions payload", details: parsed.error.flatten() },
        400,
      );
    }

    const keepLast =
      parsed.data.keepLast !== undefined
        ? parsed.data.keepLast
        : parsed.data.olderThanDays === undefined
          ? 20
          : undefined;
    const olderThanIso =
      parsed.data.olderThanDays !== undefined
        ? new Date(Date.now() - parsed.data.olderThanDays * 86_400_000).toISOString()
        : undefined;

    const result = await repos.cal.pruneEventRevisions(calendarId, {
      keepLast,
      olderThanIso,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "calendar.revisions.prune",
      `calendar:${calendarId}`,
      "ok",
      result,
    );
    return c.json({ ok: true, calendarId, ...result });
  });

  app.get("/api/v1/calendar/calendars/:id/grants", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ grants: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:read")) {
      return c.json({ error: "Missing calendar:read scope" }, 403);
    }

    const calendarId = (c.req.param("id") ?? "").trim();
    const existing = await repos.cal.getCalendarById(calendarId);
    if (!existing) return c.json({ error: "Calendar not found" }, 404);
    if (existing.ownerUserId !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json({ error: "Only the calendar owner or an admin can view calendar grants" }, 403);
    }

    const grants = await repos.cal.listCalendarGrants(calendarId);
    return c.json({ grants });
  });

  app.post("/api/v1/calendar/calendars/:id/grants", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:write")) {
      return c.json({ error: "Missing calendar:write scope" }, 403);
    }

    const calendarId = (c.req.param("id") ?? "").trim();
    const existing = await repos.cal.getCalendarById(calendarId);
    if (!existing) return c.json({ error: "Calendar not found" }, 404);
    if (existing.ownerUserId !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json({ error: "Only the calendar owner or an admin can share this calendar" }, 403);
    }

    const parsed = upsertCalendarGrantBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid calendar grant payload", details: parsed.error.flatten() },
        400,
      );
    }

    const grant = await repos.cal.upsertCalendarGrant({
      calendarId,
      granteeType: parsed.data.granteeType,
      granteeId: parsed.data.granteeId,
      permission: parsed.data.permission,
      grantedByUserId: actor.user.id,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "calendar.grants.upsert",
      `calendar:${calendarId}`,
      "ok",
      {
        grantId: grant.id,
        granteeType: grant.granteeType,
        granteeId: grant.granteeId,
        permission: grant.permission,
      },
    );
    return c.json({ grant }, 201);
  });

  app.delete("/api/v1/calendar/calendars/:id/grants/:grantId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:write")) {
      return c.json({ error: "Missing calendar:write scope" }, 403);
    }

    const calendarId = (c.req.param("id") ?? "").trim();
    const grantId = (c.req.param("grantId") ?? "").trim();
    const existing = await repos.cal.getCalendarById(calendarId);
    if (!existing) return c.json({ error: "Calendar not found" }, 404);
    if (existing.ownerUserId !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json(
        { error: "Only the calendar owner or an admin can revoke calendar grants" },
        403,
      );
    }

    const deleted = await repos.cal.deleteCalendarGrant(calendarId, grantId);
    if (!deleted) return c.json({ error: "Calendar grant not found" }, 404);

    await runtime.appendAudit(
      repos,
      actor,
      "calendar.grants.delete",
      `calendar:${calendarId}`,
      "ok",
      {
        grantId,
      },
    );
    return c.json({ ok: true, id: grantId });
  });

  const dispatchCalendarImipEmails = async (input: {
    c: Context;
    repos: TowerRepositories;
    actor: ActorContext;
    calendarMailboxId: string | null;
    event: CalendarEventRecord;
    method: "REQUEST" | "CANCEL";
    sequence: number;
    rsvpTokens?: Record<string, string>;
  }): Promise<{ imipEnqueued: number; invitationsSkippedReason?: string }> => {
    const { c, repos, actor, calendarMailboxId, event, method, sequence, rsvpTokens } = input;
    const rawAttendees = event.attendees.map((a) => a.email.trim().toLowerCase()).filter(Boolean);
    if (rawAttendees.length === 0) {
      return { imipEnqueued: 0 };
    }
    if (!hasScope(actor, "mail:send")) {
      return { imipEnqueued: 0, invitationsSkippedReason: "missing_mail_send_permission" };
    }
    const resolvedSender = await resolveAuthorizedMailbox(
      repos,
      actor,
      calendarMailboxId ?? undefined,
      "send",
    );
    if (!resolvedSender.mailbox) {
      return { imipEnqueued: 0, invitationsSkippedReason: "missing_mail_send_permission" };
    }

    const senderMailbox = resolvedSender.mailbox;
    const env = runtime.getEnv();
    const outboundQueue = getOutboundMailQueue(env);
    const transports = await repos.ops.listOutboundTransports();
    const activeTransport = transports.find((t) => t.enabled);
    const hasTransport = Boolean(activeTransport || (env as Record<string, unknown>).SEND_EMAIL);
    if (!outboundQueue || !hasTransport) {
      return { imipEnqueued: 0 };
    }

    const uniqueAttendees = Array.from(new Set(rawAttendees));
    const suppressedSet = await repos.ops.listActiveSuppressedEmails(uniqueAttendees);
    const deliverableAttendees = uniqueAttendees.filter((addr) => !suppressedSet.has(addr));
    if (deliverableAttendees.length === 0) {
      return { imipEnqueued: 0, invitationsSkippedReason: "all_recipients_suppressed" };
    }
    if (
      senderMailbox.storageQuotaBytes > 0 &&
      senderMailbox.storageUsedBytes >= senderMailbox.storageQuotaBytes
    ) {
      return { imipEnqueued: 0, invitationsSkippedReason: "storage_quota_exceeded" };
    }

    // Send rate limits are reserved atomically per recipient inside
    // createQueuedSendAtomic below; the loop breaks when a limit is hit.
    const workspaceSettings = await repos.ops.getWorkspaceSettings();

    const subjectPrefix =
      method === "CANCEL" ? "Cancelled" : sequence > 0 ? "Updated Invitation" : "Invitation";
    const subjectLine = `${subjectPrefix}: ${event.title}`;

    const storedDlpPolicies = await repos.ops.listDlpPolicies();
    const dlpPolicies = adaptStoredDlpPoliciesForCalendar(storedDlpPolicies);
    if (dlpPolicies.length > 0) {
      const envDlpMax = Number.parseInt(
        String((env as Record<string, unknown>).TOWER_DLP_MAX_SCAN_BYTES ?? ""),
        10,
      );
      const maxScanBytes =
        Number.isFinite(envDlpMax) && envDlpMax >= 64
          ? Math.min(envDlpMax, DLP_LIMITS.maxScanBytes)
          : DLP_LIMITS.maxScanBytes;
      const dlpPreviewText = [
        `${subjectPrefix}: ${event.title}`,
        `When: ${event.startsAt} - ${event.endsAt} (${event.timezone})`,
        ...(event.location ? [`Location: ${event.location}`] : []),
        ...(event.description ? ["", event.description] : []),
      ].join("\n");
      const dlpResult = scanOutboundDlp(
        {
          subject: subjectLine,
          text: dlpPreviewText,
          recipients: deliverableAttendees,
          attachments: [
            {
              filename: method === "CANCEL" ? "cancel.ics" : "invite.ics",
              mimeType: "text/calendar",
              sizeBytes: dlpPreviewText.length + 512,
            },
          ],
        },
        dlpPolicies,
        { maxScanBytes },
      );
      if (
        dlpResult.verdict === "block" ||
        dlpResult.verdict === "require-approval" ||
        dlpResult.budgetTruncated
      ) {
        await runtime.appendAudit(
          repos,
          actor,
          "calendar.invite.dlp_blocked",
          `event:${event.id}`,
          "denied",
          {
            mailboxId: senderMailbox.id,
            method,
            verdict: dlpResult.verdict,
            budgetTruncated: dlpResult.budgetTruncated,
          },
        );
        return {
          imipEnqueued: 0,
          invitationsSkippedReason:
            dlpResult.verdict === "block" ? "blocked_by_dlp" : "dlp_approval_required",
        };
      }
    }

    const domain = await repos.mail.getDomainById(senderMailbox.domainId);
    if (!domain || domain.status !== "active" || !domain.outboundEnabled) {
      return { imipEnqueued: 0, invitationsSkippedReason: "domain_outbound_disabled" };
    }
    const organizerEmail = `${senderMailbox.localPart}@${domain.hostname}`;
    let origin = "";
    try {
      origin = new URL(c.req.url).origin;
    } catch {
      origin = "";
    }
    const stores = runtime.getObjectStores();
    let dekB64: string | null = null;
    try {
      dekB64 = await runtime.getOrCreateMailboxDek(repos, senderMailbox.id);
    } catch {
      dekB64 = null;
    }

    let imipEnqueued = 0;
    let rateLimitExceeded = false;
    const parsedRrule = parseRruleStringToIcal(event.rrule);
    for (const attendeeEmail of deliverableAttendees) {
      const token = rsvpTokens?.[attendeeEmail];
      const rsvpPath = token ? `/rsvp/${token}` : "";
      const rsvpLink = origin && rsvpPath ? `${origin}${rsvpPath}` : rsvpPath;
      const visibleAttendees = event.hideGuestList
        ? [{ email: attendeeEmail, partstat: "NEEDS-ACTION" as const, rsvp: method === "REQUEST" }]
        : uniqueAttendees.map((a) => ({
            email: a,
            partstat: "NEEDS-ACTION" as const,
            rsvp: method === "REQUEST",
          }));
      const icalEvent = {
        uid: event.uid,
        summary: event.title,
        description: event.description,
        location: event.location,
        dtstart: event.startsAt,
        dtend: event.endsAt,
        allDay: event.allDay,
        sequence,
        ...(parsedRrule ? { rrule: parsedRrule } : {}),
        organizer: { email: organizerEmail, name: actor.user.displayName },
        attendees: visibleAttendees,
      };
      const icsContent =
        method === "CANCEL" ? createItipCancel(icalEvent) : createItipInvitation(icalEvent);
      const bodyLines =
        method === "CANCEL"
          ? [
              `The following event has been cancelled: ${event.title}`,
              `Originally scheduled: ${event.startsAt} - ${event.endsAt} (${event.timezone})`,
              ...(event.location ? [`Location: ${event.location}`] : []),
            ]
          : [
              sequence > 0 ? `Event updated: ${event.title}` : `You are invited to: ${event.title}`,
              `When: ${event.startsAt} - ${event.endsAt} (${event.timezone})`,
              ...(event.location ? [`Location: ${event.location}`] : []),
              ...(event.description ? ["", event.description] : []),
              ...(rsvpLink ? ["", `Respond to this invitation: ${rsvpLink}`] : []),
            ];

      try {
        const queued = await repos.mail.createQueuedSendAtomic({
          mailboxId: senderMailbox.id,
          fromName: actor.user.displayName,
          fromAddress: organizerEmail,
          to: [attendeeEmail],
          subject: subjectLine,
          textBody: bodyLines.join("\n"),
          transportId: activeTransport?.id ?? null,
          sendRateLimit: {
            userId: actor.user.id,
            perMinute: workspaceSettings.sendingLimitPerMinute,
            perHour: workspaceSettings.sendingLimitPerHour,
            perDay: workspaceSettings.sendingLimitPerDay,
          },
        });
        const icsBytes = new TextEncoder().encode(icsContent);
        const icsSha = await sha256Hex(icsBytes);
        const filename = method === "CANCEL" ? "cancel.ics" : "invite.ics";
        let icsR2Key = `obj/ics_${createId("ics")}`;
        if (dekB64) {
          const stored = await stores.mail.putEncryptedObject(
            senderMailbox.id,
            dekB64,
            "attachment",
            icsBytes,
            `text/calendar; charset=utf-8; method=${method}`,
            { customMetadata: { filename, eventId: event.id } },
          );
          icsR2Key = stored.key;
        }
        await repos.mail.insertInboundAttachment({
          messageId: queued.message.id,
          filename,
          mimeType: `text/calendar; method=${method}`,
          sizeBytes: icsBytes.byteLength,
          r2Key: icsR2Key,
          sha256: icsSha,
        });
        await outboundQueue.send({
          type: "outbound_mail",
          jobId: queued.sendJob.id,
          messageId: queued.message.id,
          mailboxId: senderMailbox.id,
        });
        imipEnqueued += 1;
      } catch (err) {
        if (err instanceof SendRateLimitExceededError) {
          rateLimitExceeded = true;
          break;
        }
        // Non-fatal: event state is already durably persisted
      }
    }

    if (rateLimitExceeded && imipEnqueued === 0) {
      return { imipEnqueued: 0, invitationsSkippedReason: "sending_rate_limit_exceeded" };
    }
    return { imipEnqueued };
  };

  app.get("/api/v1/calendar/events", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ events: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:read")) {
      return c.json({ error: "Missing calendar:read scope" }, 403);
    }

    const fromParam = c.req.query("from") || c.req.query("startsAfter") || undefined;
    const toParam = c.req.query("to") || c.req.query("endsBefore") || undefined;
    const shouldExpandRrule = Boolean(fromParam && toParam);
    const windowStart = fromParam || "1970-01-01T00:00:00.000Z";
    const windowEnd = toParam || "9999-12-31T23:59:59.999Z";

    const expandAndProject = (
      events: CalendarEventRecord[],
      resolveFlags: (evt: CalendarEventRecord) => {
        isOwnerOrOrganizer: boolean;
        isReadOnlyGrantee: boolean;
      },
    ) => {
      const projected: Array<
        ReturnType<typeof projectCalendarEventForViewer> & { recurrenceId?: string }
      > = [];
      for (const evt of events) {
        const flags = resolveFlags(evt);
        const base = projectCalendarEventForViewer(evt, actor, flags);
        if (shouldExpandRrule && evt.rrule) {
          const parsedRrule = parseRruleStringToIcal(evt.rrule);
          if (parsedRrule) {
            const occurrences = expandRruleOccurrences(
              {
                uid: evt.uid,
                summary: evt.title,
                dtstart: evt.startsAt,
                dtend: evt.endsAt,
                allDay: evt.allDay,
                rrule: parsedRrule,
                exdates: evt.exdates,
              },
              windowStart,
              windowEnd,
              500,
            );
            for (const occ of occurrences) {
              projected.push({
                ...base,
                startsAt: occ.start,
                endsAt: occ.end,
                recurrenceId: occ.recurrenceId,
              });
              if (projected.length >= 1000) break;
            }
            if (projected.length >= 1000) break;
            continue;
          }
        }
        projected.push(base);
        if (projected.length >= 1000) break;
      }
      projected.sort((a, b) => String(a.startsAt ?? "").localeCompare(String(b.startsAt ?? "")));
      return projected;
    };

    const calendarId = c.req.query("calendarId") || undefined;
    if (calendarId) {
      const accessLevel = await resolveCalendarAccessLevel(repos, actor, calendarId);
      if (rankCalendarAccess(accessLevel) < rankCalendarAccess("read")) {
        return c.json({ error: "Access denied to requested calendar" }, 403);
      }
      const calendar = await repos.cal.getCalendarById(calendarId);
      const events = await repos.cal.listEventsInRange([calendarId], windowStart, windowEnd);
      return c.json({
        events: expandAndProject(events, (evt) => {
          const isOwnerOrOrganizer =
            evt.ownerUserId === actor.user.id || calendar?.ownerUserId === actor.user.id;
          const isReadOnlyGrantee =
            !isOwnerOrOrganizer && accessLevel !== "write" && accessLevel !== "owner";
          return { isOwnerOrOrganizer, isReadOnlyGrantee };
        }),
      });
    }

    const userCalendars = (await repos.cal.listCalendarsForUser(actor.user.id)).filter(
      (cal) =>
        rankCalendarAccess(cal.permission) >= rankCalendarAccess("read") &&
        hasCalendarCollectionGrant(actor, cal.id, "read"),
    );
    if (userCalendars.length === 0) {
      return c.json({ events: [] });
    }
    const calendarMap = new Map(userCalendars.map((cal) => [cal.id, cal]));
    const events = await repos.cal.listEventsInRange(
      userCalendars.map((cal) => cal.id),
      windowStart,
      windowEnd,
    );
    return c.json({
      events: expandAndProject(events, (evt) => {
        const cal = calendarMap.get(evt.calendarId);
        const isOwnerOrOrganizer =
          evt.ownerUserId === actor.user.id || cal?.ownerUserId === actor.user.id;
        const isReadOnlyGrantee =
          !isOwnerOrOrganizer && cal?.permission !== "write" && cal?.permission !== "owner";
        return { isOwnerOrOrganizer, isReadOnlyGrantee };
      }),
    });
  });

  app.post("/api/v1/calendar/events", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:write")) {
      return c.json({ error: "Missing calendar:write scope" }, 403);
    }

    const parsed = extendedCreateCalendarEventSchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) {
      return c.json({ error: "Invalid calendar event", details: parsed.error.flatten() }, 400);
    }

    let calendar = parsed.data.calendarId
      ? await repos.cal.getCalendarById(parsed.data.calendarId)
      : null;
    if (parsed.data.calendarId) {
      if (!calendar) return c.json({ error: "Calendar not found" }, 404);
      const allowed = await canAccessCalendar(repos, actor, calendar.id, "write");
      if (!allowed) {
        return c.json({ error: "Write permission required on target calendar" }, 403);
      }
    } else {
      let calendars = await repos.cal.listCalendars(actor.user.id);
      if (actor.collectionGrants !== null) {
        calendars = calendars.filter((cal) => hasCalendarCollectionGrant(actor, cal.id, "write"));
        if (calendars.length === 0) {
          return c.json({ error: "Credential lacks write collection grant for any calendar" }, 403);
        }
      } else if (calendars.length === 0) {
        const createdCal = await repos.cal.createCalendar({
          ownerUserId: actor.user.id,
          name: "Primary",
        });
        calendars = [createdCal];
      }
      calendar = calendars[0] ?? null;
    }
    if (!calendar) return c.json({ error: "No calendar available" }, 500);

    let meetingId: string | null = null;
    if (parsed.data.attachVideoMeeting) {
      const mtg = await repos.cal.createMeetingRoom({
        title: parsed.data.title,
        hostUserId: actor.user.id,
        waitingRoomEnabled: true,
        allowGuests: true,
      });
      meetingId = mtg.id;
    }

    const event = await repos.cal.createEvent({
      calendarId: calendar.id,
      ownerUserId: actor.user.id,
      title: parsed.data.title,
      startsAt: parsed.data.startsAt,
      endsAt: parsed.data.endsAt,
      allDay: parsed.data.allDay,
      timezone: parsed.data.timezone || calendar.timezone || "UTC",
      rrule: parsed.data.rrule ?? parsed.data.recurrenceRule ?? null,
      location: parsed.data.location || (meetingId ? "Tower Video Room" : ""),
      description: parsed.data.description,
      privacy: normalizeCalendarPrivacy(parsed.data.privacy) ?? "default",
      attendees: parsed.data.attendees.map((email) => ({ email, status: "pending" })),
      hideGuestList: parsed.data.hideGuestList,
      meetingId,
    });

    // Persist initial calendar_event_revisions snapshot
    await repos.cal
      .recordEventRevision({
        eventId: event.id,
        calendarId: event.calendarId,
        uid: event.uid,
        rawIcs: buildCalendarEventRevisionIcs(event, { sequence: 0, status: "CONFIRMED" }),
      })
      .catch(() => {});

    const rsvpTokens: Record<string, string> = {};
    const now = nowIso();
    const rsvpExpiresAt = computeRsvpExpiresAt(event.endsAt);
    for (const email of parsed.data.attendees) {
      const normalizedEmail = email.trim().toLowerCase();
      const rawToken = generateOpaqueToken("rsvp", 24);
      const tokenHash = await sha256Hex(rawToken);
      await repos.db
        .prepare(
          `INSERT INTO calendar_rsvps (
            id, event_id, attendee_email, status, rsvp_token_hash, comment, verified_via_dkim, expires_at, updated_at
          ) VALUES (?, ?, ?, 'pending', ?, '', 0, ?, ?)
          ON CONFLICT(event_id, attendee_email) DO UPDATE SET
            rsvp_token_hash = excluded.rsvp_token_hash,
            expires_at = excluded.expires_at,
            updated_at = excluded.updated_at`,
        )
        .bind(createId("rsvp"), event.id, normalizedEmail, tokenHash, rsvpExpiresAt, now)
        .run();
      rsvpTokens[normalizedEmail] = rawToken;
    }

    const { imipEnqueued, invitationsSkippedReason } = await dispatchCalendarImipEmails({
      c,
      repos,
      actor,
      calendarMailboxId: calendar.mailboxId,
      event,
      method: "REQUEST",
      sequence: 0,
      rsvpTokens,
    });

    await runtime.appendAudit(repos, actor, "calendar.create", `event:${event.id}`, "ok", {
      calendarId: calendar.id,
      imipEnqueued,
      ...(invitationsSkippedReason ? { invitationsSkippedReason } : {}),
    });
    return c.json(
      {
        event: mapEventToView(event),
        rsvpTokens,
        imipEnqueued,
        ...(invitationsSkippedReason ? { invitationsSkippedReason } : {}),
      },
      201,
    );
  });

  app.patch("/api/v1/calendar/events/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:write")) {
      return c.json({ error: "Missing calendar:write scope" }, 403);
    }

    const eventId = (c.req.param("id") ?? "").trim();
    const existing = await repos.cal.getEventById(eventId);
    if (!existing) return c.json({ error: "Calendar event not found" }, 404);

    const canWrite = await canAccessCalendar(repos, actor, existing.calendarId, "write");
    if (!canWrite) {
      return c.json({ error: "Write permission required to update this event" }, 403);
    }

    const parsed = patchCalendarEventBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid calendar event update", details: parsed.error.flatten() },
        400,
      );
    }

    const nextStartsAt = parsed.data.startsAt ?? existing.startsAt;
    const nextEndsAt = parsed.data.endsAt ?? existing.endsAt;
    if (Date.parse(nextEndsAt) <= Date.parse(nextStartsAt)) {
      return c.json({ error: "endsAt must be after startsAt" }, 400);
    }

    const ifMatchHeader = c.req.header("If-Match")?.trim();
    const expectedEtag =
      parsed.data.etag ?? (ifMatchHeader && ifMatchHeader !== "*" ? ifMatchHeader : undefined);

    if (expectedEtag !== undefined && existing.etag !== expectedEtag) {
      return c.json(
        {
          error: "Calendar event was modified concurrently (ETag mismatch)",
          code: "ETAG_MISMATCH",
          currentEtag: existing.etag,
        },
        412,
      );
    }

    let attachedMeetingId: string | undefined;
    if (parsed.data.attachVideoMeeting && !existing.meetingId) {
      const mtg = await repos.cal.createMeetingRoom({
        title: parsed.data.title ?? existing.title,
        hostUserId: actor.user.id,
        waitingRoomEnabled: true,
        allowGuests: true,
      });
      attachedMeetingId = mtg.id;
    }

    const normalizedAttendees = parsed.data.attendees?.map((item) =>
      typeof item === "string"
        ? { email: item.trim().toLowerCase(), status: "pending" as const }
        : { email: item.email.trim().toLowerCase(), status: item.status },
    );

    const resolvedLocation =
      parsed.data.location !== undefined
        ? parsed.data.location || (attachedMeetingId ? "Tower Video Room" : "")
        : attachedMeetingId && !existing.location
          ? "Tower Video Room"
          : undefined;

    const result = await repos.cal.updateEvent(
      eventId,
      {
        title: parsed.data.title,
        startsAt: parsed.data.startsAt,
        endsAt: parsed.data.endsAt,
        allDay: parsed.data.allDay,
        timezone: parsed.data.timezone,
        rrule:
          parsed.data.rrule !== undefined
            ? parsed.data.rrule
            : parsed.data.recurrenceRule !== undefined
              ? parsed.data.recurrenceRule
              : undefined,
        location: resolvedLocation,
        description: parsed.data.description,
        privacy: normalizeCalendarPrivacy(parsed.data.privacy),
        attendees: normalizedAttendees,
        hideGuestList: parsed.data.hideGuestList,
        exdates: parsed.data.exdates,
        ...(attachedMeetingId ? { meetingId: attachedMeetingId } : {}),
      },
      expectedEtag,
    );

    if (!result.ok) {
      if (result.reason === "etag_mismatch") {
        return c.json(
          {
            error: "Calendar event was modified concurrently (ETag mismatch)",
            code: "ETAG_MISMATCH",
            currentEtag: result.currentEtag,
          },
          412,
        );
      }
      return c.json({ error: "Calendar event not found" }, 404);
    }

    const prevRevCount = await repos.cal.countEventRevisionsForEvent(eventId).catch(() => 0);
    const nextSequence = Math.max(1, prevRevCount);
    await repos.cal
      .recordEventRevision({
        eventId: result.event.id,
        calendarId: result.event.calendarId,
        uid: result.event.uid,
        rawIcs: buildCalendarEventRevisionIcs(result.event, {
          sequence: nextSequence,
          status: "CONFIRMED",
        }),
      })
      .catch(() => {});

    // Ensure RSVP rows have fresh tokens & expires_at for any new attendees
    const rsvpTokens: Record<string, string> = {};
    const rsvpExpiresAt = computeRsvpExpiresAt(result.event.endsAt);
    const existingEmails = new Set(existing.attendees.map((a) => a.email.trim().toLowerCase()));
    const now = nowIso();
    for (const att of result.event.attendees) {
      const normalizedEmail = att.email.trim().toLowerCase();
      if (!existingEmails.has(normalizedEmail)) {
        const rawToken = generateOpaqueToken("rsvp", 24);
        const tokenHash = await sha256Hex(rawToken);
        await repos.db
          .prepare(
            `INSERT INTO calendar_rsvps (
              id, event_id, attendee_email, status, rsvp_token_hash, comment, verified_via_dkim, expires_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, '', 0, ?, ?)
            ON CONFLICT(event_id, attendee_email) DO UPDATE SET
              rsvp_token_hash = excluded.rsvp_token_hash,
              expires_at = excluded.expires_at,
              updated_at = excluded.updated_at`,
          )
          .bind(
            createId("rsvp"),
            result.event.id,
            normalizedEmail,
            att.status,
            tokenHash,
            rsvpExpiresAt,
            now,
          )
          .run();
        rsvpTokens[normalizedEmail] = rawToken;
      }
    }

    const calendar = await repos.cal.getCalendarById(result.event.calendarId);
    const { imipEnqueued, invitationsSkippedReason } = await dispatchCalendarImipEmails({
      c,
      repos,
      actor,
      calendarMailboxId: calendar?.mailboxId ?? null,
      event: result.event,
      method: "REQUEST",
      sequence: nextSequence,
      rsvpTokens,
    });

    await runtime.appendAudit(repos, actor, "calendar.update", `event:${eventId}`, "ok", {
      sequence: nextSequence,
      imipEnqueued,
      ...(invitationsSkippedReason ? { invitationsSkippedReason } : {}),
    });
    return c.json({
      event: mapEventToView(result.event),
      etag: result.event.etag,
      sequence: nextSequence,
      imipEnqueued,
      ...(invitationsSkippedReason ? { invitationsSkippedReason } : {}),
    });
  });

  app.delete("/api/v1/calendar/events/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:write")) {
      return c.json({ error: "Missing calendar:write scope" }, 403);
    }

    const eventId = (c.req.param("id") ?? "").trim();
    const existing = await repos.cal.getEventById(eventId);
    if (!existing) return c.json({ error: "Calendar event not found" }, 404);

    const canWrite = await canAccessCalendar(repos, actor, existing.calendarId, "write");
    if (!canWrite) {
      return c.json({ error: "Write permission required to delete this event" }, 403);
    }

    const ifMatchHeader = c.req.header("If-Match")?.trim();
    const expectedEtag = ifMatchHeader && ifMatchHeader !== "*" ? ifMatchHeader : undefined;

    const prevRevCount = await repos.cal.countEventRevisionsForEvent(eventId).catch(() => 0);
    const cancelSequence = Math.max(1, prevRevCount);

    const deleted = await repos.cal.deleteEvent(eventId, expectedEtag);
    if (!deleted.ok) {
      if (deleted.reason === "etag_mismatch") {
        return c.json({ error: "Event ETag mismatch", code: "ETAG_MISMATCH" }, 412);
      }
      return c.json({ error: "Calendar event not found" }, 404);
    }

    // Record final cancelled revision in calendar_event_revisions
    await repos.cal
      .recordEventRevision({
        eventId: existing.id,
        calendarId: existing.calendarId,
        uid: existing.uid,
        rawIcs: buildCalendarEventRevisionIcs(existing, {
          sequence: cancelSequence,
          status: "CANCELLED",
        }),
      })
      .catch(() => {});

    const calendar = await repos.cal.getCalendarById(existing.calendarId);
    const { imipEnqueued, invitationsSkippedReason } = await dispatchCalendarImipEmails({
      c,
      repos,
      actor,
      calendarMailboxId: calendar?.mailboxId ?? null,
      event: existing,
      method: "CANCEL",
      sequence: cancelSequence,
    });

    await runtime.appendAudit(repos, actor, "calendar.delete", `event:${eventId}`, "ok", {
      imipEnqueued,
      ...(invitationsSkippedReason ? { invitationsSkippedReason } : {}),
    });
    return c.json({
      ok: true,
      id: eventId,
      imipEnqueued,
      ...(invitationsSkippedReason ? { invitationsSkippedReason } : {}),
    });
  });

  app.post("/api/v1/calendar/free-busy", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:read")) {
      return c.json({ error: "Missing calendar:read scope" }, 403);
    }

    const parsed = freeBusyQuerySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid free/busy query", details: parsed.error.flatten() }, 400);
    }

    for (const calId of parsed.data.calendarIds) {
      const allowed = await canAccessCalendar(repos, actor, calId, "freebusy");
      if (!allowed) {
        return c.json({ error: `Access denied for calendar ${calId}` }, 403);
      }
    }

    const rawEvents = await repos.cal.listEventsInRange(
      parsed.data.calendarIds,
      parsed.data.startsAt,
      parsed.data.endsAt,
      500,
    );
    const winStartMs = Date.parse(parsed.data.startsAt);
    const winEndMs = Date.parse(parsed.data.endsAt);
    const busyByCalendar = new Map<string, Array<{ startsAt: string; endsAt: string }>>();
    for (const calId of parsed.data.calendarIds) {
      busyByCalendar.set(calId, []);
    }

    for (const evt of rawEvents) {
      const slots = busyByCalendar.get(evt.calendarId);
      if (!slots) continue;
      if (evt.rrule) {
        const parsedRrule = parseRruleStringToIcal(evt.rrule);
        if (parsedRrule) {
          const occurrences = expandRruleOccurrences(
            {
              uid: evt.uid,
              summary: evt.title,
              dtstart: evt.startsAt,
              dtend: evt.endsAt,
              allDay: evt.allDay,
              rrule: parsedRrule,
              exdates: evt.exdates,
            },
            parsed.data.startsAt,
            parsed.data.endsAt,
            500,
          );
          for (const occ of occurrences) {
            const s = Date.parse(occ.start);
            const e = Date.parse(occ.end);
            if (s < winEndMs && e > winStartMs) {
              slots.push({ startsAt: occ.start, endsAt: occ.end });
            }
          }
          continue;
        }
      }
      const s = Date.parse(evt.startsAt);
      const e = Date.parse(evt.endsAt);
      if (s < winEndMs && e > winStartMs) {
        slots.push({ startsAt: evt.startsAt, endsAt: evt.endsAt });
      }
    }

    const calendars = parsed.data.calendarIds.map((calendarId) => {
      const busy = (busyByCalendar.get(calendarId) ?? []).sort(
        (a, b) => a.startsAt.localeCompare(b.startsAt) || a.endsAt.localeCompare(b.endsAt),
      );
      return { calendarId, busy };
    });

    return c.json({
      startsAt: parsed.data.startsAt,
      endsAt: parsed.data.endsAt,
      calendars,
      freeBusy: calendars,
    });
  });

  app.get("/api/v1/meetings/capabilities", async (c) => {
    const env = runtime.getEnv();
    const repos = await runtime.getRepos();
    if (repos) {
      const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
      if (!actor) return unauthorizedResponse(c);
      if (!hasScope(actor, "meetings:read")) {
        return c.json({ error: "Missing meetings:read scope" }, 403);
      }
    } else if (runtime.isStrictAuth()) {
      return unauthorizedResponse(c);
    }

    const realtimeConfigured = Boolean(
      buildRealtimeKitProviderConfig(env, runtime.getRealtimeFetch()),
    );
    return c.json({
      realtimeConfigured,
      recordingSupported: realtimeConfigured,
      transcriptionGloballyEnabled: isTranscriptionGloballyEnabled(env),
      transcriptionModel: WHISPER_TRANSCRIPTION_MODEL,
      aiBound: Boolean(env.AI && typeof env.AI.run === "function"),
      idleTimeoutMinutes: MEETING_IDLE_TIMEOUT_MINUTES,
    });
  });

  app.get("/api/v1/meetings", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ meetings: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "meetings:read")) {
      return c.json({ error: "Missing meetings:read scope" }, 403);
    }

    // SEC-06: Only return meetings where caller is host, active participant, or admin/owner
    const meetings = await listVisibleMeetingRooms(repos, actor, 50);
    return c.json({
      meetings: meetings.map((m) => ({
        ...mapMeetingToView(m),
        transcriptionEnabled: m.transcriptionEnabled,
      })),
    });
  });

  app.post("/api/v1/meetings", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "meetings:write")) {
      return c.json({ error: "Missing meetings:write scope" }, 403);
    }

    const parsed = extendedCreateMeetingSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid meeting request", details: parsed.error.flatten() }, 400);
    }

    const env = runtime.getEnv();
    const transcriptionGloballyEnabled = isTranscriptionGloballyEnabled(env);
    if (parsed.data.transcriptionEnabled === true && !transcriptionGloballyEnabled) {
      return c.json(
        {
          error: "Meeting transcription is disabled globally on this deployment",
          code: "TRANSCRIPTION_GLOBALLY_DISABLED",
        },
        403,
      );
    }
    const effectiveTranscriptionEnabled =
      parsed.data.transcriptionEnabled === true && transcriptionGloballyEnabled;

    // SEC-06: Authorize channel write access BEFORE creating a huddle or mutating chat_channels.active_huddle_id
    if (parsed.data.channelId) {
      const authz = await authorizeChannelAccess(repos, actor, parsed.data.channelId, "write");
      if (!authz.ok) {
        return c.json({ error: authz.error }, authz.status);
      }
    }

    const passcodeHash = parsed.data.passcode ? await hashPassword(parsed.data.passcode) : null;

    const room = await repos.cal.createMeetingRoom({
      title: parsed.data.title,
      hostUserId: actor.user.id,
      channelId: parsed.data.channelId ?? null,
      calendarEventId: parsed.data.calendarEventId ?? null,
      waitingRoomEnabled: parsed.data.waitingRoomEnabled,
      allowGuests: parsed.data.allowGuests,
      passcodeHash,
      recordingEnabled: parsed.data.recordingEnabled,
      transcriptionEnabled: effectiveTranscriptionEnabled,
      scheduledEndAt: parsed.data.scheduledEndAt ?? null,
    });
    const nextRoomStatus = assertTransition(
      MEETING_ROOM_MACHINE,
      room.status as MeetingRoomState,
      "START",
    );
    await repos.cal.updateMeetingStatus(room.id, nextRoomStatus);
    const hostAdmissionState = assertTransition(
      PARTICIPANT_ADMISSION_MACHINE,
      "left",
      "JOIN_DIRECT",
    );
    await repos.cal.joinMeetingParticipant({
      meetingId: room.id,
      userId: actor.user.id,
      displayName: actor.user.displayName,
      role: "host",
      admissionState: hostAdmissionState,
    });

    if (parsed.data.channelId) {
      await repos.db
        .prepare("UPDATE chat_channels SET active_huddle_id = ?, updated_at = ? WHERE id = ?")
        .bind(room.id, nowIso(), parsed.data.channelId)
        .run();
    }

    const full = await repos.cal.getMeetingRoomById(room.id);
    await runtime.appendAudit(repos, actor, "meetings.create", `meeting:${room.id}`, "ok", {
      passcodeRequired: Boolean(passcodeHash),
      transcriptionEnabled: effectiveTranscriptionEnabled,
    });
    return c.json(
      {
        meeting: full
          ? {
              ...mapMeetingToView(full),
              transcriptionEnabled: full.transcriptionEnabled,
              passcodeRequired: Boolean(passcodeHash),
            }
          : null,
      },
      201,
    );
  });

  app.post("/api/v1/meetings/:id/leave", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const roomId = (c.req.param("id") ?? "").trim();
    const room = await repos.cal.getMeetingRoomRowOnly(roomId);
    if (!room) return c.json({ error: "Meeting room not found" }, 404);

    const rawBody = await c.req.json().catch(() => ({}));
    const parsed = leaveMeetingBodySchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid leave meeting payload", details: parsed.error.flatten() },
        400,
      );
    }

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: false });
    const guestTokenHash = parsed.data.guestToken ? await sha256Hex(parsed.data.guestToken) : null;

    if (!actor && !guestTokenHash) {
      return unauthorizedResponse(c);
    }
    if (actor && !hasScope(actor, "meetings:read") && !hasScope(actor, "meetings:write")) {
      return c.json({ error: "Missing meetings:read scope" }, 403);
    }
    if (actor && parsed.data.participantId && !guestTokenHash) {
      const targetParticipant = await repos.cal.getParticipantById(
        room.id,
        parsed.data.participantId,
      );
      if (targetParticipant && targetParticipant.userId !== actor.user.id) {
        return c.json({ error: "Cannot leave meeting on behalf of another participant" }, 403);
      }
    }

    const leftParticipant = await repos.cal.leaveMeetingParticipantByIdentity(room.id, {
      userId: actor?.user.id ?? null,
      participantId: parsed.data.participantId ?? null,
      guestTokenHash,
    });
    if (!leftParticipant) {
      return c.json({ error: "Active meeting participant not found" }, 404);
    }

    const env = runtime.getEnv();
    await broadcastMeetingHubEvent(env, room.id, {
      type: "meeting.participant.left",
      participantId: leftParticipant.id,
      userId: leftParticipant.userId ?? actor?.user.id ?? null,
      displayName: leftParticipant.displayName,
      role: leftParticipant.role,
    });

    await runtime.appendAudit(repos, actor, "meetings.leave", `meeting:${room.id}`, "ok", {
      participantId: leftParticipant.id,
    });

    return c.json({
      ok: true,
      meetingId: room.id,
      participantId: leftParticipant.id,
      admissionState: leftParticipant.admissionState,
      leftAt: leftParticipant.leftAt,
    });
  });

  // ============================================================================
  // PWA Web Push Subscriptions (20-device LRU cap + ownership guard)
  // ============================================================================

  app.get("/api/v1/push/vapid-public-key", (c) => {
    const env = runtime.getEnv();
    return c.json({
      configured: Boolean(env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY && env.VAPID_SUBJECT),
      publicKey: env.VAPID_PUBLIC_KEY ?? null,
    });
  });

  const handlePushSubscribe = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);

    const parsed = pushSubscriptionSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid push subscription", details: parsed.error.flatten() }, 400);
    }

    try {
      const res = await repos.ops.upsertPushSubscription(actor.user.id, {
        endpoint: parsed.data.endpoint,
        p256dh: parsed.data.keys.p256dh,
        auth: parsed.data.keys.auth,
        userAgent: c.req.header("User-Agent") ?? "",
      });
      const all = await repos.ops.listPushSubscriptions(actor.user.id);
      return c.json({ ok: true, count: all.length, evictedCount: res.evictedCount });
    } catch (err) {
      if (err instanceof PushEndpointOwnershipError) {
        return c.json({ error: err.message }, 409);
      }
      throw err;
    }
  };

  app.post("/api/v1/push/subscribe", handlePushSubscribe);
  app.post("/sw/push-renew", handlePushSubscribe);

  app.delete("/api/v1/push/subscribe", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);

    const body = (await c.req.json().catch(() => ({}))) as { endpoint?: string };
    if (body.endpoint) {
      await repos.ops.deletePushSubscription(actor.user.id, body.endpoint);
    }
    const all = await repos.ops.listPushSubscriptions(actor.user.id);
    return c.json({ ok: true, count: all.length });
  });

  // ============================================================================
  // Enterprise Compliance: DLP Policies, Approval Queue (No Self-Approval), Retention, Legal Holds
  // ============================================================================

  app.get("/api/v1/compliance/dlp/policies", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ policies: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageCompliance(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "Compliance role and compliance:read scope required" }, 403);
    }

    const policies = await repos.ops.listDlpPolicies();
    return c.json({ policies });
  });

  app.post("/api/v1/compliance/dlp/policies", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageCompliance(actor) || !hasScope(actor, "compliance:review")) {
      return c.json({ error: "Compliance role and compliance:review scope required" }, 403);
    }

    const parsed = createDlpPolicyBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid DLP policy", details: parsed.error.flatten() }, 400);
    }

    // Pre-validate any regex rules via compileSafeRegex (zero ReDoS)
    for (const rule of parsed.data.rules) {
      const kind = String(rule.type ?? rule.matcher ?? "");
      if ((kind === "regex" || kind === "bounded_regex") && typeof rule.pattern === "string") {
        try {
          compileSafeRegex(rule.pattern);
        } catch (err) {
          const msg = err instanceof UnsafeRegexError ? err.message : "Unsafe DLP regex rule";
          return c.json({ error: msg }, 422);
        }
      }
    }

    const policy = await repos.ops.createDlpPolicy({
      name: parsed.data.name,
      scopeType: parsed.data.scopeType,
      scopeId: parsed.data.scopeId,
      rules: parsed.data.rules,
      verdict: parsed.data.verdict,
      priority: parsed.data.priority,
    });

    await runtime.appendAudit(repos, actor, "compliance.dlp.policies.create", `dlp:${policy.id}`);
    return c.json({ policy }, 201);
  });

  app.get("/api/v1/compliance/dlp/reviews", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ reviews: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canReviewDlp(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "DLP reviewer role and compliance:read scope required" }, 403);
    }

    const { results } = await repos.db
      .prepare("SELECT * FROM dlp_reviews ORDER BY created_at DESC LIMIT 100")
      .all<{
        id: string;
        policy_id: string | null;
        send_job_id: string | null;
        mailbox_id: string | null;
        submitted_by_user_id: string;
        status: string;
        matched_rules_json: string;
        reviewer_user_id: string | null;
        reviewer_note: string | null;
        content_hash: string;
        reviewed_at: string | null;
        created_at: string;
      }>();

    return c.json({
      reviews: results.map((r) => ({
        id: r.id,
        policyId: r.policy_id,
        sendJobId: r.send_job_id,
        mailboxId: r.mailbox_id,
        submittedByUserId: r.submitted_by_user_id,
        status: r.status,
        matchedRules: JSON.parse(r.matched_rules_json || "[]") as string[],
        reviewerUserId: r.reviewer_user_id,
        reviewerNote: r.reviewer_note,
        contentHash: r.content_hash,
        reviewedAt: r.reviewed_at,
        createdAt: r.created_at,
      })),
    });
  });

  const handleDlpReviewDecision = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canReviewDlp(actor) || !hasScope(actor, "compliance:review")) {
      return c.json({ error: "DLP reviewer/admin role and compliance:review scope required" }, 403);
    }

    const parsed = decideDlpReviewBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid review decision", details: parsed.error.flatten() }, 400);
    }

    const reviewId = (c.req.param("id") ?? "").trim();
    if (!reviewId) return c.json({ error: "DLP review ID is required" }, 400);
    const decision =
      parsed.data.decision === "approve" || parsed.data.decision === "approved"
        ? "approved"
        : "rejected";
    const note = parsed.data.note ?? parsed.data.reason;

    const existingReview = await repos.db
      .prepare("SELECT id, status, submitted_by_user_id FROM dlp_reviews WHERE id = ?")
      .bind(reviewId)
      .first<{ id: string; status: string; submitted_by_user_id: string }>();
    if (!existingReview) {
      return c.json({ error: "DLP review not found" }, 404);
    }
    if (existingReview.submitted_by_user_id === actor.user.id) {
      await runtime.appendAudit(
        repos,
        actor,
        "compliance.dlp.reviews.decide",
        `dlp_review:${reviewId}`,
        "denied",
        { reason: "self_approval_forbidden" },
      );
      return c.json({ error: new DlpSelfApprovalError().message }, 403);
    }

    // Explicit state-machine validation for DLP review decision and linked outbound mail state
    const reviewEvent = decision === "approved" ? "APPROVE" : "REJECT";
    const reviewTransition = transition(
      DLP_REVIEW_MACHINE,
      existingReview.status as DlpReviewState,
      reviewEvent,
    );
    if (!reviewTransition.ok) {
      await runtime.appendAudit(
        repos,
        actor,
        "compliance.dlp.reviews.decide",
        `dlp_review:${reviewId}`,
        "denied",
        {
          reason: "illegal_state_transition",
          currentStatus: existingReview.status,
          detail: reviewTransition.reason,
        },
      );
      return c.json(
        {
          error: `DLP review has already been finalized (${existingReview.status})`,
          code: "INVALID_STATE_TRANSITION",
          reason: reviewTransition.reason,
        },
        409,
      );
    }

    // COST-04 / SEC-11: Compute linked mail state via OUTBOUND_MAIL_MACHINE (`queued` or `rejected`)
    const nextReviewDecision: "approved" | "rejected" =
      reviewTransition.to === "approved" ? "approved" : "rejected";
    const nextMailState = assertTransition(
      OUTBOUND_MAIL_MACHINE,
      "awaiting_dlp",
      nextReviewDecision === "approved" ? "DLP_APPROVE" : "DLP_REJECT",
    );

    try {
      const workspaceSettings =
        nextMailState === "queued" ? await repos.ops.getWorkspaceSettings() : null;
      // SEC-11: Single atomic D1 batch updates dlp_reviews + mail_send_jobs + rate reservation + mail_messages together
      const result = await repos.ops.decideDlpReviewAndUpdateLinkedAtomic({
        reviewId,
        decision: nextReviewDecision,
        reviewerUserId: actor.user.id,
        note,
        nextJobStatus: nextMailState,
        nextMessageStatus: nextMailState,
        ...(workspaceSettings
          ? {
              sendRateLimit: {
                perMinute: workspaceSettings.sendingLimitPerMinute,
                perHour: workspaceSettings.sendingLimitPerHour,
                perDay: workspaceSettings.sendingLimitPerDay,
              },
            }
          : {}),
      });
      if (!result.review) {
        return c.json({ error: "DLP review not found" }, 404);
      }
      if (result.conflict || !result.updated) {
        await runtime.appendAudit(
          repos,
          actor,
          "compliance.dlp.reviews.decide",
          `dlp_review:${reviewId}`,
          "denied",
          { reason: "already_decided", currentStatus: result.review.status },
        );
        return c.json(
          {
            error: `DLP review has already been finalized (${result.review.status})`,
            code: "INVALID_STATE_TRANSITION",
            review: result.review,
          },
          409,
        );
      }

      const updated = result.review;
      let enqueued = false;
      let enqueuePendingRecovery = false;
      if (nextMailState === "queued" && updated.sendJobId) {
        const job = await repos.db
          .prepare("SELECT message_id, mailbox_id FROM mail_send_jobs WHERE id = ?")
          .bind(updated.sendJobId)
          .first<{ message_id: string | null; mailbox_id: string }>();
        if (job?.message_id) {
          const outboundQueue = getOutboundMailQueue(runtime.getEnv());
          if (outboundQueue) {
            try {
              await outboundQueue.send({
                type: "outbound_mail",
                jobId: updated.sendJobId,
                messageId: job.message_id,
                mailboxId: job.mailbox_id,
              });
              enqueued = true;
            } catch {
              // COST-04: Keep `queued` rows intact in D1 so the Worker cron outbox sweep recovers delivery
              enqueuePendingRecovery = true;
            }
          }
        }
      }

      await runtime.appendAudit(
        repos,
        actor,
        "compliance.dlp.reviews.decide",
        `dlp_review:${reviewId}`,
        "ok",
        {
          decision: reviewTransition.to,
          nextMailState,
          enqueued,
          ...(enqueuePendingRecovery ? { enqueuePendingRecovery: true } : {}),
        },
      );

      const checkpoint = await repos.ops.getAuditCheckpoint();
      return c.json({
        review: updated,
        queued: nextMailState === "queued",
        deliveryState: nextMailState,
        enqueued,
        ...(enqueuePendingRecovery ? { enqueuePendingRecovery: true } : {}),
        chainValid: checkpoint ? checkpoint.chainValid : true,
      });
    } catch (err) {
      if (err instanceof DlpSelfApprovalError) {
        await runtime.appendAudit(
          repos,
          actor,
          "compliance.dlp.reviews.decide",
          `dlp_review:${reviewId}`,
          "denied",
          { reason: "self_approval_forbidden" },
        );
        return c.json({ error: err.message }, 403);
      }
      if (err instanceof SendRateLimitExceededError) {
        await runtime.appendAudit(
          repos,
          actor,
          "compliance.dlp.reviews.decide",
          `dlp_review:${reviewId}`,
          "denied",
          { reason: "rate_limit_exceeded", exceededWindow: err.exceededWindow },
        );
        return c.json({ error: err.message, code: "RATE_LIMIT_EXCEEDED" }, 429, {
          "Retry-After": sendRateLimitRetryAfter(err.exceededWindow),
        });
      }
      throw err;
    }
  };

  app.post("/api/v1/compliance/dlp/reviews/:id/decide", handleDlpReviewDecision);
  app.post("/api/v1/compliance/dlp/reviews/:id/decision", handleDlpReviewDecision);

  app.get("/api/v1/compliance/retention", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ policies: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageCompliance(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "Compliance role and compliance:read scope required" }, 403);
    }

    const policies = await repos.ops.listRetentionPolicies();
    return c.json({ policies });
  });

  app.post("/api/v1/compliance/retention", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageCompliance(actor) || !hasScope(actor, "compliance:review")) {
      return c.json({ error: "Compliance role and compliance:review scope required" }, 403);
    }

    const parsed = createRetentionBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid retention policy", details: parsed.error.flatten() }, 400);
    }

    const targetKind =
      parsed.data.targetKind === "spam_trash" || parsed.data.targetKind === "spam_and_trash"
        ? "spam_trash"
        : "general";

    const policy = await repos.ops.createRetentionPolicy({
      name: parsed.data.name,
      scopeType: parsed.data.scopeType,
      scopeId: parsed.data.scopeId,
      targetKind,
      retainDays: parsed.data.retainDays,
      enabled: parsed.data.enabled,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "compliance.retention.create",
      `retention:${policy.id}`,
    );
    return c.json({ policy }, 201);
  });

  app.post("/api/v1/compliance/retention/:id/preview", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageCompliance(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "Compliance role and compliance:read scope required" }, 403);
    }

    const policyId = (c.req.param("id") ?? "").trim();
    const preview = await repos.ops.previewRetentionImpact(policyId);
    if (!preview.policy) {
      return c.json({ error: "Retention policy not found" }, 404);
    }
    return c.json({ preview, ...preview });
  });

  app.post("/api/v1/compliance/retention/run", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageCompliance(actor) || !hasScope(actor, "compliance:review")) {
      return c.json({ error: "Compliance role and compliance:review scope required" }, 403);
    }

    const result = await repos.ops.executeRetentionPurgeRespectingHolds();
    await runtime.appendAudit(repos, actor, "compliance.retention.run", "retention:all", "ok", {
      purgedCount: result.purgedCount,
      protectedByHoldCount: result.protectedByHoldCount,
    });
    return c.json({ ok: true, ...result });
  });

  app.get("/api/v1/compliance/holds", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ holds: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageHolds(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "Hold/compliance role and compliance:read scope required" }, 403);
    }

    const holds = await repos.ops.listActiveLegalHolds();
    return c.json({ holds });
  });

  app.post("/api/v1/compliance/holds", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageHolds(actor) || !hasScope(actor, "compliance:review")) {
      return c.json({ error: "Hold/compliance role and compliance:review scope required" }, 403);
    }

    const parsed = createLegalHoldBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid legal hold", details: parsed.error.flatten() }, 400);
    }

    const hold = await repos.ops.createLegalHold({
      name: parsed.data.name,
      scopeType: parsed.data.scopeType,
      scopeId: parsed.data.scopeId,
      queryText: parsed.data.queryText ?? null,
      reason: parsed.data.reason,
      createdByUserId: actor.user.id,
    });

    await runtime.appendAudit(repos, actor, "compliance.holds.create", `hold:${hold.id}`);
    return c.json({ hold }, 201);
  });

  app.post("/api/v1/compliance/holds/:id/release", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageHolds(actor) || !hasScope(actor, "compliance:review")) {
      return c.json({ error: "Hold/compliance role and compliance:review scope required" }, 403);
    }

    const holdId = (c.req.param("id") ?? "").trim();
    const parsed = releaseHoldBodySchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid legal hold release payload", details: parsed.error.flatten() },
        400,
      );
    }

    const disposition = parsed.data.disposition ?? parsed.data.reason ?? "apply_retention";
    const released = await repos.ops.releaseLegalHold(holdId, actor.user.id, disposition);
    if (!released) {
      return c.json({ error: "Active legal hold not found" }, 404);
    }

    await runtime.appendAudit(repos, actor, "compliance.holds.release", `hold:${holdId}`, "ok", {
      disposition,
      ...(parsed.data.reason ? { reason: parsed.data.reason } : {}),
    });
    return c.json({ ok: true, id: holdId, released: true, disposition });
  });

  app.get("/api/v1/compliance/worm/entries", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ entries: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageCompliance(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "Compliance role and compliance:read scope required" }, 403);
    }

    const limitParam = Number.parseInt(c.req.query("limit") || "100", 10);
    const limit = Number.isFinite(limitParam) ? Math.min(Math.max(limitParam, 1), 500) : 100;
    const entries = await repos.ops.listWormJournalEntries(limit);
    return c.json({ entries });
  });

  // ============================================================================
  // Deliverability Ops: Transports, Unknown Sends, Suppressions, DMARC Quarantine,
  // Transactional Accounts & SSRF-Safe Outbound Webhooks
  // ============================================================================

  const handleListTransports = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ transports: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    // NEW-SEC-03: Never return secret_envelope_json or plaintext secrets in transport listings
    const transports = await repos.ops.listOutboundTransports();
    const redacted = await Promise.all(
      transports.map((t) => redactTransportForResponse(runtime, t)),
    );
    const envRec = runtime.getEnv() as Record<string, unknown>;
    return c.json({
      transports: redacted,
      hasNativeSendEmailBinding: Boolean(envRec.SEND_EMAIL),
    });
  };

  app.get("/api/v1/ops/transports", handleListTransports);
  app.get("/api/v1/transports", handleListTransports);
  app.get("/api/v1/admin/transports", handleListTransports);

  const handleCreateTransport = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const parsed = createTransportBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid transport payload", details: parsed.error.flatten() }, 400);
    }

    const kind =
      parsed.data.kind === "edge"
        ? "edge_email"
        : parsed.data.kind === "ses"
          ? "aws_ses"
          : parsed.data.kind;

    if (kind === "resend" && !parsed.data.dataResidencyAccepted) {
      return c.json(
        { error: "Resend transport requires explicit dataResidencyAccepted acknowledgement" },
        400,
      );
    }

    // NEW-SEC-03: Strip secret fields from plaintext config_json and seal them in secret_envelope_json
    const transportId = createId("trn");
    const { cleanConfig, secrets } = splitTransportConfigAndSecrets(parsed.data.config);
    let secretEnvelopeJson: string | null = null;
    if (Object.keys(secrets).length > 0) {
      const encKey = await runtime.getEncryptionKey();
      const sealed = await sealAesGcm(
        encKey,
        "kek_v1",
        JSON.stringify(secrets),
        `transport:${transportId}`,
      );
      secretEnvelopeJson = JSON.stringify(sealed);
    }

    const transport = await repos.ops.createOutboundTransport({
      id: transportId,
      name: parsed.data.name,
      kind,
      config: cleanConfig,
      secretRef: parsed.data.secretRef ?? null,
      secretEnvelopeJson,
      isDefault: parsed.data.isDefault,
      dataResidencyAccepted: parsed.data.dataResidencyAccepted,
    });

    await runtime.appendAudit(repos, actor, "ops.transports.create", `transport:${transport.id}`);
    return c.json({ transport: await redactTransportForResponse(runtime, transport) }, 201);
  };

  app.post("/api/v1/ops/transports", handleCreateTransport);
  app.post("/api/v1/transports", handleCreateTransport);
  app.post("/api/v1/admin/transports", handleCreateTransport);

  app.post("/api/v1/ops/transports/:id/test", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const transportId = (c.req.param("id") ?? "").trim();
    const transport = await loadOutboundTransportById(repos, transportId);
    if (!transport) return c.json({ error: "Outbound transport not found" }, 404);

    const parsed = testTransportBodySchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid transport test payload", details: parsed.error.flatten() },
        400,
      );
    }

    const env = runtime.getEnv();
    const secrets = await unwrapTransportSecrets(runtime, transport);
    const merged: Record<string, unknown> = { ...transport.config, ...secrets };
    const issues: string[] = [];

    if (!transport.enabled) {
      issues.push("Transport is currently disabled");
    }
    if (transport.kind === "aws_ses") {
      if (typeof merged.region !== "string" || !merged.region.trim())
        issues.push("Missing AWS region");
      const hasAccess =
        typeof merged.accessKeyId === "string" || typeof merged.access_key_id === "string";
      const hasSecret =
        typeof merged.secretAccessKey === "string" ||
        typeof merged.secret_access_key === "string" ||
        Boolean(transport.secretRef);
      if (!hasAccess) issues.push("Missing AWS accessKeyId");
      if (!hasSecret) issues.push("Missing AWS secretAccessKey");
    } else if (transport.kind === "resend") {
      const hasKey =
        typeof merged.apiKey === "string" ||
        typeof merged.api_key === "string" ||
        Boolean(transport.secretRef);
      if (!hasKey) issues.push("Missing Resend apiKey");
      if (!transport.dataResidencyAccepted) {
        issues.push("Resend data residency disclosure is not accepted");
      }
    } else if (transport.kind === "edge_email") {
      const hasBinding = Boolean((env as Record<string, unknown>).SEND_EMAIL);
      const hasApi =
        (typeof merged.accountId === "string" || typeof merged.account_id === "string") &&
        (typeof merged.apiToken === "string" || typeof merged.api_token === "string");
      if (!hasBinding && !hasApi) {
        issues.push("Missing SEND_EMAIL Worker binding or Cloudflare accountId/apiToken");
      }
    }

    const recipient = parsed.data.to ?? actor.user.email;
    const isLive = parsed.data.dryRun === false && issues.length === 0;
    let sendResult: unknown = null;

    if (isLive) {
      const settings = await repos.ops.getWorkspaceSettings();
      const mailDomains = await repos.mail.listDomains();
      const activeOutboundDomain = mailDomains.find(
        (d) => d.status === "active" && d.outboundEnabled,
      )?.hostname;
      const fromDomain =
        env.TOWER_MAIL_DOMAIN?.trim() ||
        activeOutboundDomain ||
        settings.primaryDomain ||
        env.TOWER_PRIMARY_DOMAIN ||
        "tower.local";
      const fromAddress = `no-reply@${fromDomain}`;
      const appName = settings.appName || env.TOWER_APP_NAME || "Cockpit Tower";
      const subject = `${appName} transport test`;
      const text = `Transport "${transport.name}" (${transport.kind}) connectivity verification at ${nowIso()}.`;
      const composed = composeMimeMessage({
        from: { name: appName, address: fromAddress },
        to: [recipient],
        subject,
        text,
      });
      const testPayload = {
        from: fromAddress,
        to: [recipient],
        subject,
        text,
        rawMime: composed.raw,
      };
      if (transport.kind === "aws_ses") {
        sendResult = await sendViaAwsSesV2(testPayload, {
          region: String(merged.region),
          accessKeyId: String(merged.accessKeyId ?? merged.access_key_id),
          secretAccessKey: String(merged.secretAccessKey ?? merged.secret_access_key),
          ...(typeof merged.sessionToken === "string" ? { sessionToken: merged.sessionToken } : {}),
          fetchImpl: runtime.getRealtimeFetch(),
        });
      } else if (transport.kind === "resend") {
        sendResult = await sendViaResend(testPayload, {
          apiKey: String(merged.apiKey ?? merged.api_key),
          dataResidencyDisclosureAccepted: transport.dataResidencyAccepted,
          fetchImpl: runtime.getRealtimeFetch(),
        });
      } else {
        const binding = (env as Record<string, unknown>).SEND_EMAIL as
          | CloudflareEmailBinding
          | undefined;
        if (binding) {
          let buildRawEmailMessage:
            | ((from: string, to: string, rawMime: string) => unknown)
            | undefined;
          try {
            const specifier = "cloudflare:email";
            const mod = (await import(/* @vite-ignore */ specifier)) as {
              EmailMessage?: new (from: string, to: string, raw: string) => unknown;
            };
            if (typeof mod?.EmailMessage === "function") {
              const Ctor = mod.EmailMessage;
              buildRawEmailMessage = (from, to, rawMime) => new Ctor(from, to, rawMime);
            }
          } catch {
            // Node/Vitest environment without cloudflare:email module
          }
          sendResult = await sendViaCloudflareEdge(testPayload, {
            mode: "binding",
            binding,
            ...(buildRawEmailMessage ? { buildRawEmailMessage } : { preferStructured: true }),
          });
        } else {
          sendResult = await sendViaCloudflareEdge(testPayload, {
            mode: "api",
            accountId: String(merged.accountId ?? merged.account_id),
            apiToken: String(merged.apiToken ?? merged.api_token),
            fetchImpl: runtime.getRealtimeFetch(),
          });
        }
      }
    }

    const ok =
      issues.length === 0 && (!isLive || (sendResult as { outcome?: string })?.outcome === "sent");
    await runtime.appendAudit(
      repos,
      actor,
      "ops.transports.test",
      `transport:${transportId}`,
      ok ? "ok" : "denied",
      {
        mode: isLive ? "live" : "dry_run",
        recipient,
        issues,
      },
    );

    return c.json({
      ok,
      valid: issues.length === 0,
      mode: isLive ? "live" : "dry_run",
      transportId,
      kind: transport.kind,
      recipient,
      issues,
      ...(sendResult ? { result: sendResult } : {}),
    });
  });

  app.patch("/api/v1/ops/transports/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const transportId = (c.req.param("id") ?? "").trim();
    const existing = await loadOutboundTransportById(repos, transportId);
    if (!existing) return c.json({ error: "Outbound transport not found" }, 404);

    const parsed = updateOutboundTransportSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid transport update payload", details: parsed.error.flatten() },
        400,
      );
    }

    const existingSecrets = await unwrapTransportSecrets(runtime, existing);
    const { cleanConfig: existingClean } = splitTransportConfigAndSecrets(existing.config);
    const nextConfig: Record<string, unknown> = { ...existingClean };
    let nextSecrets: Record<string, string> = { ...existingSecrets };
    let secretsChanged = false;

    if (parsed.data.config) {
      const split = splitTransportConfigAndSecrets(parsed.data.config);
      Object.assign(nextConfig, split.cleanConfig);
      if (Object.keys(split.secrets).length > 0) {
        nextSecrets = { ...nextSecrets, ...split.secrets };
        secretsChanged = true;
      }
    }
    if (parsed.data.weight !== undefined) {
      nextConfig.weight = parsed.data.weight;
    }
    if (parsed.data.priority !== undefined) {
      nextConfig.priority = parsed.data.priority;
    }

    let secretEnvelopeJson = existing.secretEnvelopeJson;
    if (secretsChanged && Object.keys(nextSecrets).length > 0) {
      const encKey = await runtime.getEncryptionKey();
      const sealed = await sealAesGcm(
        encKey,
        "kek_v1",
        JSON.stringify(nextSecrets),
        `transport:${transportId}`,
      );
      secretEnvelopeJson = JSON.stringify(sealed);
    }

    const updated = await repos.ops.updateOutboundTransport(transportId, {
      name: parsed.data.name,
      enabled: parsed.data.enabled,
      isDefault: parsed.data.isDefault,
      config: nextConfig,
      secretRef: parsed.data.secretRef,
      secretEnvelopeJson,
      dataResidencyAccepted: parsed.data.dataResidencyAccepted,
    });
    if (!updated) return c.json({ error: "Outbound transport not found" }, 404);

    await runtime.appendAudit(repos, actor, "ops.transports.update", `transport:${transportId}`);
    return c.json({ transport: await redactTransportForResponse(runtime, updated) });
  });

  app.delete("/api/v1/ops/transports/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const transportId = (c.req.param("id") ?? "").trim();
    const res = await repos.db
      .prepare("DELETE FROM outbound_transports WHERE id = ?")
      .bind(transportId)
      .run();
    if ((res.meta.changes ?? 0) === 0) {
      return c.json({ error: "Outbound transport not found" }, 404);
    }

    await runtime.appendAudit(repos, actor, "ops.transports.delete", `transport:${transportId}`);
    return c.json({ ok: true, id: transportId });
  });

  app.get("/api/v1/ops/unknown-sends", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ jobs: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const jobs = await repos.ops.listUnknownSendJobs();
    return c.json({ jobs });
  });

  app.post("/api/v1/ops/unknown-sends/:jobId/resolve", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const jobId = (c.req.param("jobId") ?? "").trim();
    const parsed = resolveUnknownSendSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid unknown send resolution", details: parsed.error.flatten() },
        400,
      );
    }

    const result = await repos.ops.resolveUnknownSendJobAtomic(
      jobId,
      parsed.data.resolution,
      parsed.data.evidenceNote,
      actor.user.id,
    );
    if (!result.resolved) {
      const exists = await repos.db
        .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
        .bind(jobId)
        .first<{ status: string }>();
      if (!exists) return c.json({ error: "Send job not found" }, 404);
      return c.json(
        {
          error: `Send job is in state '${exists.status}', not 'unknown'`,
          code: "INVALID_STATE_TRANSITION",
        },
        409,
      );
    }

    await runtime.appendAudit(
      repos,
      actor,
      "ops.unknown_sends.resolve",
      `send_job:${jobId}`,
      "ok",
      {
        resolution: parsed.data.resolution,
        evidenceNote: parsed.data.evidenceNote,
      },
    );
    return c.json({
      ok: true,
      jobId,
      resolution: parsed.data.resolution,
      record: result.resolutionRecord,
    });
  });

  app.get("/api/v1/ops/suppressions", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ suppressions: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const { results } = await repos.db
      .prepare("SELECT * FROM suppression_list WHERE released_at IS NULL ORDER BY created_at DESC")
      .all<Record<string, unknown>>();
    return c.json({ suppressions: results });
  });

  app.post("/api/v1/ops/suppressions", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const parsed = addSuppressionSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid suppression payload", details: parsed.error.flatten() }, 400);
    }

    const reason =
      parsed.data.reason === "manual_admin"
        ? "manual"
        : parsed.data.reason === "soft_bounce_threshold"
          ? "soft_bounce"
          : parsed.data.reason;

    const suppression = await repos.ops.addSuppression({
      email: parsed.data.email,
      reason,
      source: "admin_api",
      scopeType: parsed.data.scopeType,
      scopeId: parsed.data.scopeId,
      expiresAt: parsed.data.expiresAt ?? null,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "ops.suppressions.create",
      `email:${suppression.email}`,
    );
    return c.json({ suppression }, 201);
  });

  app.post("/api/v1/ops/suppressions/:id/release", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const suppressionId = (c.req.param("id") ?? "").trim();
    const parsed = releaseSuppressionBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        {
          error: "Justification is required to release a suppression",
          details: parsed.error.flatten(),
        },
        400,
      );
    }

    const released = await repos.ops.releaseSuppression(suppressionId, actor.user.id);
    if (!released) {
      return c.json({ error: "Active suppression entry not found" }, 404);
    }

    await runtime.appendAudit(
      repos,
      actor,
      "ops.suppressions.release",
      `suppression:${suppressionId}`,
      "ok",
      {
        justification: parsed.data.justification,
        optInConfirmed: Boolean(parsed.data.optInConfirmed),
      },
    );
    return c.json({ ok: true, id: suppressionId, released: true });
  });

  app.get("/api/v1/ops/feedback-quarantine", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ items: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageTransactional(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin/mail_admin role and domains:manage scope required" }, 403);
    }

    const rawStatus = c.req.query("status")?.trim().toLowerCase();
    const mappedStatus =
      rawStatus === "pending" || rawStatus === "quarantined"
        ? "quarantined"
        : rawStatus === "applied" || rawStatus === "rejected"
          ? rawStatus
          : undefined;
    const items = await repos.ops.listInboundFeedbackQuarantine(mappedStatus);
    return c.json({ items, quarantine: items });
  });

  app.post("/api/v1/ops/feedback-quarantine/:id/resolve", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageTransactional(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin/mail_admin role and domains:manage scope required" }, 403);
    }

    const id = (c.req.param("id") ?? "").trim();
    const parsed = resolveFeedbackQuarantineSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid feedback quarantine resolution", details: parsed.error.flatten() },
        400,
      );
    }

    const existing = await repos.ops.getInboundFeedbackQuarantineById(id);
    if (!existing) return c.json({ error: "Feedback quarantine entry not found" }, 404);
    if (existing.status !== "quarantined") {
      return c.json(
        {
          error: `Feedback quarantine entry is already ${existing.status}`,
          code: "INVALID_STATE_TRANSITION",
        },
        409,
      );
    }

    const nextStatus = parsed.data.action === "approve_suppress" ? "applied" : "rejected";
    const resolved = await repos.ops.resolveInboundFeedbackQuarantine(
      id,
      nextStatus,
      actor.user.id,
    );
    if (!resolved) {
      return c.json({ error: "Feedback quarantine entry already resolved" }, 409);
    }

    let suppression = null;
    if (parsed.data.action === "approve_suppress" && resolved.recipientEmail) {
      suppression = await repos.ops.upsertSuppression({
        email: resolved.recipientEmail,
        reason: resolved.kind === "arf" ? "complaint" : "hard_bounce",
        source: `inbound_feedback:${resolved.kind}`,
      });
    }

    await runtime.appendAudit(
      repos,
      actor,
      "ops.feedback_quarantine.resolve",
      `feedback_quarantine:${id}`,
      "ok",
      {
        action: parsed.data.action,
        status: nextStatus,
        recipientEmail: resolved.recipientEmail,
        ...(parsed.data.reason ? { reason: parsed.data.reason } : {}),
      },
    );

    return c.json({
      ok: true,
      item: resolved,
      suppressed: Boolean(suppression),
      ...(suppression ? { suppression } : {}),
    });
  });

  app.get("/api/v1/dmarc/quarantine", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ items: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const rawStatus = c.req.query("status")?.trim();
    const status =
      rawStatus === "quarantined" || rawStatus === "rejected" || rawStatus === "accepted"
        ? rawStatus
        : undefined;
    const items = await repos.ops.listDmarcQuarantine(status);
    return c.json({ items, quarantine: items });
  });

  app.post("/api/v1/dmarc/quarantine/:id/review", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const id = (c.req.param("id") ?? "").trim();
    const parsed = reviewDmarcQuarantineBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success || (!parsed.data.status && !parsed.data.decision)) {
      return c.json(
        { error: "Provide status ('rejected' or 'accepted') or decision ('reject' or 'accept')" },
        400,
      );
    }

    const rawChoice = parsed.data.status ?? parsed.data.decision;
    const normalizedStatus: "rejected" | "accepted" =
      rawChoice === "accept" || rawChoice === "accepted" ? "accepted" : "rejected";

    const updated = await repos.ops.reviewDmarcQuarantine(id, normalizedStatus, actor.user.id);
    if (!updated) {
      return c.json({ error: "Quarantined DMARC item not found or already reviewed" }, 404);
    }

    await runtime.appendAudit(
      repos,
      actor,
      "dmarc.quarantine.review",
      `dmarc_quarantine:${id}`,
      "ok",
      {
        status: normalizedStatus,
      },
    );
    return c.json({ ok: true, item: updated });
  });

  app.get("/api/v1/ops/transactional-accounts", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ accounts: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (
      !canManageTransactional(actor) ||
      (!hasScope(actor, "domains:manage") && !hasScope(actor, "transactional:read"))
    ) {
      return c.json({ error: "Admin/mail_admin role and transactional scope required" }, 403);
    }

    const accounts = await repos.ops.listTransactionalAccounts();
    return c.json({ accounts });
  });

  app.post("/api/v1/ops/transactional-accounts", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageTransactional(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin/mail_admin role and domains:manage scope required" }, 403);
    }

    const parsed = createTransactionalAccountBodySchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) {
      return c.json(
        { error: "Invalid transactional account payload", details: parsed.error.flatten() },
        400,
      );
    }

    const account = await repos.ops.createTransactionalAccount({
      name: parsed.data.name,
      ownerUserId: parsed.data.ownerUserId ?? actor.user.id,
      approvedFrom: parsed.data.approvedFrom ?? parsed.data.approvedFromAddresses ?? [],
      transportId:
        parsed.data.transportId !== undefined
          ? parsed.data.transportId
          : (parsed.data.transportOverrideId ?? null),
      rateLimitPerMinute:
        parsed.data.rateLimitPerMinute ?? parsed.data.perMinuteRecipientQuota ?? 60,
      dailyQuota: parsed.data.dailyQuota ?? parsed.data.dailyRecipientQuota ?? 10_000,
      disabled: parsed.data.disabled ?? false,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "ops.transactional_accounts.create",
      `tx_account:${account.id}`,
    );
    return c.json({ account }, 201);
  });

  app.patch("/api/v1/ops/transactional-accounts/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageTransactional(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin/mail_admin role and domains:manage scope required" }, 403);
    }

    const id = (c.req.param("id") ?? "").trim();
    const parsed = updateTransactionalAccountBodySchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) {
      return c.json(
        { error: "Invalid transactional account update", details: parsed.error.flatten() },
        400,
      );
    }

    const disabled =
      parsed.data.disabled !== undefined
        ? parsed.data.disabled
        : parsed.data.status !== undefined
          ? parsed.data.status === "suspended"
          : undefined;

    const updated = await repos.ops.updateTransactionalAccount(id, {
      name: parsed.data.name,
      approvedFrom: parsed.data.approvedFrom ?? parsed.data.approvedFromAddresses,
      transportId:
        parsed.data.transportId !== undefined
          ? parsed.data.transportId
          : parsed.data.transportOverrideId,
      rateLimitPerMinute: parsed.data.rateLimitPerMinute ?? parsed.data.perMinuteRecipientQuota,
      dailyQuota: parsed.data.dailyQuota ?? parsed.data.dailyRecipientQuota,
      disabled,
    });
    if (!updated) return c.json({ error: "Transactional account not found" }, 404);

    await runtime.appendAudit(
      repos,
      actor,
      "ops.transactional_accounts.update",
      `tx_account:${id}`,
    );
    return c.json({ account: updated });
  });

  app.delete("/api/v1/ops/transactional-accounts/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageTransactional(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin/mail_admin role and domains:manage scope required" }, 403);
    }

    const id = (c.req.param("id") ?? "").trim();
    const deleted = await repos.ops.deleteTransactionalAccount(id);
    if (!deleted) return c.json({ error: "Transactional account not found" }, 404);

    await runtime.appendAudit(
      repos,
      actor,
      "ops.transactional_accounts.delete",
      `tx_account:${id}`,
    );
    return c.json({ ok: true, id });
  });

  // ---- Transactional Credentials, Send Engine & Logs ----

  app.get("/api/v1/transactional/accounts/:id/credentials", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ credentials: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);

    const accountId = (c.req.param("id") ?? "").trim();
    const account = await repos.ops.getTransactionalAccount(accountId);
    if (!account) return c.json({ error: "Transactional account not found" }, 404);
    if (!canManageTransactional(actor) && account.ownerUserId !== actor.user.id) {
      return c.json({ error: "Forbidden for this transactional account" }, 403);
    }

    const credentials = await repos.ops.listTransactionalCredentials(accountId);
    return c.json({ credentials });
  });

  app.post("/api/v1/transactional/accounts/:id/credentials", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);

    const accountId = (c.req.param("id") ?? "").trim();
    const account = await repos.ops.getTransactionalAccount(accountId);
    if (!account) return c.json({ error: "Transactional account not found" }, 404);
    if (!canManageTransactional(actor) && account.ownerUserId !== actor.user.id) {
      return c.json({ error: "Forbidden for this transactional account" }, 403);
    }

    const parsed = createTransactionalCredentialSchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) {
      return c.json(
        { error: "Invalid transactional credential payload", details: parsed.error.flatten() },
        400,
      );
    }

    const rawSecret = generateOpaqueToken(parsed.data.kind === "smtp" ? "txs" : "txk", 32);
    const secretHash = await sha256Hex(rawSecret);
    const prefix = rawSecret.slice(0, 12);
    const expiresAt = new Date(Date.now() + parsed.data.expiresInDays * 86_400_000).toISOString();

    const credential = await repos.ops.createTransactionalCredential({
      accountId,
      label: parsed.data.label,
      kind: parsed.data.kind,
      prefix,
      secretHash,
      allowSendLogs: parsed.data.allowSendLogs,
      expiresAt,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "transactional.credentials.create",
      `tx_account:${accountId}`,
      "ok",
      { credentialId: credential.id, kind: credential.kind },
    );

    return c.json({ credential, secret: rawSecret, apiKey: rawSecret }, 201);
  });

  app.delete("/api/v1/transactional/accounts/:id/credentials/:credId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);

    const accountId = (c.req.param("id") ?? "").trim();
    const credId = (c.req.param("credId") ?? "").trim();
    const account = await repos.ops.getTransactionalAccount(accountId);
    if (!account) return c.json({ error: "Transactional account not found" }, 404);
    if (!canManageTransactional(actor) && account.ownerUserId !== actor.user.id) {
      return c.json({ error: "Forbidden for this transactional account" }, 403);
    }

    const revoked = await repos.ops.revokeTransactionalCredential(accountId, credId);
    if (!revoked) return c.json({ error: "Active transactional credential not found" }, 404);

    await runtime.appendAudit(
      repos,
      actor,
      "transactional.credentials.delete",
      `tx_account:${accountId}`,
      "ok",
      { credentialId: credId },
    );
    return c.json({ ok: true, id: credId });
  });

  app.get("/api/v1/transactional/accounts/:id/logs", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ logs: [] });

    const accountId = (c.req.param("id") ?? "").trim();
    const account = await repos.ops.getTransactionalAccount(accountId);
    if (!account) return c.json({ error: "Transactional account not found" }, 404);

    let authorized = false;
    const authHeader = c.req.header("Authorization")?.trim() ?? "";
    if (authHeader.toLowerCase().startsWith("bearer ")) {
      const token = authHeader.slice(7).trim();
      if (token) {
        const txCred = await repos.ops.findActiveTransactionalCredentialByHash(
          await sha256Hex(token),
        );
        if (txCred && txCred.accountId === accountId && txCred.allowSendLogs) {
          authorized = true;
        }
      }
    }

    if (!authorized) {
      const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
      if (!actor) return unauthorizedResponse(c);
      if (!canManageTransactional(actor) && account.ownerUserId !== actor.user.id) {
        return c.json({ error: "Forbidden for this transactional account" }, 403);
      }
      if (!hasScope(actor, "transactional:read") && !hasScope(actor, "domains:manage")) {
        return c.json({ error: "Missing transactional:read scope" }, 403);
      }
    }

    const limitParam = Number.parseInt(c.req.query("limit") || "100", 10);
    const limit = Number.isFinite(limitParam) ? Math.min(Math.max(limitParam, 1), 500) : 100;
    const logs = await repos.ops.listTransactionalSendLogs(accountId, limit);
    return c.json({ logs });
  });

  app.post("/api/v1/transactional/send", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const rawBody = await c.req.json().catch(() => null);
    const parsed = transactionalSendSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid transactional send payload", details: parsed.error.flatten() },
        400,
      );
    }
    const requestedMailboxId =
      rawBody &&
      typeof rawBody === "object" &&
      typeof (rawBody as Record<string, unknown>).mailboxId === "string"
        ? ((rawBody as Record<string, unknown>).mailboxId as string).trim() || null
        : null;

    let accountId: string | null = null;
    let credentialId: string | null = null;
    let actor: ActorContext | null = null;

    const authHeader = c.req.header("Authorization")?.trim() ?? "";
    if (authHeader.toLowerCase().startsWith("bearer ")) {
      const rawToken = authHeader.slice(7).trim();
      if (rawToken) {
        const txCred = await repos.ops.findActiveTransactionalCredentialByHash(
          await sha256Hex(rawToken),
        );
        if (txCred) {
          if (txCred.kind !== "http") {
            return c.json({ error: "SMTP credential cannot be used for HTTP send API" }, 403);
          }
          if (parsed.data.accountId && parsed.data.accountId !== txCred.accountId) {
            return c.json(
              { error: "Credential does not belong to requested transactional account" },
              403,
            );
          }
          accountId = txCred.accountId;
          credentialId = txCred.id;
        }
      }
    }

    if (!accountId) {
      actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
      if (!actor) return unauthorizedResponse(c);
      if (!hasScope(actor, "transactional:send") && !hasScope(actor, "domains:manage")) {
        return c.json({ error: "Missing transactional:send scope" }, 403);
      }
      if (!parsed.data.accountId) {
        return c.json(
          { error: "accountId is required when authenticating with a user session" },
          400,
        );
      }
      accountId = parsed.data.accountId;
    } else {
      // Enforce org & credential IP allowlists on transactional HTTP credential requests
      const allIpRules = await repos.auth.listIpAllowlists();
      const orgCidrs = allIpRules
        .filter((r) => r.enabled && r.scopeType === "org")
        .map((r) => r.cidr);
      const credCidrs = credentialId
        ? allIpRules
            .filter((r) => r.enabled && r.scopeType === "credential" && r.scopeId === credentialId)
            .map((r) => r.cidr)
        : [];
      if (orgCidrs.length > 0 || credCidrs.length > 0) {
        const clientIp = extractTrustedClientIp(c, runtime.getEnv());
        if (orgCidrs.length > 0 && !isClientIpAllowed(clientIp, orgCidrs)) {
          return c.json(
            {
              error: "Client IP is not permitted by organization IP allowlist",
              code: "IP_ALLOWLIST_DENIED",
            },
            403,
          );
        }
        if (credCidrs.length > 0 && !isClientIpAllowed(clientIp, credCidrs)) {
          return c.json(
            {
              error: "Client IP is not permitted by credential IP allowlist",
              code: "IP_ALLOWLIST_DENIED",
            },
            403,
          );
        }
      }
    }

    const account = await repos.ops.getTransactionalAccount(accountId);
    if (!account) return c.json({ error: "Transactional account not found" }, 404);
    if (actor && !canManageTransactional(actor) && account.ownerUserId !== actor.user.id) {
      return c.json({ error: "Forbidden for this transactional account" }, 403);
    }
    if (account.disabled) {
      return c.json(
        { error: "Transactional account is suspended", code: "ACCOUNT_SUSPENDED" },
        403,
      );
    }

    // Verify transactional account owner is still active (disabled = 0)
    if (account.ownerUserId) {
      const ownerUser = await repos.auth.getUserById(account.ownerUserId);
      if (!ownerUser || ownerUser.disabled) {
        return c.json(
          {
            error: "Transactional account owner is inactive or disabled",
            code: "OWNER_DISABLED",
          },
          403,
        );
      }
    }

    const normalizedFrom = parsed.data.from.trim().toLowerCase();
    const isApprovedFrom = account.approvedFrom.some((entry) => {
      const norm = entry.trim().toLowerCase();
      if (!norm) return false;
      if (norm.startsWith("@")) {
        return normalizedFrom.endsWith(norm);
      }
      return norm === normalizedFrom;
    });
    if (!isApprovedFrom) {
      return c.json(
        {
          error: `Sender address '${normalizedFrom}' is not in approvedFrom list for this transactional account`,
          code: "UNAPPROVED_FROM_ADDRESS",
        },
        403,
      );
    }

    const toList = (Array.isArray(parsed.data.to) ? parsed.data.to : [parsed.data.to]).map((e) =>
      e.trim().toLowerCase(),
    );
    const ccList = (parsed.data.cc ?? []).map((e) => e.trim().toLowerCase());
    const bccList = (parsed.data.bcc ?? []).map((e) => e.trim().toLowerCase());
    const allRecipients = Array.from(new Set([...toList, ...ccList, ...bccList]));

    // Resolve anchor mailbox strictly: require either explicit mailboxId owned/writable by
    // account.ownerUserId, or a mailbox matching approvedFrom owned/writable by ownerUserId,
    // or an active mailbox owned by account.ownerUserId. NEVER fall back to arbitrary workspace mailboxes.
    const isMailboxOwnedOrWritableByOwner = async (
      mailboxId: string,
      ownerUserId: string,
    ): Promise<boolean> => {
      const mbxRow = await repos.db
        .prepare("SELECT id, owner_user_id FROM mailboxes WHERE id = ? AND deleted_at IS NULL")
        .bind(mailboxId)
        .first<{ id: string; owner_user_id: string }>();
      if (!mbxRow) return false;
      if (mbxRow.owner_user_id === ownerUserId) return true;
      const grantRow = await repos.db
        .prepare(
          `SELECT 1 AS ok FROM mailbox_grants
           WHERE mailbox_id = ?
             AND grantee_type = 'user'
             AND grantee_id = ?
             AND permission IN ('write', 'send', 'send_as', 'admin', 'manage', 'full', 'owner')
           LIMIT 1`,
        )
        .bind(mailboxId, ownerUserId)
        .first<{ ok: number }>();
      return Boolean(grantRow?.ok);
    };

    let anchorMailboxId: string | null = null;
    if (requestedMailboxId) {
      const ok = await isMailboxOwnedOrWritableByOwner(requestedMailboxId, account.ownerUserId);
      if (!ok) {
        return c.json(
          {
            error: "Requested mailbox is not owned or writable by the transactional account owner",
            code: "TRANSACTIONAL_MAILBOX_REQUIRED",
          },
          403,
        );
      }
      anchorMailboxId = requestedMailboxId;
    } else {
      // First check if a mailbox matches the normalizedFrom address and is owned/writable by ownerUserId
      const atIdx = normalizedFrom.indexOf("@");
      if (atIdx > 0) {
        const localPart = normalizedFrom.slice(0, atIdx);
        const hostname = normalizedFrom.slice(atIdx + 1);
        const matchingFromMbx = await repos.db
          .prepare(
            `SELECT m.id
             FROM mailboxes m
             INNER JOIN domains d ON d.id = m.domain_id
             WHERE lower(m.local_part) = ?
               AND lower(d.hostname) = ?
               AND m.deleted_at IS NULL
             LIMIT 1`,
          )
          .bind(localPart, hostname)
          .first<{ id: string }>();
        if (
          matchingFromMbx &&
          (await isMailboxOwnedOrWritableByOwner(matchingFromMbx.id, account.ownerUserId))
        ) {
          anchorMailboxId = matchingFromMbx.id;
        }
      }
      // Otherwise resolve an active mailbox strictly owned by account.ownerUserId
      if (!anchorMailboxId) {
        const ownedMbx = await repos.db
          .prepare(
            `SELECT id FROM mailboxes
             WHERE owner_user_id = ? AND deleted_at IS NULL
             ORDER BY created_at ASC
             LIMIT 1`,
          )
          .bind(account.ownerUserId)
          .first<{ id: string }>();
        anchorMailboxId = ownedMbx?.id ?? null;
      }
    }

    if (!anchorMailboxId) {
      return c.json(
        {
          error:
            "An active mailbox owned or writable by the transactional account owner is required",
          code: "TRANSACTIONAL_MAILBOX_REQUIRED",
        },
        403,
      );
    }

    const anchorMailbox = await repos.mail.getMailboxById(anchorMailboxId);
    const txDomainCheck = await checkOutboundSenderDomainAllowed(repos, normalizedFrom, {
      fallbackMailboxDomainId: anchorMailbox?.domainId,
      allowFallbackWhenDomainUnconfigured: true,
    });
    if (!txDomainCheck.allowed) {
      return c.json(
        {
          error: "Outbound sending is disabled for this sender domain",
          code: "DOMAIN_OUTBOUND_DISABLED",
        },
        403,
      );
    }

    // Resolve transport override
    const allTransports = await repos.ops.listOutboundTransports();
    const selectedTransport =
      (account.transportId
        ? allTransports.find((t) => t.id === account.transportId && t.enabled)
        : null) ??
      allTransports.find((t) => t.isDefault && t.enabled) ??
      allTransports.find((t) => t.enabled) ??
      null;
    const transportKind = selectedTransport?.kind ?? "edge_email";

    // Check global + account-scoped suppressions
    const suppressedSet = await repos.ops.listActiveSuppressedEmails(allRecipients, nowIso(), {
      scopeType: "transactional_account",
      scopeId: account.id,
    });
    const acceptedTo = toList.filter((e) => !suppressedSet.has(e));
    const acceptedCc = ccList.filter((e) => !suppressedSet.has(e));
    const acceptedBcc = bccList.filter((e) => !suppressedSet.has(e));
    const suppressedRecipients = allRecipients.filter((e) => suppressedSet.has(e));
    const acceptedRecipients = Array.from(new Set([...acceptedTo, ...acceptedCc, ...acceptedBcc]));

    if (acceptedRecipients.length === 0) {
      const log = await repos.ops.recordTransactionalSendLog({
        accountId: account.id,
        credentialId,
        fromAddress: normalizedFrom,
        toCount: allRecipients.length,
        status: "suppressed",
        transportKind,
        errorMessage: "All recipients are suppressed",
      });
      return c.json(
        {
          error: "All recipients are suppressed",
          code: "ALL_RECIPIENTS_SUPPRESSED",
          logId: log.id,
          suppressedRecipients,
        },
        422,
      );
    }

    // Evaluate outbound DLP policies
    const storedDlpPolicies = await repos.ops.listDlpPolicies();
    const dlpPolicies = adaptStoredDlpPoliciesForCalendar(storedDlpPolicies);
    if (dlpPolicies.length > 0) {
      const dlpResult = scanOutboundDlp(
        {
          subject: parsed.data.subject,
          text: parsed.data.text ?? "",
          html: parsed.data.html ?? null,
          recipients: acceptedRecipients,
        },
        dlpPolicies,
      );
      if (
        dlpResult.verdict === "block" ||
        dlpResult.verdict === "require-approval" ||
        dlpResult.budgetTruncated
      ) {
        const log = await repos.ops.recordTransactionalSendLog({
          accountId: account.id,
          credentialId,
          fromAddress: normalizedFrom,
          toCount: acceptedRecipients.length,
          status: "failed",
          transportKind,
          errorMessage: `DLP ${dlpResult.verdict}`,
        });
        await runtime.appendAudit(
          repos,
          actor,
          "transactional.send.dlp_blocked",
          `tx_account:${account.id}`,
          "denied",
          { logId: log.id, verdict: dlpResult.verdict },
        );
        return c.json(
          {
            error: "Transactional message blocked by DLP policy",
            code: "DLP_BLOCKED",
            verdict: dlpResult.verdict,
            logId: log.id,
          },
          403,
        );
      }
    }

    // Namespace idempotency key by accountId so distinct transactional accounts never collide
    const scopedIdempotencyKey = parsed.data.idempotencyKey
      ? `tx:${account.id}:${parsed.data.idempotencyKey}`
      : null;

    // Atomically enforce per-minute, hourly, and daily quotas via single D1 batch reservation
    // BEFORE creating mail_send_jobs so concurrent requests cannot race past quotas.
    const workspaceSettings = await repos.ops.getWorkspaceSettings();
    const hourlyQuota =
      workspaceSettings.sendingLimitPerHour > 0
        ? Math.min(workspaceSettings.sendingLimitPerHour, account.dailyQuota)
        : Math.min(account.rateLimitPerMinute * 60, account.dailyQuota);

    const existingIdempotencyRow = scopedIdempotencyKey
      ? await repos.db
          .prepare(
            `SELECT id FROM mail_idempotency_keys
             WHERE mailbox_id = ? AND idempotency_key = ? AND expires_at > ?
             LIMIT 1`,
          )
          .bind(anchorMailboxId, scopedIdempotencyKey, nowIso())
          .first<{ id: string }>()
      : null;

    let reservedLog: Awaited<ReturnType<typeof repos.ops.recordTransactionalSendLog>> | null = null;
    if (!existingIdempotencyRow) {
      const quotaReservation = await repos.ops.reserveTransactionalQuotaAtomic({
        accountId: account.id,
        credentialId,
        fromAddress: normalizedFrom,
        recipientCount: acceptedRecipients.length,
        transportKind,
        hourlyQuota,
      });
      if (!quotaReservation.reserved) {
        const nowMs = Date.now();
        const [minuteSent, hourSent, daySent, freshAcct] = await Promise.all([
          repos.ops.countTransactionalSendsInWindow(
            account.id,
            new Date(nowMs - 60_000).toISOString(),
          ),
          repos.ops.countTransactionalSendsInWindow(
            account.id,
            new Date(nowMs - 3_600_000).toISOString(),
          ),
          repos.ops.countTransactionalSendsInWindow(
            account.id,
            new Date(nowMs - 86_400_000).toISOString(),
          ),
          repos.ops.getTransactionalAccount(account.id),
        ]);
        return c.json(
          {
            error: "Transactional account sending quota exceeded",
            code: "QUOTA_EXCEEDED",
            minuteSent,
            hourSent,
            daySent: Math.max(daySent, freshAcct?.sentToday ?? account.sentToday),
            rateLimitPerMinute: account.rateLimitPerMinute,
            hourlyQuota,
            dailyQuota: account.dailyQuota,
          },
          429,
        );
      }
      reservedLog = quotaReservation.log;
    }

    const preTxMessageId = createId("msg");
    let txBodyR2Key: string | null = null;
    let txBodyUploaded = false;
    try {
      const offload = await offloadBodyToR2IfNeeded(
        runtime,
        repos,
        anchorMailboxId,
        preTxMessageId,
        parsed.data.text ?? "",
        parsed.data.html ?? null,
      );
      txBodyR2Key = offload.bodyR2Key;
      txBodyUploaded = offload.uploaded;
    } catch (err) {
      if (reservedLog) {
        await repos.ops
          .releaseTransactionalQuotaReservation(
            account.id,
            reservedLog.id,
            acceptedRecipients.length,
          )
          .catch(() => {});
      }
      if (err instanceof BodyStorageUnavailableError) {
        return c.json({ error: err.message, code: err.code }, err.status);
      }
      throw err;
    }

    let queued: Awaited<ReturnType<typeof repos.mail.createQueuedSendAtomic>>;
    try {
      queued = await repos.mail.createQueuedSendAtomic({
        messageId: preTxMessageId,
        mailboxId: anchorMailboxId,
        fromName: parsed.data.fromName ?? account.name,
        fromAddress: normalizedFrom,
        to: acceptedTo,
        cc: acceptedCc,
        bcc: acceptedBcc,
        replyTo: parsed.data.replyTo ?? null,
        subject: parsed.data.subject,
        textBody: parsed.data.text ?? "",
        htmlBody: parsed.data.html ?? null,
        bodyR2Key: txBodyR2Key,
        transportId: selectedTransport?.id ?? account.transportId ?? null,
        idempotencyKey: scopedIdempotencyKey,
        sendRateLimit: {
          userId: actor?.user.id ?? account.ownerUserId,
          perMinute: workspaceSettings.sendingLimitPerMinute,
          perHour: workspaceSettings.sendingLimitPerHour,
          perDay: workspaceSettings.sendingLimitPerDay,
        },
      });
    } catch (err) {
      if (txBodyUploaded && txBodyR2Key) {
        await cleanupUnreferencedBodyKey(runtime, repos, txBodyR2Key, "tx_send_rollback");
      }
      if (reservedLog) {
        await repos.ops
          .releaseTransactionalQuotaReservation(
            account.id,
            reservedLog.id,
            acceptedRecipients.length,
          )
          .catch(() => {});
      }
      if (err instanceof SendRateLimitExceededError) {
        return c.json({ error: err.message, code: "RATE_LIMIT_EXCEEDED" }, 429, {
          "Retry-After": sendRateLimitRetryAfter(err.exceededWindow),
        });
      }
      throw err;
    }

    if (queued.replayed && txBodyUploaded && txBodyR2Key && queued.message.id !== preTxMessageId) {
      await cleanupUnreferencedBodyKey(runtime, repos, txBodyR2Key, "tx_send_replay_unused");
    }

    if (queued.replayed && reservedLog) {
      await repos.ops
        .releaseTransactionalQuotaReservation(account.id, reservedLog.id, acceptedRecipients.length)
        .catch(() => {});
      reservedLog = null;
    }

    // Stamp transactional_account_id on the created mail_send_jobs row
    await repos.db
      .prepare("UPDATE mail_send_jobs SET transactional_account_id = ? WHERE id = ?")
      .bind(account.id, queued.sendJob.id)
      .run();

    const outboundQueue = getOutboundMailQueue(runtime.getEnv());
    let enqueued = false;
    if (outboundQueue && !queued.replayed) {
      try {
        await outboundQueue.send({
          type: "outbound_mail",
          jobId: queued.sendJob.id,
          messageId: queued.message.id,
          mailboxId: anchorMailboxId,
        });
        enqueued = true;
      } catch {
        // Outbox cron sweep recovers queued rows
      }
    }

    const log =
      reservedLog ??
      (await repos.ops.listTransactionalSendLogs(account.id, 1))[0] ??
      (await repos.ops.recordTransactionalSendLog({
        accountId: account.id,
        credentialId,
        fromAddress: normalizedFrom,
        toCount: acceptedRecipients.length,
        status: "queued",
        transportKind,
      }));

    await runtime.appendAudit(
      repos,
      actor,
      "transactional.send",
      `tx_account:${account.id}`,
      "ok",
      {
        logId: log.id,
        jobId: queued.sendJob.id,
        toCount: acceptedRecipients.length,
        suppressedCount: suppressedRecipients.length,
        enqueued,
        replayed: queued.replayed,
      },
    );

    return c.json(
      {
        ok: true,
        id: log.id,
        log,
        jobId: queued.sendJob.id,
        messageId: queued.message.id,
        status: "queued",
        enqueued,
        acceptedRecipients,
        suppressedRecipients,
      },
      202,
    );
  });

  app.get("/api/v1/ops/webhooks", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ webhooks: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "webhooks:manage")) {
      return c.json({ error: "Missing webhooks:manage scope" }, 403);
    }

    const webhooks = await repos.ops.listWebhookSubscriptions(actor.user.id);
    return c.json({ webhooks });
  });

  app.post("/api/v1/ops/webhooks", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "webhooks:manage")) {
      return c.json({ error: "Missing webhooks:manage scope" }, 403);
    }

    const parsed = createWebhookBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid webhook payload", details: parsed.error.flatten() }, 400);
    }

    // Strict SSRF + HTTPS port 443 validation
    if (!isSafeWebhookUrl(parsed.data.url)) {
      return c.json(
        {
          error:
            "Webhook URL must be a publicly routable HTTPS URL on port 443 with no private/loopback targets",
        },
        400,
      );
    }

    const requestedMailboxId = parsed.data.mailboxId?.trim() || null;
    let resolvedMailboxId: string | null = null;
    if (requestedMailboxId) {
      const resolved = await resolveAuthorizedMailbox(repos, actor, requestedMailboxId, "read");
      if (!resolved.mailbox) {
        return c.json({ error: resolved.error }, 403);
      }
      resolvedMailboxId = resolved.mailbox.id;
    } else {
      if (!isAdminOrOwner(actor)) {
        return c.json(
          { error: "Workspace-wide webhooks (without mailboxId) require admin role" },
          403,
        );
      }
      if (parsed.data.includeBody) {
        return c.json(
          { error: "mailboxId is required when includeBody is enabled on a webhook" },
          400,
        );
      }
    }

    const signingSecret = generateOpaqueToken("whsec", 24);
    const encKey = await runtime.getEncryptionKey();
    const sealed = await sealAesGcm(encKey, "kek_v1", signingSecret, `webhook:${actor.user.id}`);

    const webhook = await repos.ops.createWebhookSubscription({
      ownerUserId: actor.user.id,
      url: parsed.data.url,
      events: parsed.data.events,
      secretEnvelopeJson: JSON.stringify(sealed),
      includeBody: resolvedMailboxId ? parsed.data.includeBody : false,
      mailboxId: resolvedMailboxId,
    });

    await runtime.appendAudit(repos, actor, "ops.webhooks.create", `webhook:${webhook.id}`);
    return c.json({ webhook, signingSecret }, 201);
  });

  app.patch("/api/v1/ops/webhooks/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "webhooks:manage")) {
      return c.json({ error: "Missing webhooks:manage scope" }, 403);
    }

    const id = (c.req.param("id") ?? "").trim();
    const existing = await repos.db
      .prepare(
        "SELECT id, owner_user_id, include_body, mailbox_id FROM webhook_subscriptions WHERE id = ?",
      )
      .bind(id)
      .first<{
        id: string;
        owner_user_id: string;
        include_body: number;
        mailbox_id: string | null;
      }>();
    if (!existing) return c.json({ error: "Webhook subscription not found" }, 404);
    if (existing.owner_user_id !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json({ error: "Cannot modify another user's webhook subscription" }, 403);
    }

    const parsed = updateWebhookBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid webhook update", details: parsed.error.flatten() }, 400);
    }

    if (parsed.data.url !== undefined && !isSafeWebhookUrl(parsed.data.url)) {
      return c.json(
        {
          error:
            "Webhook URL must be a publicly routable HTTPS URL on port 443 with no private/loopback targets",
        },
        400,
      );
    }

    const nextIncludeBody = parsed.data.includeBody ?? Boolean(existing.include_body);
    const rawNextMailboxId =
      parsed.data.mailboxId !== undefined ? parsed.data.mailboxId : existing.mailbox_id;
    const normalizedNextMailboxId = rawNextMailboxId?.trim() || null;

    let resolvedNextMailboxId: string | null = null;
    if (normalizedNextMailboxId) {
      const resolved = await resolveAuthorizedMailbox(
        repos,
        actor,
        normalizedNextMailboxId,
        "read",
      );
      if (!resolved.mailbox) {
        return c.json({ error: resolved.error }, 403);
      }
      resolvedNextMailboxId = resolved.mailbox.id;
    } else {
      if (!isAdminOrOwner(actor)) {
        return c.json(
          { error: "Workspace-wide webhooks (without mailboxId) require admin role" },
          403,
        );
      }
      if (nextIncludeBody) {
        return c.json(
          { error: "mailboxId is required when includeBody is enabled on a webhook" },
          400,
        );
      }
    }

    const updated = await repos.ops.updateWebhookSubscription(id, {
      ...parsed.data,
      ...(parsed.data.mailboxId !== undefined ? { mailboxId: resolvedNextMailboxId } : {}),
      ...(resolvedNextMailboxId === null ? { includeBody: false } : {}),
    });
    if (!updated) return c.json({ error: "Webhook subscription not found" }, 404);

    await runtime.appendAudit(repos, actor, "ops.webhooks.update", `webhook:${id}`);
    return c.json({ webhook: updated });
  });

  app.delete("/api/v1/ops/webhooks/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "webhooks:manage")) {
      return c.json({ error: "Missing webhooks:manage scope" }, 403);
    }

    const id = (c.req.param("id") ?? "").trim();
    const existing = await repos.db
      .prepare("SELECT id, owner_user_id FROM webhook_subscriptions WHERE id = ?")
      .bind(id)
      .first<{ id: string; owner_user_id: string }>();
    if (!existing) return c.json({ error: "Webhook subscription not found" }, 404);
    if (existing.owner_user_id !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json({ error: "Cannot delete another user's webhook subscription" }, 403);
    }

    await repos.ops.deleteWebhookSubscription(id);
    await runtime.appendAudit(repos, actor, "ops.webhooks.delete", `webhook:${id}`);
    return c.json({ ok: true, id });
  });

  app.get("/api/v1/ops/webhooks/:id/deliveries", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ deliveries: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "webhooks:manage")) {
      return c.json({ error: "Missing webhooks:manage scope" }, 403);
    }

    const id = (c.req.param("id") ?? "").trim();
    const existing = await repos.db
      .prepare("SELECT id, owner_user_id FROM webhook_subscriptions WHERE id = ?")
      .bind(id)
      .first<{ id: string; owner_user_id: string }>();
    if (!existing) return c.json({ error: "Webhook subscription not found" }, 404);
    if (existing.owner_user_id !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json({ error: "Cannot inspect another user's webhook deliveries" }, 403);
    }

    const limitParam = Number.parseInt(c.req.query("limit") || "100", 10);
    const limit = Number.isFinite(limitParam) ? Math.min(Math.max(limitParam, 1), 500) : 100;
    const deliveries = await repos.ops.listWebhookDeliveries(id, limit);
    return c.json({ deliveries });
  });

  app.post("/api/v1/ops/webhooks/:id/test", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "webhooks:manage")) {
      return c.json({ error: "Missing webhooks:manage scope" }, 403);
    }

    const id = (c.req.param("id") ?? "").trim();
    const row = await repos.db
      .prepare(
        "SELECT id, owner_user_id, url, secret_envelope_json FROM webhook_subscriptions WHERE id = ?",
      )
      .bind(id)
      .first<{
        id: string;
        owner_user_id: string;
        url: string;
        secret_envelope_json: string;
      }>();
    if (!row) return c.json({ error: "Webhook subscription not found" }, 404);
    if (row.owner_user_id !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json({ error: "Cannot test another user's webhook subscription" }, 403);
    }
    if (!isSafeWebhookUrl(row.url)) {
      return c.json({ error: "Webhook URL failed SSRF validation" }, 400);
    }

    const encKey = await runtime.getEncryptionKey();
    let signingSecret: string;
    try {
      const envelope = JSON.parse(row.secret_envelope_json) as SealedEnvelope;
      signingSecret = await openAesGcmText(encKey, envelope, `webhook:${row.owner_user_id}`);
    } catch {
      return c.json({ error: "Failed to unwrap webhook signing secret" }, 500);
    }

    const testPayload = {
      event: "webhook.test",
      webhookId: id,
      triggeredByUserId: actor.user.id,
      timestamp: nowIso(),
    };
    const payloadJson = JSON.stringify(testPayload);
    const delivery = await repos.ops.createWebhookDelivery({
      subscriptionId: id,
      eventType: "webhook.test",
      payloadJson,
      status: "pending",
      attempts: 0,
    });

    const webhookQueue = getWebhookQueue(runtime.getEnv());
    if (webhookQueue) {
      await webhookQueue.send({
        type: "outbound_webhook",
        url: row.url,
        event: "webhook.test",
        deliveryId: delivery.id,
        payload: testPayload,
        secret: signingSecret,
      });
      await runtime.appendAudit(repos, actor, "ops.webhooks.test", `webhook:${id}`, "ok", {
        queued: true,
        deliveryId: delivery.id,
      });
      return c.json({ ok: true, queued: true, delivery });
    }

    // Immediate dispatch fallback when WEBHOOK_QUEUE binding is absent
    const payloadBytes = new TextEncoder().encode(payloadJson);
    const signed = await signWebhookPayload(payloadBytes, signingSecret);
    const fetchImpl = runtime.getRealtimeFetch() ?? fetch;
    let httpStatus: number | null = null;
    let delivered = false;
    let lastError: string | null = null;
    try {
      const res = await fetchImpl(row.url, {
        method: "POST",
        headers: {
          "content-type": "application/json; charset=utf-8",
          "x-tower-signature": signed.headerValue,
          "x-tower-timestamp": String(signed.timestamp),
          "x-tower-event": "webhook.test",
          "x-tower-delivery": delivery.id,
        },
        body: payloadBytes,
        redirect: "manual",
        signal: AbortSignal.timeout(10_000),
      });
      httpStatus = res.status;
      delivered = res.ok;
      if (!res.ok) {
        lastError = `HTTP ${res.status}`;
      }
    } catch (err) {
      lastError = err instanceof Error ? err.message.slice(0, 256) : "Webhook delivery failed";
    }

    const updatedDelivery = await repos.ops.updateWebhookDelivery(delivery.id, {
      status: delivered ? "delivered" : "failed",
      attempts: 1,
      httpStatus,
      lastError,
      deliveredAt: delivered ? nowIso() : null,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "ops.webhooks.test",
      `webhook:${id}`,
      delivered ? "ok" : "denied",
      {
        queued: false,
        deliveryId: delivery.id,
        httpStatus,
        ...(lastError ? { lastError } : {}),
      },
    );
    return c.json({ ok: delivered, queued: false, delivery: updatedDelivery ?? delivery });
  });

  app.post("/api/v1/ops/webhooks/:id/rotate", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "webhooks:manage")) {
      return c.json({ error: "Missing webhooks:manage scope" }, 403);
    }

    const id = (c.req.param("id") ?? "").trim();
    const existing = await repos.db
      .prepare(
        "SELECT id, owner_user_id, secret_envelope_json FROM webhook_subscriptions WHERE id = ?",
      )
      .bind(id)
      .first<{ id: string; owner_user_id: string; secret_envelope_json: string }>();
    if (!existing) return c.json({ error: "Webhook subscription not found" }, 404);
    if (existing.owner_user_id !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json({ error: "Cannot rotate another user's webhook secret" }, 403);
    }

    const newSigningSecret = generateOpaqueToken("whsec", 24);
    const encKey = await runtime.getEncryptionKey();
    const sealed = await sealAesGcm(
      encKey,
      "kek_v1",
      newSigningSecret,
      `webhook:${existing.owner_user_id}`,
    );
    const overlapExpiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

    const updated = await repos.ops.updateWebhookSubscription(id, {
      secretEnvelopeJson: JSON.stringify(sealed),
      previousSecretEnvelopeJson: existing.secret_envelope_json,
      overlapExpiresAt,
    });
    if (!updated) return c.json({ error: "Webhook subscription not found" }, 404);

    await runtime.appendAudit(repos, actor, "ops.webhooks.rotate", `webhook:${id}`, "ok", {
      overlapExpiresAt,
    });
    return c.json({
      ok: true,
      webhook: updated,
      signingSecret: newSigningSecret,
      overlapExpiresAt,
    });
  });

  app.post("/api/v1/ops/webhooks/:id/deliveries/:deliveryId/retry", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "webhooks:manage")) {
      return c.json({ error: "Missing webhooks:manage scope" }, 403);
    }

    const id = (c.req.param("id") ?? "").trim();
    const deliveryId = (c.req.param("deliveryId") ?? "").trim();
    const subRow = await repos.db
      .prepare(
        "SELECT id, owner_user_id, url, secret_envelope_json FROM webhook_subscriptions WHERE id = ?",
      )
      .bind(id)
      .first<{
        id: string;
        owner_user_id: string;
        url: string;
        secret_envelope_json: string;
      }>();
    if (!subRow) return c.json({ error: "Webhook subscription not found" }, 404);
    if (subRow.owner_user_id !== actor.user.id && !isAdminOrOwner(actor)) {
      return c.json({ error: "Cannot retry another user's webhook delivery" }, 403);
    }
    if (!isSafeWebhookUrl(subRow.url)) {
      return c.json({ error: "Webhook URL failed SSRF validation" }, 400);
    }

    const delivery = await repos.ops.getWebhookDeliveryById(deliveryId);
    if (!delivery || delivery.subscriptionId !== id) {
      return c.json({ error: "Webhook delivery not found" }, 404);
    }

    const encKey = await runtime.getEncryptionKey();
    let signingSecret: string;
    try {
      const envelope = JSON.parse(subRow.secret_envelope_json) as SealedEnvelope;
      signingSecret = await openAesGcmText(encKey, envelope, `webhook:${subRow.owner_user_id}`);
    } catch {
      return c.json({ error: "Failed to unwrap webhook signing secret" }, 500);
    }

    const webhookQueue = getWebhookQueue(runtime.getEnv());
    if (webhookQueue) {
      await repos.ops.updateWebhookDelivery(delivery.id, { status: "pending", lastError: null });
      await webhookQueue.send({
        type: "outbound_webhook",
        url: subRow.url,
        event: delivery.eventType,
        deliveryId: delivery.id,
        payload: delivery.payloadJson,
        secret: signingSecret,
      });
      await runtime.appendAudit(
        repos,
        actor,
        "ops.webhooks.deliveries.retry",
        `webhook:${id}`,
        "ok",
        {
          deliveryId: delivery.id,
          queued: true,
        },
      );
      const latest = await repos.ops.getWebhookDeliveryById(delivery.id);
      return c.json({ ok: true, queued: true, delivery: latest ?? delivery });
    }

    const payloadBytes = new TextEncoder().encode(delivery.payloadJson);
    const signed = await signWebhookPayload(payloadBytes, signingSecret);
    const fetchImpl = runtime.getRealtimeFetch() ?? fetch;
    let httpStatus: number | null = null;
    let delivered = false;
    let lastError: string | null = null;
    try {
      const res = await fetchImpl(subRow.url, {
        method: "POST",
        headers: {
          "content-type": "application/json; charset=utf-8",
          "x-tower-signature": signed.headerValue,
          "x-tower-timestamp": String(signed.timestamp),
          "x-tower-event": delivery.eventType,
          "x-tower-delivery": delivery.id,
        },
        body: payloadBytes,
        redirect: "manual",
        signal: AbortSignal.timeout(10_000),
      });
      httpStatus = res.status;
      delivered = res.ok;
      if (!res.ok) {
        const excerpt = (await res.text().catch(() => "")).slice(0, 300);
        lastError = excerpt ? `HTTP ${res.status}: ${excerpt}` : `HTTP ${res.status}`;
      }
    } catch (err) {
      lastError = err instanceof Error ? err.message.slice(0, 256) : "Webhook retry failed";
    }

    const updatedDelivery = await repos.ops.recordWebhookDeliveryAttempt({
      deliveryId: delivery.id,
      status: delivered ? "delivered" : "failed",
      attempts: delivery.attempts + 1,
      httpStatus,
      lastError,
      deliveredAt: delivered ? nowIso() : null,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "ops.webhooks.deliveries.retry",
      `webhook:${id}`,
      delivered ? "ok" : "denied",
      {
        deliveryId: delivery.id,
        queued: false,
        httpStatus,
        ...(lastError ? { lastError } : {}),
      },
    );
    return c.json({ ok: delivered, queued: false, delivery: updatedDelivery ?? delivery });
  });

  // ============================================================================
  // Wave 3/5: Signed Provider Feedback Webhooks, DMARC Ingest/CSV, Chunked Backups, Realtime Tokens & Public RSVP
  // ============================================================================

  // POST /webhooks/provider/:provider & /api/v1/webhooks/feedback/:provider (cheap-reject + fail-closed signature + atomic suppression + indexed soft-bounces)
  const handleProviderFeedbackWebhook = async (c: Context) => {
    const providerParam = (c.req.param("provider") ?? "").trim().toLowerCase();
    if (!SUPPORTED_FEEDBACK_PROVIDERS.has(providerParam)) {
      return c.json({ error: `Unsupported feedback provider: ${providerParam}` }, 400);
    }

    // NEW-COST-03: Cheap-reject oversized payloads and missing signature headers BEFORE buffering body or querying D1
    const declaredLengthRaw = c.req.header("content-length");
    if (declaredLengthRaw) {
      const declaredLength = Number.parseInt(declaredLengthRaw, 10);
      if (Number.isFinite(declaredLength) && declaredLength > PROVIDER_WEBHOOK_MAX_BYTES) {
        return c.json(
          { error: `Provider webhook payload exceeds ${PROVIDER_WEBHOOK_MAX_BYTES} byte limit` },
          413,
        );
      }
    }

    const svixId = c.req.header("svix-id") ?? c.req.header("webhook-id") ?? undefined;
    const svixTimestamp = c.req.header("svix-timestamp") ?? c.req.header("webhook-timestamp");
    const svixSignature = c.req.header("svix-signature") ?? c.req.header("webhook-signature");
    const snsMessageType = c.req.header("x-amz-sns-message-type");
    const towerSignature = c.req.header("x-tower-signature");

    const isSnsFamily =
      providerParam === "ses" || providerParam === "aws_ses" || providerParam === "sns";

    if (isSnsFamily) {
      if (!towerSignature && !svixSignature && !snsMessageType) {
        return c.json(
          {
            error:
              "Missing required webhook signature header (x-tower-signature, svix-signature, or x-amz-sns-message-type)",
          },
          401,
        );
      }
    } else if (!towerSignature && (!svixSignature || !svixId || !svixTimestamp)) {
      return c.json({ error: "Missing required Standard Webhook / Svix signature headers" }, 401);
    }

    // NEW-COST-03: Stream-bounded body read rejects oversized chunked payloads with 413 even without Content-Length
    const bodyRead = await readRequestTextWithLimit(c.req.raw, PROVIDER_WEBHOOK_MAX_BYTES);
    if (!bodyRead.ok) {
      return c.json({ error: bodyRead.error, code: "PAYLOAD_TOO_LARGE" }, bodyRead.status);
    }
    const rawBody = bodyRead.text;

    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const env = runtime.getEnv();
    const transports = await repos.ops.listOutboundTransports();
    const resendTransport = transports.find((t) => t.kind === "resend");
    const sesTransport = transports.find((t) => t.kind === "aws_ses");
    const resendTransportSecrets = resendTransport
      ? await unwrapTransportSecrets(runtime, resendTransport)
      : {};

    const resendSecret =
      resendTransportSecrets.webhookSecret ??
      resendTransportSecrets.webhook_secret ??
      readEnvString(env, "RESEND_WEBHOOK_SECRET") ??
      readEnvString(env, "SVIX_WEBHOOK_SECRET");

    const snsTopicArn =
      (typeof sesTransport?.config.snsTopicArn === "string" &&
      sesTransport.config.snsTopicArn.trim().length > 0
        ? sesTransport.config.snsTopicArn.trim()
        : undefined) ??
      (typeof sesTransport?.config.topicArn === "string" &&
      sesTransport.config.topicArn.trim().length > 0
        ? sesTransport.config.topicArn.trim()
        : undefined) ??
      readEnvString(env, "SES_SNS_TOPIC_ARN") ??
      readEnvString(env, "AWS_SNS_TOPIC_ARN");

    const snsCertPem =
      (typeof sesTransport?.config.snsCertPem === "string" &&
      sesTransport.config.snsCertPem.trim().length > 0
        ? sesTransport.config.snsCertPem.trim()
        : undefined) ??
      readEnvString(env, "SES_SNS_CERT_PEM") ??
      readEnvString(env, "AWS_SNS_CERT_PEM");

    const towerWebhookSecret =
      readEnvString(env, "TOWER_WEBHOOK_SECRET") ??
      readEnvString(env, "TOWER_FEEDBACK_WEBHOOK_SECRET");

    const parseOptions: ParseProviderFeedbackOptions = {
      requireSignature: true,
    };

    if (towerSignature) {
      if (!towerWebhookSecret) {
        return c.json({ error: "Tower webhook signing secret is not configured" }, 401);
      }
      // SEC-07: Never pass unsigned external svixId/webhook-id header as fallbackEventId for Tower HMAC webhooks
      parseOptions.towerWebhook = {
        secrets: towerWebhookSecret,
        signatureHeader: towerSignature,
      };
    } else if (isSnsFamily) {
      if (svixSignature && resendSecret) {
        if (svixId) parseOptions.fallbackEventId = svixId;
        parseOptions.standardWebhook = {
          secret: resendSecret,
          headers: {
            id: svixId ?? "",
            timestamp: svixTimestamp ?? "",
            signature: svixSignature,
          },
        };
      } else {
        if (!snsTopicArn) {
          return c.json(
            {
              error:
                "AWS SNS TopicArn or TOWER_WEBHOOK_SECRET must be configured for SES feedback verification",
            },
            401,
          );
        }
        parseOptions.snsWebhook = {
          expectedTopicArn: snsTopicArn,
          ...(snsCertPem ? { certificatePem: snsCertPem } : {}),
        };
      }
    } else {
      // Resend / Svix / Standard Webhooks family: fail closed when secret or headers are missing
      if (!resendSecret) {
        return c.json({ error: "Provider webhook signing secret is not configured" }, 401);
      }
      if (!svixSignature || !svixId || !svixTimestamp) {
        return c.json({ error: "Missing required Standard Webhook / Svix signature headers" }, 401);
      }
      parseOptions.fallbackEventId = svixId;
      parseOptions.standardWebhook = {
        secret: resendSecret,
        headers: {
          id: svixId,
          timestamp: svixTimestamp,
          signature: svixSignature,
        },
      };
    }

    const verified = await verifyAndParseProviderFeedback(rawBody, parseOptions);
    if (!verified.verified) {
      const reason = verified.reason ?? "signature_verification_failed";
      if (
        reason === "invalid_json_payload" ||
        reason === "payload_must_be_json_object" ||
        reason === "invalid_inner_sns_json"
      ) {
        return c.json({ error: reason }, 400);
      }
      if (reason.includes("topic_arn")) {
        return c.json({ error: "Provider webhook topic authorization failed", reason }, 403);
      }
      return c.json({ error: "Provider webhook signature verification failed", reason }, 401);
    }

    let processed = 0;
    let suppressed = 0;
    let deduplicated = 0;
    const canonicalBodyEventId = towerSignature
      ? await deriveCanonicalWebhookEventId(rawBody)
      : null;
    const windowCutoff = new Date(
      Date.now() - SOFT_BOUNCE_WINDOW_HOURS * 60 * 60 * 1000,
    ).toISOString();

    for (const event of verified.events) {
      const eventId =
        event.providerEventId && event.providerEventId.trim().length > 0
          ? event.providerEventId.trim()
          : (canonicalBodyEventId ?? (await deriveCanonicalWebhookEventId(rawBody)));

      const recipient = event.recipient.trim().toLowerCase();

      if (event.eventType === "soft_bounce") {
        // SEC-07 & NEW-COST-05: Atomically claim dedup key + insert soft bounce + threshold suppression in ONE D1 batch
        const expiresAt = new Date(
          Date.now() + SOFT_BOUNCE_WINDOW_HOURS * 60 * 60 * 1000,
        ).toISOString();
        const atomicSoft = await repos.ops.recordFeedbackSoftBounceAndMaybeSuppressAtomic({
          provider: event.provider,
          eventId,
          email: recipient,
          sinceIso: windowCutoff,
          threshold: SOFT_BOUNCE_SUPPRESSION_THRESHOLD,
          source: `webhook:${event.provider}`,
          expiresAt,
          receivedAt: event.occurredAt,
        });
        if (atomicSoft.duplicated) {
          deduplicated += 1;
          continue;
        }
        const recentCount = atomicSoft.recentSoftBounces;

        await runtime.appendAudit(
          repos,
          null,
          "webhooks.provider.soft_bounce",
          `email:${recipient}`,
          "ok",
          {
            provider: event.provider,
            providerEventId: eventId,
            occurredAt: event.occurredAt,
            recentSoftBounces: recentCount,
          },
        );

        if (atomicSoft.suppressed) {
          suppressed += 1;
          await runtime.appendAudit(
            repos,
            null,
            "webhooks.provider.soft_bounce_suppressed",
            `email:${recipient}`,
            "ok",
            {
              provider: event.provider,
              distinctSoftBounces: recentCount,
              expiresAt,
            },
          );
        }
        processed += 1;
        continue;
      }

      if (event.eventType === "hard_bounce" || event.eventType === "complaint") {
        // SEC-07: Single atomic D1 batch claims dedup key AND upserts suppression so a failed
        // suppression write never commits dedup while preserving manual/admin suppressions.
        const atomicHard = await repos.ops.recordFeedbackAndUpsertSuppressionAtomic({
          provider: event.provider,
          eventId,
          email: recipient,
          reason: event.eventType,
          source: `webhook:${event.provider}`,
          receivedAt: event.occurredAt,
        });
        if (atomicHard.duplicated) {
          deduplicated += 1;
          continue;
        }
        const preservedManual = !atomicHard.suppressed;
        if (atomicHard.suppressed) {
          suppressed += 1;
        }
        await runtime.appendAudit(
          repos,
          null,
          "webhooks.provider.suppressed",
          `email:${recipient}`,
          "ok",
          {
            provider: event.provider,
            eventType: event.eventType,
            providerEventId: eventId,
            preservedManual,
          },
        );
        processed += 1;
        continue;
      }

      // SEC-07: Atomically claim dedup key for other feedback events
      const { inserted } = await repos.ops.recordFeedbackEventIfNewAtomic(
        event.provider,
        eventId,
        event.occurredAt,
      );
      if (!inserted) {
        deduplicated += 1;
        continue;
      }

      processed += 1;
    }

    return c.json({
      provider: providerParam,
      processed,
      suppressed,
      deduplicated,
      events: verified.events,
    });
  };

  app.post("/webhooks/provider/:provider", handleProviderFeedbackWebhook);
  app.post("/api/v1/webhooks/feedback/:provider", handleProviderFeedbackWebhook);

  // POST /api/v1/dmarc/ingest (XXE-hardened DMARC aggregate XML parser + D1 persistence/dedupe)
  app.post("/api/v1/dmarc/ingest", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const contentType = (c.req.header("Content-Type") ?? "").toLowerCase();
    let xmlText = "";
    if (contentType.includes("application/json")) {
      const body = (await c.req.json().catch(() => null)) as { xml?: unknown } | null;
      if (!body || typeof body.xml !== "string") {
        return c.json({ error: "JSON body must contain string field 'xml'" }, 400);
      }
      xmlText = body.xml;
    } else {
      xmlText = await c.req.text();
    }

    let report: DmarcAggregateReport;
    try {
      report = parseDmarcAggregateXml(xmlText);
    } catch (err) {
      if (err instanceof DmarcXmlError) {
        const status = err.code === "xml_too_large" ? 413 : err.code === "empty_xml" ? 400 : 422;
        return c.json({ error: err.message, code: err.code }, status);
      }
      throw err;
    }

    const existing = await repos.db
      .prepare("SELECT id FROM dmarc_reports WHERE org_name = ? AND report_id = ?")
      .bind(report.orgName, report.reportId)
      .first<{ id: string }>();

    if (existing) {
      return c.json({
        id: existing.id,
        deduplicated: true,
        report,
        summary: report.summary,
      });
    }

    const id = createId("dmr");
    const beginIso = new Date(report.dateRangeBegin * 1000).toISOString();
    const endIso = new Date(report.dateRangeEnd * 1000).toISOString();
    const now = nowIso();

    await repos.db
      .prepare(
        `INSERT INTO dmarc_reports (
          id, domain_hostname, org_name, report_id, date_range_begin, date_range_end,
          total_messages, passed_spf, passed_dkim, summary_json, received_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        report.domain,
        report.orgName,
        report.reportId,
        beginIso,
        endIso,
        report.summary.totalMessages,
        report.summary.spfPassMessages,
        report.summary.dkimPassMessages,
        JSON.stringify(report),
        now,
      )
      .run();

    await runtime.appendAudit(repos, actor, "dmarc.ingest", `dmarc:${report.domain}`, "ok", {
      reportId: report.reportId,
      orgName: report.orgName,
      totalMessages: report.summary.totalMessages,
      alignmentRate: report.summary.alignmentRate,
    });

    return c.json(
      {
        id,
        deduplicated: false,
        report,
        summary: report.summary,
      },
      201,
    );
  });

  // GET /api/v1/dmarc/reports
  app.get("/api/v1/dmarc/reports", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ reports: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const domainFilter = c.req.query("domain")?.trim().toLowerCase();
    const { results } = domainFilter
      ? await repos.db
          .prepare(
            "SELECT * FROM dmarc_reports WHERE domain_hostname = ? ORDER BY received_at DESC LIMIT 200",
          )
          .bind(domainFilter)
          .all<{
            id: string;
            domain_hostname: string;
            org_name: string;
            report_id: string;
            date_range_begin: string;
            date_range_end: string;
            total_messages: number;
            passed_spf: number;
            passed_dkim: number;
            summary_json: string;
            received_at: string;
          }>()
      : await repos.db
          .prepare("SELECT * FROM dmarc_reports ORDER BY received_at DESC LIMIT 200")
          .all<{
            id: string;
            domain_hostname: string;
            org_name: string;
            report_id: string;
            date_range_begin: string;
            date_range_end: string;
            total_messages: number;
            passed_spf: number;
            passed_dkim: number;
            summary_json: string;
            received_at: string;
          }>();

    const reports = results.map((row) => {
      let parsedReport: DmarcAggregateReport | null = null;
      try {
        parsedReport = JSON.parse(row.summary_json) as DmarcAggregateReport;
      } catch {
        parsedReport = null;
      }
      return {
        id: row.id,
        domain: row.domain_hostname,
        orgName: row.org_name,
        reportId: row.report_id,
        dateRangeBegin:
          parsedReport?.dateRangeBegin ?? Math.floor(Date.parse(row.date_range_begin) / 1000),
        dateRangeEnd:
          parsedReport?.dateRangeEnd ?? Math.floor(Date.parse(row.date_range_end) / 1000),
        totalMessages: row.total_messages,
        passedSpf: row.passed_spf,
        passedDkim: row.passed_dkim,
        policy: parsedReport?.policy ?? "none",
        summary: parsedReport?.summary ?? null,
        records: parsedReport?.records ?? [],
        receivedAt: row.received_at,
      };
    });

    return c.json({ reports });
  });

  // GET /api/v1/dmarc/reports.csv
  app.get("/api/v1/dmarc/reports.csv", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) {
      return c.body(exportDmarcCsv([]), 200, {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": 'attachment; filename="dmarc-reports.csv"',
        "X-Content-Type-Options": "nosniff",
      });
    }

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "domains:manage")) {
      return c.json({ error: "Admin role and domains:manage scope required" }, 403);
    }

    const domainFilter = c.req.query("domain")?.trim().toLowerCase();
    const { results } = domainFilter
      ? await repos.db
          .prepare(
            "SELECT summary_json FROM dmarc_reports WHERE domain_hostname = ? ORDER BY received_at DESC LIMIT 200",
          )
          .bind(domainFilter)
          .all<{ summary_json: string }>()
      : await repos.db
          .prepare("SELECT summary_json FROM dmarc_reports ORDER BY received_at DESC LIMIT 200")
          .all<{ summary_json: string }>();

    const parsedReports: DmarcAggregateReport[] = [];
    for (const row of results) {
      try {
        const parsed = JSON.parse(row.summary_json) as DmarcAggregateReport;
        if (parsed && Array.isArray(parsed.records)) {
          parsedReports.push(parsed);
        }
      } catch {
        // Ignore unparseable legacy rows
      }
    }

    const csv = exportDmarcCsv(parsedReports);
    return c.body(csv, 200, {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": 'attachment; filename="dmarc-reports.csv"',
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "private, no-store",
    });
  });

  // POST /api/v1/backups/create & POST /api/v1/backups (NEW-SEC-01 & COST-07: keyset-paged, MAC-signed v2 chunked backup)
  const handleCreateBackup = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "backups:manage")) {
      return c.json({ error: "Admin role and backups:manage scope required" }, 403);
    }

    const rawBucket = getRawBackupBucket(runtime);
    if (!rawBucket) {
      return c.json(
        {
          error: "BACKUP_BUCKET R2 binding is required when TOWER_DB is bound",
          code: "BACKUP_BUCKET_UNCONFIGURED",
        },
        503,
      );
    }

    const { results: tableRows } = await repos.db
      .prepare(
        `SELECT name FROM sqlite_master
         WHERE type = 'table'
           AND name NOT LIKE 'sqlite_%'
           AND name NOT LIKE 'mail_fts_%'
         ORDER BY name ASC`,
      )
      .all<{ name: string }>();

    const backupId = createId("bkp");
    const createdAt = nowIso();
    const dekB64 = await runtime.getEncryptionKey();
    const aesKey = await importBackupAesKey(dekB64, ["encrypt"]);
    const encoder = new TextEncoder();

    const excludedTables: string[] = [];
    const chunkSummaries: BackupChunkSummary[] = [];
    const writtenChunkKeys: string[] = [];
    let chunkIndex = 0;
    let totalCiphertextBytes = 0;
    let manifest: Awaited<ReturnType<typeof signBackupManifest>>;
    let manifestKey: string;
    let manifestBytes: Uint8Array;

    // Pass 5 MEDIUM Cost: Wrap chunk export + manifest write so any mid-export failure cleans up all written R2 chunks
    try {
      for (const { name } of tableRows) {
        if (!SAFE_SQLITE_TABLE_NAME.test(name)) continue;
        if (isExcludedBackupTable(name)) {
          excludedTables.push(name);
          continue;
        }

        // COST-07: Table-aware keyset page sizing prevents buffering 500 large email bodies in RAM
        const tablePageSize = getBackupExportPageSize(name);
        // COST-07: Determine single-column PK for keyset pagination (or rowid keyset for composite PK tables — zero OFFSET)
        const { results: colInfo } = await repos.db
          .prepare(`PRAGMA table_info("${name}")`)
          .all<{ name: string; pk: number }>();
        const pkCols = colInfo.filter((col) => col.pk > 0).sort((a, b) => a.pk - b.pk);
        const singlePkCol = pkCols.length === 1 ? (pkCols[0]?.name ?? null) : null;

        let afterKey: string | number | null = null;
        let afterRowId: number | null = null;
        const wrapperBaseBytes = encoder.encode(
          JSON.stringify({ table: name, rows: [] }),
        ).byteLength;
        let pendingRows: Array<Record<string, unknown>> = [];
        let pendingBytes = wrapperBaseBytes;
        let emittedChunksForTable = 0;

        const flushPendingChunk = async (): Promise<void> => {
          const rowsToSeal = pendingRows;
          pendingRows = [];
          pendingBytes = wrapperBaseBytes;

          const sealedChunk = await sealBackupChunk(
            chunkIndex,
            name,
            rowsToSeal,
            aesKey,
            backupId,
            "kek_v1",
          );
          const chunkKey = `backups/${backupId}/chunk-${String(chunkIndex).padStart(6, "0")}.json`;
          const chunkBytes = encoder.encode(JSON.stringify(sealedChunk));
          totalCiphertextBytes += chunkBytes.byteLength;

          await rawBucket.put(chunkKey, chunkBytes, {
            httpMetadata: { contentType: "application/json" },
            customMetadata: {
              backupId,
              chunkIndex: String(chunkIndex),
              tableName: name,
              sha256: sealedChunk.sha256,
            },
          });
          writtenChunkKeys.push(chunkKey);

          chunkSummaries.push({
            chunkIndex: sealedChunk.chunkIndex,
            tableName: sealedChunk.tableName,
            rowCount: sealedChunk.rowCount,
            sha256: sealedChunk.sha256,
            ciphertextSha256: sealedChunk.ciphertextSha256,
            plaintextBytes: sealedChunk.plaintextBytes,
            aad: sealedChunk.aad,
          });

          chunkIndex += 1;
          emittedChunksForTable += 1;
        };

        for (;;) {
          let pageRows: Array<Record<string, unknown>>;
          if (singlePkCol) {
            pageRows = await repos.ops.listTableRowsKeyset(
              name,
              singlePkCol,
              afterKey,
              tablePageSize,
            );
          } else {
            const currentAfterRowId: number | null = afterRowId;
            const queryResult =
              currentAfterRowId !== null
                ? await repos.db
                    .prepare(
                      `SELECT rowid AS __tower_rowid, * FROM "${name}" WHERE rowid > ? ORDER BY rowid ASC LIMIT ?`,
                    )
                    .bind(currentAfterRowId, tablePageSize)
                    .all<Record<string, unknown>>()
                : await repos.db
                    .prepare(
                      `SELECT rowid AS __tower_rowid, * FROM "${name}" ORDER BY rowid ASC LIMIT ?`,
                    )
                    .bind(tablePageSize)
                    .all<Record<string, unknown>>();
            const rawPage: Array<Record<string, unknown>> = queryResult.results;
            const lastRaw = rawPage[rawPage.length - 1];
            const nextRowId = lastRaw?.__tower_rowid;
            afterRowId = typeof nextRowId === "number" ? nextRowId : null;
            pageRows = rawPage.map(({ __tower_rowid: _ignored, ...rest }) => rest);
          }

          if (pageRows.length === 0) {
            break;
          }

          // COST-07: Flush whenever row count reaches tablePageSize OR accumulated UTF-8 JSON bytes reach MAX_BACKUP_CHUNK_PLAINTEXT_BYTES (2 MiB)
          for (const row of pageRows) {
            const rowBytes = encoder.encode(JSON.stringify(row)).byteLength;
            const sepBytes = pendingRows.length > 0 ? 1 : 0;
            if (
              pendingRows.length > 0 &&
              (pendingRows.length >= tablePageSize ||
                pendingBytes + sepBytes + rowBytes > MAX_BACKUP_CHUNK_PLAINTEXT_BYTES)
            ) {
              await flushPendingChunk();
            }
            pendingRows.push(row);
            pendingBytes += (pendingRows.length > 1 ? 1 : 0) + rowBytes;
            if (
              pendingRows.length >= tablePageSize ||
              pendingBytes >= MAX_BACKUP_CHUNK_PLAINTEXT_BYTES
            ) {
              await flushPendingChunk();
            }
          }

          if (pageRows.length < tablePageSize) {
            break;
          }
          if (singlePkCol) {
            const lastRow = pageRows[pageRows.length - 1];
            const nextKey = lastRow?.[singlePkCol];
            if (
              (typeof nextKey !== "string" && typeof nextKey !== "number") ||
              nextKey === afterKey
            ) {
              break;
            }
            afterKey = nextKey;
          } else if (afterRowId === null) {
            break;
          }
        }

        if (pendingRows.length > 0 || emittedChunksForTable === 0) {
          await flushPendingChunk();
        }
      }

      const unsignedManifest = await finalizeChunkedBackupManifest(
        backupId,
        chunkSummaries,
        createdAt,
        {
          kid: "kek_v1",
          excludedTables,
        },
      );
      // NEW-SEC-01: Sign finalized v2 manifest with domain-separated HMAC-SHA256
      manifest = await signBackupManifest(unsignedManifest, dekB64);

      manifestKey = `backups/${backupId}/manifest.json`;
      manifestBytes = encoder.encode(JSON.stringify(manifest));
      await rawBucket.put(manifestKey, manifestBytes, {
        httpMetadata: { contentType: "application/json" },
        customMetadata: {
          backupId,
          version: "2",
          manifestSha256: manifest.manifestSha256,
          manifestMac: manifest.manifestMac,
        },
      });
    } catch (err) {
      for (const chunkKey of writtenChunkKeys) {
        await rawBucket.delete(chunkKey).catch(() => {});
      }
      throw err;
    }

    await repos.ops
      .recordBackupRun({
        id: backupId,
        kind: "manual",
        status: "completed",
        r2Prefix: `backups/${backupId}/`,
        manifestKey,
        manifestSha256: manifest.manifestSha256,
        chunkCount: manifest.chunkCount,
        rowCount: manifest.totalRows,
        totalBytes: totalCiphertextBytes + manifestBytes.byteLength,
        createdByUserId: actor.user.id,
      })
      .catch(() => {});

    await runtime.appendAudit(repos, actor, "backups.create", `backup:${backupId}`, "ok", {
      key: manifestKey,
      chunkCount: manifest.chunkCount,
      manifestSha256: manifest.manifestSha256,
      excludedTables: manifest.excludedTables,
    });

    return c.json(
      {
        backupId,
        key: manifestKey,
        sha256: manifest.manifestSha256,
        plaintextBytes: manifest.totalPlaintextBytes,
        ciphertextBytes: totalCiphertextBytes + manifestBytes.byteLength,
        manifest,
        excludedTables: manifest.excludedTables,
      },
      201,
    );
  };

  app.post("/api/v1/backups/create", handleCreateBackup);
  app.post("/api/v1/backups", handleCreateBackup);

  // POST /api/v1/backups/verify (NEW-SEC-01 & COST-07: MAC-first + O(1)-RAM incremental single-chunk verification)
  app.post("/api/v1/backups/verify", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "backups:manage")) {
      return c.json({ error: "Admin role and backups:manage scope required" }, 403);
    }

    const parsed = verifyBackupBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid backup verify request", details: parsed.error.flatten() },
        400,
      );
    }

    const dekB64 = await runtime.getEncryptionKey();
    const decoder = new TextDecoder();
    const targetAuditRef = `backup:${parsed.data.backupId ?? parsed.data.key ?? "inline"}`;

    if (parsed.data.bundle) {
      const rawBundle = parsed.data.bundle as Record<string, unknown>;
      const manifestCandidate = rawBundle.manifest as ChunkedBackupManifest | undefined;
      if (manifestCandidate?.version === 2) {
        const macCheck = await verifyBackupManifestMac(manifestCandidate, dekB64);
        if (!macCheck.valid) {
          const errors = [macCheck.reason ?? "manifest_mac_invalid"];
          await runtime.appendAudit(repos, actor, "backups.verify", targetAuditRef, "denied", {
            errors,
          });
          return c.json({ verified: false, errors }, 422);
        }

        const chunks = Array.isArray(rawBundle.chunks)
          ? (rawBundle.chunks as SealedBackupChunk[])
          : [];
        if (chunks.length !== manifestCandidate.chunkCount) {
          const errors = [
            `Backup chunk count mismatch: manifest requires ${manifestCandidate.chunkCount}, received ${chunks.length}`,
          ];
          await runtime.appendAudit(repos, actor, "backups.verify", targetAuditRef, "denied", {
            errors,
          });
          return c.json({ verified: false, errors }, 422);
        }

        // COST-07: Index chunk envelopes in O(N) for O(1) lookup per manifest entry (zero O(N²) .find scans)
        const { envelopesByIndex, duplicateIndices } = indexBackupChunkEnvelopes(chunks);
        if (duplicateIndices.length > 0) {
          const errors = [`Duplicate backup chunk index: ${duplicateIndices[0]}`];
          await runtime.appendAudit(repos, actor, "backups.verify", targetAuditRef, "denied", {
            errors,
          });
          return c.json({ verified: false, errors }, 422);
        }

        const aesKey = await importBackupAesKey(dekB64, ["decrypt"]);
        const tableCounts: Record<string, number> = {};
        for (const chunkMeta of manifestCandidate.chunks) {
          const envelope = envelopesByIndex.get(chunkMeta.chunkIndex);
          if (!envelope) {
            const errors = [`Missing backup chunk ${chunkMeta.chunkIndex}`];
            await runtime.appendAudit(repos, actor, "backups.verify", targetAuditRef, "denied", {
              errors,
            });
            return c.json({ verified: false, errors }, 422);
          }
          const check = await verifySingleBackupChunk(
            manifestCandidate,
            chunkMeta,
            envelope,
            aesKey,
          );
          if (!check.valid) {
            const errors = [`Chunk ${chunkMeta.chunkIndex}: ${check.reason ?? "invalid_chunk"}`];
            await runtime.appendAudit(repos, actor, "backups.verify", targetAuditRef, "denied", {
              errors,
            });
            return c.json({ verified: false, errors }, 422);
          }
          tableCounts[chunkMeta.tableName] =
            (tableCounts[chunkMeta.tableName] ?? 0) + check.rowCount;
        }

        const tableNames = Object.keys(tableCounts).sort();
        await runtime.appendAudit(
          repos,
          actor,
          "backups.verify",
          `backup:${manifestCandidate.backupId}`,
          "ok",
          {
            manifestSha256: manifestCandidate.manifestSha256,
            chunkCount: manifestCandidate.chunkCount,
          },
        );
        return c.json({
          verified: true,
          backupId: manifestCandidate.backupId,
          manifestSha256: manifestCandidate.manifestSha256,
          totalPlaintextBytes: manifestCandidate.totalPlaintextBytes,
          chunkCount: manifestCandidate.chunkCount,
          tableNames,
          tableCounts,
          includesAgentCollectionGrants: false as const,
        });
      }

      const verifiedV1 = await verifyEncryptedBackupBundle(
        rawBundle as unknown as EncryptedBackupBundle,
        dekB64,
      );
      if (!verifiedV1.verified) {
        await runtime.appendAudit(repos, actor, "backups.verify", targetAuditRef, "denied", {
          errors: verifiedV1.errors,
        });
        return c.json({ verified: false, errors: verifiedV1.errors }, 422);
      }
      const tableNames = Object.keys(verifiedV1.tables).sort();
      const tableCounts: Record<string, number> = {};
      for (const name of tableNames) {
        tableCounts[name] = verifiedV1.tables[name]?.length ?? 0;
      }
      await runtime.appendAudit(
        repos,
        actor,
        "backups.verify",
        `backup:${verifiedV1.backupId}`,
        "ok",
        {
          manifestSha256: verifiedV1.manifestSha256,
          chunkCount: verifiedV1.chunkCount,
        },
      );
      return c.json({
        verified: true,
        backupId: verifiedV1.backupId,
        manifestSha256: verifiedV1.manifestSha256,
        totalPlaintextBytes: verifiedV1.totalPlaintextBytes,
        chunkCount: verifiedV1.chunkCount,
        tableNames,
        tableCounts,
        includesAgentCollectionGrants: false as const,
      });
    }

    const rawBucket = getRawBackupBucket(runtime);
    if (!rawBucket) {
      return c.json(
        {
          error: "BACKUP_BUCKET R2 binding is required when TOWER_DB is bound",
          code: "BACKUP_BUCKET_UNCONFIGURED",
        },
        503,
      );
    }

    const targetKey = parsed.data.key ?? `backups/${parsed.data.backupId}/manifest.json`;
    const manifestObj = await rawBucket.get(targetKey);

    if (manifestObj) {
      let parsedManifest: ChunkedBackupManifest;
      try {
        parsedManifest = JSON.parse(
          decoder.decode(await manifestObj.arrayBuffer()),
        ) as ChunkedBackupManifest;
      } catch {
        const errors = ["Backup manifest is corrupted or invalid JSON"];
        await runtime.appendAudit(repos, actor, "backups.verify", targetAuditRef, "denied", {
          errors,
        });
        return c.json({ verified: false, errors }, 422);
      }

      // NEW-SEC-01: Verify keyed manifestMac & structural invariants BEFORE fetching any chunks
      const macCheck = await verifyBackupManifestMac(parsedManifest, dekB64);
      if (!macCheck.valid) {
        const errors = [macCheck.reason ?? "manifest_mac_invalid"];
        await runtime.appendAudit(repos, actor, "backups.verify", targetAuditRef, "denied", {
          errors,
        });
        return c.json({ verified: false, errors }, 422);
      }

      // COST-07: Constant-RAM O(1 chunk) incremental verification
      const aesKey = await importBackupAesKey(dekB64, ["decrypt"]);
      const tableCounts: Record<string, number> = {};

      for (const chunkMeta of parsedManifest.chunks) {
        const chunkKey = `backups/${parsedManifest.backupId}/chunk-${String(chunkMeta.chunkIndex).padStart(6, "0")}.json`;
        const chunkObj = await rawBucket.get(chunkKey);
        if (!chunkObj) {
          const errors = [`Missing backup chunk ${chunkMeta.chunkIndex}`];
          await runtime.appendAudit(repos, actor, "backups.verify", targetAuditRef, "denied", {
            errors,
          });
          return c.json({ verified: false, errors }, 422);
        }

        let parsedChunk: SealedBackupChunk;
        try {
          parsedChunk = JSON.parse(
            decoder.decode(await chunkObj.arrayBuffer()),
          ) as SealedBackupChunk;
        } catch {
          const errors = [`Backup chunk ${chunkMeta.chunkIndex} is corrupted or invalid JSON`];
          await runtime.appendAudit(repos, actor, "backups.verify", targetAuditRef, "denied", {
            errors,
          });
          return c.json({ verified: false, errors }, 422);
        }

        const chunkCheck = await verifySingleBackupChunk(
          parsedManifest,
          chunkMeta,
          parsedChunk.envelope,
          aesKey,
        );
        if (!chunkCheck.valid) {
          const errors = [
            `Chunk ${chunkMeta.chunkIndex}: ${chunkCheck.reason ?? "verification_failed"}`,
          ];
          await runtime.appendAudit(repos, actor, "backups.verify", targetAuditRef, "denied", {
            errors,
          });
          return c.json({ verified: false, errors }, 422);
        }

        tableCounts[chunkMeta.tableName] =
          (tableCounts[chunkMeta.tableName] ?? 0) + chunkCheck.rowCount;
      }

      const tableNames = Object.keys(tableCounts).sort();
      await repos.ops.markBackupRunVerified(parsedManifest.backupId).catch(() => {});
      await runtime.appendAudit(
        repos,
        actor,
        "backups.verify",
        `backup:${parsedManifest.backupId}`,
        "ok",
        {
          manifestSha256: parsedManifest.manifestSha256,
          chunkCount: parsedManifest.chunkCount,
        },
      );

      return c.json({
        verified: true,
        backupId: parsedManifest.backupId,
        manifestSha256: parsedManifest.manifestSha256,
        totalPlaintextBytes: parsedManifest.totalPlaintextBytes,
        chunkCount: parsedManifest.chunkCount,
        tableNames,
        tableCounts,
        includesAgentCollectionGrants: false as const,
      });
    }

    // Fallback for legacy v1 EncryptedObjectStore backup keys (`backups/<id>.json`)
    const legacyKey = parsed.data.key ?? `backups/${parsed.data.backupId}.json`;
    const stores = runtime.getObjectStores();
    let verifiedLegacy: Awaited<ReturnType<typeof verifyEncryptedBackupBundle>>;
    try {
      const stored = await stores.backup.getEncryptedObject("org", dekB64, "backup", legacyKey);
      const legacyBundle = JSON.parse(decoder.decode(stored.data)) as EncryptedBackupBundle;
      verifiedLegacy = await verifyEncryptedBackupBundle(legacyBundle, dekB64);
    } catch (err) {
      if (err instanceof EncryptedObjectNotFoundError) {
        return c.json({ error: "Backup object not found" }, 404);
      }
      if (err instanceof EncryptedObjectIntegrityError) {
        return c.json({ verified: false, errors: [err.message] }, 422);
      }
      throw err;
    }

    if (!verifiedLegacy.verified) {
      await runtime.appendAudit(repos, actor, "backups.verify", targetAuditRef, "denied", {
        errors: verifiedLegacy.errors,
      });
      return c.json({ verified: false, errors: verifiedLegacy.errors }, 422);
    }

    const tableNames = Object.keys(verifiedLegacy.tables).sort();
    const tableCounts: Record<string, number> = {};
    for (const name of tableNames) {
      tableCounts[name] = verifiedLegacy.tables[name]?.length ?? 0;
    }

    await runtime.appendAudit(
      repos,
      actor,
      "backups.verify",
      `backup:${verifiedLegacy.backupId}`,
      "ok",
      {
        manifestSha256: verifiedLegacy.manifestSha256,
        chunkCount: verifiedLegacy.chunkCount,
      },
    );

    return c.json({
      verified: true,
      backupId: verifiedLegacy.backupId,
      manifestSha256: verifiedLegacy.manifestSha256,
      totalPlaintextBytes: verifiedLegacy.totalPlaintextBytes,
      chunkCount: verifiedLegacy.chunkCount,
      tableNames,
      tableCounts,
      includesAgentCollectionGrants: false as const,
    });
  });

  // ============================================================================
  // Backups History, Schedule & Verified Restore (with Deletion Ledger Replay)
  // ============================================================================

  app.get("/api/v1/backups", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ runs: [], schedule: null });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "backups:manage")) {
      return c.json({ error: "Admin role and backups:manage scope required" }, 403);
    }

    const [runs, schedule] = await Promise.all([
      repos.ops.listBackupRuns(50),
      repos.ops.getBackupSchedule(),
    ]);
    return c.json({ runs, backups: runs, schedule });
  });

  app.get("/api/v1/backups/schedule", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "backups:manage")) {
      return c.json({ error: "Admin role and backups:manage scope required" }, 403);
    }

    const schedule = await repos.ops.getBackupSchedule();
    return c.json({ schedule });
  });

  app.patch("/api/v1/backups/schedule", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "backups:manage")) {
      return c.json({ error: "Admin role and backups:manage scope required" }, 403);
    }

    const parsed = updateBackupScheduleSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid backup schedule", details: parsed.error.flatten() }, 400);
    }

    const schedule = await repos.ops.updateBackupSchedule(parsed.data);
    await runtime.appendAudit(repos, actor, "backups.schedule.update", "backup_schedule:1", "ok", {
      enabled: schedule.enabled,
      cadence: schedule.cadence,
      hourUtc: schedule.hourUtc,
      retentionCount: schedule.retentionCount,
    });
    return c.json({ schedule });
  });

  app.post("/api/v1/backups/restore", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "backups:manage")) {
      return c.json({ error: "Admin role and backups:manage scope required" }, 403);
    }

    const parsed = restoreBackupBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid backup restore request", details: parsed.error.flatten() },
        400,
      );
    }

    const rawBucket = getRawBackupBucket(runtime);
    if (!rawBucket) {
      return c.json(
        {
          error: "BACKUP_BUCKET R2 binding is required when TOWER_DB is bound",
          code: "BACKUP_BUCKET_UNCONFIGURED",
        },
        503,
      );
    }

    const targetKey = parsed.data.key ?? `backups/${parsed.data.backupId}/manifest.json`;
    const manifestObj = await rawBucket.get(targetKey);
    if (!manifestObj) {
      return c.json({ error: "Backup manifest not found" }, 404);
    }

    const dekB64 = await runtime.getEncryptionKey();
    const decoder = new TextDecoder();
    let manifest: ChunkedBackupManifest;
    try {
      manifest = JSON.parse(
        decoder.decode(await manifestObj.arrayBuffer()),
      ) as ChunkedBackupManifest;
    } catch {
      return c.json({ error: "Backup manifest is corrupted or invalid JSON" }, 422);
    }

    const macCheck = await verifyBackupManifestMac(manifest, dekB64);
    if (!macCheck.valid) {
      await runtime.appendAudit(
        repos,
        actor,
        "backups.restore",
        `backup:${parsed.data.backupId ?? targetKey}`,
        "denied",
        { reason: macCheck.reason ?? "manifest_mac_invalid" },
      );
      return c.json({ verified: false, errors: [macCheck.reason ?? "manifest_mac_invalid"] }, 422);
    }

    const aesKey = await importBackupAesKey(dekB64, ["decrypt"]);
    const restoredTables: BackupTablesSnapshot = {};

    for (const chunkMeta of manifest.chunks) {
      const chunkKey = `backups/${manifest.backupId}/chunk-${String(chunkMeta.chunkIndex).padStart(6, "0")}.json`;
      const chunkObj = await rawBucket.get(chunkKey);
      if (!chunkObj) {
        return c.json(
          { verified: false, errors: [`Missing backup chunk ${chunkMeta.chunkIndex}`] },
          422,
        );
      }
      let parsedChunk: SealedBackupChunk;
      try {
        parsedChunk = JSON.parse(decoder.decode(await chunkObj.arrayBuffer())) as SealedBackupChunk;
      } catch {
        return c.json(
          { verified: false, errors: [`Corrupted backup chunk ${chunkMeta.chunkIndex}`] },
          422,
        );
      }

      const check = await verifySingleBackupChunk(
        manifest,
        chunkMeta,
        parsedChunk.envelope,
        aesKey,
      );
      if (!check.valid) {
        return c.json(
          {
            verified: false,
            errors: [`Chunk ${chunkMeta.chunkIndex}: ${check.reason ?? "verification_failed"}`],
          },
          422,
        );
      }

      const opened = await openBackupChunk(
        {
          chunkIndex: chunkMeta.chunkIndex,
          tableName: chunkMeta.tableName,
          envelope: parsedChunk.envelope,
          aad: chunkMeta.aad,
        },
        aesKey,
        manifest.backupId,
      );
      const list = restoredTables[opened.tableName] ?? [];
      list.push(...opened.rows);
      restoredTables[opened.tableName] = list;
    }

    // Replay persisted GDPR/DSAR deletion ledger entries against decrypted snapshot
    const ledgerRows = await repos.ops.listDeletionLedger(500);
    const ledgerEntries: DeletionLedgerEntry[] = ledgerRows.map((entry) => ({
      id: entry.id,
      entityType:
        entry.entityType === "mail_message"
          ? "message"
          : entry.entityType === "user" ||
              entry.entityType === "mailbox" ||
              entry.entityType === "message"
            ? entry.entityType
            : "address_reservation",
      entityId: entry.entityId,
      deletedAt: entry.createdAt,
      reason: "dsar_erasure",
      reservedAddressHash: entry.addressHmac,
    }));

    const signedLedger = await signDeletionLedger(ledgerEntries, dekB64, {
      ledgerId: `restore_${manifest.backupId}`,
    });

    // Alias D1 `mail_messages` to `messages` for core ledger replay, then map back cleanly
    const replayInput: BackupTablesSnapshot = { ...restoredTables };
    if (replayInput.mail_messages && !replayInput.messages) {
      replayInput.messages = replayInput.mail_messages;
      delete replayInput.mail_messages;
    }
    const replayed = await replayDeletionLedger(replayInput, signedLedger, dekB64);
    const finalTables: BackupTablesSnapshot = { ...replayed.tables };
    if (restoredTables.mail_messages && finalTables.messages) {
      finalTables.mail_messages = finalTables.messages;
      delete finalTables.messages;
    }

    const restoredTableCounts: Record<string, number> = {};
    let totalRestoredRows = 0;
    for (const [tbl, rows] of Object.entries(finalTables).sort(([a], [b]) => a.localeCompare(b))) {
      restoredTableCounts[tbl] = rows.length;
      totalRestoredRows += rows.length;
    }

    await runtime.appendAudit(
      repos,
      actor,
      "backups.restore",
      `backup:${manifest.backupId}`,
      "ok",
      {
        mode: parsed.data.mode,
        manifestSha256: manifest.manifestSha256,
        totalRestoredRows,
        deletionReplay: replayed.summary,
      },
    );

    return c.json({
      ok: true,
      verified: true,
      mode: parsed.data.mode,
      backupId: manifest.backupId,
      manifestSha256: manifest.manifestSha256,
      chunkCount: manifest.chunkCount,
      tableNames: Object.keys(restoredTableCounts),
      tableCounts: restoredTableCounts,
      totalRestoredRows,
      ledgerEntriesReplayed: ledgerEntries.length,
      deletionReplay: replayed.summary,
    });
  });

  // POST /api/v1/backups/:id/download-ticket (stepped-up super_admin short-lived download ticket)
  app.post("/api/v1/backups/:id/download-ticket", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor)) {
      return c.json(
        { error: "Interactive browser session required to issue backup download tickets" },
        403,
      );
    }
    if (!isSuperAdminOrOwner(actor) || !hasScope(actor, "backups:manage")) {
      return c.json({ error: "Super admin role and backups:manage scope required" }, 403);
    }

    const backupId = (c.req.param("id") ?? "").trim();
    if (!backupId || backupId.length > 128) {
      return c.json({ error: "Invalid backup ID" }, 400);
    }

    const parsed = createBackupDownloadTicketBodySchema.safeParse(
      await c.req.json().catch(() => ({})),
    );
    if (!parsed.success) {
      return c.json(
        { error: "Invalid backup download ticket payload", details: parsed.error.flatten() },
        400,
      );
    }

    // Require verified step-up proof (bound to session + action='backup_download') when MFA is
    // enrolled, OR explicit password re-verification when MFA is not yet enrolled.
    const [totp, passkeys] = await Promise.all([
      repos.auth.getTotp(actor.user.id),
      repos.auth.listPasskeys(actor.user.id),
    ]);
    const hasMfaEnrolled = Boolean(totp?.enabled || passkeys.length > 0);
    const stepUpId = parsed.data.stepUpProofId ?? parsed.data.stepUpChallengeId;
    if (hasMfaEnrolled) {
      if (!stepUpId || !actor.session) {
        return c.json(
          {
            error: "Verified step-up MFA proof is required to download backups",
            code: "STEP_UP_REQUIRED",
          },
          403,
        );
      }
      const now = nowIso();
      const res = await repos.db
        .prepare(
          `UPDATE step_up_challenges
           SET consumed_at = ?
           WHERE id = ?
             AND user_id = ?
             AND session_id = ?
             AND action = 'backup_download'
             AND verified_at IS NOT NULL
             AND consumed_at IS NULL
             AND expires_at > ?`,
        )
        .bind(now, stepUpId, actor.user.id, actor.session.id, now)
        .run();
      if ((res.meta.changes ?? 0) !== 1) {
        return c.json(
          {
            error:
              "Step-up proof is missing, unverified, expired, wrong action, or already consumed",
            code: "STEP_UP_INVALID",
          },
          403,
        );
      }
    } else {
      const providedPassword = parsed.data.password ?? "";
      if (!providedPassword) {
        return c.json(
          {
            error:
              "Password re-verification is required to download backups when MFA is not enrolled",
            code: "REAUTH_REQUIRED",
          },
          403,
        );
      }
      const userPassRow = await repos.db
        .prepare("SELECT password_hash FROM users WHERE id = ?")
        .bind(actor.user.id)
        .first<{ password_hash: string | null }>();
      if (
        !userPassRow?.password_hash ||
        !(await verifyPassword(providedPassword, userPassRow.password_hash))
      ) {
        return c.json(
          {
            error: "Invalid password for backup download re-authentication",
            code: "INVALID_PASSWORD",
          },
          403,
        );
      }
    }

    const rawBucket = getRawBackupBucket(runtime);
    const run = await repos.ops.getBackupRunById(backupId);
    const manifestKey = run?.manifestKey || `backups/${backupId}/manifest.json`;
    const manifestObj = rawBucket ? await rawBucket.get(manifestKey) : null;
    if (!run && !manifestObj) {
      return c.json({ error: "Backup not found" }, 404);
    }

    const metaEncoded = encodeBackupTicketMeta(
      actor.session?.id ?? "",
      actor.user.authGeneration ?? 0,
    );
    const rawTicket = `bdt_${metaEncoded}.${generateOpaqueToken("tok", 32)}`;
    const tokenHash = await sha256Hex(rawTicket);
    const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();

    await repos.ops.createBackupDownloadTicket({
      backupId,
      userId: actor.user.id,
      tokenHash,
      expiresAt,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "backups.download_ticket.create",
      `backup:${backupId}`,
      "ok",
      { expiresAt, stepUpVerified: hasMfaEnrolled, passwordReauthVerified: !hasMfaEnrolled },
    );

    return c.json(
      {
        ticket: rawTicket,
        backupId,
        expiresAt,
        downloadUrl: `/api/v1/backups/download/${rawTicket}`,
      },
      201,
    );
  });

  // GET /api/v1/backups/download/:ticket (resumable HTTP Range 206 / 200 backup artifact stream)
  app.get("/api/v1/backups/download/:ticket", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const rawTicket = (c.req.param("ticket") ?? "").trim();
    if (!rawTicket || rawTicket.length > 256) {
      return c.json({ error: "Invalid download ticket" }, 400);
    }

    const tokenHash = await sha256Hex(rawTicket);
    const ticket = await repos.ops.getBackupDownloadTicketByHash(tokenHash);
    if (!ticket) {
      return c.json({ error: "Backup download ticket not found" }, 404);
    }
    const now = nowIso();
    if (ticket.consumedAt !== null || ticket.expiresAt <= now) {
      return c.json(
        {
          error: "Backup download ticket has expired or already been used",
          code: "TICKET_EXPIRED",
        },
        410,
      );
    }

    // Verify issuing user is active, auth_generation still matches, and issuing session is live
    // so emergency revoke-all or session revocation immediately invalidates outstanding tickets.
    const issuerUser = await repos.db
      .prepare("SELECT id, disabled, auth_generation FROM users WHERE id = ?")
      .bind(ticket.userId)
      .first<{ id: string; disabled: number; auth_generation: number }>();
    if (issuerUser?.disabled !== 0) {
      return c.json(
        {
          error: "Backup download ticket revoked because issuing account is disabled",
          code: "TICKET_REVOKED",
        },
        410,
      );
    }

    const ticketMeta = decodeBackupTicketMeta(rawTicket);
    if (ticketMeta && issuerUser.auth_generation !== ticketMeta.authGeneration) {
      return c.json(
        {
          error: "Backup download ticket revoked due to credential rotation or emergency revoke",
          code: "TICKET_REVOKED",
        },
        410,
      );
    }

    if (ticketMeta?.sessionId && ticketMeta.sessionId !== "ses_demo") {
      const liveSession = await repos.db
        .prepare(
          `SELECT 1 AS ok FROM sessions
           WHERE id = ?
             AND user_id = ?
             AND revoked_at IS NULL
             AND expires_at > ?
             AND auth_generation = ?
           LIMIT 1`,
        )
        .bind(ticketMeta.sessionId, ticket.userId, now, issuerUser.auth_generation)
        .first<{ ok: number }>();
      if (!liveSession?.ok) {
        return c.json(
          {
            error: "Backup download ticket revoked because issuing session is no longer active",
            code: "TICKET_REVOKED",
          },
          410,
        );
      }
    } else {
      const anyActiveSession = await repos.db
        .prepare(
          `SELECT 1 AS ok FROM sessions
           WHERE user_id = ?
             AND revoked_at IS NULL
             AND expires_at > ?
             AND auth_generation = ?
           LIMIT 1`,
        )
        .bind(ticket.userId, now, issuerUser.auth_generation)
        .first<{ ok: number }>();
      if (!anyActiveSession?.ok) {
        return c.json(
          {
            error: "Backup download ticket revoked because issuer has no active sessions",
            code: "TICKET_REVOKED",
          },
          410,
        );
      }
    }

    // Validate Range header syntax BEFORE reading any backup bytes from R2
    const rangeHeader = c.req.header("Range")?.trim();
    let parsedRangeSpec: { startStr: string; endStr: string } | null = null;
    if (rangeHeader) {
      const match = /^bytes=(\d*)-(\d*)$/i.exec(rangeHeader);
      if (!match || ((match[1] ?? "") === "" && (match[2] ?? "") === "")) {
        return new Response("Range Not Satisfiable", {
          status: 416,
          headers: {
            "Accept-Ranges": "bytes",
            "Content-Range": "bytes */*",
          },
        });
      }
      parsedRangeSpec = { startStr: match[1] ?? "", endStr: match[2] ?? "" };
    }

    const resolveRangeBounds = (
      totalLength: number,
      spec: { startStr: string; endStr: string },
    ): { ok: true; start: number; end: number } | { ok: false } => {
      let start: number;
      let end: number;
      if (spec.startStr === "") {
        const suffixLen = Number.parseInt(spec.endStr, 10);
        if (!Number.isFinite(suffixLen) || suffixLen <= 0 || totalLength === 0) {
          return { ok: false };
        }
        start = Math.max(0, totalLength - suffixLen);
        end = totalLength - 1;
      } else {
        start = Number.parseInt(spec.startStr, 10);
        end =
          spec.endStr === ""
            ? totalLength - 1
            : Math.min(Number.parseInt(spec.endStr, 10), totalLength - 1);
      }
      if (
        !Number.isFinite(start) ||
        !Number.isFinite(end) ||
        start < 0 ||
        start >= totalLength ||
        start > end
      ) {
        return { ok: false };
      }
      return { ok: true, start, end };
    };

    const rawBucket = getRawBackupBucket(runtime);
    if (!rawBucket) {
      return c.json(
        {
          error: "BACKUP_BUCKET R2 binding is required when TOWER_DB is bound",
          code: "BACKUP_BUCKET_UNCONFIGURED",
        },
        503,
      );
    }

    const run = await repos.ops.getBackupRunById(ticket.backupId);
    const manifestKey = run?.manifestKey || `backups/${ticket.backupId}/manifest.json`;

    // Check if a pre-assembled single streamable backup object exists for zero-buffering R2 Range streaming
    const streamableKey = `backups/${ticket.backupId}/bundle.json`;
    const streamableHead = await rawBucket.head(streamableKey);
    if (streamableHead && streamableHead.size > 0) {
      const totalLength = streamableHead.size;
      if (parsedRangeSpec) {
        const bounds = resolveRangeBounds(totalLength, parsedRangeSpec);
        if (!bounds.ok) {
          return new Response("Range Not Satisfiable", {
            status: 416,
            headers: {
              "Accept-Ranges": "bytes",
              "Content-Range": `bytes */${totalLength}`,
            },
          });
        }
        const length = bounds.end - bounds.start + 1;
        if (bounds.end >= totalLength - 1) {
          const consumed = await repos.ops.consumeBackupDownloadTicket(ticket.id, now);
          if (!consumed) {
            return c.json(
              {
                error: "Backup download ticket has already been used or expired",
                code: "TICKET_ALREADY_USED",
              },
              410,
            );
          }
        }
        const rangedObj = await rawBucket.get(streamableKey, {
          range: { offset: bounds.start, length },
        });
        if (!rangedObj) {
          return c.json({ error: "Backup artifact not found in storage" }, 404);
        }
        const rawArr = new Uint8Array(await rangedObj.arrayBuffer());
        const slice =
          rawArr.byteLength === length ? rawArr : rawArr.slice(bounds.start, bounds.end + 1);
        return new Response(slice, {
          status: 206,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Accept-Ranges": "bytes",
            "Content-Range": `bytes ${bounds.start}-${bounds.end}/${totalLength}`,
            "Content-Length": String(slice.byteLength),
            "Content-Disposition": `attachment; filename="backup-${ticket.backupId}.json"`,
            "Cache-Control": "private, no-store",
          },
        });
      }

      const consumed = await repos.ops.consumeBackupDownloadTicket(ticket.id, now);
      if (!consumed) {
        return c.json(
          {
            error: "Backup download ticket has already been used or expired",
            code: "TICKET_ALREADY_USED",
          },
          410,
        );
      }
      const fullObj = await rawBucket.get(streamableKey);
      if (!fullObj) {
        return c.json({ error: "Backup artifact not found in storage" }, 404);
      }
      return new Response(fullObj.body, {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Accept-Ranges": "bytes",
          "Content-Length": String(totalLength),
          "Content-Disposition": `attachment; filename="backup-${ticket.backupId}.json"`,
          "Cache-Control": "private, no-store",
        },
      });
    }

    const manifestObj = await rawBucket.get(manifestKey);
    if (!manifestObj) {
      return c.json({ error: "Backup artifact not found in storage" }, 404);
    }

    const decoder = new TextDecoder();
    const manifestRawText = decoder.decode(await manifestObj.arrayBuffer());
    let payloadBytes: Uint8Array<ArrayBuffer> | null = null;
    let isSingleManifestObject = false;

    try {
      const manifestParsed = JSON.parse(manifestRawText) as ChunkedBackupManifest;
      if (manifestParsed?.version === 2 && Array.isArray(manifestParsed.chunks)) {
        // Validate ALL chunk objects exist and check total size cap BEFORE assembling
        let totalEstimatedBytes = manifestRawText.length;
        const chunkKeys: string[] = [];
        for (const chunkMeta of manifestParsed.chunks) {
          const chunkKey = `backups/${manifestParsed.backupId}/chunk-${String(chunkMeta.chunkIndex).padStart(6, "0")}.json`;
          const head = await rawBucket.head(chunkKey);
          if (!head) {
            return c.json(
              {
                error: `Backup artifact is incomplete: missing chunk ${chunkMeta.chunkIndex}`,
                code: "BACKUP_ARTIFACT_INCOMPLETE",
              },
              502,
            );
          }
          totalEstimatedBytes += head.size;
          if (totalEstimatedBytes > MAX_BUFFERED_BACKUP_DOWNLOAD_BYTES) {
            return c.json(
              {
                error: "Chunked backup exceeds inline download buffer limit",
                code: "BACKUP_TOO_LARGE",
              },
              413,
            );
          }
          chunkKeys.push(chunkKey);
        }

        const chunks: unknown[] = [];
        for (let i = 0; i < chunkKeys.length; i++) {
          const chunkKey = chunkKeys[i] as string;
          const chunkObj = await rawBucket.get(chunkKey);
          if (!chunkObj) {
            return c.json(
              {
                error: `Backup artifact is incomplete: missing chunk ${i}`,
                code: "BACKUP_ARTIFACT_INCOMPLETE",
              },
              502,
            );
          }
          chunks.push(JSON.parse(decoder.decode(await chunkObj.arrayBuffer())));
        }
        const encoded = new TextEncoder().encode(
          JSON.stringify({ manifest: manifestParsed, chunks }),
        );
        payloadBytes = new Uint8Array(new ArrayBuffer(encoded.byteLength));
        payloadBytes.set(encoded);
      } else {
        isSingleManifestObject = true;
      }
    } catch {
      isSingleManifestObject = true;
    }

    if (isSingleManifestObject || !payloadBytes) {
      // Single-object artifact at manifestKey: use native R2 range read when Range header present
      const manifestHead = await rawBucket.head(manifestKey);
      const totalLength =
        manifestHead?.size ?? new TextEncoder().encode(manifestRawText).byteLength;
      if (parsedRangeSpec) {
        const bounds = resolveRangeBounds(totalLength, parsedRangeSpec);
        if (!bounds.ok) {
          return new Response("Range Not Satisfiable", {
            status: 416,
            headers: {
              "Accept-Ranges": "bytes",
              "Content-Range": `bytes */${totalLength}`,
            },
          });
        }
        const length = bounds.end - bounds.start + 1;
        if (bounds.end >= totalLength - 1) {
          const consumed = await repos.ops.consumeBackupDownloadTicket(ticket.id, now);
          if (!consumed) {
            return c.json(
              {
                error: "Backup download ticket has already been used or expired",
                code: "TICKET_ALREADY_USED",
              },
              410,
            );
          }
        }
        const rangedObj = await rawBucket.get(manifestKey, {
          range: { offset: bounds.start, length },
        });
        if (!rangedObj) {
          return c.json({ error: "Backup artifact not found in storage" }, 404);
        }
        const rawArr = new Uint8Array(await rangedObj.arrayBuffer());
        const slice =
          rawArr.byteLength === length ? rawArr : rawArr.slice(bounds.start, bounds.end + 1);
        return new Response(slice, {
          status: 206,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Accept-Ranges": "bytes",
            "Content-Range": `bytes ${bounds.start}-${bounds.end}/${totalLength}`,
            "Content-Length": String(slice.byteLength),
            "Content-Disposition": `attachment; filename="backup-${ticket.backupId}.json"`,
            "Cache-Control": "private, no-store",
          },
        });
      }

      const encoded = new TextEncoder().encode(manifestRawText);
      payloadBytes = new Uint8Array(new ArrayBuffer(encoded.byteLength));
      payloadBytes.set(encoded);
    }

    const totalLength = payloadBytes.byteLength;
    if (parsedRangeSpec) {
      const bounds = resolveRangeBounds(totalLength, parsedRangeSpec);
      if (!bounds.ok) {
        return new Response("Range Not Satisfiable", {
          status: 416,
          headers: {
            "Accept-Ranges": "bytes",
            "Content-Range": `bytes */${totalLength}`,
          },
        });
      }

      if (bounds.end >= totalLength - 1) {
        const consumed = await repos.ops.consumeBackupDownloadTicket(ticket.id, now);
        if (!consumed) {
          return c.json(
            {
              error: "Backup download ticket has already been used or expired",
              code: "TICKET_ALREADY_USED",
            },
            410,
          );
        }
      }

      const slice = payloadBytes.slice(bounds.start, bounds.end + 1);
      return new Response(slice, {
        status: 206,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Accept-Ranges": "bytes",
          "Content-Range": `bytes ${bounds.start}-${bounds.end}/${totalLength}`,
          "Content-Length": String(slice.byteLength),
          "Content-Disposition": `attachment; filename="backup-${ticket.backupId}.json"`,
          "Cache-Control": "private, no-store",
        },
      });
    }

    const consumed = await repos.ops.consumeBackupDownloadTicket(ticket.id, now);
    if (!consumed) {
      return c.json(
        {
          error: "Backup download ticket has already been used or expired",
          code: "TICKET_ALREADY_USED",
        },
        410,
      );
    }

    return new Response(payloadBytes, {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Accept-Ranges": "bytes",
        "Content-Length": String(totalLength),
        "Content-Disposition": `attachment; filename="backup-${ticket.backupId}.json"`,
        "Cache-Control": "private, no-store",
      },
    });
  });

  // ============================================================================
  // Workspace Settings & Runtime Branding (Public /branding + Admin /settings)
  // ============================================================================

  app.get("/api/v1/branding", async (c) => {
    const env = runtime.getEnv();
    const defaultAppName = env.TOWER_APP_NAME?.trim() || "Cockpit Tower";
    const defaultPrimaryDomain = env.TOWER_PRIMARY_DOMAIN?.trim() || "tower.local";

    let repos: TowerRepositories | null = null;
    try {
      repos = await runtime.getRepos();
    } catch {
      repos = null;
    }
    if (!repos) {
      return c.json({
        appName: defaultAppName,
        hasCustomLogo: false,
        logoUrl: null,
        primaryDomain: defaultPrimaryDomain,
      });
    }

    const settings = await repos.ops.getWorkspaceSettings();
    const hasCustomLogo = Boolean(settings.logoR2Key);
    const isUncustomizedDefault =
      settings.updatedAt === "1970-01-01T00:00:00.000Z" && settings.appName === "Cockpit Tower";
    const appName = isUncustomizedDefault
      ? defaultAppName
      : settings.appName?.trim() || defaultAppName;
    const primaryDomain = settings.primaryDomain?.trim() || defaultPrimaryDomain;

    return c.json({
      appName,
      hasCustomLogo,
      logoUrl: hasCustomLogo ? "/api/v1/branding/logo" : null,
      primaryDomain,
    });
  });

  app.get("/api/v1/branding/logo", async (c) => {
    let repos: TowerRepositories | null = null;
    try {
      repos = await runtime.getRepos();
    } catch {
      repos = null;
    }
    if (!repos) return c.json({ error: "Custom logo not configured" }, 404);

    const settings = await repos.ops.getWorkspaceSettings();
    if (!settings.logoR2Key) {
      return c.json({ error: "Custom logo not configured" }, 404);
    }

    const rawBucket = getRawMailBucket(runtime);
    if (!rawBucket) return c.json({ error: "MAIL_BUCKET unavailable" }, 503);

    const obj = await rawBucket.get(settings.logoR2Key);
    if (!obj) return c.json({ error: "Custom logo asset not found" }, 404);

    const bytes = new Uint8Array(await obj.arrayBuffer());
    const sniffedMime = sniffRasterImageMime(bytes);
    if (!sniffedMime) {
      return c.json({ error: "Stored logo failed raster MIME validation" }, 415);
    }

    return new Response(bytes, {
      status: 200,
      headers: {
        "Content-Type": sniffedMime,
        "Content-Security-Policy": BRANDING_LOGO_SANDBOX_CSP,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "public, max-age=300",
      },
    });
  });

  app.get("/api/v1/admin/settings", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const settings = await repos.ops.getWorkspaceSettings();
    return c.json({ settings });
  });

  app.patch("/api/v1/admin/settings", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const parsed = updateWorkspaceSettingsSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid workspace settings", details: parsed.error.flatten() }, 400);
    }

    const settings = await repos.ops.updateWorkspaceSettings(parsed.data);
    await runtime.appendAudit(repos, actor, "admin.settings.update", "workspace_settings:1", "ok", {
      updatedFields: Object.keys(parsed.data),
    });
    return c.json({ settings });
  });

  app.post("/api/v1/admin/branding/logo", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const rawBucket = getRawMailBucket(runtime);
    if (!rawBucket) {
      return c.json({ error: "MAIL_BUCKET binding is required to store branding assets" }, 503);
    }

    const read = await readBrandingLogoBytes(c);
    if (!read.ok) {
      return c.json({ error: read.error }, read.status);
    }

    const sniffedMime = sniffRasterImageMime(read.bytes);
    if (!sniffedMime) {
      return c.json(
        {
          error:
            "Logo must be a valid PNG, JPEG, WebP, or GIF image (SVG and active content are forbidden)",
        },
        415,
      );
    }

    const ext =
      sniffedMime === "image/png"
        ? "png"
        : sniffedMime === "image/jpeg"
          ? "jpg"
          : sniffedMime === "image/webp"
            ? "webp"
            : "gif";
    const key = `branding/logo-${createId("lgo")}.${ext}`;

    const existing = await repos.ops.getWorkspaceSettings();
    await rawBucket.put(key, read.bytes, {
      httpMetadata: { contentType: sniffedMime },
      customMetadata: { uploadedBy: actor.user.id },
    });

    const settings = await repos.ops.updateWorkspaceSettings({
      logoR2Key: key,
      logoMimeType: sniffedMime,
    });

    if (existing.logoR2Key && existing.logoR2Key !== key) {
      await rawBucket.delete(existing.logoR2Key).catch(() => {});
    }

    await runtime.appendAudit(repos, actor, "admin.branding.logo.upload", `branding:${key}`, "ok", {
      mimeType: sniffedMime,
      sizeBytes: read.bytes.byteLength,
    });
    return c.json(
      {
        ok: true,
        logoUrl: "/api/v1/branding/logo",
        mimeType: sniffedMime,
        sizeBytes: read.bytes.byteLength,
        settings,
      },
      201,
    );
  });

  app.delete("/api/v1/admin/branding/logo", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const existing = await repos.ops.getWorkspaceSettings();
    const rawBucket = getRawMailBucket(runtime);
    if (existing.logoR2Key && rawBucket) {
      await rawBucket.delete(existing.logoR2Key).catch(() => {});
    }

    const settings = await repos.ops.updateWorkspaceSettings({
      logoR2Key: null,
      logoMimeType: null,
    });

    await runtime.appendAudit(repos, actor, "admin.branding.logo.delete", "workspace_settings:1");
    return c.json({ ok: true, settings });
  });

  // ============================================================================
  // Local KEK Rotation (Re-wrapping Mailbox DEK Envelopes)
  // ============================================================================

  app.get("/api/v1/admin/encryption/keks", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ versions: [], jobs: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const [versions, jobs] = await Promise.all([
      repos.ops.listKekVersions(),
      repos.ops.listKekRotationJobs(),
    ]);
    return c.json({ versions, jobs });
  });

  const handleKekRotate = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const parsed = rotateKekBodySchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid KEK rotation payload", details: parsed.error.flatten() },
        400,
      );
    }

    const env = runtime.getEnv();
    const envEncKey = readEnvString(env, "TOWER_ENCRYPTION_KEY");
    const envKekPrimary = readEnvString(env, "TOWER_KEK_PRIMARY");
    const envKekPrevious = readEnvString(env, "TOWER_KEK_PREVIOUS");
    const envAuthSecret = readEnvString(env, "TOWER_AUTH_SECRET");

    // Exact same active precedence as context.ts and worker.ts:
    // TOWER_ENCRYPTION_KEY > TOWER_KEK_PRIMARY > TOWER_AUTH_SECRET
    const newKekSecret = envEncKey ?? envKekPrimary ?? envAuthSecret;
    const oldKekSecret =
      envKekPrevious ??
      (envEncKey && envKekPrimary && envEncKey !== envKekPrimary ? envKekPrimary : undefined);

    if (!newKekSecret || newKekSecret.length < 16 || !oldKekSecret || oldKekSecret.length < 16) {
      return c.json(
        {
          error:
            "Both old KEK (TOWER_KEK_PREVIOUS) and new active KEK (TOWER_ENCRYPTION_KEY or TOWER_KEK_PRIMARY) must be explicitly configured (min 16 chars) before rotating secrets.",
          code: "KEK_ROTATION_KEYS_MISSING",
        },
        400,
      );
    }

    const kekRing = await resolveKekRing({
      TOWER_ENCRYPTION_KEY: envEncKey,
      TOWER_KEK_PRIMARY: envKekPrimary,
      TOWER_KEK_PREVIOUS: envKekPrevious,
      TOWER_AUTH_SECRET: envAuthSecret,
    });
    const newKekDerived = await deriveKekKey(newKekSecret);
    const oldKekDerived = await deriveKekKey(oldKekSecret);
    const candidateUnwrapKeys = Array.from(
      new Set([oldKekDerived, newKekDerived, ...kekRing.keys]),
    );

    const isOneWayHashValue = (trimmed: string): boolean => {
      if (/^[0-9a-f]{64}$/i.test(trimmed)) return true;
      try {
        const parsedVal = JSON.parse(trimmed) as Record<string, unknown>;
        if (
          parsedVal &&
          typeof parsedVal === "object" &&
          typeof parsedVal.hash === "string" &&
          parsedVal.v !== 1
        ) {
          return true;
        }
      } catch {
        // Not valid JSON; let envelope unwrap handle or fail preflight
      }
      return false;
    };

    const rewrapWithRing = async (
      rawWrapped: string | null | undefined,
      candidateAads: string[],
      toVersionLabel: string,
      options?: { allowOneWayHash?: boolean },
    ): Promise<string | null> => {
      const trimmed = rawWrapped?.trim() ?? "";
      if (!trimmed || trimmed === "{}") return null;
      if (options?.allowOneWayHash && isOneWayHashValue(trimmed)) {
        return null;
      }
      let lastErr: unknown = null;
      for (const candidateKey of candidateUnwrapKeys) {
        for (const aad of candidateAads) {
          try {
            return await rewrapKeyEnvelope(
              trimmed,
              candidateKey,
              newKekDerived,
              aad,
              toVersionLabel,
            );
          } catch (err) {
            lastErr = err;
          }
        }
      }
      throw lastErr instanceof Error
        ? lastErr
        : new Error(`Failed to unwrap sealed envelope for AAD ${candidateAads[0] ?? ""}`);
    };

    const existingVersions = await repos.ops.listKekVersions();
    const activeVersion = existingVersions.find((v) => v.status === "active");
    const fromVersion = parsed.data.fromVersion ?? activeVersion?.versionId ?? "kek_v1";
    const toVersion = parsed.data.toVersion ?? nextKekVersionLabel(fromVersion);

    const mailboxes = await repos.mail.listAllMailboxes();
    const job = await repos.ops.startKekRotationJob({
      fromVersion,
      toVersion,
      totalMailboxes: mailboxes.length,
      startedByUserId: actor.user.id,
    });

    let rotatedMailboxes = 0;
    const rotatedByTable: Record<string, number> = {
      mailboxes: 0,
      outbound_transports: 0,
      upstream_sso_providers: 0,
      siem_destinations: 0,
      idp_applications: 0,
      idp_signing_keys: 0,
      user_totp: 0,
      webhook_subscriptions: 0,
      agent_identities: 0,
    };

    try {
      const now = nowIso();
      // Phase 1: Preflight ALL candidate envelopes across all 9 tables BEFORE mutating ANY row.
      // If any single row fails unwrap/rewrap, abort cleanly with zero rows half-rotated.
      const plannedUpdates: D1PreparedStatement[] = [];
      let plannedMailboxes = 0;
      const plannedByTable: Record<string, number> = { ...rotatedByTable };

      // 1. Mailbox DEKs
      for (const mbx of mailboxes) {
        const rewrapped = await rewrapWithRing(
          mbx.wrappedDekJson,
          [`mailbox_dek:${mbx.id}`],
          toVersion,
        );
        if (!rewrapped) continue;
        plannedUpdates.push(
          repos.db
            .prepare("UPDATE mailboxes SET wrapped_dek_json = ?, updated_at = ? WHERE id = ?")
            .bind(rewrapped, now, mbx.id),
        );
        plannedMailboxes += 1;
        plannedByTable.mailboxes = (plannedByTable.mailboxes ?? 0) + 1;
      }

      // 2. Outbound transports (`outbound_transports.secret_envelope_json`)
      const { results: transportRows } = await repos.db
        .prepare(
          "SELECT id, name, secret_envelope_json FROM outbound_transports WHERE secret_envelope_json IS NOT NULL AND secret_envelope_json != ''",
        )
        .all<{ id: string; name: string; secret_envelope_json: string }>();
      for (const row of transportRows) {
        const rewrapped = await rewrapWithRing(
          row.secret_envelope_json,
          [
            `transport:${row.id}`,
            `outbound_transport:${row.id}`,
            `outbound_transport:${row.name}`,
            `transport:${row.name}`,
            "",
          ],
          toVersion,
        );
        if (!rewrapped) continue;
        plannedUpdates.push(
          repos.db
            .prepare(
              "UPDATE outbound_transports SET secret_envelope_json = ?, updated_at = ? WHERE id = ?",
            )
            .bind(rewrapped, now, row.id),
        );
        plannedByTable.outbound_transports = (plannedByTable.outbound_transports ?? 0) + 1;
      }

      // 3. Upstream SSO providers (`upstream_sso_providers.client_secret_envelope_json`)
      const { results: ssoRows } = await repos.db
        .prepare(
          "SELECT id, client_secret_envelope_json FROM upstream_sso_providers WHERE client_secret_envelope_json IS NOT NULL AND client_secret_envelope_json != ''",
        )
        .all<{ id: string; client_secret_envelope_json: string }>();
      for (const row of ssoRows) {
        const rewrapped = await rewrapWithRing(
          row.client_secret_envelope_json,
          [`upstream_sso:${row.id}`, `upstream_sso_provider:${row.id}`, ""],
          toVersion,
        );
        if (!rewrapped) continue;
        plannedUpdates.push(
          repos.db
            .prepare(
              "UPDATE upstream_sso_providers SET client_secret_envelope_json = ?, updated_at = ? WHERE id = ?",
            )
            .bind(rewrapped, now, row.id),
        );
        plannedByTable.upstream_sso_providers = (plannedByTable.upstream_sso_providers ?? 0) + 1;
      }

      // 4. SIEM destinations (`siem_destinations.secret_envelope_json`)
      const { results: siemRows } = await repos.db
        .prepare(
          "SELECT id, secret_envelope_json FROM siem_destinations WHERE secret_envelope_json IS NOT NULL AND secret_envelope_json != ''",
        )
        .all<{ id: string; secret_envelope_json: string }>();
      for (const row of siemRows) {
        const rewrapped = await rewrapWithRing(
          row.secret_envelope_json,
          [`siem:${row.id}`, ""],
          toVersion,
        );
        if (!rewrapped) continue;
        plannedUpdates.push(
          repos.db
            .prepare(
              "UPDATE siem_destinations SET secret_envelope_json = ?, updated_at = ? WHERE id = ?",
            )
            .bind(rewrapped, now, row.id),
        );
        plannedByTable.siem_destinations = (plannedByTable.siem_destinations ?? 0) + 1;
      }

      // 5. IdP applications (`idp_applications.client_secret_envelope_json`)
      // Note: confidential client secrets may be stored as one-way SHA-256 hashes (64-hex or
      // `{ "hash": "..." }`); skip those safely while rewrapping AES-GCM envelopes using canonical AADs.
      const { results: idpAppRows } = await repos.db
        .prepare(
          "SELECT id, client_secret_envelope_json FROM idp_applications WHERE client_secret_envelope_json IS NOT NULL AND client_secret_envelope_json != ''",
        )
        .all<{ id: string; client_secret_envelope_json: string }>();
      for (const row of idpAppRows) {
        const rewrapped = await rewrapWithRing(
          row.client_secret_envelope_json,
          [
            `idp_client_secret:${row.id}`,
            `idp_app:${row.id}`,
            `idp_client:${row.id}`,
            `idp_application:${row.id}`,
            "",
          ],
          toVersion,
          { allowOneWayHash: true },
        );
        if (!rewrapped) continue;
        plannedUpdates.push(
          repos.db
            .prepare(
              "UPDATE idp_applications SET client_secret_envelope_json = ?, updated_at = ? WHERE id = ?",
            )
            .bind(rewrapped, now, row.id),
        );
        plannedByTable.idp_applications = (plannedByTable.idp_applications ?? 0) + 1;
      }

      // 6. IdP & Audit signing keys (`idp_signing_keys.private_key_envelope_json`)
      const { results: signingKeyRows } = await repos.db
        .prepare(
          "SELECT id, kid, use, private_key_envelope_json FROM idp_signing_keys WHERE private_key_envelope_json IS NOT NULL AND private_key_envelope_json != ''",
        )
        .all<{ id: string; kid: string; use: string; private_key_envelope_json: string }>();
      for (const row of signingKeyRows) {
        const rewrapped = await rewrapWithRing(
          row.private_key_envelope_json,
          [`idp_key:${row.kid}`, `audit_checkpoint_key:${row.kid}`, `signing_key:${row.id}`, ""],
          toVersion,
        );
        if (!rewrapped) continue;
        plannedUpdates.push(
          repos.db
            .prepare("UPDATE idp_signing_keys SET private_key_envelope_json = ? WHERE id = ?")
            .bind(rewrapped, row.id),
        );
        plannedByTable.idp_signing_keys = (plannedByTable.idp_signing_keys ?? 0) + 1;
      }

      // 7. User TOTP secrets (`user_totp.secret_envelope_json`, `pending_secret_envelope_json`)
      const { results: totpRows } = await repos.db
        .prepare(
          "SELECT user_id, secret_envelope_json, pending_secret_envelope_json FROM user_totp",
        )
        .all<{
          user_id: string;
          secret_envelope_json: string;
          pending_secret_envelope_json: string | null;
        }>();
      for (const row of totpRows) {
        const nextMain = await rewrapWithRing(
          row.secret_envelope_json,
          [`totp:${row.user_id}`, ""],
          toVersion,
        );
        const nextPending = row.pending_secret_envelope_json
          ? await rewrapWithRing(
              row.pending_secret_envelope_json,
              [`totp:${row.user_id}`, ""],
              toVersion,
            )
          : null;
        if (!nextMain && !nextPending) continue;
        plannedUpdates.push(
          repos.db
            .prepare(
              `UPDATE user_totp
               SET secret_envelope_json = COALESCE(?, secret_envelope_json),
                   pending_secret_envelope_json = CASE WHEN ? IS NOT NULL THEN ? ELSE pending_secret_envelope_json END,
                   updated_at = ?
               WHERE user_id = ?`,
            )
            .bind(nextMain, nextPending, nextPending, now, row.user_id),
        );
        plannedByTable.user_totp = (plannedByTable.user_totp ?? 0) + 1;
      }

      // 8. Webhook subscriptions (`webhook_subscriptions.secret_envelope_json`, `previous_secret_envelope_json`)
      const { results: webhookRows } = await repos.db
        .prepare(
          "SELECT id, owner_user_id, secret_envelope_json, previous_secret_envelope_json FROM webhook_subscriptions",
        )
        .all<{
          id: string;
          owner_user_id: string;
          secret_envelope_json: string;
          previous_secret_envelope_json: string | null;
        }>();
      for (const row of webhookRows) {
        const aads = [`webhook:${row.owner_user_id}`, `webhook:${row.id}`, ""];
        const nextMain = await rewrapWithRing(row.secret_envelope_json, aads, toVersion);
        const nextPrev = row.previous_secret_envelope_json
          ? await rewrapWithRing(row.previous_secret_envelope_json, aads, toVersion)
          : null;
        if (!nextMain && !nextPrev) continue;
        plannedUpdates.push(
          repos.db
            .prepare(
              `UPDATE webhook_subscriptions
               SET secret_envelope_json = COALESCE(?, secret_envelope_json),
                   previous_secret_envelope_json = CASE WHEN ? IS NOT NULL THEN ? ELSE previous_secret_envelope_json END,
                   updated_at = ?
               WHERE id = ?`,
            )
            .bind(nextMain, nextPrev, nextPrev, now, row.id),
        );
        plannedByTable.webhook_subscriptions = (plannedByTable.webhook_subscriptions ?? 0) + 1;
      }

      // 9. Agent webhook secrets (`agent_identities.webhook_secret_envelope_json`)
      const { results: agentRows } = await repos.db
        .prepare(
          "SELECT id, webhook_secret_envelope_json FROM agent_identities WHERE webhook_secret_envelope_json IS NOT NULL AND webhook_secret_envelope_json != ''",
        )
        .all<{ id: string; webhook_secret_envelope_json: string }>();
      for (const row of agentRows) {
        const rewrapped = await rewrapWithRing(
          row.webhook_secret_envelope_json,
          [`agent_webhook:${row.id}`, `agent:${row.id}`, ""],
          toVersion,
        );
        if (!rewrapped) continue;
        plannedUpdates.push(
          repos.db
            .prepare(
              "UPDATE agent_identities SET webhook_secret_envelope_json = ?, updated_at = ? WHERE id = ?",
            )
            .bind(rewrapped, now, row.id),
        );
        plannedByTable.agent_identities = (plannedByTable.agent_identities ?? 0) + 1;
      }

      // Phase 2: All candidate rows verified cleanly — commit all rewrapped envelopes atomically.
      if (plannedUpdates.length > 0) {
        await repos.db.batch(plannedUpdates);
      }
      rotatedMailboxes = plannedMailboxes;
      Object.assign(rotatedByTable, plannedByTable);

      if (fromVersion !== toVersion) {
        await repos.ops.upsertKekVersion({
          versionId: fromVersion,
          status: "decrypt_only",
        });
      }
      await repos.ops.upsertKekVersion({
        versionId: toVersion,
        status: "active",
      });

      const completed = await repos.ops.updateKekRotationJob(job.id, {
        status: "completed",
        rotatedMailboxes,
      });

      const totalRotated = Object.values(rotatedByTable).reduce((sum, n) => sum + n, 0);
      await runtime.appendAudit(repos, actor, "admin.encryption.rotate", `kek:${toVersion}`, "ok", {
        jobId: job.id,
        fromVersion,
        toVersion,
        rotatedMailboxes,
        totalMailboxes: mailboxes.length,
        totalRotated,
        rotatedByTable,
      });

      return c.json({
        ok: true,
        job: completed ?? job,
        fromVersion,
        toVersion,
        rotatedMailboxes,
        totalMailboxes: mailboxes.length,
        totalRotated,
        rotatedByTable,
      });
    } catch (err) {
      const errorMessage = err instanceof Error ? err.message.slice(0, 500) : "KEK rotation failed";
      await repos.ops.updateKekRotationJob(job.id, {
        status: "failed",
        rotatedMailboxes,
        lastError: errorMessage,
      });
      await runtime.appendAudit(
        repos,
        actor,
        "admin.encryption.rotate",
        `kek:${toVersion}`,
        "denied",
        {
          jobId: job.id,
          error: errorMessage,
        },
      );
      return c.json({ error: errorMessage }, 500);
    }
  };

  app.post("/api/v1/admin/encryption/rotate", handleKekRotate);
  app.post("/api/v1/admin/security/kek-rotate", handleKekRotate);

  // ============================================================================
  // eDiscovery Cases, Snapshots & Encrypted Exports
  // ============================================================================

  app.get("/api/v1/compliance/ediscovery/cases", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ cases: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageHolds(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "Compliance/hold role and compliance:read scope required" }, 403);
    }

    const cases = await repos.ops.listEdiscoveryCases();
    return c.json({ cases });
  });

  app.post("/api/v1/compliance/ediscovery/cases", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageHolds(actor) || !hasScope(actor, "compliance:review")) {
      return c.json({ error: "Compliance/hold role and compliance:review scope required" }, 403);
    }

    const parsed = createEdiscoveryCaseSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid eDiscovery case", details: parsed.error.flatten() }, 400);
    }

    const created = await repos.ops.createEdiscoveryCase({
      name: parsed.data.name,
      description: parsed.data.description,
      custodianMailboxIds: parsed.data.custodianMailboxIds,
      investigatorUserIds: parsed.data.investigatorUserIds,
      createdByUserId: actor.user.id,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "compliance.ediscovery.cases.create",
      `ediscovery:${created.id}`,
    );
    return c.json({ case: created }, 201);
  });

  app.patch("/api/v1/compliance/ediscovery/cases/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageHolds(actor) || !hasScope(actor, "compliance:review")) {
      return c.json({ error: "Compliance/hold role and compliance:review scope required" }, 403);
    }

    const caseId = (c.req.param("id") ?? "").trim();
    const existing = await repos.ops.getEdiscoveryCase(caseId);
    if (!existing) return c.json({ error: "eDiscovery case not found" }, 404);
    if (!canInvestigateEdiscoveryCase(actor, existing)) {
      await runtime.appendAudit(
        repos,
        actor,
        "compliance.ediscovery.cases.update",
        `ediscovery:${caseId}`,
        "denied",
        { reason: "not_listed_investigator" },
      );
      return c.json({ error: "Not authorized as an investigator for this eDiscovery case" }, 403);
    }

    const parsed = updateEdiscoveryCaseBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid eDiscovery status update", details: parsed.error.flatten() },
        400,
      );
    }

    const updated = await repos.ops.updateEdiscoveryCaseStatus(caseId, parsed.data.status);
    if (!updated) return c.json({ error: "eDiscovery case not found" }, 404);

    await runtime.appendAudit(
      repos,
      actor,
      "compliance.ediscovery.cases.update",
      `ediscovery:${caseId}`,
      "ok",
      {
        status: updated.status,
      },
    );
    return c.json({ case: updated });
  });

  app.get("/api/v1/compliance/ediscovery/cases/:id/snapshots", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ snapshots: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageHolds(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "Compliance/hold role and compliance:read scope required" }, 403);
    }

    const caseId = (c.req.param("id") ?? "").trim();
    const existing = await repos.ops.getEdiscoveryCase(caseId);
    if (!existing) return c.json({ error: "eDiscovery case not found" }, 404);
    if (!canInvestigateEdiscoveryCase(actor, existing)) {
      return c.json({ error: "Not authorized as an investigator for this eDiscovery case" }, 403);
    }

    const snapshots = await repos.ops.listEdiscoverySnapshots(caseId);
    return c.json({ snapshots });
  });

  app.post("/api/v1/compliance/ediscovery/cases/:id/snapshots", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageHolds(actor) || !hasScope(actor, "compliance:review")) {
      return c.json({ error: "Compliance/hold role and compliance:review scope required" }, 403);
    }

    const caseId = (c.req.param("id") ?? "").trim();
    const existing = await repos.ops.getEdiscoveryCase(caseId);
    if (!existing) return c.json({ error: "eDiscovery case not found" }, 404);
    if (!canInvestigateEdiscoveryCase(actor, existing)) {
      return c.json({ error: "Not authorized as an investigator for this eDiscovery case" }, 403);
    }
    if (existing.status === "closed") {
      return c.json({ error: "Cannot snapshot a closed eDiscovery case" }, 409);
    }

    const parsed = createEdiscoverySnapshotSchema.safeParse(await c.req.json().catch(() => ({})));
    if (!parsed.success) {
      return c.json({ error: "Invalid snapshot request", details: parsed.error.flatten() }, 400);
    }

    const snapshot = await repos.ops.createEdiscoverySnapshot({
      caseId,
      queryText: parsed.data.queryText,
      createHold: parsed.data.createHold,
      createdByUserId: actor.user.id,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "compliance.ediscovery.snapshots.create",
      `ediscovery:${caseId}`,
      "ok",
      {
        snapshotId: snapshot.id,
        messageCount: snapshot.messageCount,
        legalHoldId: snapshot.legalHoldId,
      },
    );
    return c.json({ snapshot }, 201);
  });

  app.get("/api/v1/compliance/ediscovery/cases/:id/exports", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ exports: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageHolds(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "Compliance/hold role and compliance:read scope required" }, 403);
    }

    const caseId = (c.req.param("id") ?? "").trim();
    const existing = await repos.ops.getEdiscoveryCase(caseId);
    if (!existing) return c.json({ error: "eDiscovery case not found" }, 404);
    if (!canInvestigateEdiscoveryCase(actor, existing)) {
      return c.json({ error: "Not authorized as an investigator for this eDiscovery case" }, 403);
    }

    const exportsList = await repos.ops.listEdiscoveryExports(caseId);
    return c.json({ exports: exportsList });
  });

  app.post("/api/v1/compliance/ediscovery/cases/:id/exports", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageHolds(actor) || !hasScope(actor, "compliance:review")) {
      return c.json({ error: "Compliance/hold role and compliance:review scope required" }, 403);
    }

    const caseId = (c.req.param("id") ?? "").trim();
    const existing = await repos.ops.getEdiscoveryCase(caseId);
    if (!existing) return c.json({ error: "eDiscovery case not found" }, 404);
    if (!canInvestigateEdiscoveryCase(actor, existing)) {
      return c.json({ error: "Not authorized as an investigator for this eDiscovery case" }, 403);
    }

    const parsed = createEdiscoveryExportSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid export request", details: parsed.error.flatten() }, 400);
    }

    const snapshots = await repos.ops.listEdiscoverySnapshots(caseId);
    const snapshot = snapshots.find((s) => s.id === parsed.data.snapshotId);
    if (!snapshot) {
      return c.json({ error: "eDiscovery snapshot not found in case" }, 404);
    }

    type ExportMsgRow = {
      id: string;
      mailbox_id: string;
      thread_id: string;
      rfc_message_id: string | null;
      direction: string;
      status: string;
      from_name: string;
      from_address: string;
      to_json: string;
      cc_json: string;
      subject: string;
      text_body: string;
      html_body: string | null;
      received_at: string;
    };

    const messages: ExportMsgRow[] = [];
    const chunkSize = 49;
    for (let i = 0; i < snapshot.messageIds.length; i += chunkSize) {
      const chunk = snapshot.messageIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(", ");
      const { results } = await repos.db
        .prepare(
          `SELECT id, mailbox_id, thread_id, rfc_message_id, direction, status,
                  from_name, from_address, to_json, cc_json, subject, text_body, html_body, received_at
           FROM mail_messages WHERE id IN (${placeholders})`,
        )
        .bind(...chunk)
        .all<ExportMsgRow>();
      messages.push(...results);
    }

    const exportId = createId("edx");
    const encoder = new TextEncoder();
    let exportPayloadBytes: Uint8Array;
    let manifestSha256: string;
    let contentType = "application/x-ndjson";

    if (parsed.data.format === "mbox") {
      const exportable = messages.map((m) => ({
        fromName: m.from_name,
        fromAddress: m.from_address,
        to: JSON.parse(m.to_json || "[]") as string[],
        cc: JSON.parse(m.cc_json || "[]") as string[],
        subject: m.subject,
        textBody: parsed.data.omitContent ? "[Content omitted]" : m.text_body,
        htmlBody: parsed.data.omitContent ? null : m.html_body,
        rfcMessageId: m.rfc_message_id,
        receivedAt: m.received_at,
      }));
      const mbox = exportMessagesAsMboxrd(exportable);
      exportPayloadBytes = encoder.encode(mbox.mbox);
      manifestSha256 = await sha256Hex(exportPayloadBytes);
      contentType = "application/mbox";
    } else if (parsed.data.format === "eml") {
      const parts = messages.map(
        (m) =>
          exportMessageAsEml({
            fromName: m.from_name,
            fromAddress: m.from_address,
            to: JSON.parse(m.to_json || "[]") as string[],
            cc: JSON.parse(m.cc_json || "[]") as string[],
            subject: m.subject,
            textBody: parsed.data.omitContent ? "[Content omitted]" : m.text_body,
            htmlBody: parsed.data.omitContent ? null : m.html_body,
            rfcMessageId: m.rfc_message_id,
            receivedAt: m.received_at,
          }).eml,
      );
      exportPayloadBytes = encoder.encode(parts.join("\r\n\r\n"));
      manifestSha256 = await sha256Hex(exportPayloadBytes);
      contentType = "message/rfc822";
    } else {
      const records = messages.map((m) => ({
        id: m.id,
        mailboxId: m.mailbox_id,
        threadId: m.thread_id,
        rfcMessageId: m.rfc_message_id,
        direction: m.direction,
        status: m.status,
        fromName: m.from_name,
        fromAddress: m.from_address,
        to: JSON.parse(m.to_json || "[]") as string[],
        cc: JSON.parse(m.cc_json || "[]") as string[],
        subject: m.subject,
        receivedAt: m.received_at,
        ...(parsed.data.omitContent ? {} : { textBody: m.text_body, htmlBody: m.html_body }),
      }));
      const built = await buildEdiscoveryNdjsonExport(records);
      exportPayloadBytes = encoder.encode(built.ndjson);
      manifestSha256 = built.sha256;
    }

    const r2Key = `exports/ediscovery/${caseId}/${exportId}.${parsed.data.format}`;
    const env = runtime.getEnv();
    const stores = runtime.getObjectStores();
    const targetStore = env.BACKUP_BUCKET ? stores.backup : stores.mail;
    const encKey = await runtime.getEncryptionKey();
    await targetStore.putEncryptedObject("org", encKey, "export", exportPayloadBytes, contentType, {
      key: r2Key,
      customMetadata: {
        caseId,
        snapshotId: snapshot.id,
        format: parsed.data.format,
        manifestSha256,
      },
    });

    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
    const created = await repos.ops.createEdiscoveryExport({
      id: exportId,
      caseId,
      snapshotId: snapshot.id,
      format: parsed.data.format,
      omitContent: parsed.data.omitContent,
      status: "ready",
      r2Key,
      manifestSha256,
      messageCount: messages.length,
      sizeBytes: exportPayloadBytes.byteLength,
      expiresAt,
      createdByUserId: actor.user.id,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "compliance.ediscovery.exports.create",
      `ediscovery:${caseId}`,
      "ok",
      {
        exportId: created.id,
        snapshotId: snapshot.id,
        format: created.format,
        messageCount: created.messageCount,
        manifestSha256,
      },
    );
    return c.json({ export: created }, 201);
  });

  app.get("/api/v1/compliance/ediscovery/exports/:exportId/download", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageHolds(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "Compliance/hold role and compliance:read scope required" }, 403);
    }

    const exportId = (c.req.param("exportId") ?? "").trim();
    const exp = await repos.ops.getEdiscoveryExportById(exportId);
    if (!exp) return c.json({ error: "eDiscovery export not found" }, 404);

    const edCase = await repos.ops.getEdiscoveryCase(exp.caseId);
    if (!edCase) return c.json({ error: "eDiscovery case not found" }, 404);
    if (!canInvestigateEdiscoveryCase(actor, edCase)) {
      await runtime.appendAudit(
        repos,
        actor,
        "compliance.ediscovery.exports.download",
        `ediscovery_export:${exportId}`,
        "denied",
        { reason: "not_listed_investigator", caseId: edCase.id },
      );
      return c.json({ error: "Not authorized as an investigator for this eDiscovery case" }, 403);
    }

    if (exp.status === "destroyed" || exp.status === "expired" || exp.expiresAt <= nowIso()) {
      return c.json(
        { error: "eDiscovery export is expired or destroyed", code: "EXPORT_UNAVAILABLE" },
        410,
      );
    }

    const encKey = await runtime.getEncryptionKey();
    const stores = runtime.getObjectStores();
    let payloadBytes: Uint8Array<ArrayBuffer> | null = null;
    const contentType =
      exp.format === "mbox"
        ? "application/mbox"
        : exp.format === "eml"
          ? "message/rfc822"
          : "application/x-ndjson; charset=utf-8";

    for (const store of [stores.backup, stores.mail]) {
      try {
        const stored = await store.getEncryptedObject("org", encKey, "export", exp.r2Key);
        const copy = new Uint8Array(new ArrayBuffer(stored.data.byteLength));
        copy.set(stored.data);
        payloadBytes = copy;
        break;
      } catch (err) {
        if (!(err instanceof EncryptedObjectNotFoundError)) {
          throw err;
        }
      }
    }

    if (!payloadBytes) {
      await runtime.appendAudit(
        repos,
        actor,
        "compliance.ediscovery.exports.download",
        `ediscovery_export:${exportId}`,
        "denied",
        { reason: "export_artifact_missing", caseId: exp.caseId, r2Key: exp.r2Key },
      );
      return c.json(
        {
          error: "eDiscovery export artifact not found in storage",
          code: "EXPORT_ARTIFACT_MISSING",
        },
        404,
      );
    }

    const signatureHex = await computeHmacHex(encKey, payloadBytes);
    await runtime.appendAudit(
      repos,
      actor,
      "compliance.ediscovery.exports.download",
      `ediscovery_export:${exportId}`,
      "ok",
      { caseId: exp.caseId, format: exp.format, sizeBytes: payloadBytes.byteLength },
    );

    return new Response(payloadBytes, {
      status: 200,
      headers: {
        "Content-Type": contentType,
        "Content-Disposition": `attachment; filename="ediscovery-${exp.id}.${exp.format}"`,
        "X-Tower-Manifest-Sha256": exp.manifestSha256,
        "X-Tower-Export-Signature": signatureHex,
        "Cache-Control": "private, no-store",
      },
    });
  });

  app.delete("/api/v1/compliance/ediscovery/exports/:exportId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageHolds(actor) || !hasScope(actor, "compliance:review")) {
      return c.json({ error: "Compliance/hold role and compliance:review scope required" }, 403);
    }

    const exportId = (c.req.param("exportId") ?? "").trim();
    const exp = await repos.ops.getEdiscoveryExportById(exportId);
    if (!exp) return c.json({ error: "eDiscovery export not found" }, 404);
    const edCase = await repos.ops.getEdiscoveryCase(exp.caseId);
    if (edCase && !canInvestigateEdiscoveryCase(actor, edCase)) {
      return c.json({ error: "Not authorized as an investigator for this eDiscovery case" }, 403);
    }

    const stores = runtime.getObjectStores();
    await stores.backup.deleteEncryptedObject(exp.r2Key).catch(() => {});
    await stores.mail.deleteEncryptedObject(exp.r2Key).catch(() => {});

    const destroyed = await repos.ops.destroyEdiscoveryExport(exportId);
    if (!destroyed) return c.json({ error: "eDiscovery export already destroyed" }, 404);

    await runtime.appendAudit(
      repos,
      actor,
      "compliance.ediscovery.exports.destroy",
      `ediscovery_export:${exportId}`,
    );
    return c.json({ ok: true, id: exportId });
  });

  // ============================================================================
  // GDPR / DSAR Access, Erasure, Signed Deletion Ledger & Reservations
  // ============================================================================

  app.get("/api/v1/compliance/dsar", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ requests: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageDsar(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "DSAR/compliance role and compliance:read scope required" }, 403);
    }

    const requests = await repos.ops.listDsarRequests();
    return c.json({ requests });
  });

  app.post("/api/v1/compliance/dsar", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageDsar(actor)) {
      return c.json({ error: "DSAR/compliance role required" }, 403);
    }

    const parsed = createDsarRequestSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid DSAR request", details: parsed.error.flatten() }, 400);
    }

    if (parsed.data.kind === "erasure") {
      if (!canExecuteDsarErasure(actor)) {
        return c.json(
          {
            error:
              "Interactive super_admin, compliance_manager, or dsar_operator session with compliance write scope is required to create erasure DSAR requests",
            code: "DSAR_ERASURE_FORBIDDEN",
          },
          403,
        );
      }
      const targetGuard = await checkProtectedDsarErasureTarget(
        repos,
        actor,
        parsed.data.subjectEmail,
      );
      if (!targetGuard.allowed) {
        await runtime.appendAudit(
          repos,
          actor,
          "compliance.dsar.create",
          `dsar_subject:${parsed.data.subjectEmail}`,
          "denied",
          { reason: targetGuard.reason },
        );
        return c.json(
          { error: targetGuard.error, code: "PROTECTED_ACCOUNT_ERASURE_FORBIDDEN" },
          403,
        );
      }
    } else if (!hasDsarWriteScope(actor)) {
      return c.json({ error: "DSAR write/review scope required" }, 403);
    }

    const request = await repos.ops.createDsarRequest({
      kind: parsed.data.kind,
      subjectEmail: parsed.data.subjectEmail,
      requestedByUserId: actor.user.id,
    });

    await runtime.appendAudit(repos, actor, "compliance.dsar.create", `dsar:${request.id}`, "ok", {
      kind: request.kind,
      subjectEmail: request.subjectEmail,
    });
    return c.json({ request }, 201);
  });

  app.post("/api/v1/compliance/dsar/:id/execute", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageDsar(actor)) {
      return c.json({ error: "DSAR/compliance role required" }, 403);
    }

    const dsarId = (c.req.param("id") ?? "").trim();
    const dsar = await repos.ops.getDsarRequest(dsarId);
    if (!dsar) return c.json({ error: "DSAR request not found" }, 404);

    if (dsar.kind === "erasure") {
      if (!canExecuteDsarErasure(actor)) {
        return c.json(
          {
            error:
              "Interactive super_admin, compliance_manager, or dsar_operator session with compliance write scope is required to execute erasure DSAR requests",
            code: "DSAR_ERASURE_FORBIDDEN",
          },
          403,
        );
      }
    } else if (!hasDsarWriteScope(actor)) {
      return c.json({ error: "DSAR write/review scope required" }, 403);
    }

    const settings = await repos.ops.getWorkspaceSettings();
    if (!settings.gdprDsarEnabled) {
      await runtime.appendAudit(
        repos,
        actor,
        "compliance.dsar.execute",
        `dsar:${dsarId}`,
        "denied",
        { reason: "gdpr_dsar_disabled" },
      );
      return c.json(
        {
          error: "GDPR/DSAR execution is disabled in workspace settings",
          code: "GDPR_DSAR_DISABLED",
        },
        403,
      );
    }

    if (dsar.status !== "pending") {
      return c.json(
        { error: `DSAR request is already ${dsar.status}`, code: "INVALID_STATE_TRANSITION" },
        409,
      );
    }

    const encKey = await runtime.getEncryptionKey();
    const now = nowIso();

    if (dsar.kind === "access") {
      const records: Array<Record<string, unknown>> = [];
      let targetUserId = dsar.subjectUserId;
      if (!targetUserId) {
        const u = await repos.db
          .prepare("SELECT id FROM users WHERE lower(email) = ?")
          .bind(dsar.subjectEmail.toLowerCase())
          .first<{ id: string }>();
        targetUserId = u?.id ?? null;
      }
      if (targetUserId) {
        const userRow = await repos.db
          .prepare(
            "SELECT id, email, display_name, role, disabled, created_at, updated_at FROM users WHERE id = ?",
          )
          .bind(targetUserId)
          .first<Record<string, unknown>>();
        if (userRow) records.push({ recordType: "user", ...userRow });

        const { results: mailboxes } = await repos.db
          .prepare(
            "SELECT id, local_part, display_name, kind, created_at FROM mailboxes WHERE owner_user_id = ?",
          )
          .bind(targetUserId)
          .all<Record<string, unknown>>();
        for (const mbx of mailboxes) {
          records.push({ recordType: "mailbox", ...mbx });
          const { results: msgs } = await repos.db
            .prepare(
              `SELECT id, mailbox_id, subject, from_address, to_json, received_at, status
               FROM mail_messages WHERE mailbox_id = ? LIMIT 500`,
            )
            .bind(mbx.id)
            .all<Record<string, unknown>>();
          for (const msg of msgs) {
            records.push({ recordType: "mail_message", ...msg });
          }
        }

        const { results: contacts } = await repos.db
          .prepare(
            "SELECT id, email, display_name, source FROM personal_contacts WHERE owner_user_id = ?",
          )
          .bind(targetUserId)
          .all<Record<string, unknown>>();
        for (const contact of contacts) {
          records.push({ recordType: "contact", ...contact });
        }
      }

      const redactedRecords = records.map((rec) =>
        redactThirdPartyEmailsInRecord(rec, dsar.subjectEmail),
      );
      const built = await buildEdiscoveryNdjsonExport(redactedRecords);
      const r2Key = `exports/dsar/${dsar.id}.ndjson`;
      const env = runtime.getEnv();
      const stores = runtime.getObjectStores();
      const targetStore = env.BACKUP_BUCKET ? stores.backup : stores.mail;
      await targetStore.putEncryptedObject(
        "org",
        encKey,
        "export",
        new TextEncoder().encode(built.ndjson),
        "application/x-ndjson",
        { key: r2Key, customMetadata: { dsarRequestId: dsar.id, manifestSha256: built.sha256 } },
      );

      const completed = await repos.ops.completeDsarAccess(dsar.id, r2Key, built.sha256, now);
      await runtime.appendAudit(repos, actor, "compliance.dsar.execute", `dsar:${dsar.id}`, "ok", {
        kind: "access",
        recordCount: redactedRecords.length,
        manifestSha256: built.sha256,
      });
      return c.json({
        ok: true,
        request: completed ?? dsar,
        recordCount: redactedRecords.length,
        exportR2Key: r2Key,
        manifestSha256: built.sha256,
      });
    }

    // Erasure path — verify protected account guard before executing, and sign EACH
    // deletion_ledger_entries row individually over its own final fields
    const targetGuard = await checkProtectedDsarErasureTarget(
      repos,
      actor,
      dsar.subjectEmail,
      dsar.subjectUserId,
    );
    if (!targetGuard.allowed) {
      await runtime.appendAudit(
        repos,
        actor,
        "compliance.dsar.execute",
        `dsar:${dsar.id}`,
        "denied",
        {
          reason: targetGuard.reason,
        },
      );
      return c.json({ error: targetGuard.error, code: "PROTECTED_ACCOUNT_ERASURE_FORBIDDEN" }, 403);
    }

    const addressHmac = await computeAddressHmac(dsar.subjectEmail, encKey);

    let erasureResult: Awaited<ReturnType<typeof repos.ops.executeDsarErasureAtomic>>;
    try {
      erasureResult = await repos.ops.executeDsarErasureAtomic({
        dsarRequestId: dsar.id,
        subjectUserId: dsar.subjectUserId,
        actorRole: actor.user.role,
        addressHmac,
        signLedgerEntry: (entry) => signDeletionLedgerEntry(entry, encKey),
        reason: "gdpr_dsar_erasure",
        now,
      });
    } catch (err) {
      if (err instanceof ProtectedAccountErasureError) {
        await runtime.appendAudit(
          repos,
          actor,
          "compliance.dsar.execute",
          `dsar:${dsar.id}`,
          "denied",
          { reason: "protected_account_erasure_forbidden" },
        );
        return c.json({ error: err.message, code: "PROTECTED_ACCOUNT_ERASURE_FORBIDDEN" }, 403);
      }
      throw err;
    }

    await runtime.appendAudit(repos, actor, "compliance.dsar.execute", `dsar:${dsar.id}`, "ok", {
      kind: "erasure",
      scrubbedMessageCount: erasureResult.scrubbedMessageCount,
      exemptMessageCount: erasureResult.exemptMessageCount,
      ledgerCount: erasureResult.ledgerEntries.length,
    });
    return c.json({
      ok: true,
      request: erasureResult.dsar,
      scrubbedMessageCount: erasureResult.scrubbedMessageCount,
      exemptMessageCount: erasureResult.exemptMessageCount,
      ledgerEntries: erasureResult.ledgerEntries,
      addressHmac,
    });
  });

  app.get("/api/v1/compliance/dsar/:id/download", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageDsar(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "DSAR/compliance role and compliance:read scope required" }, 403);
    }

    const dsarId = (c.req.param("id") ?? "").trim();
    const dsar = await repos.ops.getDsarRequest(dsarId);
    if (!dsar) return c.json({ error: "DSAR request not found" }, 404);
    if (dsar.kind !== "access") {
      return c.json({ error: "Only DSAR access requests have downloadable packages" }, 400);
    }
    if (dsar.status !== "completed" || !dsar.exportR2Key) {
      return c.json({ error: "DSAR access package is not ready yet" }, 409);
    }

    const encKey = await runtime.getEncryptionKey();
    const stores = runtime.getObjectStores();
    let rawText: string | null = null;
    for (const store of [stores.backup, stores.mail]) {
      try {
        const stored = await store.getEncryptedObject("org", encKey, "export", dsar.exportR2Key);
        rawText = new TextDecoder().decode(stored.data);
        break;
      } catch (err) {
        if (!(err instanceof EncryptedObjectNotFoundError)) {
          throw err;
        }
      }
    }
    if (rawText === null) {
      return c.json({ error: "DSAR export package not found in storage" }, 404);
    }

    // Re-apply redaction defense-in-depth on every line
    const redactedLines = rawText
      .split("\n")
      .filter((line) => line.trim().length > 0)
      .map((line) => {
        try {
          const parsed = JSON.parse(line) as Record<string, unknown>;
          return JSON.stringify(redactThirdPartyEmailsInRecord(parsed, dsar.subjectEmail));
        } catch {
          return redactThirdPartyEmailsInString(line, dsar.subjectEmail);
        }
      });
    const finalBody = redactedLines.length > 0 ? `${redactedLines.join("\n")}\n` : "";
    const encoded = new TextEncoder().encode(finalBody);
    const bodyBytes = new Uint8Array(new ArrayBuffer(encoded.byteLength));
    bodyBytes.set(encoded);
    const signatureHex = await computeHmacHex(encKey, bodyBytes);

    await runtime.appendAudit(repos, actor, "compliance.dsar.download", `dsar:${dsar.id}`, "ok", {
      sizeBytes: bodyBytes.byteLength,
      manifestSha256: dsar.manifestSha256,
    });

    return new Response(bodyBytes, {
      status: 200,
      headers: {
        "Content-Type": "application/x-ndjson; charset=utf-8",
        "Content-Disposition": `attachment; filename="dsar-${dsar.id}.ndjson"`,
        "X-Tower-Manifest-Sha256": dsar.manifestSha256 ?? "",
        "X-Tower-Dsar-Signature": signatureHex,
        "Cache-Control": "private, no-store",
      },
    });
  });

  app.get("/api/v1/compliance/dsar/ledger", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ entries: [], reservations: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canManageDsar(actor) || !hasScope(actor, "compliance:read")) {
      return c.json({ error: "DSAR/compliance role and compliance:read scope required" }, 403);
    }

    const limitParam = Number.parseInt(c.req.query("limit") || "100", 10);
    const limit = Number.isFinite(limitParam) ? Math.min(Math.max(limitParam, 1), 500) : 100;
    const [entries, reservations] = await Promise.all([
      repos.ops.listDeletionLedger(limit),
      repos.ops.listErasedReservations(),
    ]);
    return c.json({ entries, reservations });
  });

  app.post("/api/v1/compliance/dsar/reservations/:hmac/release", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required to release erased address reservations" }, 403);
    }

    const hmac = (c.req.param("hmac") ?? "").trim();
    const released = await repos.ops.releaseErasedReservation(hmac, actor.user.id);
    if (!released) {
      return c.json({ error: "Active erased address reservation not found" }, 404);
    }

    await runtime.appendAudit(
      repos,
      actor,
      "compliance.dsar.reservations.release",
      `reservation:${hmac}`,
    );
    return c.json({ ok: true, addressHmac: hmac, released: true });
  });

  // ============================================================================
  // SIEM Audit Streaming, Security Anomaly Rules, Alerts, DLQ & FTS5 Rebuild
  // ============================================================================

  app.get("/api/v1/admin/siem", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ destinations: [], deliveries: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const [destinations, deliveries] = await Promise.all([
      repos.ops.listSiemDestinations(),
      repos.ops.listSiemDeliveries(undefined, 50),
    ]);
    return c.json({
      destinations: destinations.map(({ secretEnvelopeJson: _secret, ...rest }) => rest),
      deliveries,
    });
  });

  app.post("/api/v1/admin/siem", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const parsed = createSiemDestinationSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid SIEM destination", details: parsed.error.flatten() }, 400);
    }

    const id = createId("sim");
    const signingSecret = generateOpaqueToken("siem", 24);
    const encKey = await runtime.getEncryptionKey();
    const sealed = await sealAesGcm(encKey, "kek_v1", signingSecret, `siem:${id}`);

    const created = await repos.ops.createSiemDestination({
      id,
      name: parsed.data.name,
      url: parsed.data.url,
      secretEnvelopeJson: JSON.stringify(sealed),
      enabled: parsed.data.enabled,
      createdByUserId: actor.user.id,
    });

    await runtime.appendAudit(repos, actor, "admin.siem.create", `siem:${created.id}`);
    const { secretEnvelopeJson: _secret, ...redacted } = created;
    return c.json({ destination: redacted, signingSecret }, 201);
  });

  app.delete("/api/v1/admin/siem/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const id = (c.req.param("id") ?? "").trim();
    const deleted = await repos.ops.deleteSiemDestination(id);
    if (!deleted) return c.json({ error: "SIEM destination not found" }, 404);

    await runtime.appendAudit(repos, actor, "admin.siem.delete", `siem:${id}`);
    return c.json({ ok: true, id });
  });

  app.post("/api/v1/admin/siem/:id/flush", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const id = (c.req.param("id") ?? "").trim();
    const all = await repos.ops.listSiemDestinations();
    const dest = all.find((d) => d.id === id);
    if (!dest) return c.json({ error: "SIEM destination not found" }, 404);
    if (!isSafeWebhookUrl(dest.url)) {
      return c.json({ error: "SIEM destination URL failed SSRF validation" }, 400);
    }

    const pendingEntries = await repos.ops.getAuditEntriesAfterSeq(dest.lastSeqDelivered, 100);
    if (pendingEntries.length === 0) {
      return c.json({ ok: true, flushed: 0, delivery: null });
    }

    const encKey = await runtime.getEncryptionKey();
    let secret: string;
    try {
      const envelope = JSON.parse(dest.secretEnvelopeJson) as SealedEnvelope;
      secret = await openAesGcmText(encKey, envelope, `siem:${dest.id}`);
    } catch {
      return c.json({ error: "Failed to unwrap SIEM signing secret" }, 500);
    }

    const ndjson = formatSiemNdjsonBatch(
      pendingEntries.map((e) => ({
        seq: e.seq,
        actorPseudonym: e.actorPseudonym,
        agentId: e.agentId,
        action: e.action,
        target: e.target,
        outcome: e.outcome,
        metadata: e.metadata,
        chainHash: e.chainHash,
        createdAt: e.createdAt,
      })),
    );
    const signed = await signSiemBatch(ndjson, secret);
    const fromSeq = pendingEntries[0]?.seq ?? dest.lastSeqDelivered + 1;
    const toSeq = pendingEntries[pendingEntries.length - 1]?.seq ?? fromSeq;

    const fetchImpl = runtime.getRealtimeFetch() ?? fetch;
    let httpStatus: number | null = null;
    let delivered = false;
    let lastError: string | null = null;

    try {
      const res = await fetchImpl(dest.url, {
        method: "POST",
        headers: {
          "content-type": "application/x-ndjson; charset=utf-8",
          "x-tower-signature": signed.signatureHeader,
          "x-tower-timestamp": signed.timestamp,
        },
        body: ndjson,
        redirect: "manual",
        signal: AbortSignal.timeout(10_000),
      });
      httpStatus = res.status;
      delivered = res.ok;
      if (!res.ok) lastError = `HTTP ${res.status}`;
    } catch (err) {
      lastError = err instanceof Error ? err.message.slice(0, 256) : "SIEM flush failed";
    }

    const delivery = await repos.ops.recordSiemDelivery({
      destinationId: dest.id,
      fromSeq,
      toSeq,
      status: delivered ? "delivered" : "failed",
      httpStatus,
      attempts: 1,
      lastError,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "admin.siem.flush",
      `siem:${dest.id}`,
      delivered ? "ok" : "denied",
      {
        flushed: pendingEntries.length,
        fromSeq,
        toSeq,
        httpStatus,
        ...(lastError ? { lastError } : {}),
      },
    );

    return c.json({
      ok: delivered,
      flushed: pendingEntries.length,
      delivery,
    });
  });

  app.get("/api/v1/admin/anomaly-rules", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ rules: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const rules = await repos.ops.listAnomalyRules();
    return c.json({ rules });
  });

  app.post("/api/v1/admin/anomaly-rules", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const parsed = createAnomalyRuleSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid anomaly rule", details: parsed.error.flatten() }, 400);
    }

    const rule = await repos.ops.createAnomalyRule({
      name: parsed.data.name,
      metric: parsed.data.metric,
      threshold: parsed.data.threshold,
      windowMinutes: parsed.data.windowMinutes,
      severity: parsed.data.severity,
      enabled: parsed.data.enabled,
      notifyWebhookId: parsed.data.notifyWebhookId ?? null,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "admin.anomaly_rules.create",
      `anomaly_rule:${rule.id}`,
    );
    return c.json({ rule }, 201);
  });

  app.delete("/api/v1/admin/anomaly-rules/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const id = (c.req.param("id") ?? "").trim();
    const deleted = await repos.ops.deleteAnomalyRule(id);
    if (!deleted) return c.json({ error: "Anomaly rule not found" }, 404);

    await runtime.appendAudit(repos, actor, "admin.anomaly_rules.delete", `anomaly_rule:${id}`);
    return c.json({ ok: true, id });
  });

  app.get("/api/v1/admin/security-alerts", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ alerts: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const rawStatus = c.req.query("status")?.trim();
    const status =
      rawStatus === "open" || rawStatus === "acknowledged" || rawStatus === "resolved"
        ? rawStatus
        : undefined;
    const alerts = await repos.ops.listSecurityAlerts(status);
    return c.json({ alerts });
  });

  app.patch("/api/v1/admin/security-alerts/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const id = (c.req.param("id") ?? "").trim();
    const parsed = updateSecurityAlertBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid alert status update", details: parsed.error.flatten() }, 400);
    }

    const alert = await repos.ops.updateSecurityAlertStatus(id, parsed.data.status, actor.user.id);
    if (!alert) return c.json({ error: "Security alert not found" }, 404);

    await runtime.appendAudit(repos, actor, "admin.security_alerts.update", `alert:${id}`, "ok", {
      status: alert.status,
    });
    return c.json({ alert });
  });

  const canAccessDlq = (actor: ActorContext): boolean => {
    const rawScopes = actor.scopes as Set<string>;
    return (
      requireInteractiveAdmin(actor) &&
      (hasScope(actor, "domains:manage") || rawScopes.has("audit:read"))
    );
  };

  const handleListDlq = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ jobs: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canAccessDlq(actor)) {
      return c.json(
        { error: "Interactive admin session with audit:read or domains:manage scope required" },
        403,
      );
    }

    const rawStatus = c.req.query("status")?.trim();
    const status =
      rawStatus === "pending" || rawStatus === "redriven" || rawStatus === "cancelled"
        ? rawStatus
        : undefined;
    const jobs = (await repos.ops.listDeadLetterJobs(status)).map((job) => ({
      ...job,
      payloadJson: sanitizeDlqPayloadJson(job.payloadJson),
    }));
    return c.json({ jobs });
  };
  app.get("/api/v1/admin/dlq", handleListDlq);
  app.get("/api/v1/ops/dlq", handleListDlq);

  const handleRedriveDlq = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canAccessDlq(actor)) {
      return c.json(
        { error: "Interactive admin session with audit:read or domains:manage scope required" },
        403,
      );
    }

    const id = (c.req.param("id") ?? "").trim();
    const all = await repos.ops.listDeadLetterJobs();
    const existing = all.find((j) => j.id === id);
    if (!existing) return c.json({ error: "Dead-letter job not found" }, 404);
    if (existing.status !== "pending") {
      return c.json(
        {
          error: `Dead-letter job is already ${existing.status}`,
          code: "INVALID_STATE_TRANSITION",
        },
        409,
      );
    }

    let payload: Record<string, unknown>;
    try {
      const parsedPayload = JSON.parse(existing.payloadJson) as unknown;
      if (!parsedPayload || typeof parsedPayload !== "object" || Array.isArray(parsedPayload)) {
        return c.json(
          { error: "Dead-letter job payload is not a valid object", code: "INVALID_DLQ_PAYLOAD" },
          422,
        );
      }
      payload = parsedPayload as Record<string, unknown>;
    } catch {
      return c.json(
        { error: "Dead-letter job payload is not valid JSON", code: "INVALID_DLQ_PAYLOAD" },
        422,
      );
    }

    const env = runtime.getEnv();
    const lowerQueue = existing.queueName.toLowerCase();
    const targetQueue =
      lowerQueue.includes("webhook") || payload.type === "outbound_webhook"
        ? getQueueBinding(env, "WEBHOOK_QUEUE")
        : lowerQueue.includes("push") || payload.type === "web_push"
          ? getQueueBinding(env, "WEB_PUSH_QUEUE")
          : getQueueBinding(env, "OUTBOUND_MAIL_QUEUE");

    if (!targetQueue) {
      await runtime.appendAudit(repos, actor, "admin.dlq.redrive", `dlq:${id}`, "denied", {
        reason: "queue_unavailable",
        queueName: existing.queueName,
      });
      return c.json(
        {
          error: "Target queue binding is unavailable; dead-letter job was not marked redriven",
          code: "QUEUE_UNAVAILABLE",
        },
        503,
      );
    }

    try {
      await targetQueue.send(payload);
    } catch (err) {
      const errMsg = err instanceof Error ? err.message.slice(0, 200) : "Queue send failed";
      await runtime.appendAudit(repos, actor, "admin.dlq.redrive", `dlq:${id}`, "denied", {
        reason: "queue_send_failed",
        queueName: existing.queueName,
        error: errMsg,
      });
      return c.json(
        {
          error: "Failed to enqueue dead-letter job on target queue",
          code: "REDRIVE_ENQUEUE_FAILED",
        },
        502,
      );
    }

    const resolved = await repos.ops.resolveDeadLetterJob(id, "redriven", actor.user.id);
    if (!resolved) return c.json({ error: "Dead-letter job could not be redriven" }, 409);

    await runtime.appendAudit(repos, actor, "admin.dlq.redrive", `dlq:${id}`, "ok", {
      queueName: resolved.queueName,
      reEnqueued: true,
    });
    return c.json({
      ok: true,
      job: { ...resolved, payloadJson: sanitizeDlqPayloadJson(resolved.payloadJson) },
      reEnqueued: true,
    });
  };
  app.post("/api/v1/admin/dlq/:id/redrive", handleRedriveDlq);
  app.post("/api/v1/ops/dlq/:id/redrive", handleRedriveDlq);

  const handleCancelDlq = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!canAccessDlq(actor)) {
      return c.json(
        { error: "Interactive admin session with audit:read or domains:manage scope required" },
        403,
      );
    }

    const id = (c.req.param("id") ?? "").trim();
    const resolved = await repos.ops.resolveDeadLetterJob(id, "cancelled", actor.user.id);
    if (!resolved) {
      const exists = await repos.db
        .prepare("SELECT status FROM dead_letter_jobs WHERE id = ?")
        .bind(id)
        .first<{ status: string }>();
      if (!exists) return c.json({ error: "Dead-letter job not found" }, 404);
      return c.json(
        { error: `Dead-letter job is already ${exists.status}`, code: "INVALID_STATE_TRANSITION" },
        409,
      );
    }

    await runtime.appendAudit(repos, actor, "admin.dlq.cancel", `dlq:${id}`);
    return c.json({
      ok: true,
      job: { ...resolved, payloadJson: sanitizeDlqPayloadJson(resolved.payloadJson) },
    });
  };
  app.post("/api/v1/admin/dlq/:id/cancel", handleCancelDlq);
  app.post("/api/v1/ops/dlq/:id/cancel", handleCancelDlq);

  app.get("/api/v1/admin/search-index", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const status = await repos.mail.getFtsStatus();
    return c.json({ status, ...status });
  });

  app.post("/api/v1/admin/search-index/rebuild", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor)) {
      return c.json({ error: "Admin role required" }, 403);
    }

    const job = await repos.mail.rebuildFtsIndex(actor.user.id);
    const status = await repos.mail.getFtsStatus();
    await runtime.appendAudit(repos, actor, "admin.search_index.rebuild", `fts:${job.id}`, "ok", {
      targetSlot: job.targetSlot,
      processedCount: job.processedCount,
      totalCount: job.totalCount,
    });
    return c.json({ ok: true, job, status });
  });

  // POST /api/v1/meetings/:id/token (SEC-08 unified admission + COST-08 atomic claimRealtimeRoomId)
  app.post("/api/v1/meetings/:id/token", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "meetings:read") && !hasScope(actor, "meetings:write")) {
      return c.json({ error: "Missing meetings:read scope" }, 403);
    }

    const roomId = c.req.param("id");
    const room = await repos.cal.getMeetingRoomById(roomId);
    if (!room) return c.json({ error: "Meeting room not found" }, 404);

    const bodyRaw = await c.req.json().catch(() => ({}));
    const parsed = mintMeetingTokenBodySchema.safeParse(bodyRaw);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid meeting token request", details: parsed.error.flatten() },
        400,
      );
    }

    const displayName = parsed.data.displayName ?? actor.user.displayName;
    const admission = await admitMeetingParticipant({
      repos,
      room,
      actor,
      displayName,
      requestedRole: parsed.data.role,
      passcode: parsed.data.passcode,
      audioMuted: parsed.data.audioMuted,
      videoMuted: parsed.data.videoMuted,
    });
    if (!admission.ok) {
      await runtime.appendAudit(repos, actor, "meetings.token", `meeting:${room.id}`, "denied", {
        reason: admission.error,
      });
      return c.json({ error: admission.error }, admission.status);
    }

    const env = runtime.getEnv();
    const realtimeConfig = buildRealtimeKitProviderConfig(env, runtime.getRealtimeFetch());
    const realtimeConfigured = Boolean(realtimeConfig);

    if (canIssueParticipantMediaToken(admission.admissionState)) {
      await syncMeetingChannelMemberForAdmittedUser(repos, room, actor.user.id);
    }

    await broadcastMeetingHubEvent(env, room.id, {
      type: "meeting.participant.joined",
      participantId: admission.participantId,
      userId: actor.user.id,
      displayName,
      role: admission.role,
      admissionState: admission.admissionState,
    });

    // SEC-08: NEVER mint RealtimeKit media tokens unless canIssueParticipantMediaToken passes
    if (!canIssueParticipantMediaToken(admission.admissionState)) {
      const lobbyToken = generateOpaqueToken("lby", 24);
      await runtime.appendAudit(repos, actor, "meetings.token", `meeting:${room.id}`, "ok", {
        mode: "waiting",
        role: admission.role,
        admissionState: admission.admissionState,
      });
      return c.json({
        configured: realtimeConfigured,
        mode: "waiting",
        status: admission.admissionState,
        admissionState: admission.admissionState,
        meetingId: room.id,
        roomId: room.id,
        participantId: admission.participantId,
        userId: actor.user.id,
        displayName,
        role: admission.role,
        authToken: null,
        joinToken: null,
        lobbyToken,
        iceServers: [],
      });
    }

    if (realtimeConfig) {
      const provider = createRealtimeKitProvider(realtimeConfig);

      const providerMeetingId = await ensureRealtimeProviderRoomId(repos, room, provider);

      // SEC-08: Post-lease re-verification gated strictly on canIssueParticipantMediaToken()
      const freshParticipant = await repos.cal.getParticipantById(room.id, admission.participantId);
      if (
        !freshParticipant ||
        freshParticipant.leftAt !== null ||
        !canIssueParticipantMediaToken(freshParticipant.admissionState as ParticipantAdmissionState)
      ) {
        if (
          !freshParticipant ||
          freshParticipant.leftAt !== null ||
          freshParticipant.admissionState === "denied"
        ) {
          const reason =
            freshParticipant?.admissionState === "denied"
              ? "Participant has been denied entry to this room"
              : "Participant is no longer active in this meeting";
          await runtime.appendAudit(
            repos,
            actor,
            "meetings.token",
            `meeting:${room.id}`,
            "denied",
            {
              reason,
              stage: "post_lease_recheck",
            },
          );
          return c.json({ error: reason }, 403);
        }
        const lobbyToken = generateOpaqueToken("lby", 24);
        await runtime.appendAudit(repos, actor, "meetings.token", `meeting:${room.id}`, "ok", {
          mode: "waiting",
          role: admission.role,
          admissionState: "waiting",
          stage: "post_lease_recheck",
        });
        return c.json({
          configured: realtimeConfigured,
          mode: "waiting",
          status: "waiting",
          admissionState: "waiting",
          meetingId: room.id,
          roomId: room.id,
          participantId: admission.participantId,
          userId: actor.user.id,
          displayName,
          role: admission.role,
          token: null,
          authToken: null,
          joinToken: null,
          lobbyToken,
          iceServers: [],
        });
      }

      const presetName =
        admission.role === "host" || admission.role === "cohost"
          ? "group_call_host"
          : "group_call_participant";
      const minted = await provider.mintParticipantToken({
        meetingId: providerMeetingId,
        participantName: displayName,
        customParticipantId: admission.participantId,
        presetName,
      });
      const iceServers = await provider.getIceServers();

      await runtime.appendAudit(repos, actor, "meetings.token", `meeting:${room.id}`, "ok", {
        mode: "live",
        role: admission.role,
        admissionState: admission.admissionState,
      });

      return c.json({
        configured: true,
        mode: "live",
        status: admission.admissionState,
        admissionState: admission.admissionState,
        meetingId: room.id,
        roomId: room.id,
        providerMeetingId,
        participantId: admission.participantId,
        providerParticipantId: minted.participantId,
        userId: actor.user.id,
        displayName,
        role: admission.role,
        provider: room.provider,
        authToken: minted.token,
        expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
        iceServers,
        recordingActive: room.recordingEnabled,
      });
    }

    await runtime.appendAudit(repos, actor, "meetings.token", `meeting:${room.id}`, "ok", {
      mode: "preview",
      role: admission.role,
      admissionState: admission.admissionState,
    });

    return c.json({
      configured: false,
      mode: "preview",
      status: admission.admissionState,
      admissionState: admission.admissionState,
      meetingId: room.id,
      roomId: room.id,
      participantId: admission.participantId,
      userId: actor.user.id,
      displayName,
      role: admission.role,
      iceServers: [],
    });
  });

  // GET /api/v1/meetings/:id/public (public session-less meeting room metadata for GuestMeetingView)
  app.get("/api/v1/meetings/:id/public", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const roomId = (c.req.param("id") ?? "").trim();
    if (!roomId || roomId.length > 128) {
      return c.json({ error: "Invalid meeting ID" }, 400);
    }

    const room = await repos.cal.getMeetingRoomById(roomId);
    if (!room) return c.json({ error: "Meeting room not found" }, 404);

    const [hostUser, passcodeRow, linkedEvent] = await Promise.all([
      repos.auth.getUserById(room.hostUserId),
      repos.db
        .prepare("SELECT passcode_hash FROM meeting_rooms WHERE id = ?")
        .bind(room.id)
        .first<{ passcode_hash: string | null }>(),
      room.calendarEventId ? repos.cal.getEventById(room.calendarEventId) : Promise.resolve(null),
    ]);

    const activeParticipants = room.participants.filter((p) => p.admissionState === "admitted");
    const publicRoom = {
      id: room.id,
      title: room.title,
      provider: room.provider,
      status: room.status,
      hostName: hostUser?.displayName ?? "Meeting Host",
      waitingRoomEnabled: room.waitingRoomEnabled,
      lobbyRequired: room.waitingRoomEnabled,
      allowGuests: room.allowGuests,
      recordingEnabled: room.recordingEnabled,
      transcriptionEnabled: room.transcriptionEnabled,
      locked: room.locked,
      passcodeRequired: Boolean(passcodeRow?.passcode_hash),
      participantCount: activeParticipants.length,
      scheduledStart: linkedEvent?.startsAt ?? room.createdAt,
    };

    c.header("Cache-Control", "no-store");
    return c.json({
      ...publicRoom,
      room: publicRoom,
    });
  });

  // POST /api/v1/meetings/:id/guest-join (+ /api/v1/public/meetings/:id/join)
  // Rate-limited per (meetingId, trustedIp) BEFORE loading room/participants or checking passcodes,
  // with lightweight room-row lookup and hard atomic per-room participant capacity cap.
  const handleGuestJoinMeeting = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const roomId = (c.req.param("id") ?? "").trim();
    if (!roomId || roomId.length > 128) {
      return c.json({ error: "Invalid meeting ID" }, 400);
    }

    const clientIp = extractTrustedClientIp(c, runtime.getEnv()) ?? "unknown";
    if (isGuestJoinRateLimited(roomId, clientIp)) {
      c.header("Retry-After", "300");
      return c.json(
        {
          error: "Too many guest join attempts; please try again later",
          code: "RATE_LIMITED",
        },
        429,
      );
    }

    const room = await repos.cal.getMeetingRoomRowOnly(roomId);
    if (!room) return c.json({ error: "Meeting room not found" }, 404);

    const parsed = guestJoinMeetingBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid guest join payload", details: parsed.error.flatten() }, 400);
    }

    const admission = await admitMeetingParticipant({
      repos,
      room,
      actor: null,
      displayName: parsed.data.displayName,
      passcode: parsed.data.passcode,
      guestToken: parsed.data.guestToken,
      audioMuted: parsed.data.audioMuted,
      videoMuted: parsed.data.videoMuted,
    });
    if (!admission.ok) {
      return c.json(
        { error: admission.error, ...(admission.code ? { code: admission.code } : {}) },
        admission.status,
      );
    }

    let joinToken: string | null = null;
    let iceServers: Array<{ urls: string | string[]; username?: string; credential?: string }> = [];
    let effectiveAdmissionState: "admitted" | "waiting" = admission.admissionState;
    const env = runtime.getEnv();
    if (canIssueParticipantMediaToken(admission.admissionState)) {
      const realtimeConfig = buildRealtimeKitProviderConfig(env, runtime.getRealtimeFetch());
      if (realtimeConfig) {
        const provider = createRealtimeKitProvider(realtimeConfig);
        const providerMeetingId = await ensureRealtimeProviderRoomId(repos, room, provider);

        // SEC-08: Post-lease re-verification gated strictly on canIssueParticipantMediaToken()
        const freshParticipant = await repos.cal.getParticipantById(
          room.id,
          admission.participantId,
        );
        if (
          !freshParticipant ||
          freshParticipant.leftAt !== null ||
          !canIssueParticipantMediaToken(
            freshParticipant.admissionState as ParticipantAdmissionState,
          )
        ) {
          if (
            !freshParticipant ||
            freshParticipant.leftAt !== null ||
            freshParticipant.admissionState === "denied"
          ) {
            const reason =
              freshParticipant?.admissionState === "denied"
                ? "Participant has been denied entry to this room"
                : "Participant is no longer active in this meeting";
            await runtime.appendAudit(
              repos,
              null,
              "meetings.guest_join",
              `meeting:${room.id}`,
              "denied",
              {
                participantId: admission.participantId,
                reason,
                stage: "post_lease_recheck",
              },
            );
            return c.json({ error: reason }, 403);
          }
          effectiveAdmissionState = "waiting";
        } else {
          const minted = await provider.mintParticipantToken({
            meetingId: providerMeetingId,
            participantName: parsed.data.displayName,
            customParticipantId: admission.participantId,
            presetName: "group_call_participant",
          });
          joinToken = minted.token;
          iceServers = await provider.getIceServers();
        }
      } else {
        joinToken = generateOpaqueToken("gst", 24);
      }
    }

    const lobbyToken =
      effectiveAdmissionState === "waiting" ? generateOpaqueToken("lby", 24) : null;
    const expiresAt = new Date(Date.now() + 60 * 60 * 1000).toISOString();

    await broadcastMeetingHubEvent(env, room.id, {
      type: "meeting.participant.joined",
      participantId: admission.participantId,
      displayName: parsed.data.displayName,
      role: "guest",
      admissionState: effectiveAdmissionState,
    });

    await runtime.appendAudit(repos, null, "meetings.guest_join", `meeting:${room.id}`, "ok", {
      participantId: admission.participantId,
      admissionState: effectiveAdmissionState,
    });

    return c.json({
      status: effectiveAdmissionState,
      admissionState: effectiveAdmissionState,
      meetingId: room.id,
      roomId: room.id,
      participantId: admission.participantId,
      guestToken: admission.guestToken ?? null,
      role: "guest" as const,
      displayName: parsed.data.displayName,
      token: joinToken,
      joinToken,
      authToken: joinToken,
      ...(lobbyToken ? { lobbyToken } : {}),
      iceServers,
      expiresAt,
    });
  };
  app.post("/api/v1/meetings/:id/guest-join", handleGuestJoinMeeting);
  app.post("/api/v1/public/meetings/:id/join", handleGuestJoinMeeting);

  // POST /api/v1/meetings/:id/participants/:participantId/admit & /deny (SEC-08 host/admin admission control)
  const handleParticipantAdmissionDecision =
    (targetStatus: "admitted" | "denied") => async (c: Context) => {
      const repos = await runtime.getRepos();
      if (!repos) return c.json({ error: "D1 unavailable" }, 503);

      const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
      if (!actor) return unauthorizedResponse(c);
      if (!hasScope(actor, "meetings:write")) {
        return c.json({ error: "Missing meetings:write scope" }, 403);
      }

      const roomId = (c.req.param("id") ?? "").trim();
      const participantId = (c.req.param("participantId") ?? "").trim();
      if (!roomId || !participantId) {
        return c.json({ error: "Meeting ID and participant ID are required" }, 400);
      }

      const room = await repos.cal.getMeetingRoomById(roomId);
      if (!room) return c.json({ error: "Meeting room not found" }, 404);

      if (room.status !== "live") {
        const roomCheck = transition(
          MEETING_ROOM_MACHINE,
          room.status as MeetingRoomState,
          "START",
        );
        if (!roomCheck.ok) {
          return c.json(
            { error: "Meeting has already ended", code: "INVALID_STATE_TRANSITION" },
            409,
          );
        }
      }

      const isHostOrCohost =
        room.hostUserId === actor.user.id ||
        room.participants.some(
          (p) =>
            p.userId === actor.user.id && p.role === "cohost" && p.admissionState === "admitted",
        );
      if (!isHostOrCohost && !isAdminOrOwner(actor)) {
        return c.json({ error: "Only meeting hosts or admins can manage lobby admissions" }, 403);
      }

      const existingParticipant = await repos.cal.getParticipantById(room.id, participantId);
      if (!existingParticipant || existingParticipant.leftAt !== null) {
        return c.json({ error: "Active participant not found in meeting" }, 404);
      }

      const admEvent: ParticipantAdmissionEvent =
        targetStatus === "admitted" ? "HOST_ADMIT" : "HOST_DENY";
      const admTransition = transition(
        PARTICIPANT_ADMISSION_MACHINE,
        existingParticipant.admissionState as ParticipantAdmissionState,
        admEvent,
      );
      if (!admTransition.ok) {
        return c.json(
          {
            error: admTransition.reason,
            code: "INVALID_STATE_TRANSITION",
          },
          409,
        );
      }

      const updated = await repos.cal.updateParticipantAdmissionStatus(
        room.id,
        participantId,
        admTransition.to as "admitted" | "denied",
      );
      if (!updated) {
        return c.json({ error: "Active participant not found in meeting" }, 404);
      }

      // SEC-08: On host deny, revoke any active/in-flight RealtimeKit media session on the provider side too
      let providerRevoked = false;
      if (targetStatus === "denied") {
        const env = runtime.getEnv();
        const realtimeConfig = buildRealtimeKitProviderConfig(env, runtime.getRealtimeFetch());
        if (
          realtimeConfig &&
          room.providerMeetingId &&
          !room.providerMeetingId.startsWith("claiming:")
        ) {
          const kickRes = await kickRealtimeParticipant(
            realtimeConfig,
            room.providerMeetingId,
            participantId,
            runtime.getRealtimeFetch(),
          );
          providerRevoked = kickRes.revoked;
        }
      }

      if (targetStatus === "admitted" && updated.userId) {
        await syncMeetingChannelMemberForAdmittedUser(repos, room, updated.userId);
      }

      if (targetStatus === "denied" && updated.userId) {
        await revokeMeetingHubUser(runtime.getEnv(), room.id, updated.userId);
      }

      await broadcastMeetingHubEvent(runtime.getEnv(), room.id, {
        type:
          targetStatus === "admitted"
            ? "meeting.participant.admitted"
            : "meeting.participant.denied",
        participantId: updated.id,
        displayName: updated.displayName,
        admissionState: updated.admissionState,
      });

      await runtime.appendAudit(
        repos,
        actor,
        targetStatus === "admitted" ? "meetings.participant.admit" : "meetings.participant.deny",
        `meeting:${room.id}`,
        "ok",
        {
          participantId: updated.id,
          status: updated.admissionState,
          ...(targetStatus === "denied" ? { providerRevoked } : {}),
        },
      );

      return c.json({
        ok: true,
        meetingId: room.id,
        participantId: updated.id,
        status: updated.admissionState,
        admissionState: updated.admissionState,
        ...(targetStatus === "denied" ? { providerRevoked } : {}),
        participant: updated,
      });
    };

  app.post(
    "/api/v1/meetings/:id/participants/:participantId/admit",
    handleParticipantAdmissionDecision("admitted"),
  );
  app.post(
    "/api/v1/meetings/:id/participants/:participantId/deny",
    handleParticipantAdmissionDecision("denied"),
  );

  app.get("/api/v1/meetings/:id/participants", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "meetings:read") && !hasScope(actor, "meetings:write")) {
      return c.json({ error: "Missing meetings:read scope" }, 403);
    }

    const roomId = (c.req.param("id") ?? "").trim();
    const room = await repos.cal.getMeetingRoomById(roomId);
    if (!room) return c.json({ error: "Meeting room not found" }, 404);

    const isHostOrCohost =
      room.hostUserId === actor.user.id ||
      room.participants.some(
        (p) => p.userId === actor.user.id && p.role === "cohost" && p.admissionState === "admitted",
      );
    if (!isHostOrCohost && !isAdminOrOwner(actor)) {
      return c.json(
        { error: "Only meeting hosts or admins can view the full participant roster" },
        403,
      );
    }

    const includeLeft = c.req.query("includeLeft") === "true";
    const participants = await repos.cal.listMeetingParticipants(room.id, { includeLeft });
    return c.json({
      meetingId: room.id,
      participants: participants.map(({ guestTokenHash: _redacted, ...rest }) => rest),
    });
  });

  app.post("/api/v1/meetings/:id/moderate", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "meetings:write")) {
      return c.json({ error: "Missing meetings:write scope" }, 403);
    }

    const roomId = (c.req.param("id") ?? "").trim();
    const room = await repos.cal.getMeetingRoomById(roomId);
    if (!room) return c.json({ error: "Meeting room not found" }, 404);

    const isHostOrCohost =
      room.hostUserId === actor.user.id ||
      room.participants.some(
        (p) => p.userId === actor.user.id && p.role === "cohost" && p.admissionState === "admitted",
      );
    if (!isHostOrCohost && !isAdminOrOwner(actor)) {
      return c.json(
        { error: "Only meeting hosts, cohosts, or admins can moderate this room" },
        403,
      );
    }

    const parsed = extendedModerateMeetingSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid meeting moderation action", details: parsed.error.flatten() },
        400,
      );
    }

    const { action, targetParticipantId, reason } = parsed.data;
    const env = runtime.getEnv();
    let providerRevoked = false;
    let recordingId: string | undefined;

    switch (action) {
      case "lock_room":
        await repos.cal.updateMeetingRoomSettings(room.id, { locked: true });
        break;
      case "unlock_room":
        await repos.cal.updateMeetingRoomSettings(room.id, { locked: false });
        break;
      case "enable_transcription": {
        if (!isTranscriptionGloballyEnabled(env)) {
          return c.json(
            {
              error: "Meeting transcription is disabled globally on this deployment",
              code: "TRANSCRIPTION_GLOBALLY_DISABLED",
            },
            403,
          );
        }
        await repos.cal.updateMeetingRoomSettings(room.id, { transcriptionEnabled: true });
        break;
      }
      case "disable_transcription":
        await repos.cal.updateMeetingRoomSettings(room.id, { transcriptionEnabled: false });
        break;
      case "start_recording": {
        const rtkConfig = buildRealtimeKitProviderConfig(env, runtime.getRealtimeFetch());
        let providerRecordingId: string | null = null;
        if (
          rtkConfig &&
          room.providerMeetingId &&
          !room.providerMeetingId.startsWith("claiming:")
        ) {
          try {
            const started = await startRealtimeRecording(
              rtkConfig,
              {
                meetingId: room.providerMeetingId,
                fileNamePrefix: room.id,
              },
              runtime.getRealtimeFetch(),
            );
            providerRecordingId = started.recordingId;
          } catch (err) {
            return c.json(
              {
                error: err instanceof Error ? err.message : "Failed to start RealtimeKit recording",
                code: "RECORDING_START_FAILED",
              },
              502,
            );
          }
        }
        await repos.cal.updateMeetingRoomSettings(room.id, { recordingEnabled: true });
        const transcriptStatus =
          isTranscriptionGloballyEnabled(env) && room.transcriptionEnabled ? "pending" : "disabled";
        const createdRecording = await repos.cal.createMeetingRecording({
          meetingId: room.id,
          providerRecordingId,
          status: "recording",
          transcriptStatus,
          createdByUserId: actor.user.id,
        });
        recordingId = createdRecording.id;
        break;
      }
      case "stop_recording": {
        await repos.cal.updateMeetingRoomSettings(room.id, { recordingEnabled: false });
        const rtkConfig = buildRealtimeKitProviderConfig(env, runtime.getRealtimeFetch());
        const existingRecordings = await repos.cal.listMeetingRecordings(room.id);
        const stoppedAt = nowIso();
        for (const rec of existingRecordings) {
          if (rec.status !== "recording") continue;
          if (rec.providerRecordingId && rtkConfig) {
            await stopRealtimeRecording(
              rtkConfig,
              rec.providerRecordingId,
              runtime.getRealtimeFetch(),
            ).catch(() => {});
          }
          await repos.cal.updateMeetingRecording(rec.id, {
            status: "processing",
            endedAt: stoppedAt,
          });
          if (!recordingId) {
            recordingId = rec.id;
          }
        }
        break;
      }
      case "end_meeting": {
        if (room.status !== "ended") {
          const endTransition = transition(
            MEETING_ROOM_MACHINE,
            room.status as MeetingRoomState,
            "END",
          );
          if (!endTransition.ok) {
            return c.json({ error: endTransition.reason, code: "INVALID_STATE_TRANSITION" }, 409);
          }
          await repos.cal.updateMeetingRoomSettings(room.id, {
            status: endTransition.to,
            recordingEnabled: false,
          });
        }
        const rtkConfig = buildRealtimeKitProviderConfig(env, runtime.getRealtimeFetch());
        const existingRecordings = await repos.cal.listMeetingRecordings(room.id);
        const stoppedAt = nowIso();
        for (const rec of existingRecordings) {
          if (rec.status !== "recording") continue;
          if (rec.providerRecordingId && rtkConfig) {
            await stopRealtimeRecording(
              rtkConfig,
              rec.providerRecordingId,
              runtime.getRealtimeFetch(),
            ).catch(() => {});
          }
          await repos.cal.updateMeetingRecording(rec.id, {
            status: "processing",
            endedAt: stoppedAt,
          });
        }
        if (room.channelId) {
          await repos.db
            .prepare(
              "UPDATE chat_channels SET active_huddle_id = NULL, updated_at = ? WHERE id = ? AND active_huddle_id = ?",
            )
            .bind(nowIso(), room.channelId, room.id)
            .run();
        }
        break;
      }
      case "mute_participant": {
        const res = await repos.db
          .prepare(
            "UPDATE meeting_participants SET audio_muted = 1 WHERE meeting_id = ? AND id = ? AND left_at IS NULL",
          )
          .bind(room.id, targetParticipantId)
          .run();
        if ((res.meta.changes ?? 0) === 0) {
          return c.json({ error: "Active participant not found in meeting" }, 404);
        }
        break;
      }
      case "promote_cohost": {
        const res = await repos.db
          .prepare(
            "UPDATE meeting_participants SET role = 'cohost' WHERE meeting_id = ? AND id = ? AND left_at IS NULL",
          )
          .bind(room.id, targetParticipantId)
          .run();
        if ((res.meta.changes ?? 0) === 0) {
          return c.json({ error: "Active participant not found in meeting" }, 404);
        }
        break;
      }
      case "admit_waiting": {
        const existingP = await repos.cal.getParticipantById(room.id, targetParticipantId ?? "");
        if (!existingP || existingP.leftAt !== null) {
          return c.json({ error: "Active participant not found in meeting" }, 404);
        }
        const t = transition(
          PARTICIPANT_ADMISSION_MACHINE,
          existingP.admissionState as ParticipantAdmissionState,
          "HOST_ADMIT",
        );
        if (!t.ok) {
          return c.json({ error: t.reason, code: "INVALID_STATE_TRANSITION" }, 409);
        }
        await repos.cal.updateParticipantAdmissionStatus(room.id, existingP.id, "admitted");
        break;
      }
      case "deny_waiting": {
        const existingP = await repos.cal.getParticipantById(room.id, targetParticipantId ?? "");
        if (!existingP || existingP.leftAt !== null) {
          return c.json({ error: "Active participant not found in meeting" }, 404);
        }
        const t = transition(
          PARTICIPANT_ADMISSION_MACHINE,
          existingP.admissionState as ParticipantAdmissionState,
          "HOST_DENY",
        );
        if (!t.ok) {
          return c.json({ error: t.reason, code: "INVALID_STATE_TRANSITION" }, 409);
        }
        await repos.cal.updateParticipantAdmissionStatus(room.id, existingP.id, "denied");
        if (existingP.userId) {
          await revokeMeetingHubUser(env, room.id, existingP.userId);
        }
        const denyRealtimeConfig = buildRealtimeKitProviderConfig(env, runtime.getRealtimeFetch());
        if (
          denyRealtimeConfig &&
          room.providerMeetingId &&
          !room.providerMeetingId.startsWith("claiming:")
        ) {
          const kickRes = await kickRealtimeParticipant(
            denyRealtimeConfig,
            room.providerMeetingId,
            existingP.id,
            runtime.getRealtimeFetch(),
          );
          providerRevoked = kickRes.revoked;
        }
        break;
      }
      case "remove_participant": {
        const existingBeforeRemove = await repos.cal.getParticipantById(
          room.id,
          targetParticipantId ?? "",
        );
        const removed = await repos.cal.removeMeetingParticipant(
          room.id,
          targetParticipantId ?? "",
        );
        if (!removed) {
          return c.json({ error: "Participant not found in meeting" }, 404);
        }
        if (existingBeforeRemove?.userId) {
          await revokeMeetingHubUser(env, room.id, existingBeforeRemove.userId);
        }
        const removeRealtimeConfig = buildRealtimeKitProviderConfig(
          env,
          runtime.getRealtimeFetch(),
        );
        if (
          removeRealtimeConfig &&
          room.providerMeetingId &&
          !room.providerMeetingId.startsWith("claiming:") &&
          targetParticipantId
        ) {
          const kickRes = await kickRealtimeParticipant(
            removeRealtimeConfig,
            room.providerMeetingId,
            targetParticipantId,
            runtime.getRealtimeFetch(),
          );
          providerRevoked = kickRes.revoked;
        }
        break;
      }
    }

    const updatedRoom = await repos.cal.getMeetingRoomById(room.id);
    await broadcastMeetingHubEvent(env, room.id, {
      type: "meeting.moderated",
      action,
      targetParticipantId: targetParticipantId ?? null,
      reason: reason ?? null,
      locked: updatedRoom?.locked ?? room.locked,
      recordingEnabled: updatedRoom?.recordingEnabled ?? room.recordingEnabled,
      transcriptionEnabled: updatedRoom?.transcriptionEnabled ?? room.transcriptionEnabled,
      ...(recordingId ? { recordingId } : {}),
      status: updatedRoom?.status ?? room.status,
    });

    await runtime.appendAudit(repos, actor, "meetings.moderate", `meeting:${room.id}`, "ok", {
      action,
      targetParticipantId: targetParticipantId ?? null,
      reason: reason ?? null,
      ...(recordingId ? { recordingId } : {}),
      ...(providerRevoked ? { providerRevoked } : {}),
    });

    return c.json({
      ok: true,
      action,
      meetingId: room.id,
      ...(targetParticipantId ? { targetParticipantId } : {}),
      ...(recordingId ? { recordingId } : {}),
      ...(providerRevoked ? { providerRevoked } : {}),
      locked: updatedRoom?.locked ?? room.locked,
      recordingEnabled: updatedRoom?.recordingEnabled ?? room.recordingEnabled,
      transcriptionEnabled: updatedRoom?.transcriptionEnabled ?? room.transcriptionEnabled,
      status: updatedRoom?.status ?? room.status,
      meeting: updatedRoom
        ? {
            ...mapMeetingToView(updatedRoom),
            transcriptionEnabled: updatedRoom.transcriptionEnabled,
          }
        : null,
    });
  });

  // ============================================================================
  // Persistent Meeting Chat (Lazy Private Channel or 1:1 DM Reuse + Admitted Guest Access)
  // ============================================================================

  app.get("/api/v1/meetings/:id/messages", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const roomId = (c.req.param("id") ?? "").trim();
    if (!roomId || roomId.length > 128) {
      return c.json({ error: "Invalid meeting ID" }, 400);
    }

    const room = await repos.cal.getMeetingRoomById(roomId);
    if (!room) return c.json({ error: "Meeting room not found" }, 404);

    const rawGuestToken =
      c.req.header("X-Tower-Guest-Token")?.trim() || c.req.query("guestToken")?.trim() || "";
    const actor = rawGuestToken
      ? null
      : await runtime.resolveActor(c, repos, { allowDemoFallback: true });

    let viewerId = "";
    let callerIsGuest = false;

    if (rawGuestToken) {
      const tokenHash = await sha256Hex(rawGuestToken);
      const guest = await repos.cal.findParticipantByGuestTokenHash(room.id, tokenHash);
      if (!guest) {
        return c.json({ error: "Invalid or expired guest meeting token" }, 403);
      }
      if (room.status === "ended") {
        return c.json({ error: "Meeting has ended", code: "MEETING_ENDED" }, 409);
      }
      if (guest.leftAt !== null || guest.admissionState !== "admitted") {
        return c.json(
          { error: "Only admitted participants currently in this meeting can view meeting chat" },
          403,
        );
      }
      viewerId = `guest:${guest.id}`;
      callerIsGuest = true;
    } else if (actor) {
      if (
        !hasScope(actor, "meetings:read") &&
        !hasScope(actor, "meetings:write") &&
        !hasScope(actor, "chat:read")
      ) {
        return c.json({ error: "Missing meetings:read scope" }, 403);
      }
      const isHostOrAdmin = isAdminOrOwner(actor) || room.hostUserId === actor.user.id;
      const isParticipant = room.participants.some(
        (p) =>
          p.userId === actor.user.id &&
          (p.admissionState === "admitted" || p.admissionState === "left"),
      );
      if (!isHostOrAdmin && !isParticipant) {
        const channelAuth = room.channelId
          ? await authorizeChannelAccess(repos, actor, room.channelId, "read")
          : null;
        if (!channelAuth?.ok) {
          return c.json({ error: "Not authorized to access chat for this meeting" }, 403);
        }
      }
      viewerId = actor.user.id;
    } else {
      return unauthorizedResponse(c);
    }

    c.header("Cache-Control", "no-store");

    if (!room.channelId) {
      return c.json({
        meetingId: room.id,
        channel: null,
        messages: [],
      });
    }

    const channel = await repos.chat.getChannelById(room.channelId);
    if (!channel) {
      return c.json({
        meetingId: room.id,
        channel: null,
        messages: [],
      });
    }

    // Strict DM privacy guard: never expose prior 1:1 DM history to an external guest or non-member 3rd participant.
    if (channel.kind === "dm") {
      if (callerIsGuest) {
        return c.json({
          meetingId: room.id,
          channel: null,
          messages: [],
        });
      }
      if (actor) {
        const dmMembers = new Set(await repos.chat.listChannelMemberUserIds(channel.id));
        if (!dmMembers.has(actor.user.id)) {
          return c.json({
            meetingId: room.id,
            channel: null,
            messages: [],
          });
        }
      }
    }

    const limitParam = Number.parseInt(c.req.query("limit") ?? "100", 10);
    const limit = Number.isFinite(limitParam) ? Math.min(Math.max(limitParam, 1), 200) : 100;
    const rawMessages = await repos.chat.listChannelMessages(channel.id, { limit });

    return c.json({
      meetingId: room.id,
      channel: summarizeMeetingChatChannel(channel),
      messages: rawMessages.map((msg) => mapChatMessageToView(msg, viewerId)),
    });
  });

  app.post("/api/v1/meetings/:id/messages", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const roomId = (c.req.param("id") ?? "").trim();
    if (!roomId || roomId.length > 128) {
      return c.json({ error: "Invalid meeting ID" }, 400);
    }

    const room = await repos.cal.getMeetingRoomById(roomId);
    if (!room) return c.json({ error: "Meeting room not found" }, 404);

    const rawBody = await c.req.json().catch(() => null);
    const parsed = postMeetingMessageBodySchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid meeting message payload", details: parsed.error.flatten() },
        400,
      );
    }

    const rawGuestToken =
      c.req.header("X-Tower-Guest-Token")?.trim() || parsed.data.guestToken?.trim() || "";
    const actor = rawGuestToken
      ? null
      : await runtime.resolveActor(c, repos, { allowDemoFallback: true });

    let authorId = "";
    let authorName = "";
    let authorHandle = "";
    let authorType: "human" | "guest" = "human";
    let callerIsGuest = false;

    if (rawGuestToken) {
      const tokenHash = await sha256Hex(rawGuestToken);
      const guest = await repos.cal.findParticipantByGuestTokenHash(room.id, tokenHash);
      if (!guest) {
        return c.json({ error: "Invalid or expired guest meeting token" }, 403);
      }
      if (room.status === "ended") {
        return c.json({ error: "Meeting has ended", code: "MEETING_ENDED" }, 409);
      }
      if (guest.leftAt !== null || guest.admissionState !== "admitted") {
        return c.json(
          { error: "Only admitted participants currently in this meeting can send messages" },
          403,
        );
      }
      authorId = `guest:${guest.id}`;
      authorName = guest.displayName.trim() || "Guest";
      authorHandle = "guest";
      authorType = "guest";
      callerIsGuest = true;
    } else if (actor) {
      if (
        !hasScope(actor, "meetings:read") &&
        !hasScope(actor, "meetings:write") &&
        !hasScope(actor, "chat:write")
      ) {
        return c.json({ error: "Missing meetings:read scope" }, 403);
      }
      const isHostOrAdmin = isAdminOrOwner(actor) || room.hostUserId === actor.user.id;
      const isParticipant = room.participants.some(
        (p) =>
          p.userId === actor.user.id &&
          (p.admissionState === "admitted" || p.admissionState === "left"),
      );
      if (!isHostOrAdmin && !isParticipant) {
        const channelAuth = room.channelId
          ? await authorizeChannelAccess(repos, actor, room.channelId, "write")
          : null;
        if (!channelAuth?.ok) {
          return c.json({ error: "Not authorized to send messages in this meeting" }, 403);
        }
      }
      authorId = actor.user.id;
      authorName = actor.user.displayName;
      authorHandle = actor.user.email.split("@")[0] ?? actor.user.id;
      authorType = "human";
    } else {
      return unauthorizedResponse(c);
    }

    const channel = await ensureMeetingChatChannel(
      repos,
      room,
      actor?.user.id ?? null,
      callerIsGuest,
    );

    const created = await repos.chat.postMessage({
      channelId: channel.id,
      authorId,
      authorName,
      authorHandle,
      authorType,
      body: parsed.data.body,
    });
    await repos.cal.touchMeetingActivity(room.id);

    const messageView = mapChatMessageToView(
      { ...created, attachments: [], reactions: [], replyCount: 0 },
      authorId,
    );
    const channelSummary = summarizeMeetingChatChannel(channel);
    const env = runtime.getEnv();

    await Promise.all([
      broadcastChatHubEvent(env, channel.id, {
        type: "message.created",
        channelId: channel.id,
        message: messageView,
        mentionedAgentIds: [],
      }),
      broadcastMeetingHubEvent(env, room.id, {
        type: "meeting.chat.message",
        meetingId: room.id,
        channelId: channel.id,
        channel: channelSummary,
        message: messageView,
      }),
    ]);

    await runtime.appendAudit(repos, actor, "meetings.messages.post", `meeting:${room.id}`, "ok", {
      channelId: channel.id,
      channelKind: channel.kind,
      authorType,
    });

    return c.json(
      {
        meetingId: room.id,
        channel: channelSummary,
        message: messageView,
      },
      201,
    );
  });

  // ============================================================================
  // Meeting Recordings, Encrypted R2 Archive, Opt-In Whisper Transcription & RealtimeKit Webhooks
  // ============================================================================

  app.get("/api/v1/meetings/:id/recordings", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "meetings:read")) {
      return c.json({ error: "Missing meetings:read scope" }, 403);
    }

    const roomId = (c.req.param("id") ?? "").trim();
    const room = await repos.cal.getMeetingRoomRowOnly(roomId);
    if (!room) return c.json({ error: "Meeting room not found" }, 404);

    if (!(await canAccessMeetingArtifacts(repos, room, actor))) {
      return c.json({ error: "Not authorized to access recordings for this meeting" }, 403);
    }

    const recordings = await repos.cal.listMeetingRecordings(room.id);
    return c.json({
      meetingId: room.id,
      recordings: recordings.map(mapMeetingRecordingToView),
    });
  });

  app.get("/api/v1/meetings/:id/recordings/:recordingId/download", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "meetings:read")) {
      return c.json({ error: "Missing meetings:read scope" }, 403);
    }

    const roomId = (c.req.param("id") ?? "").trim();
    const recordingId = (c.req.param("recordingId") ?? "").trim();
    const room = await repos.cal.getMeetingRoomRowOnly(roomId);
    if (!room) return c.json({ error: "Meeting room not found" }, 404);

    if (!(await canAccessMeetingArtifacts(repos, room, actor))) {
      return c.json({ error: "Not authorized to download recordings for this meeting" }, 403);
    }

    const rec = await repos.cal.getMeetingRecordingById(recordingId);
    if (!rec || rec.meetingId !== room.id) {
      return c.json({ error: "Meeting recording not found" }, 404);
    }
    if (!rec.r2ObjectKey || !rec.dekWrapped) {
      return c.json({ error: "Recording media archive is not available yet" }, 404);
    }

    try {
      const { bytes, contentType } = await decryptMeetingRecordingBytes(runtime, rec);
      const ext = recordingFileExtensionForMime(contentType);
      await runtime.appendAudit(
        repos,
        actor,
        "meetings.recordings.download",
        `meeting_recording:${rec.id}`,
        "ok",
        {
          meetingId: room.id,
          sizeBytes: bytes.byteLength,
        },
      );
      return new Response(bytes, {
        status: 200,
        headers: {
          "Content-Type": contentType,
          "Content-Disposition": `attachment; filename="recording-${rec.id}.${ext}"`,
          "Content-Length": String(bytes.byteLength),
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "private, no-store",
        },
      });
    } catch (err) {
      if (err instanceof EncryptedObjectNotFoundError) {
        return c.json({ error: "Recording media object not found in archive" }, 404);
      }
      if (err instanceof EncryptedObjectIntegrityError) {
        return c.json({ error: "Recording archive integrity verification failed" }, 500);
      }
      throw err;
    }
  });

  app.get("/api/v1/meetings/:id/recordings/:recordingId/transcript", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "meetings:read")) {
      return c.json({ error: "Missing meetings:read scope" }, 403);
    }

    const roomId = (c.req.param("id") ?? "").trim();
    const recordingId = (c.req.param("recordingId") ?? "").trim();
    const room = await repos.cal.getMeetingRoomRowOnly(roomId);
    if (!room) return c.json({ error: "Meeting room not found" }, 404);

    if (!(await canAccessMeetingArtifacts(repos, room, actor))) {
      return c.json({ error: "Not authorized to read transcripts for this meeting" }, 403);
    }

    const rec = await repos.cal.getMeetingRecordingById(recordingId);
    if (!rec || rec.meetingId !== room.id) {
      return c.json({ error: "Meeting recording not found" }, 404);
    }

    if (rec.transcriptStatus !== "ready" || !rec.transcriptTextEncrypted) {
      return c.json({
        recordingId: rec.id,
        meetingId: room.id,
        status: rec.transcriptStatus,
        language: rec.transcriptLanguage,
        text: null,
        summary: null,
        ...(rec.transcriptError ? { error: rec.transcriptError } : {}),
      });
    }

    const decrypted = await decryptMeetingTranscriptPayload(runtime, rec);
    return c.json({
      recordingId: rec.id,
      meetingId: room.id,
      status: rec.transcriptStatus,
      language: rec.transcriptLanguage,
      text: decrypted.text,
      summary: decrypted.summary,
    });
  });

  app.post("/api/v1/meetings/:id/recordings/:recordingId/transcribe", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "meetings:write")) {
      return c.json({ error: "Missing meetings:write scope" }, 403);
    }

    const env = runtime.getEnv();
    if (!isTranscriptionGloballyEnabled(env)) {
      return c.json(
        {
          error: "Meeting transcription is disabled globally on this deployment",
          code: "TRANSCRIPTION_GLOBALLY_DISABLED",
        },
        403,
      );
    }
    if (!env.AI || typeof env.AI.run !== "function") {
      return c.json(
        {
          error: "Workers AI binding (AI) is not configured",
          code: "AI_BINDING_UNCONFIGURED",
        },
        503,
      );
    }

    const roomId = (c.req.param("id") ?? "").trim();
    const recordingId = (c.req.param("recordingId") ?? "").trim();
    const room = await repos.cal.getMeetingRoomById(roomId);
    if (!room) return c.json({ error: "Meeting room not found" }, 404);

    if (!isMeetingModerator(room, actor)) {
      return c.json(
        { error: "Only meeting hosts, cohosts, or admins can transcribe recordings" },
        403,
      );
    }

    const rec = await repos.cal.getMeetingRecordingById(recordingId);
    if (!rec || rec.meetingId !== room.id) {
      return c.json({ error: "Meeting recording not found" }, 404);
    }
    if (!rec.r2ObjectKey || !rec.dekWrapped) {
      return c.json(
        { error: "Recording media archive is not available yet", code: "RECORDING_NOT_READY" },
        409,
      );
    }

    const rawBody = await c.req.json().catch(() => ({}));
    const parsed = transcribeRecordingBodySchema.safeParse(rawBody ?? {});
    if (!parsed.success) {
      return c.json(
        { error: "Invalid transcription options", details: parsed.error.flatten() },
        400,
      );
    }

    let mediaBytes: Uint8Array<ArrayBuffer>;
    try {
      const decrypted = await decryptMeetingRecordingBytes(runtime, rec);
      mediaBytes = decrypted.bytes;
    } catch (err) {
      if (err instanceof EncryptedObjectNotFoundError) {
        return c.json({ error: "Recording media object not found in archive" }, 404);
      }
      throw err;
    }

    if (mediaBytes.byteLength === 0) {
      return c.json({ error: "Recording audio payload is empty" }, 400);
    }
    if (mediaBytes.byteLength > WHISPER_MAX_AUDIO_BYTES) {
      return c.json(
        {
          error: "Recording exceeds 25 MiB Whisper transcription limit",
          code: "AUDIO_TOO_LARGE",
        },
        413,
      );
    }

    await repos.cal.updateMeetingRecording(rec.id, {
      transcriptStatus: "processing",
      transcriptError: null,
    });

    try {
      const result = await transcribeAudioWithWhisper(env.AI, mediaBytes, {
        ...(parsed.data.language ? { language: parsed.data.language } : {}),
        ...(parsed.data.prompt ? { prompt: parsed.data.prompt } : {}),
      });
      const encrypted = await encryptMeetingTranscriptPayload(
        runtime,
        room.id,
        rec.id,
        result.text,
      );
      await repos.cal.updateMeetingRecording(rec.id, {
        transcriptStatus: "ready",
        transcriptTextEncrypted: encrypted.transcriptTextEncrypted,
        transcriptDekWrapped: encrypted.transcriptDekWrapped,
        transcriptSummaryEncrypted: encrypted.transcriptSummaryEncrypted,
        transcriptLanguage: result.language,
        transcriptError: null,
      });

      await runtime.appendAudit(
        repos,
        actor,
        "meetings.recordings.transcribe",
        `meeting_recording:${rec.id}`,
        "ok",
        {
          meetingId: room.id,
          model: result.model,
          language: result.language,
          wordCount: result.wordCount,
        },
      );

      return c.json({
        ok: true,
        recordingId: rec.id,
        meetingId: room.id,
        status: "ready",
        model: result.model,
        language: result.language,
        wordCount: result.wordCount,
        text: result.text,
      });
    } catch (err) {
      const errMsg = err instanceof Error ? err.message.slice(0, 500) : "Transcription failed";
      await repos.cal.updateMeetingRecording(rec.id, {
        transcriptStatus: "failed",
        transcriptError: errMsg,
      });
      await runtime.appendAudit(
        repos,
        actor,
        "meetings.recordings.transcribe",
        `meeting_recording:${rec.id}`,
        "denied",
        {
          meetingId: room.id,
          reason: errMsg.slice(0, 200),
        },
      );
      return c.json({ error: "Whisper transcription failed", code: "TRANSCRIPTION_FAILED" }, 502);
    }
  });

  app.post("/api/v1/webhooks/realtimekit", async (c) => {
    const declaredLengthRaw = c.req.header("content-length");
    if (declaredLengthRaw) {
      const declaredLength = Number.parseInt(declaredLengthRaw, 10);
      if (Number.isFinite(declaredLength) && declaredLength > PROVIDER_WEBHOOK_MAX_BYTES) {
        return c.json(
          { error: `Webhook payload exceeds ${PROVIDER_WEBHOOK_MAX_BYTES} byte limit` },
          413,
        );
      }
    }

    const env = runtime.getEnv();
    const webhookSecret = env.CF_REALTIME_WEBHOOK_SECRET?.trim() ?? "";
    if (!webhookSecret) {
      return c.json(
        {
          error: "RealtimeKit webhook secret is not configured",
          code: "WEBHOOK_SECRET_UNCONFIGURED",
        },
        401,
      );
    }

    const sigHeader =
      c.req.header("rtk-signature") ??
      c.req.header("dyte-signature") ??
      c.req.header("x-rtk-signature");
    if (!sigHeader) {
      return c.json(
        { error: "Missing rtk-signature webhook header", code: "MISSING_WEBHOOK_SIGNATURE" },
        401,
      );
    }

    const bodyRead = await readStreamBytesWithLimit(
      c.req.raw.body,
      () => c.req.raw.arrayBuffer(),
      PROVIDER_WEBHOOK_MAX_BYTES,
    );
    if (!bodyRead.ok) {
      return c.json(
        { error: `Webhook payload exceeds ${PROVIDER_WEBHOOK_MAX_BYTES} byte limit` },
        413,
      );
    }

    const validSignature = await verifyRealtimeKitWebhookSignature(
      bodyRead.bytes,
      sigHeader,
      webhookSecret,
    );
    if (!validSignature) {
      return c.json(
        { error: "Invalid RealtimeKit webhook signature", code: "INVALID_WEBHOOK_SIGNATURE" },
        401,
      );
    }

    let payload: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(new TextDecoder().decode(bodyRead.bytes));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return c.json({ error: "Invalid webhook JSON object" }, 400);
      }
      payload = parsed as Record<string, unknown>;
    } catch {
      return c.json({ error: "Malformed webhook JSON body" }, 400);
    }

    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const eventName = typeof payload.event === "string" ? payload.event.trim() : "";
    const asObj = (val: unknown): Record<string, unknown> | null =>
      val && typeof val === "object" && !Array.isArray(val)
        ? (val as Record<string, unknown>)
        : null;
    const readStr = (...vals: unknown[]): string | null => {
      for (const v of vals) {
        if (typeof v === "string" && v.trim().length > 0) return v.trim();
      }
      return null;
    };
    const readNum = (...vals: unknown[]): number | null => {
      for (const v of vals) {
        if (typeof v === "number" && Number.isFinite(v) && v >= 0) return v;
      }
      return null;
    };

    const dataObj = asObj(payload.data);
    const recordingObj = asObj(payload.recording) ?? asObj(dataObj?.recording);
    const meetingObj = asObj(payload.meeting) ?? asObj(dataObj?.meeting);
    const participantObj = asObj(payload.participant) ?? asObj(dataObj?.participant);

    if (eventName === "recording.statusUpdate") {
      const providerRecordingId = readStr(
        payload.recordingId,
        payload.recording_id,
        recordingObj?.id,
        dataObj?.recording_id,
        dataObj?.id,
      );
      const providerMeetingId = readStr(
        meetingObj?.id,
        payload.meetingId,
        payload.meeting_id,
        recordingObj?.meetingId,
        recordingObj?.meeting_id,
        dataObj?.meeting_id,
        dataObj?.meetingId,
      );
      const rawStatus =
        readStr(payload.status, recordingObj?.status, dataObj?.status)?.toUpperCase() ?? "";
      const downloadUrl = readStr(
        payload.download_url,
        payload.downloadUrl,
        recordingObj?.download_url,
        recordingObj?.downloadUrl,
        dataObj?.download_url,
        dataObj?.downloadUrl,
      );
      const durationSeconds = Math.trunc(
        readNum(
          payload.durationSeconds,
          payload.duration,
          recordingObj?.recordingDuration,
          recordingObj?.duration,
          dataObj?.recording_duration,
          dataObj?.duration,
        ) ?? 0,
      );
      const payloadMimeType = readStr(
        payload.mimeType,
        payload.mime_type,
        payload.contentType,
        recordingObj?.mimeType,
        recordingObj?.mime_type,
        dataObj?.mime_type,
      );

      let recording = providerRecordingId
        ? await repos.cal.getMeetingRecordingByProviderId(providerRecordingId)
        : null;
      let room = recording ? await repos.cal.getMeetingRoomRowOnly(recording.meetingId) : null;
      if (!room && providerMeetingId) {
        room = await resolveMeetingRoomByProviderId(repos, providerMeetingId);
      }
      if (!room) {
        return c.json({ ok: true, ignored: true, reason: "meeting_not_found" }, 202);
      }

      if (!recording) {
        recording = await repos.cal.createMeetingRecording({
          meetingId: room.id,
          providerRecordingId,
          status: "processing",
          transcriptStatus:
            isTranscriptionGloballyEnabled(env) && room.transcriptionEnabled
              ? "pending"
              : "disabled",
        });
      }

      if (rawStatus === "FAILED" || rawStatus === "ERRORED") {
        await repos.cal.updateMeetingRecording(recording.id, {
          status: "failed",
          endedAt: recording.endedAt ?? nowIso(),
        });
        await runtime.appendAudit(
          repos,
          null,
          "webhooks.realtimekit.recording_failed",
          `meeting_recording:${recording.id}`,
          "denied",
          {
            meetingId: room.id,
            providerRecordingId,
            providerStatus: rawStatus,
          },
        );
        return c.json({
          ok: true,
          event: eventName,
          recordingId: recording.id,
          meetingId: room.id,
          status: "failed",
        });
      }

      const isReadyEvent =
        rawStatus === "UPLOADED" ||
        rawStatus === "READY" ||
        rawStatus === "COMPLETED" ||
        Boolean(downloadUrl);

      if (!isReadyEvent) {
        const nextStatus =
          rawStatus === "INVOKED" || rawStatus === "RECORDING" ? "recording" : "processing";
        await repos.cal.updateMeetingRecording(recording.id, { status: nextStatus });
        return c.json({
          ok: true,
          event: eventName,
          recordingId: recording.id,
          meetingId: room.id,
          status: nextStatus,
        });
      }

      if (!downloadUrl) {
        return c.json({ error: "Missing download_url for ready recording webhook" }, 400);
      }
      if (!isSafeHttpsUrl(downloadUrl, { requirePort443: true })) {
        return c.json({ error: "Unsafe recording download URL", code: "UNSAFE_DOWNLOAD_URL" }, 400);
      }

      // Idempotent retry handling for WORM archive bucket
      let mediaBytes: Uint8Array<ArrayBuffer>;
      if (recording.status === "ready" && recording.r2ObjectKey && recording.dekWrapped) {
        const existingMedia = await decryptMeetingRecordingBytes(runtime, recording);
        mediaBytes = existingMedia.bytes;
      } else {
        const fetchImpl = runtime.getRealtimeFetch() ?? fetch;
        let mediaResp: Response;
        try {
          mediaResp = await fetchImpl(downloadUrl, {
            method: "GET",
            redirect: "manual",
            signal: AbortSignal.timeout(RECORDING_DOWNLOAD_TIMEOUT_MS),
          });
        } catch {
          await repos.cal.updateMeetingRecording(recording.id, { status: "failed" });
          return c.json({ error: "Failed to fetch recording media" }, 502);
        }

        if (mediaResp.redirected || (mediaResp.status >= 300 && mediaResp.status < 400)) {
          await repos.cal.updateMeetingRecording(recording.id, { status: "failed" });
          return c.json(
            { error: "Recording download rejected HTTP redirect", code: "REDIRECT_REJECTED" },
            400,
          );
        }
        if (!mediaResp.ok) {
          await repos.cal.updateMeetingRecording(recording.id, { status: "failed" });
          return c.json({ error: `Recording download failed (HTTP ${mediaResp.status})` }, 502);
        }

        const mediaDeclaredLen = mediaResp.headers.get("content-length");
        if (mediaDeclaredLen) {
          const parsedLen = Number.parseInt(mediaDeclaredLen, 10);
          if (Number.isFinite(parsedLen) && parsedLen > RECORDING_MAX_DOWNLOAD_BYTES) {
            await repos.cal.updateMeetingRecording(recording.id, { status: "failed" });
            return c.json({ error: "Recording exceeds 50 MiB archive size limit" }, 413);
          }
        }

        const mediaRead = await readStreamBytesWithLimit(
          mediaResp.body,
          () => mediaResp.arrayBuffer(),
          RECORDING_MAX_DOWNLOAD_BYTES,
        );
        if (!mediaRead.ok) {
          await repos.cal.updateMeetingRecording(recording.id, { status: "failed" });
          return c.json({ error: "Recording exceeds 50 MiB archive size limit" }, 413);
        }
        mediaBytes = mediaRead.bytes;

        const mimeType = normalizeRecordingMimeType(
          mediaResp.headers.get("content-type") ?? payloadMimeType,
        );
        const archived = await encryptAndStoreMeetingRecording(
          runtime,
          room.id,
          recording.id,
          mediaBytes,
          mimeType,
        );

        const updatedAfterArchive = await repos.cal.updateMeetingRecording(recording.id, {
          status: "ready",
          r2ObjectKey: archived.r2ObjectKey,
          dekWrapped: archived.dekWrapped,
          sizeBytes: mediaBytes.byteLength,
          durationSeconds,
          mimeType,
          endedAt: recording.endedAt ?? nowIso(),
          transcriptStatus:
            isTranscriptionGloballyEnabled(env) && room.transcriptionEnabled
              ? "pending"
              : "disabled",
        });
        if (updatedAfterArchive) {
          recording = updatedAfterArchive;
        }
      }

      // Strictly opt-in auto-transcription: requires global env flag AND room opt-in AND AI binding AND <= 25 MiB
      if (
        isTranscriptionGloballyEnabled(env) &&
        room.transcriptionEnabled &&
        recording.transcriptStatus !== "ready" &&
        env.AI &&
        typeof env.AI.run === "function" &&
        mediaBytes.byteLength > 0 &&
        mediaBytes.byteLength <= WHISPER_MAX_AUDIO_BYTES
      ) {
        await repos.cal.updateMeetingRecording(recording.id, {
          transcriptStatus: "processing",
          transcriptError: null,
        });
        try {
          const result = await transcribeAudioWithWhisper(env.AI, mediaBytes);
          const encrypted = await encryptMeetingTranscriptPayload(
            runtime,
            room.id,
            recording.id,
            result.text,
          );
          const updatedWithTranscript = await repos.cal.updateMeetingRecording(recording.id, {
            transcriptStatus: "ready",
            transcriptTextEncrypted: encrypted.transcriptTextEncrypted,
            transcriptDekWrapped: encrypted.transcriptDekWrapped,
            transcriptSummaryEncrypted: encrypted.transcriptSummaryEncrypted,
            transcriptLanguage: result.language,
            transcriptError: null,
          });
          if (updatedWithTranscript) {
            recording = updatedWithTranscript;
          }
        } catch (err) {
          const errMsg = err instanceof Error ? err.message.slice(0, 500) : "Transcription failed";
          const updatedFailed = await repos.cal.updateMeetingRecording(recording.id, {
            transcriptStatus: "failed",
            transcriptError: errMsg,
          });
          if (updatedFailed) {
            recording = updatedFailed;
          }
        }
      }

      await broadcastMeetingHubEvent(env, room.id, {
        type: "meeting.recording.ready",
        recordingId: recording.id,
        status: recording.status,
        transcriptStatus: recording.transcriptStatus,
      });

      await runtime.appendAudit(
        repos,
        null,
        "webhooks.realtimekit.recording_ready",
        `meeting_recording:${recording.id}`,
        "ok",
        {
          meetingId: room.id,
          providerRecordingId,
          sizeBytes: recording.sizeBytes,
          transcriptStatus: recording.transcriptStatus,
        },
      );

      return c.json({
        ok: true,
        event: eventName,
        recordingId: recording.id,
        meetingId: room.id,
        status: recording.status,
        transcriptStatus: recording.transcriptStatus,
      });
    }

    if (eventName === "meeting.participantLeft" || eventName === "meeting.ended") {
      const providerMeetingId = readStr(
        meetingObj?.id,
        payload.meetingId,
        payload.meeting_id,
        dataObj?.meeting_id,
        dataObj?.meetingId,
      );
      const room = providerMeetingId
        ? await resolveMeetingRoomByProviderId(repos, providerMeetingId)
        : null;
      if (!room) {
        return c.json({ ok: true, ignored: true, reason: "meeting_not_found" }, 202);
      }

      const now = nowIso();
      await repos.cal.touchMeetingActivity(room.id, now);

      if (eventName === "meeting.participantLeft") {
        const customParticipantId = readStr(
          participantObj?.customParticipantId,
          participantObj?.custom_participant_id,
          payload.customParticipantId,
          payload.custom_participant_id,
          dataObj?.custom_participant_id,
        );
        if (customParticipantId) {
          const left = await repos.cal.leaveMeetingParticipantByIdentity(room.id, {
            participantId: customParticipantId,
          });
          if (left) {
            await broadcastMeetingHubEvent(env, room.id, {
              type: "meeting.participant.left",
              participantId: left.id,
              userId: left.userId,
              displayName: left.displayName,
              role: left.role,
            });
          }
        }
      } else {
        await repos.db
          .prepare(
            `UPDATE meeting_participants
             SET admission_state = 'left', left_at = ?
             WHERE meeting_id = ? AND left_at IS NULL`,
          )
          .bind(now, room.id)
          .run();
      }

      return c.json({
        ok: true,
        event: eventName,
        meetingId: room.id,
      });
    }

    return c.json({ ok: true, ignored: true, event: eventName || "unknown" });
  });

  // ============================================================================
  // Public Session-less Calendar RSVP (GET & POST on both /rsvp/:token and /calendar/rsvp/:token)
  // ============================================================================

  const resolvePublicRsvpRecord = async (repos: TowerRepositories, token: string) => {
    const tokenHash = await sha256Hex(token);
    let rsvpRow = await repos.db
      .prepare(
        `SELECT id, event_id, attendee_email, status, comment, verified_via_dkim, responded_at, expires_at
         FROM calendar_rsvps
         WHERE rsvp_token_hash = ?
         LIMIT 1`,
      )
      .bind(tokenHash)
      .first<{
        id: string;
        event_id: string;
        attendee_email: string;
        status: string;
        comment: string;
        verified_via_dkim: number;
        responded_at: string | null;
        expires_at: string | null;
      }>();

    // SEC-01: Only synthesize the demo-token RSVP fixture when demo mode is explicitly allowed
    if (!rsvpRow && token === "demo-token" && runtime.isDemoAllowed()) {
      let demoEvent = await repos.cal.getEventById("evt_demo_standup");
      if (!demoEvent) {
        const demoAdmin = await repos.auth.getUserById("usr_demo_admin");
        if (demoAdmin) {
          const demoEvents = await repos.cal.listEvents(demoAdmin.id);
          demoEvent = demoEvents[0] ?? null;
        }
      }
      if (demoEvent) {
        const now = nowIso();
        const demoAttendeeEmail = "guest@example.org";
        const demoExpiresAt = computeRsvpExpiresAt(demoEvent.endsAt);
        await repos.db
          .prepare(
            `INSERT INTO calendar_rsvps (
              id, event_id, attendee_email, status, rsvp_token_hash, comment, verified_via_dkim, expires_at, updated_at
            ) VALUES (?, ?, ?, 'pending', ?, '', 0, ?, ?)
            ON CONFLICT(event_id, attendee_email) DO UPDATE SET
              rsvp_token_hash = excluded.rsvp_token_hash`,
          )
          .bind(createId("rsvp"), demoEvent.id, demoAttendeeEmail, tokenHash, demoExpiresAt, now)
          .run();

        rsvpRow = await repos.db
          .prepare(
            `SELECT id, event_id, attendee_email, status, comment, verified_via_dkim, responded_at, expires_at
             FROM calendar_rsvps
             WHERE rsvp_token_hash = ?
             LIMIT 1`,
          )
          .bind(tokenHash)
          .first<{
            id: string;
            event_id: string;
            attendee_email: string;
            status: string;
            comment: string;
            verified_via_dkim: number;
            responded_at: string | null;
            expires_at: string | null;
          }>();
      }
    }

    if (!rsvpRow) return null;
    const expired = Boolean(rsvpRow.expires_at && rsvpRow.expires_at <= nowIso());
    const event = await repos.cal.getEventById(rsvpRow.event_id);
    if (!event) return null;
    const organizer = await repos.auth.getUserById(event.ownerUserId);
    return { rsvpRow, event, organizer, expired };
  };

  const handleGetPublicRsvp = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const token = (c.req.param("token") ?? "").trim();
    if (!token || token.length > 256) {
      return c.json({ error: "Invalid RSVP token" }, 400);
    }

    const resolved = await resolvePublicRsvpRecord(repos, token);
    if (!resolved) {
      return c.json({ error: "Invalid or expired RSVP token" }, 404);
    }
    if (resolved.expired) {
      return c.json({ error: "RSVP token has expired", code: "RSVP_EXPIRED", expired: true }, 410);
    }

    const { rsvpRow, event, organizer } = resolved;
    const currentStatus: "accepted" | "tentative" | "declined" | null =
      rsvpRow.status === "accepted" ||
      rsvpRow.status === "tentative" ||
      rsvpRow.status === "declined"
        ? rsvpRow.status
        : null;

    const invitation = {
      token,
      eventId: event.id,
      eventTitle: event.title,
      startsAt: event.startsAt,
      endsAt: event.endsAt,
      timezone: event.timezone || "UTC",
      organizerName: organizer?.displayName ?? "Event Organizer",
      organizerEmail: organizer?.email ?? "organizer@tower.local",
      organizerAuthAligned: Boolean(rsvpRow.verified_via_dkim),
      attendeeEmail: rsvpRow.attendee_email,
      location: event.location,
      videoMeetingUrl: event.meetingId ? `/meet/${event.meetingId}` : null,
      description: event.description,
      currentStatus,
      comment: rsvpRow.comment,
      expiresAt: rsvpRow.expires_at,
      expired: false,
    };

    return c.json({
      ...invitation,
      invitation,
    });
  };

  const handlePostPublicRsvp = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const token = (c.req.param("token") ?? "").trim();
    if (!token || token.length > 256) {
      return c.json({ error: "Invalid RSVP token" }, 400);
    }

    const rawBody = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    const normalizedBody =
      rawBody && typeof rawBody === "object" && !Array.isArray(rawBody)
        ? {
            ...rawBody,
            comment:
              typeof rawBody.comment === "string"
                ? rawBody.comment
                : typeof rawBody.note === "string"
                  ? rawBody.note
                  : undefined,
          }
        : rawBody;

    const parsed = rsvpResponseSchema.safeParse(normalizedBody);
    if (!parsed.success) {
      return c.json({ error: "Invalid RSVP payload", details: parsed.error.flatten() }, 400);
    }

    const resolved = await resolvePublicRsvpRecord(repos, token);
    if (!resolved) {
      return c.json({ error: "Invalid or expired RSVP token" }, 404);
    }
    if (resolved.expired) {
      return c.json({ error: "RSVP token has expired", code: "RSVP_EXPIRED", expired: true }, 410);
    }

    const { rsvpRow, event } = resolved;
    const now = nowIso();
    const comment = parsed.data.comment ?? "";

    await repos.db
      .prepare(
        `UPDATE calendar_rsvps
         SET status = ?, comment = ?, responded_at = ?, updated_at = ?
         WHERE id = ?`,
      )
      .bind(parsed.data.status, comment, now, now, rsvpRow.id)
      .run();

    // Sync attendee RSVP status onto calendar_events.attendees_json
    const targetEmail = rsvpRow.attendee_email.toLowerCase();
    let found = false;
    const nextAttendees = event.attendees.map((att) => {
      if (att.email.toLowerCase() === targetEmail) {
        found = true;
        return { ...att, status: parsed.data.status };
      }
      return att;
    });
    if (!found) {
      nextAttendees.push({ email: rsvpRow.attendee_email, status: parsed.data.status });
    }
    await repos.db
      .prepare("UPDATE calendar_events SET attendees_json = ?, updated_at = ? WHERE id = ?")
      .bind(JSON.stringify(nextAttendees), now, event.id)
      .run();

    await runtime.appendAudit(
      repos,
      null,
      "calendar.rsvp.respond",
      `event:${rsvpRow.event_id}`,
      "ok",
      {
        attendeeEmail: rsvpRow.attendee_email,
        status: parsed.data.status,
      },
    );

    return c.json({
      ok: true,
      currentStatus: parsed.data.status,
      rsvp: {
        id: rsvpRow.id,
        eventId: rsvpRow.event_id,
        attendeeEmail: rsvpRow.attendee_email,
        status: parsed.data.status,
        comment,
        respondedAt: now,
      },
      event: {
        id: event.id,
        title: event.title,
        startsAt: event.startsAt,
        endsAt: event.endsAt,
        location: event.location,
      },
    });
  };

  app.get("/api/v1/rsvp/:token", handleGetPublicRsvp);
  app.get("/api/v1/calendar/rsvp/:token", handleGetPublicRsvp);
  app.post("/api/v1/rsvp/:token", handlePostPublicRsvp);
  app.post("/api/v1/calendar/rsvp/:token", handlePostPublicRsvp);
}
