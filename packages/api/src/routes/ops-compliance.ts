import {
  addSuppressionSchema,
  createCalendarEventSchema,
  createMeetingSchema,
  isSafeWebhookUrl,
  pushSubscriptionSchema,
  rsvpResponseSchema,
} from "@tower/contracts";
import {
  assertTransition,
  type BackupChunkSummary,
  type ChunkedBackupManifest,
  canIssueParticipantMediaToken,
  compileSafeRegex,
  createRealtimeKitProvider,
  DLP_REVIEW_MACHINE,
  type DlpReviewState,
  type DmarcAggregateReport,
  DmarcXmlError,
  deriveCanonicalWebhookEventId,
  type EncryptedBackupBundle,
  exportDmarcCsv,
  finalizeChunkedBackupManifest,
  importBackupAesKey,
  indexBackupChunkEnvelopes,
  isExcludedBackupTable,
  kickRealtimeParticipant,
  MAX_BACKUP_CHUNK_PLAINTEXT_BYTES,
  MEETING_ROOM_MACHINE,
  type MeetingRoomState,
  OUTBOUND_MAIL_MACHINE,
  openAesGcmText,
  PARTICIPANT_ADMISSION_MACHINE,
  type ParseProviderFeedbackOptions,
  type ParticipantAdmissionEvent,
  type ParticipantAdmissionState,
  parseDmarcAggregateXml,
  type SealedBackupChunk,
  type SealedEnvelope,
  SOFT_BOUNCE_SUPPRESSION_THRESHOLD,
  SOFT_BOUNCE_WINDOW_HOURS,
  sealAesGcm,
  sealBackupChunk,
  sha256Hex,
  signBackupManifest,
  transition,
  UnsafeRegexError,
  verifyAndParseProviderFeedback,
  verifyBackupManifestMac,
  verifyEncryptedBackupBundle,
  verifyPassword,
  verifySingleBackupChunk,
} from "@tower/core";
import {
  createId,
  DlpSelfApprovalError,
  EncryptedObjectIntegrityError,
  EncryptedObjectNotFoundError,
  type MeetingRoomWithParticipants,
  MemoryR2Bucket,
  nowIso,
  type OutboundTransportRecord,
  PushEndpointOwnershipError,
  type TowerEnvBindings,
} from "@tower/db";
import type { Context, Hono } from "hono";
import { z } from "zod";
import { authorizeChannelAccess } from "../chat-policy.ts";
import {
  type ActorContext,
  generateOpaqueToken,
  hasScope,
  isAdminOrOwner,
  mapAgentToView,
  mapChannelToView,
  mapChatMessageToView,
  mapEventToView,
  mapIdpAppToView,
  mapMailMessageToView,
  mapMeetingToView,
  readRequestTextWithLimit,
  requireInteractiveSession,
  TowerHttpError,
  type TowerRepositories,
  type TowerRuntime,
  unauthorizedResponse,
} from "../context.ts";
import { buildMemoryFallbackWorkspace } from "../fallback-preview.ts";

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

const SUPPORTED_FEEDBACK_PROVIDERS = new Set([
  "ses",
  "aws_ses",
  "sns",
  "resend",
  "svix",
  "standard_webhooks",
]);

/**
 * Additional D1 auth-token / credential tables explicitly stripped before building
 * an encrypted backup snapshot (alongside `sessions`, `*_collection_grants`, etc.
 * enforced by `createEncryptedBackupBundle`).
 */
const EXPLICITLY_EXCLUDED_BACKUP_TABLES = new Set([
  "idp_tokens",
  "idp_auth_codes",
  "scim_tokens",
  "email_otp_challenges",
  "login_tickets",
  "passkey_challenges",
  "api_keys",
  "agent_credentials",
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

function readEnvString(env: TowerEnvBindings, key: string): string | undefined {
  const value = (env as Record<string, unknown>)[key];
  if (typeof value === "string" && value.trim().length > 0) {
    return value.trim();
  }
  return undefined;
}

const fallbackBackupBuckets = new WeakMap<TowerRuntime, R2Bucket>();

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
      status: 403 | 409;
      error: string;
    };

/**
 * Unified meeting admission policy shared by BOTH authenticated `/meetings/:id/token`
 * and session-less `/meetings/:id/guest-join`: enforces `MEETING_ROOM_MACHINE`,
 * `PARTICIPANT_ADMISSION_MACHINE`, room lock, passcode verification, host/existing admission,
 * per-participant guest tokens (no display-name admission inheritance), and waiting-room gating (SEC-08).
 */
async function admitMeetingParticipant(input: {
  repos: TowerRepositories;
  room: MeetingRoomWithParticipants;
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
    ? room.participants.find((p) => p.userId === actor.user.id && p.leftAt === null)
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
  const freshGuestToken = generateOpaqueToken("gtok", 32);
  const freshGuestTokenHash = await sha256Hex(freshGuestToken);
  const persisted = await repos.cal.upsertMeetingParticipantRespectingDenial({
    meetingId: room.id,
    userId: null,
    displayName: input.displayName,
    role: "guest",
    admissionState,
    guestTokenHash: freshGuestTokenHash,
    audioMuted: Boolean(input.audioMuted),
    videoMuted: Boolean(input.videoMuted),
  });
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

async function createAndFinalizeRealtimeRoom(
  repos: TowerRepositories,
  room: MeetingRoomWithParticipants,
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
  room: MeetingRoomWithParticipants,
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

export function registerOpsComplianceRoutes(app: Hono, runtime: TowerRuntime): void {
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
    const idpApps = (await repos.ops.listIdpApps()).slice(0, WORKSPACE_DIRECTORY_LIMIT);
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
      idpApps: idpApps.map(mapIdpAppToView),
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

  // ============================================================================
  // Calendar Events & Cloudflare Realtime Meetings
  // ============================================================================

  app.get("/api/v1/calendar/events", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ events: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:read")) {
      return c.json({ error: "Missing calendar:read scope" }, 403);
    }

    const events = await repos.cal.listEvents(actor.user.id, {
      calendarId: c.req.query("calendarId") || undefined,
      startsAfter: c.req.query("startsAfter") || undefined,
      endsBefore: c.req.query("endsBefore") || undefined,
    });
    return c.json({ events: events.map(mapEventToView) });
  });

  app.post("/api/v1/calendar/events", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "calendar:write")) {
      return c.json({ error: "Missing calendar:write scope" }, 403);
    }

    const parsed = createCalendarEventSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid calendar event", details: parsed.error.flatten() }, 400);
    }

    let calendars = await repos.cal.listCalendars(actor.user.id);
    if (calendars.length === 0) {
      const createdCal = await repos.cal.createCalendar({
        ownerUserId: actor.user.id,
        name: "Primary",
      });
      calendars = [createdCal];
    }
    const calendar = calendars[0];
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
      location: parsed.data.location || (meetingId ? "Tower Video Room" : ""),
      description: parsed.data.description,
      attendees: parsed.data.attendees.map((email) => ({ email, status: "pending" })),
      meetingId,
    });

    const rsvpTokens: Record<string, string> = {};
    const now = nowIso();
    for (const email of parsed.data.attendees) {
      const normalizedEmail = email.trim().toLowerCase();
      const rawToken = generateOpaqueToken("rsvp", 24);
      const tokenHash = await sha256Hex(rawToken);
      await repos.db
        .prepare(
          `INSERT INTO calendar_rsvps (
            id, event_id, attendee_email, status, rsvp_token_hash, comment, verified_via_dkim, updated_at
          ) VALUES (?, ?, ?, 'pending', ?, '', 0, ?)
          ON CONFLICT(event_id, attendee_email) DO UPDATE SET
            rsvp_token_hash = excluded.rsvp_token_hash,
            updated_at = excluded.updated_at`,
        )
        .bind(createId("rsvp"), event.id, normalizedEmail, tokenHash, now)
        .run();
      rsvpTokens[normalizedEmail] = rawToken;
    }

    await runtime.appendAudit(repos, actor, "calendar.create", `event:${event.id}`);
    return c.json({ event: mapEventToView(event), rsvpTokens }, 201);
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
    return c.json({ meetings: meetings.map(mapMeetingToView) });
  });

  app.post("/api/v1/meetings", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "meetings:write")) {
      return c.json({ error: "Missing meetings:write scope" }, 403);
    }

    const parsed = createMeetingSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid meeting request", details: parsed.error.flatten() }, 400);
    }

    // SEC-06: Authorize channel write access BEFORE creating a huddle or mutating chat_channels.active_huddle_id
    if (parsed.data.channelId) {
      const authz = await authorizeChannelAccess(repos, actor, parsed.data.channelId, "write");
      if (!authz.ok) {
        return c.json({ error: authz.error }, authz.status);
      }
    }

    const room = await repos.cal.createMeetingRoom({
      title: parsed.data.title,
      hostUserId: actor.user.id,
      channelId: parsed.data.channelId ?? null,
      calendarEventId: parsed.data.calendarEventId ?? null,
      waitingRoomEnabled: parsed.data.waitingRoomEnabled,
      allowGuests: parsed.data.allowGuests,
      recordingEnabled: parsed.data.recordingEnabled,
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
    await runtime.appendAudit(repos, actor, "meetings.create", `meeting:${room.id}`);
    return c.json({ meeting: full ? mapMeetingToView(full) : null }, 201);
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
      // SEC-11: Single atomic D1 batch updates dlp_reviews + mail_send_jobs + mail_messages together
      const result = await repos.ops.decideDlpReviewAndUpdateLinkedAtomic({
        reviewId,
        decision: nextReviewDecision,
        reviewerUserId: actor.user.id,
        note,
        nextJobStatus: nextMailState,
        nextMessageStatus: nextMailState,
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

  // ============================================================================
  // Deliverability Ops: Transports, Suppressions & SSRF-Safe Outbound Webhooks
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
    return c.json({ transports: redacted });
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

    if (parsed.data.includeBody && !parsed.data.mailboxId) {
      return c.json(
        { error: "mailboxId is required when includeBody is enabled on a webhook" },
        400,
      );
    }

    const signingSecret = generateOpaqueToken("whsec", 24);
    const encKey = await runtime.getEncryptionKey();
    const sealed = await sealAesGcm(encKey, "kek_v1", signingSecret, `webhook:${actor.user.id}`);

    const webhook = await repos.ops.createWebhookSubscription({
      ownerUserId: actor.user.id,
      url: parsed.data.url,
      events: parsed.data.events,
      secretEnvelopeJson: JSON.stringify(sealed),
      includeBody: parsed.data.includeBody,
      mailboxId: parsed.data.mailboxId ?? null,
    });

    await runtime.appendAudit(repos, actor, "ops.webhooks.create", `webhook:${webhook.id}`);
    return c.json({ webhook, signingSecret }, 201);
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
        if (EXPLICITLY_EXCLUDED_BACKUP_TABLES.has(name) || isExcludedBackupTable(name)) {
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
    const realtimeConfigured = Boolean(env.CF_REALTIME_APP_ID && env.CF_REALTIME_API_TOKEN);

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
        role: admission.role,
        authToken: null,
        joinToken: null,
        lobbyToken,
        iceServers: [],
      });
    }

    if (realtimeConfigured && env.CF_REALTIME_APP_ID && env.CF_REALTIME_API_TOKEN) {
      const provider = createRealtimeKitProvider({
        auth: {
          kind: "basic",
          organizationId: env.CF_REALTIME_APP_ID,
          apiKey: env.CF_REALTIME_API_TOKEN,
        },
        fetchImpl: runtime.getRealtimeFetch(),
      });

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
        participantId: minted.participantId,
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
      role: admission.role,
      iceServers: [],
    });
  });

  // GET /api/v1/meetings/:id/public (public session-less meeting room metadata for GuestMeetingView)
  app.get("/api/v1/meetings/:id/public", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const roomId = c.req.param("id").trim();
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
      locked: room.locked,
      passcodeRequired: Boolean(passcodeRow?.passcode_hash),
      participantCount: activeParticipants.length,
      scheduledStart: linkedEvent?.startsAt ?? room.createdAt,
    };

    return c.json({
      ...publicRoom,
      room: publicRoom,
    });
  });

  // POST /api/v1/meetings/:id/guest-join (SEC-08 unified admission + COST-08 atomic claimRealtimeRoomId)
  app.post("/api/v1/meetings/:id/guest-join", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const roomId = c.req.param("id").trim();
    if (!roomId || roomId.length > 128) {
      return c.json({ error: "Invalid meeting ID" }, 400);
    }

    const room = await repos.cal.getMeetingRoomById(roomId);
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
      return c.json({ error: admission.error }, admission.status);
    }

    let joinToken: string | null = null;
    let iceServers: Array<{ urls: string | string[]; username?: string; credential?: string }> = [];
    let effectiveAdmissionState: "admitted" | "waiting" = admission.admissionState;
    const env = runtime.getEnv();
    if (canIssueParticipantMediaToken(admission.admissionState)) {
      if (env.CF_REALTIME_APP_ID && env.CF_REALTIME_API_TOKEN) {
        const provider = createRealtimeKitProvider({
          auth: {
            kind: "basic",
            organizationId: env.CF_REALTIME_APP_ID,
            apiKey: env.CF_REALTIME_API_TOKEN,
          },
          fetchImpl: runtime.getRealtimeFetch(),
        });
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
  });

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
        if (
          env.CF_REALTIME_APP_ID &&
          env.CF_REALTIME_API_TOKEN &&
          room.providerMeetingId &&
          !room.providerMeetingId.startsWith("claiming:")
        ) {
          const kickRes = await kickRealtimeParticipant(
            {
              auth: {
                kind: "basic",
                organizationId: env.CF_REALTIME_APP_ID,
                apiKey: env.CF_REALTIME_API_TOKEN,
              },
            },
            room.providerMeetingId,
            participantId,
            runtime.getRealtimeFetch(),
          );
          providerRevoked = kickRes.revoked;
        }
      }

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

  // ============================================================================
  // Public Session-less Calendar RSVP (GET & POST on both /rsvp/:token and /calendar/rsvp/:token)
  // ============================================================================

  const resolvePublicRsvpRecord = async (repos: TowerRepositories, token: string) => {
    const tokenHash = await sha256Hex(token);
    let rsvpRow = await repos.db
      .prepare(
        `SELECT id, event_id, attendee_email, status, comment, verified_via_dkim, responded_at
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
        await repos.db
          .prepare(
            `INSERT INTO calendar_rsvps (
              id, event_id, attendee_email, status, rsvp_token_hash, comment, verified_via_dkim, updated_at
            ) VALUES (?, ?, ?, 'pending', ?, '', 0, ?)
            ON CONFLICT(event_id, attendee_email) DO UPDATE SET
              rsvp_token_hash = excluded.rsvp_token_hash`,
          )
          .bind(createId("rsvp"), demoEvent.id, demoAttendeeEmail, tokenHash, now)
          .run();

        rsvpRow = await repos.db
          .prepare(
            `SELECT id, event_id, attendee_email, status, comment, verified_via_dkim, responded_at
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
          }>();
      }
    }

    if (!rsvpRow) return null;
    const event = await repos.cal.getEventById(rsvpRow.event_id);
    if (!event) return null;
    const organizer = await repos.auth.getUserById(event.ownerUserId);
    return { rsvpRow, event, organizer };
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
