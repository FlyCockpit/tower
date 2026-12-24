import { implement } from "@orpc/server";
import {
  type ChatAttachmentView,
  type DomainDnsStatusView,
  isSafeWebhookUrl,
  type MailMessageView,
  type TowerScope,
  towerContract,
} from "@tower/contracts";
import {
  assertTransition,
  buildVcard,
  expandRruleOccurrences,
  type IcalRrule,
  kickRealtimeParticipant,
  MEETING_ROOM_MACHINE,
  type MeetingRoomState,
  mergeVcardFields,
  openAesGcmText,
  PARTICIPANT_ADMISSION_MACHINE,
  parseIcalendar,
  parseVcard,
  type RealtimeKitProviderConfig,
  type SealedEnvelope,
  sealAesGcm,
  sha256Hex,
  startRealtimeRecording,
  stopRealtimeRecording,
  transcribeAudioWithWhisper,
  transition,
  verifyDomainDns,
  WHISPER_MAX_AUDIO_BYTES,
  WHISPER_TRANSCRIPTION_MODEL,
} from "@tower/core";
import {
  type AddressBookRecord,
  type AgentCredentialRecord,
  type CalendarEventRecord,
  type CalendarRecord,
  type CalendarTaskRecord,
  type ContactCardRecord,
  createId,
  type DomainRecord,
  DraftLimitExceededError,
  type DraftRecord,
  DraftRevisionConflictError,
  EncryptedObjectIntegrityError,
  EncryptedObjectNotFoundError,
  EncryptedObjectStore,
  generateStorageDek,
  LegalHoldActiveError,
  type MailAttachmentRecord,
  type MailboxRecord,
  type MailMessageRecord,
  type MailMessageStatus,
  type MeetingRecordingRecord,
  type MeetingRoomRecord,
  type MeetingRoomWithParticipants,
  nowIso,
  type TowerEnvBindings,
  type WorkspaceGroupRecord,
} from "@tower/db";
import type { Context } from "hono";
import { authorizeChannelAccess, enforceAgentPostingPolicy } from "../chat-policy.ts";
import {
  type ActorContext,
  generateOpaqueToken,
  hasScope,
  isAdminOrOwner,
  mapAgentToView,
  mapChannelToView,
  mapChatMessageToView,
  mapEventToView,
  mapMailMessageToView,
  mapMeetingToView,
  requireInteractiveSession,
  resolveAuthorizedMailbox,
  TowerHttpError,
  type TowerRepositories,
  type TowerRuntime,
  VALID_SCOPE_SET,
} from "../context.ts";
import {
  BodyStorageUnavailableError,
  cleanupPurgedR2Keys,
  cleanupUnreferencedBodyKey,
  hydrateDraftBodyFromR2,
  hydrateMessageBodyFromR2,
  offloadBodyToR2IfNeeded,
} from "../routes/mail-body-storage.ts";
import { validateStagedChatAttachments } from "../routes/media-utils.ts";

export interface TowerOrpcContext {
  request: Request;
  honoContext: Context;
}

const WORKSPACE_DIRECTORY_LIMIT = 50;
const MEETING_IDLE_TIMEOUT_MINUTES = 15;

type TowerOrpcErrorMap = {
  UNAUTHORIZED: (options?: { message?: string }) => Error;
  FORBIDDEN: (options?: { message?: string }) => Error;
  NOT_FOUND: (options?: { message?: string }) => Error;
  CONFLICT: (options?: { message?: string }) => Error;
  BAD_REQUEST: (options?: { message?: string }) => Error;
  SERVICE_UNAVAILABLE: (options?: { message?: string }) => Error;
};

function throwHttpErrorAsOrpc(err: unknown, errors: TowerOrpcErrorMap): never {
  if (err instanceof TowerHttpError) {
    switch (err.status) {
      case 400:
        throw errors.BAD_REQUEST({ message: err.message });
      case 401:
        throw errors.UNAUTHORIZED({ message: err.message });
      case 403:
        throw errors.FORBIDDEN({ message: err.message });
      case 404:
        throw errors.NOT_FOUND({ message: err.message });
      case 409:
        throw errors.CONFLICT({ message: err.message });
      default:
        throw errors.SERVICE_UNAVAILABLE({ message: err.message });
    }
  }
  throw err;
}

async function requireAuth(
  runtime: TowerRuntime,
  context: TowerOrpcContext,
  errors: TowerOrpcErrorMap,
  options: { requiredScope?: TowerScope } = {},
): Promise<{ repos: TowerRepositories; actor: ActorContext }> {
  let repos: TowerRepositories | null;
  try {
    repos = await runtime.getRepos();
  } catch (err) {
    throwHttpErrorAsOrpc(err, errors);
  }
  if (!repos) {
    throw errors.SERVICE_UNAVAILABLE({ message: "Database binding TOWER_DB is not configured" });
  }

  let actor: ActorContext | null;
  try {
    actor = await runtime.resolveActor(context.honoContext, repos, { allowDemoFallback: false });
  } catch (err) {
    throwHttpErrorAsOrpc(err, errors);
  }
  if (!actor) {
    throw errors.UNAUTHORIZED({ message: "Authentication required" });
  }

  if (options.requiredScope && !hasScope(actor, options.requiredScope)) {
    throw errors.FORBIDDEN({ message: `Missing ${options.requiredScope} scope` });
  }

  return { repos, actor };
}

function isMailAdmin(actor: ActorContext): boolean {
  return isAdminOrOwner(actor) || actor.user.role === "mail_admin";
}

function mapWorkspaceGroup(group: WorkspaceGroupRecord) {
  return {
    id: group.id,
    displayName: group.displayName,
    description: group.description,
    externalId: group.externalId,
    memberUserIds: group.memberUserIds,
    memberCount: group.memberCount,
    linkedDistributionListId: group.linkedDistributionListId,
    linkedChatChannelId: group.linkedChatChannelId,
    createdAt: group.createdAt,
    updatedAt: group.updatedAt,
  };
}

function isUniqueConstraintError(err: unknown): boolean {
  return err instanceof Error && /unique constraint/i.test(err.message);
}

async function requireGroupAdmin(
  runtime: TowerRuntime,
  context: TowerOrpcContext,
  errors: TowerOrpcErrorMap,
): Promise<{ repos: TowerRepositories; actor: ActorContext }> {
  const { repos, actor } = await requireAuth(runtime, context, errors, {
    requiredScope: "idp:admin",
  });
  if (!isAdminOrOwner(actor)) {
    throw errors.FORBIDDEN({ message: "Admin role and idp:admin scope required" });
  }
  return { repos, actor };
}

async function validateGroupLinkedResources(
  repos: TowerRepositories,
  input: {
    linkedDistributionListId?: string | null;
    linkedChatChannelId?: string | null;
  },
  errors: TowerOrpcErrorMap,
): Promise<void> {
  const dlId = input.linkedDistributionListId?.trim();
  if (dlId) {
    const dlRow = await repos.db
      .prepare("SELECT id FROM distribution_lists WHERE id = ? LIMIT 1")
      .bind(dlId)
      .first<{ id: string }>();
    if (!dlRow) {
      throw errors.NOT_FOUND({ message: "Linked distribution list not found" });
    }
  }

  const chId = input.linkedChatChannelId?.trim();
  if (chId) {
    const chRow = await repos.db
      .prepare("SELECT id FROM chat_channels WHERE id = ? LIMIT 1")
      .bind(chId)
      .first<{ id: string }>();
    if (!chRow) {
      throw errors.NOT_FOUND({ message: "Linked chat channel not found" });
    }
  }
}

function mapDomainSummary(domain: DomainRecord): Record<string, unknown> & {
  id: string;
  hostname: string;
  status: string;
  dkimSelector: string;
  inboundEnabled: boolean;
  outboundEnabled: boolean;
  lastDnsCheckAt: string | null;
} {
  let lastDnsCheckAt: string | null = null;
  if (domain.dnsAuditJson) {
    try {
      const parsed = JSON.parse(domain.dnsAuditJson) as { lastCheckedAt?: unknown };
      if (typeof parsed?.lastCheckedAt === "string") {
        lastDnsCheckAt = parsed.lastCheckedAt;
      }
    } catch {
      // Ignore malformed dnsAuditJson
    }
  }
  return {
    ...domain,
    lastDnsCheckAt,
  };
}

function formatMailMessageView(
  msg: MailMessageRecord,
  attachments?: MailAttachmentRecord[],
): MailMessageView {
  const base = mapMailMessageToView(msg);
  return {
    ...base,
    spamReasons: msg.spamReasons,
    listUnsubscribe: msg.listUnsubscribe,
    snoozedUntil: msg.snoozedUntil,
    scheduledAt: msg.scheduledAt,
    imapUid: msg.imapUid,
    rfcMessageId: msg.rfcMessageId,
    inReplyTo: msg.inReplyTo,
    references: msg.references,
    attachments: attachments
      ? attachments.map((att) => ({
          id: att.id,
          filename: att.filename,
          mimeType: att.mimeType,
          sizeBytes: att.sizeBytes,
          r2Key: att.r2Key,
          contentId: att.contentId,
          isInline: att.isInline,
        }))
      : base.attachments,
  };
}

function formatDraftResponse(draft: DraftRecord): Record<string, unknown> {
  return {
    ...draft,
    text: draft.textBody,
    ...(draft.htmlBody ? { html: draft.htmlBody } : {}),
  };
}

async function resolveMailboxFromAddress(
  repos: TowerRepositories,
  mailbox: MailboxRecord,
): Promise<string> {
  const domains = await repos.mail.listDomains();
  const domain = domains.find((d) => d.id === mailbox.domainId);
  return `${mailbox.localPart}@${domain?.hostname ?? "tower.local"}`;
}

async function authorizeAddressBookAccess(
  repos: TowerRepositories,
  actor: ActorContext,
  bookId: string,
  mode: "read" | "write",
): Promise<
  { ok: true; book: AddressBookRecord } | { ok: false; status: 403 | 404; error: string }
> {
  const book = await repos.cal.getAddressBookById(bookId);
  if (!book) {
    return { ok: false, status: 404, error: "Address book not found" };
  }

  if (actor.collectionGrants !== null) {
    const grant =
      actor.collectionGrants[`addressbook:${book.id}`] ?? actor.collectionGrants[book.id];
    const allowedByCollection =
      mode === "read" ? grant === "read" || grant === "write" : grant === "write";
    if (!allowedByCollection) {
      return { ok: false, status: 403, error: "Credential not authorized for this address book" };
    }
  }

  if (book.ownerUserId === actor.user.id) {
    return { ok: true, book };
  }

  const grantRow = await repos.db
    .prepare(
      `SELECT permission FROM address_book_grants
       WHERE address_book_id = ?
         AND (
           (grantee_type = 'user' AND grantee_id = ?)
           OR (
             grantee_type = 'group'
             AND grantee_id IN (SELECT group_id FROM scim_group_members WHERE user_id = ?)
           )
         )
       ORDER BY CASE permission WHEN 'write' THEN 1 ELSE 2 END ASC
       LIMIT 1`,
    )
    .bind(book.id, actor.user.id, actor.user.id)
    .first<{ permission: string }>();

  if (grantRow) {
    if (mode === "read" && (grantRow.permission === "read" || grantRow.permission === "write")) {
      return { ok: true, book };
    }
    if (mode === "write" && grantRow.permission === "write") {
      return { ok: true, book };
    }
  }

  return { ok: false, status: 403, error: "Address book access denied" };
}

function formatContactCardResponse(card: ContactCardRecord): Record<string, unknown> {
  let emails: string[] = card.email ? [card.email] : [];
  let phones: string[] = card.phone ? [card.phone] : [];
  let title = "";
  let organization = card.organization ?? "";
  let note = "";

  if (card.rawVcard) {
    try {
      const parsed = parseVcard(card.rawVcard);
      if (parsed.emails.length > 0) {
        emails = parsed.emails.map((e) => e.value).filter(Boolean);
      }
      if (parsed.tels.length > 0) {
        phones = parsed.tels.map((t) => t.value).filter(Boolean);
      }
      if (parsed.title !== undefined) title = parsed.title;
      if (parsed.org !== undefined && parsed.org.length > 0) organization = parsed.org;
      if (parsed.note !== undefined) note = parsed.note;
    } catch {
      // Fallback to flat DB columns if rawVcard is malformed
    }
  }

  return {
    ...card,
    email: emails[0] ?? card.email,
    phone: phones[0] ?? card.phone,
    emails,
    phones,
    organization,
    title,
    note,
    notes: note,
  };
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
    if (grantCap === "none" || dbLevel === "none") return "none";
    return rankCalendarAccess(dbLevel) <= rankCalendarAccess(grantCap) ? dbLevel : grantCap;
  }

  return dbLevel;
}

async function resolveWritableCalendarForActor(
  repos: TowerRepositories,
  actor: ActorContext,
  requestedCalendarId: string | undefined,
  errors: TowerOrpcErrorMap,
): Promise<CalendarRecord> {
  if (requestedCalendarId) {
    const calendar = await repos.cal.getCalendarById(requestedCalendarId);
    if (!calendar) {
      throw errors.NOT_FOUND({ message: "Calendar not found" });
    }
    const level = await resolveCalendarAccessLevel(repos, actor, calendar.id);
    if (rankCalendarAccess(level) < rankCalendarAccess("write")) {
      throw errors.FORBIDDEN({ message: "Write permission required on target calendar" });
    }
    return calendar;
  }

  let calendars = await repos.cal.listCalendars(actor.user.id);
  if (actor.collectionGrants !== null) {
    calendars = calendars.filter((cal) => hasCalendarCollectionGrant(actor, cal.id, "write"));
    if (calendars.length === 0) {
      throw errors.FORBIDDEN({
        message: "Credential lacks write collection grant for any calendar",
      });
    }
  } else if (calendars.length === 0) {
    const createdCal = await repos.cal.createCalendar({
      ownerUserId: actor.user.id,
      name: "Primary",
    });
    calendars = [createdCal];
  }

  const first = calendars[0];
  if (!first) {
    throw errors.SERVICE_UNAVAILABLE({ message: "No calendar available" });
  }
  return first;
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

function isTranscriptionGloballyEnabled(env: TowerEnvBindings): boolean {
  return env.TOWER_ENABLE_TRANSCRIPTION === "true";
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

function mapMeetingRecordingToView(rec: MeetingRecordingRecord): Record<string, unknown> {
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

function broadcastToChatRoomHub(
  env: TowerEnvBindings,
  channelId: string,
  event: Record<string, unknown>,
): void {
  if (!channelId) return;
  try {
    const hub = (env as Record<string, unknown>).CHAT_ROOM_HUB as
      | DurableObjectNamespace
      | undefined;
    if (!hub || typeof hub.idFromName !== "function" || typeof hub.get !== "function") {
      return;
    }
    const stub = hub.get(hub.idFromName(channelId));
    void stub
      .fetch("https://chat-room-hub.internal/broadcast", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(event),
      })
      .catch(() => {});
  } catch {
    // Best-effort chat realtime broadcast
  }
}

function containsAgentHandleMention(text: string, handle: string): boolean {
  const normalizedHandle = handle.trim().toLowerCase().replace(/^@/, "");
  if (!normalizedHandle) return false;
  const escaped = normalizedHandle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(`(?:^|[^a-z0-9_.-])@${escaped}(?:$|[^a-z0-9_.-])`, "i");
  return pattern.test(text);
}

function extractMentionedAgentIds(
  body: string,
  agents: ReadonlyArray<{ agentId: string; handle: string }>,
): string[] {
  const matched = new Set<string>();
  const lowerBody = body.toLowerCase();
  for (const agent of agents) {
    const handle = agent.handle.trim().toLowerCase();
    if (!handle) continue;
    const escaped = handle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const pattern = new RegExp(`(^|[^a-z0-9_])@${escaped}(?![a-z0-9_-])`, "i");
    if (pattern.test(lowerBody)) {
      matched.add(agent.agentId);
    }
  }
  return Array.from(matched);
}

function sanitizeAgentCredential(cred: AgentCredentialRecord): Record<string, unknown> {
  return {
    id: cred.id,
    agentId: cred.agentId,
    kind: cred.kind,
    name: cred.name,
    prefix: cred.prefix,
    scopes: cred.scopes,
    expiresAt: cred.expiresAt,
    overlapExpiresAt: cred.overlapExpiresAt ?? null,
    revokedAt: cred.revokedAt,
    lastUsedAt: cred.lastUsedAt,
    createdAt: cred.createdAt,
  };
}

function canManageAgentCredentials(actor: ActorContext, sponsorUserId: string): boolean {
  if (actor.kind === "agent" || actor.agentId) return false;
  return isAdminOrOwner(actor) || actor.user.id === sponsorUserId;
}

async function getVisibleChannelIdSet(
  repos: TowerRepositories,
  actor: ActorContext,
): Promise<Set<string>> {
  const channels = await repos.chat.listChannelsForUser(actor.user.id);
  const visible =
    actor.kind === "agent" && actor.agentId
      ? channels.filter((ch) => ch.agents.some((a) => a.agentId === actor.agentId))
      : channels;
  return new Set(visible.map((ch) => ch.id));
}

async function buildMailboxAddressMap(
  repos: TowerRepositories,
  mailboxIds: Array<string | null | undefined>,
): Promise<Map<string, string>> {
  const unique = Array.from(
    new Set(mailboxIds.filter((id): id is string => typeof id === "string" && id.length > 0)),
  );
  const result = new Map<string, string>();
  if (unique.length === 0) return result;
  const placeholders = unique.map(() => "?").join(",");
  const { results } = await repos.db
    .prepare(
      `SELECT m.id, m.local_part, d.hostname
       FROM mailboxes m
       INNER JOIN domains d ON d.id = m.domain_id
       WHERE m.id IN (${placeholders})`,
    )
    .bind(...unique)
    .all<{ id: string; local_part: string; hostname: string }>();
  for (const row of results) {
    result.set(row.id, `${row.local_part}@${row.hostname}`.toLowerCase());
  }
  return result;
}

export function createTowerOrpcRouter(runtime: TowerRuntime) {
  const os = implement(towerContract).$context<TowerOrpcContext>();

  return os.router({
    system: {
      health: os.system.health.handler(async () => {
        const env = runtime.getEnv();
        const envRec = env as Record<string, unknown>;
        let repos: TowerRepositories | null = null;
        try {
          repos = await runtime.getRepos();
        } catch {
          repos = null;
        }
        return {
          status: repos ? "ok" : "degraded",
          service: "flycockpit-tower",
          runtime: "cloudflare-workers",
          d1Bound: Boolean(env.TOWER_DB || repos),
          r2MailBound: Boolean(env.MAIL_BUCKET),
          realtimeConfigured: Boolean(env.CF_REALTIME_APP_ID),
          realtimeWs: Boolean(envRec.USER_REALTIME_HUB),
          timestamp: nowIso(),
        };
      }),
    },

    workspace: {
      overview: os.workspace.overview.handler(async ({ context, errors }) => {
        const { repos, actor } = await requireAuth(runtime, context, errors);
        if (!requireInteractiveSession(actor)) {
          throw errors.FORBIDDEN({
            message: "Interactive browser session required for workspace overview",
          });
        }

        const env = runtime.getEnv();
        const envRec = env as Record<string, unknown>;
        const domains = (await repos.mail.listDomains()).slice(0, WORKSPACE_DIRECTORY_LIMIT);
        const mailboxes = await repos.mail.listReadableMailboxesForUser(actor.user.id);
        const primaryMailbox = mailboxes[0] ?? null;
        const folderSummaries = primaryMailbox
          ? await repos.mail.getFolderSummaries(primaryMailbox.id)
          : [];
        const unreadCount = folderSummaries.find((f) => f.id === "inbox")?.unreadCount ?? 0;
        const mailSetupIncomplete =
          domains.length === 0 || !domains.some((d) => d.status === "active");

        const totp = await repos.auth.getTotp(actor.user.id);
        const passkeys = await repos.auth.listPasskeys(actor.user.id);
        const mfaMethods: string[] = [];
        if (passkeys.length > 0) mfaMethods.push("passkey");
        if (totp?.enabled) mfaMethods.push("totp");
        if (actor.user.recoveryEmailVerified) mfaMethods.push("email_otp");

        return {
          appName: env.TOWER_APP_NAME || "Cockpit Tower",
          primaryDomain: env.TOWER_PRIMARY_DOMAIN || domains[0]?.hostname || "tower.local",
          user: {
            id: actor.user.id,
            displayName: actor.user.displayName,
            email: actor.user.email,
            role: actor.user.role,
            mfaMethods: mfaMethods.length > 0 ? mfaMethods : ["email_otp"],
          },
          folders: folderSummaries.map((f) => ({
            ...f,
            role: f.kind === "system" ? f.id : null,
          })),
          domains: domains.map(mapDomainSummary),
          unreadCount,
          mailSetupIncomplete,
          capabilities: {
            realtimeWs: Boolean(envRec.USER_REALTIME_HUB),
          },
        };
      }),
    },

    mail: {
      domains: {
        list: os.mail.domains.list.handler(async ({ context, errors }) => {
          const { repos } = await requireAuth(runtime, context, errors);
          const domains = await repos.mail.listDomains();
          return {
            domains: domains.map(mapDomainSummary),
          };
        }),

        verifyDns: os.mail.domains.verifyDns.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "domains:manage",
          });
          if (!isMailAdmin(actor)) {
            throw errors.FORBIDDEN({ message: "Admin role and domains:manage scope required" });
          }

          const domain = await repos.mail.getDomainById(input.id);
          if (!domain) {
            throw errors.NOT_FOUND({ message: "Domain not found" });
          }

          const dnsResult = await verifyDomainDns(domain.hostname, {
            domainId: domain.id,
            dkimSelector: domain.dkimSelector,
          });

          const coreVerified =
            dnsResult.mx === "verified" &&
            dnsResult.spf === "verified" &&
            dnsResult.dmarc === "verified";
          const nextStatus = coreVerified ? "active" : domain.status;
          const nextInbound = coreVerified ? true : domain.inboundEnabled;
          const nextOutbound =
            dnsResult.spf === "verified" &&
            dnsResult.dkim === "verified" &&
            dnsResult.dmarc === "verified"
              ? true
              : domain.outboundEnabled;

          const finalView: DomainDnsStatusView = {
            ...dnsResult,
            domainId: domain.id,
            status: nextStatus,
            inboundEnabled: nextInbound,
            outboundEnabled: nextOutbound,
          };

          const updated = await repos.mail.updateDomain(domain.id, {
            status: nextStatus,
            inboundEnabled: nextInbound,
            outboundEnabled: nextOutbound,
            dnsAuditJson: JSON.stringify(finalView),
          });

          await runtime.appendAudit(
            repos,
            actor,
            "mail.domains.verify_dns",
            `domain:${domain.hostname}`,
            "ok",
            {
              status: nextStatus,
              mx: finalView.mx,
              spf: finalView.spf,
              dkim: finalView.dkim,
              dmarc: finalView.dmarc,
            },
          );

          return {
            domain: mapDomainSummary(updated ?? domain),
            dns: finalView as unknown as Record<string, unknown>,
          };
        }),
      },

      folders: {
        list: os.mail.folders.list.handler(async ({ context, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "mail:read",
          });
          const authMbx = await resolveAuthorizedMailbox(repos, actor, null, "read");
          if (!authMbx.mailbox) {
            if (authMbx.status === 404) {
              throw errors.NOT_FOUND({ message: authMbx.error });
            }
            throw errors.FORBIDDEN({ message: authMbx.error });
          }
          const folders = await repos.mail.getFolderSummaries(authMbx.mailbox.id);
          return {
            folders: folders.map((f) => ({
              ...f,
              role: f.kind === "system" ? f.id : null,
            })),
          };
        }),
      },

      messages: {
        list: os.mail.messages.list.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "mail:read",
          });
          const authMbx = await resolveAuthorizedMailbox(repos, actor, null, "read");
          if (!authMbx.mailbox) {
            if (authMbx.status === 404) {
              throw errors.NOT_FOUND({ message: authMbx.error });
            }
            throw errors.FORBIDDEN({ message: authMbx.error });
          }
          const mailbox = authMbx.mailbox;
          const rawFolder = input.folderId?.trim() ?? "";
          const query = input.query?.trim() ?? "";
          const limit = input.limit;

          let status: MailMessageStatus | undefined;
          let statuses: MailMessageStatus[] | undefined;
          let folderId: string | null | undefined;
          let starredOnly = false;
          let snoozedOnly = false;
          let excludeSnoozed = false;
          let excludeTrashed = false;

          if (rawFolder) {
            if (rawFolder === "inbox") {
              status = "received";
              folderId = null;
              excludeSnoozed = true;
            } else if (rawFolder === "starred") {
              starredOnly = true;
              excludeTrashed = true;
            } else if (rawFolder === "snoozed") {
              snoozedOnly = true;
              excludeTrashed = true;
            } else if (rawFolder === "sent") {
              statuses = ["sent", "queued"];
            } else if (rawFolder === "queued") {
              status = "queued";
            } else if (rawFolder === "drafts") {
              status = "draft";
            } else if (rawFolder === "archive" || rawFolder === "archived") {
              status = "archived";
            } else if (rawFolder === "spam") {
              status = "spam";
            } else if (rawFolder === "trash" || rawFolder === "trashed") {
              status = "trashed";
            } else if (rawFolder !== "all") {
              folderId = rawFolder;
            }
          }

          if (query.length > 0) {
            if (!status && !statuses && folderId === undefined && !starredOnly && !snoozedOnly) {
              const results = await repos.mail.searchMessages(mailbox.id, query, {
                limit,
                includeBody: false,
              });
              return {
                messages: results.map(
                  (m) => formatMailMessageView(m) as unknown as Record<string, unknown>,
                ),
                nextCursor: null,
              };
            }
            const page = await repos.mail.listMessages({
              mailboxId: mailbox.id,
              q: query,
              status,
              statuses,
              folderId,
              starredOnly,
              snoozedOnly,
              excludeSnoozed,
              excludeTrashed,
              limit,
              includeBody: false,
            });
            return {
              messages: page.items.map(
                (m) => formatMailMessageView(m) as unknown as Record<string, unknown>,
              ),
              nextCursor: page.nextCursor,
            };
          }

          if (!rawFolder) {
            status = "received";
            folderId = null;
            excludeSnoozed = true;
          }

          const page = await repos.mail.listMessages({
            mailboxId: mailbox.id,
            status,
            statuses,
            folderId,
            starredOnly,
            snoozedOnly,
            excludeSnoozed,
            excludeTrashed,
            limit,
            includeBody: false,
          });
          return {
            messages: page.items.map(
              (m) => formatMailMessageView(m) as unknown as Record<string, unknown>,
            ),
            nextCursor: page.nextCursor,
          };
        }),

        get: os.mail.messages.get.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "mail:read",
          });
          const authMbx = await resolveAuthorizedMailbox(repos, actor, null, "read");
          if (!authMbx.mailbox) {
            if (authMbx.status === 404) {
              throw errors.NOT_FOUND({ message: authMbx.error });
            }
            throw errors.FORBIDDEN({ message: authMbx.error });
          }

          const msg = await repos.mail.getMessageById(authMbx.mailbox.id, input.id);
          if (!msg) {
            throw errors.NOT_FOUND({ message: "Message not found" });
          }
          try {
            const [hydratedMsg, attachments] = await Promise.all([
              hydrateMessageBodyFromR2(runtime, repos, authMbx.mailbox.id, msg),
              repos.mail.listMessageAttachments(msg.id),
            ]);
            return {
              mailboxId: authMbx.mailbox.id,
              message: formatMailMessageView(hydratedMsg, attachments) as unknown as Record<
                string,
                unknown
              >,
            };
          } catch (err) {
            if (err instanceof BodyStorageUnavailableError) {
              throw errors.SERVICE_UNAVAILABLE({ message: err.message });
            }
            throw err;
          }
        }),

        update: os.mail.messages.update.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "mail:write",
          });
          const authMbx = await resolveAuthorizedMailbox(repos, actor, null, "manage");
          if (!authMbx.mailbox) {
            if (authMbx.status === 404) {
              throw errors.NOT_FOUND({ message: authMbx.error });
            }
            throw errors.FORBIDDEN({ message: authMbx.error });
          }
          const mailbox = authMbx.mailbox;

          const existing = await repos.mail.getMessageById(mailbox.id, input.id);
          if (!existing) {
            throw errors.NOT_FOUND({ message: "Message not found" });
          }

          let nextStatus: MailMessageStatus | undefined;
          let nextFolderId = input.folderId;
          if (typeof input.folderId === "string") {
            const folderKey = input.folderId.trim().toLowerCase();
            if (folderKey === "inbox") {
              nextStatus = "received";
              nextFolderId = null;
            } else if (folderKey === "archive" || folderKey === "archived") {
              nextStatus = "archived";
              nextFolderId = null;
            } else if (folderKey === "spam") {
              nextStatus = "spam";
              nextFolderId = null;
            } else if (folderKey === "trash" || folderKey === "trashed") {
              nextStatus = "trashed";
              nextFolderId = null;
            }
          }

          let updated: MailMessageRecord | null;
          try {
            updated = await repos.mail.updateMessage(mailbox.id, input.id, {
              read: input.read,
              starred: input.starred,
              status: nextStatus,
              folderId: nextFolderId,
              snoozedUntil: input.snoozedUntil,
            });
          } catch (err) {
            if (err instanceof LegalHoldActiveError) {
              throw errors.CONFLICT({ message: err.message });
            }
            throw err;
          }
          if (!updated) {
            throw errors.NOT_FOUND({ message: "Message not found" });
          }

          await repos.mail.bumpJmapState(mailbox.id, "email");
          await runtime.appendAudit(repos, actor, "mail.update", `message:${input.id}`);
          const folders = await repos.mail.getFolderSummaries(mailbox.id);
          const attachments = await repos.mail.listMessageAttachments(updated.id);
          return {
            message: formatMailMessageView(updated, attachments) as unknown as Record<
              string,
              unknown
            >,
            folders: folders.map((f) => ({
              ...f,
              role: f.kind === "system" ? f.id : null,
            })),
          };
        }),

        bulk: os.mail.messages.bulk.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "mail:write",
          });
          const authMbx = await resolveAuthorizedMailbox(repos, actor, null, "manage");
          if (!authMbx.mailbox) {
            if (authMbx.status === 404) {
              throw errors.NOT_FOUND({ message: authMbx.error });
            }
            throw errors.FORBIDDEN({ message: authMbx.error });
          }
          const mailbox = authMbx.mailbox;

          if (input.action === "delete") {
            try {
              await repos.mail.assertMessagesNotOnLegalHold(mailbox.id, input.messageIds);
            } catch (err) {
              if (err instanceof LegalHoldActiveError) {
                throw errors.CONFLICT({ message: err.message });
              }
              throw err;
            }
          }

          const processedIds: string[] = [];
          const skippedIds: string[] = [];

          for (const msgId of input.messageIds) {
            const existing = await repos.mail.getMessageById(mailbox.id, msgId);
            if (!existing) {
              skippedIds.push(msgId);
              continue;
            }

            const patch: Parameters<typeof repos.mail.updateMessage>[2] = {};
            switch (input.action) {
              case "mark_read":
                patch.read = true;
                break;
              case "mark_unread":
                patch.read = false;
                break;
              case "star":
                patch.starred = true;
                break;
              case "unstar":
                patch.starred = false;
                break;
              case "move": {
                const target = input.folderId?.trim().toLowerCase() ?? "";
                if (target === "inbox") {
                  patch.status = "received";
                  patch.folderId = null;
                } else if (target === "archive" || target === "archived") {
                  patch.status = "archived";
                  patch.folderId = null;
                } else if (target === "spam") {
                  patch.status = "spam";
                  patch.folderId = null;
                } else if (target === "trash" || target === "trashed") {
                  patch.status = "trashed";
                  patch.folderId = null;
                } else {
                  patch.folderId = input.folderId ?? null;
                }
                break;
              }
              case "trash":
                patch.status = "trashed";
                patch.folderId = null;
                break;
              case "delete":
                patch.status = "deleted";
                break;
            }

            let updated: MailMessageRecord | null;
            try {
              updated = await repos.mail.updateMessage(mailbox.id, msgId, patch);
            } catch (err) {
              if (err instanceof LegalHoldActiveError) {
                throw errors.CONFLICT({ message: err.message });
              }
              throw err;
            }

            if (updated || patch.status === "deleted") {
              processedIds.push(msgId);
            } else {
              skippedIds.push(msgId);
            }
          }

          if (processedIds.length > 0) {
            await repos.mail.bumpJmapState(mailbox.id, "email");
          }

          await runtime.appendAudit(repos, actor, "mail.bulk", `mailbox:${mailbox.id}`, "ok", {
            action: input.action,
            processedCount: processedIds.length,
          });
          const folders = await repos.mail.getFolderSummaries(mailbox.id);
          return {
            processedIds,
            skippedIds,
            folders: folders.map((f) => ({
              ...f,
              role: f.kind === "system" ? f.id : null,
            })),
          };
        }),
      },

      drafts: {
        list: os.mail.drafts.list.handler(async ({ context, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "mail:read",
          });
          const authMbx = await resolveAuthorizedMailbox(repos, actor, null, "read");
          if (!authMbx.mailbox) {
            if (authMbx.status === 404) {
              throw errors.NOT_FOUND({ message: authMbx.error });
            }
            throw errors.FORBIDDEN({ message: authMbx.error });
          }

          const drafts = await repos.mail.listDrafts(authMbx.mailbox.id);
          try {
            const hydratedDrafts = await Promise.all(
              drafts.map((d) => hydrateDraftBodyFromR2(runtime, repos, authMbx.mailbox.id, d)),
            );
            return {
              mailboxId: authMbx.mailbox.id,
              drafts: hydratedDrafts.map(formatDraftResponse),
            };
          } catch (err) {
            if (err instanceof BodyStorageUnavailableError) {
              throw errors.SERVICE_UNAVAILABLE({ message: err.message });
            }
            throw err;
          }
        }),

        save: os.mail.drafts.save.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "mail:write",
          });

          let targetMailboxId: string | null = null;
          if (input.id) {
            const existingRow = await repos.db
              .prepare("SELECT mailbox_id FROM mail_drafts WHERE id = ?")
              .bind(input.id)
              .first<{ mailbox_id: string }>();
            if (existingRow) {
              targetMailboxId = existingRow.mailbox_id;
            }
          }

          const authMbx = await resolveAuthorizedMailbox(repos, actor, targetMailboxId, "manage");
          if (!authMbx.mailbox) {
            if (authMbx.status === 404) {
              throw errors.NOT_FOUND({ message: authMbx.error });
            }
            throw errors.FORBIDDEN({ message: authMbx.error });
          }
          const mailbox = authMbx.mailbox;
          const fromAddress = await resolveMailboxFromAddress(repos, mailbox);

          const targetDraftId = input.id ?? createId("drf");
          const previousDraft = input.id ? await repos.mail.getDraft(mailbox.id, input.id) : null;
          const bodyModified = input.bodyText !== undefined || input.bodyHtml !== undefined;
          const preserveExistingBody = Boolean(previousDraft && !bodyModified);
          let resolvedTextBody = input.bodyText ?? previousDraft?.textBody ?? "";
          let resolvedHtmlBody =
            input.bodyHtml !== undefined ? input.bodyHtml : (previousDraft?.htmlBody ?? null);
          let draftBodyR2Key: string | null = null;
          let draftBodyUploaded = false;
          try {
            if (!preserveExistingBody) {
              if (
                previousDraft?.bodyR2Key &&
                (input.bodyText === undefined || input.bodyHtml === undefined)
              ) {
                const hydratedPrev = await hydrateDraftBodyFromR2(
                  runtime,
                  repos,
                  mailbox.id,
                  previousDraft,
                );
                if (input.bodyText === undefined) resolvedTextBody = hydratedPrev.textBody;
                if (input.bodyHtml === undefined) resolvedHtmlBody = hydratedPrev.htmlBody;
              }
              const offload = await offloadBodyToR2IfNeeded(
                runtime,
                repos,
                mailbox.id,
                targetDraftId,
                resolvedTextBody,
                resolvedHtmlBody,
                { immutableVersion: true },
              );
              draftBodyR2Key = offload.bodyR2Key;
              draftBodyUploaded = offload.uploaded;
            }
          } catch (err) {
            if (err instanceof BodyStorageUnavailableError) {
              throw errors.SERVICE_UNAVAILABLE({ message: err.message });
            }
            throw err;
          }

          let saved: DraftRecord;
          try {
            saved = await repos.mail.upsertDraft({
              id: targetDraftId,
              mailboxId: mailbox.id,
              ownerUserId: actor.user.id,
              fromAddress,
              to: input.to,
              cc: input.cc,
              bcc: input.bcc,
              subject: input.subject,
              ...(preserveExistingBody
                ? {}
                : {
                    textBody: resolvedTextBody,
                    htmlBody: resolvedHtmlBody,
                    bodyR2Key: draftBodyR2Key,
                  }),
              inReplyTo: input.inReplyTo,
            });
          } catch (err) {
            if (draftBodyUploaded && draftBodyR2Key) {
              await cleanupUnreferencedBodyKey(
                runtime,
                repos,
                draftBodyR2Key,
                "orpc_draft_save_rollback",
              );
            }
            if (err instanceof DraftRevisionConflictError) {
              throw errors.CONFLICT({ message: err.message });
            }
            if (err instanceof DraftLimitExceededError) {
              throw errors.CONFLICT({ message: err.message });
            }
            throw err;
          }

          if (
            !preserveExistingBody &&
            previousDraft?.bodyR2Key &&
            previousDraft.bodyR2Key !== draftBodyR2Key
          ) {
            await cleanupPurgedR2Keys(runtime, repos, [previousDraft.bodyR2Key]);
          }
          let hydratedSaved: DraftRecord;
          if (preserveExistingBody) {
            try {
              hydratedSaved = await hydrateDraftBodyFromR2(runtime, repos, mailbox.id, saved);
            } catch (err) {
              if (err instanceof BodyStorageUnavailableError) {
                throw errors.SERVICE_UNAVAILABLE({ message: err.message });
              }
              throw err;
            }
          } else {
            hydratedSaved = draftBodyR2Key
              ? { ...saved, textBody: resolvedTextBody, htmlBody: resolvedHtmlBody }
              : saved;
          }

          await runtime.appendAudit(repos, actor, "mail.drafts.save", `draft:${saved.id}`);
          return {
            draft: formatDraftResponse(hydratedSaved),
          };
        }),

        delete: os.mail.drafts.delete.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "mail:write",
          });

          const lookup = await repos.db
            .prepare("SELECT mailbox_id FROM mail_drafts WHERE id = ?")
            .bind(input.id)
            .first<{ mailbox_id: string }>();
          if (!lookup) {
            throw errors.NOT_FOUND({ message: "Draft not found" });
          }

          const authMbx = await resolveAuthorizedMailbox(repos, actor, lookup.mailbox_id, "manage");
          if (!authMbx.mailbox) {
            if (authMbx.status === 404) {
              throw errors.NOT_FOUND({ message: authMbx.error });
            }
            throw errors.FORBIDDEN({ message: authMbx.error });
          }

          let deleted: boolean;
          try {
            deleted = await repos.mail.deleteDraft(authMbx.mailbox.id, input.id);
          } catch (err) {
            if (err instanceof LegalHoldActiveError) {
              throw errors.CONFLICT({ message: err.message });
            }
            throw err;
          }
          if (!deleted) {
            throw errors.NOT_FOUND({ message: "Draft not found" });
          }

          await runtime.appendAudit(repos, actor, "mail.drafts.delete", `draft:${input.id}`);
          return {
            deleted: true,
            id: input.id,
          };
        }),
      },
    },

    contacts: {
      addressBooks: {
        list: os.contacts.addressBooks.list.handler(async ({ context, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "contacts:read",
          });
          const allBooks = await repos.cal.listAddressBooksForUser(actor.user.id);
          const books =
            actor.collectionGrants === null
              ? allBooks
              : allBooks.filter((b) => {
                  const grant =
                    actor.collectionGrants?.[`addressbook:${b.id}`] ??
                    actor.collectionGrants?.[b.id];
                  return grant === "read" || grant === "write";
                });
          return {
            addressBooks: books.map((b) => ({
              ...b,
              access: b.ownerUserId === actor.user.id ? "owner" : "shared",
            })),
          };
        }),

        create: os.contacts.addressBooks.create.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "contacts:write",
          });
          const defaultMbx = await resolveAuthorizedMailbox(repos, actor, null, "read");
          const mailboxId = defaultMbx.mailbox ? defaultMbx.mailbox.id : null;

          const book = await repos.cal.createAddressBook({
            mailboxId,
            ownerUserId: actor.user.id,
            name: input.name,
            description: input.description ?? "",
          });

          await runtime.appendAudit(
            repos,
            actor,
            "contacts.books.create",
            `address_book:${book.id}`,
          );
          return {
            addressBook: book as unknown as Record<string, unknown>,
          };
        }),

        update: os.contacts.addressBooks.update.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "contacts:write",
          });
          const authz = await authorizeAddressBookAccess(repos, actor, input.id, "write");
          if (!authz.ok) {
            if (authz.status === 404) {
              throw errors.NOT_FOUND({ message: authz.error });
            }
            throw errors.FORBIDDEN({ message: authz.error });
          }

          const updated = await repos.cal.updateAddressBook(authz.book.id, {
            name: input.name,
            description: input.description,
          });
          if (!updated) {
            throw errors.NOT_FOUND({ message: "Address book not found" });
          }

          await runtime.appendAudit(
            repos,
            actor,
            "contacts.books.update",
            `address_book:${updated.id}`,
          );
          return {
            addressBook: updated as unknown as Record<string, unknown>,
          };
        }),

        delete: os.contacts.addressBooks.delete.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "contacts:write",
          });
          const book = await repos.cal.getAddressBookById(input.id);
          if (!book) {
            throw errors.NOT_FOUND({ message: "Address book not found" });
          }
          if (actor.collectionGrants !== null) {
            const grant =
              actor.collectionGrants[`addressbook:${book.id}`] ?? actor.collectionGrants[book.id];
            if (grant !== "write") {
              throw errors.FORBIDDEN({
                message: "Credential not authorized for this address book",
              });
            }
          }
          if (book.ownerUserId !== actor.user.id && !isAdminOrOwner(actor)) {
            throw errors.FORBIDDEN({
              message: "Only the address book owner or admin can delete it",
            });
          }

          const deleted = await repos.cal.deleteAddressBook(book.id);
          if (!deleted) {
            throw errors.NOT_FOUND({ message: "Address book not found" });
          }

          await runtime.appendAudit(
            repos,
            actor,
            "contacts.books.delete",
            `address_book:${book.id}`,
          );
          return {
            deleted: true,
            id: book.id,
          };
        }),
      },

      cards: {
        list: os.contacts.cards.list.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "contacts:read",
          });
          const authz = await authorizeAddressBookAccess(repos, actor, input.bookId, "read");
          if (!authz.ok) {
            if (authz.status === 404) {
              throw errors.NOT_FOUND({ message: authz.error });
            }
            throw errors.FORBIDDEN({ message: authz.error });
          }

          const cards = await repos.cal.listContactCards(authz.book.id, input.q || undefined);
          return {
            cards: cards.map(formatContactCardResponse),
          };
        }),

        create: os.contacts.cards.create.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "contacts:write",
          });
          const authz = await authorizeAddressBookAccess(repos, actor, input.bookId, "write");
          if (!authz.ok) {
            if (authz.status === 404) {
              throw errors.NOT_FOUND({ message: authz.error });
            }
            throw errors.FORBIDDEN({ message: authz.error });
          }

          const uid = `${createId("crd")}@tower.local`;
          const trimmedEmail = input.email?.trim() ?? "";
          const trimmedPhone = input.phone?.trim() ?? "";
          const trimmedOrg = input.organization?.trim() ?? "";
          const trimmedTitle = input.title?.trim() ?? "";
          const rawVcard = buildVcard({
            version: "4.0",
            uid,
            fn: input.fullName,
            emails: trimmedEmail ? [{ value: trimmedEmail, types: ["internet"] }] : [],
            tels: trimmedPhone ? [{ value: trimmedPhone, types: ["voice"] }] : [],
            ...(trimmedOrg ? { org: trimmedOrg } : {}),
            ...(trimmedTitle ? { title: trimmedTitle } : {}),
            ...(input.notes ? { note: input.notes } : {}),
            extraProperties: [],
          });

          const card = await repos.cal.upsertContactCard({
            addressBookId: authz.book.id,
            uid,
            fullName: input.fullName,
            email: trimmedEmail,
            phone: trimmedPhone,
            organization: trimmedOrg,
            rawVcard,
          });

          await repos.mail.recordContactCardRevision({
            cardId: card.id,
            addressBookId: authz.book.id,
            uid: card.uid,
            rawVcard: card.rawVcard,
          });

          await runtime.appendAudit(
            repos,
            actor,
            "contacts.cards.create",
            `contact_card:${card.id}`,
          );
          return {
            card: formatContactCardResponse(card),
          };
        }),

        update: os.contacts.cards.update.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "contacts:write",
          });
          const authz = await authorizeAddressBookAccess(repos, actor, input.bookId, "write");
          if (!authz.ok) {
            if (authz.status === 404) {
              throw errors.NOT_FOUND({ message: authz.error });
            }
            throw errors.FORBIDDEN({ message: authz.error });
          }

          const existingRow = await repos.db
            .prepare(
              "SELECT id, uid, full_name, email, phone, organization, raw_vcard FROM contact_cards WHERE address_book_id = ? AND (id = ? OR uid = ?)",
            )
            .bind(authz.book.id, input.cardId, input.cardId)
            .first<{
              id: string;
              uid: string;
              full_name: string;
              email: string;
              phone: string;
              organization: string;
              raw_vcard: string;
            }>();
          if (!existingRow) {
            throw errors.NOT_FOUND({ message: "Contact card not found" });
          }

          const emailsPatch =
            input.email !== undefined
              ? input.email.trim()
                ? [input.email.trim()]
                : []
              : undefined;
          const phonesPatch =
            input.phone !== undefined
              ? input.phone.trim()
                ? [input.phone.trim()]
                : []
              : undefined;

          let rawVcard: string;
          if (existingRow.raw_vcard?.includes("BEGIN:VCARD")) {
            rawVcard = mergeVcardFields(existingRow.raw_vcard, {
              ...(input.fullName !== undefined ? { fullName: input.fullName } : {}),
              ...(emailsPatch !== undefined ? { emails: emailsPatch } : {}),
              ...(phonesPatch !== undefined ? { phones: phonesPatch } : {}),
              ...(input.organization !== undefined ? { organization: input.organization } : {}),
              ...(input.title !== undefined ? { title: input.title } : {}),
              ...(input.notes !== undefined ? { note: input.notes } : {}),
            });
          } else {
            rawVcard = buildVcard({
              version: "4.0",
              uid: existingRow.uid,
              fn: input.fullName ?? existingRow.full_name,
              emails: (emailsPatch ?? (existingRow.email ? [existingRow.email] : [])).map(
                (value) => ({ value, types: ["internet"] }),
              ),
              tels: (phonesPatch ?? (existingRow.phone ? [existingRow.phone] : [])).map(
                (value) => ({ value, types: ["voice"] }),
              ),
              ...((input.organization ?? existingRow.organization)
                ? { org: input.organization ?? existingRow.organization }
                : {}),
              ...(input.title ? { title: input.title } : {}),
              ...(input.notes ? { note: input.notes } : {}),
              extraProperties: [],
            });
          }

          let parsedMerged: ReturnType<typeof parseVcard> | null = null;
          try {
            parsedMerged = parseVcard(rawVcard);
          } catch {
            parsedMerged = null;
          }

          const card = await repos.cal.upsertContactCard({
            id: existingRow.id,
            addressBookId: authz.book.id,
            uid: existingRow.uid,
            fullName: input.fullName ?? parsedMerged?.fn ?? existingRow.full_name,
            email: parsedMerged?.emails[0]?.value ?? emailsPatch?.[0] ?? existingRow.email,
            phone: parsedMerged?.tels[0]?.value ?? phonesPatch?.[0] ?? existingRow.phone,
            organization: input.organization ?? parsedMerged?.org ?? existingRow.organization,
            rawVcard,
          });

          await repos.mail.recordContactCardRevision({
            cardId: card.id,
            addressBookId: authz.book.id,
            uid: card.uid,
            rawVcard: card.rawVcard,
          });

          await runtime.appendAudit(
            repos,
            actor,
            "contacts.cards.update",
            `contact_card:${card.id}`,
          );
          return {
            card: formatContactCardResponse(card),
          };
        }),

        delete: os.contacts.cards.delete.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "contacts:write",
          });
          const authz = await authorizeAddressBookAccess(repos, actor, input.bookId, "write");
          if (!authz.ok) {
            if (authz.status === 404) {
              throw errors.NOT_FOUND({ message: authz.error });
            }
            throw errors.FORBIDDEN({ message: authz.error });
          }

          const existingRow = await repos.db
            .prepare(
              "SELECT id, uid, raw_vcard FROM contact_cards WHERE address_book_id = ? AND (id = ? OR uid = ?)",
            )
            .bind(authz.book.id, input.cardId, input.cardId)
            .first<{ id: string; uid: string; raw_vcard: string }>();

          const deleted = await repos.cal.deleteContactCard(authz.book.id, input.cardId);
          if (!deleted) {
            throw errors.NOT_FOUND({ message: "Contact card not found" });
          }

          if (existingRow) {
            await repos.mail.recordContactCardRevision({
              cardId: existingRow.id,
              addressBookId: authz.book.id,
              uid: existingRow.uid,
              rawVcard: existingRow.raw_vcard,
            });
          }

          await runtime.appendAudit(
            repos,
            actor,
            "contacts.cards.delete",
            `contact_card:${input.cardId}`,
          );
          return {
            deleted: true,
            cardId: input.cardId,
          };
        }),
      },

      personal: {
        list: os.contacts.personal.list.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "contacts:read",
          });
          const contacts = await repos.mail.listPersonalContacts(
            actor.user.id,
            input.q?.trim() || undefined,
          );
          return {
            contacts: contacts as unknown as Array<Record<string, unknown>>,
          };
        }),
      },
    },

    calendar: {
      calendars: {
        list: os.calendar.calendars.list.handler(async ({ context, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "calendar:read",
          });
          const calendars = (await repos.cal.listCalendarsForUser(actor.user.id)).filter((cal) =>
            hasCalendarCollectionGrant(actor, cal.id, "read"),
          );
          return {
            calendars: calendars as unknown as Array<Record<string, unknown>>,
          };
        }),

        create: os.calendar.calendars.create.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "calendar:write",
          });
          if (actor.collectionGrants !== null) {
            throw errors.FORBIDDEN({
              message: "Scoped credentials cannot create new calendar collections",
            });
          }

          const calendar = await repos.cal.createCalendar({
            ownerUserId: actor.user.id,
            name: input.name,
            color: input.color,
            description: input.description,
            timezone: input.timezone,
          });
          await runtime.appendAudit(
            repos,
            actor,
            "calendar.calendars.create",
            `calendar:${calendar.id}`,
          );
          return {
            calendar: calendar as unknown as Record<string, unknown>,
          };
        }),

        update: os.calendar.calendars.update.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "calendar:write",
          });
          const existing = await repos.cal.getCalendarById(input.id);
          if (!existing) {
            throw errors.NOT_FOUND({ message: "Calendar not found" });
          }
          if (!hasCalendarCollectionGrant(actor, input.id, "write")) {
            throw errors.FORBIDDEN({
              message: "Credential lacks write collection grant for this calendar",
            });
          }
          if (existing.ownerUserId !== actor.user.id && !isAdminOrOwner(actor)) {
            throw errors.FORBIDDEN({
              message: "Only the calendar owner or an admin can update this calendar",
            });
          }

          const updated = await repos.cal.updateCalendar(input.id, {
            name: input.name,
            color: input.color,
            description: input.description,
            timezone: input.timezone,
          });
          if (!updated) {
            throw errors.NOT_FOUND({ message: "Calendar not found" });
          }

          await runtime.appendAudit(
            repos,
            actor,
            "calendar.calendars.update",
            `calendar:${input.id}`,
          );
          return {
            calendar: updated as unknown as Record<string, unknown>,
          };
        }),

        delete: os.calendar.calendars.delete.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "calendar:write",
          });
          const existing = await repos.cal.getCalendarById(input.id);
          if (!existing) {
            throw errors.NOT_FOUND({ message: "Calendar not found" });
          }
          if (!hasCalendarCollectionGrant(actor, input.id, "write")) {
            throw errors.FORBIDDEN({
              message: "Credential lacks write collection grant for this calendar",
            });
          }
          if (existing.ownerUserId !== actor.user.id && !isAdminOrOwner(actor)) {
            throw errors.FORBIDDEN({
              message: "Only the calendar owner or an admin can delete this calendar",
            });
          }

          const deleted = await repos.cal.deleteCalendar(input.id);
          if (!deleted) {
            throw errors.NOT_FOUND({ message: "Calendar not found" });
          }

          await runtime.appendAudit(
            repos,
            actor,
            "calendar.calendars.delete",
            `calendar:${input.id}`,
          );
          return {
            deleted: true,
            id: input.id,
          };
        }),
      },

      events: {
        list: os.calendar.events.list.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "calendar:read",
          });

          const fromParam = input.start?.trim() || undefined;
          const toParam = input.end?.trim() || undefined;
          const shouldExpandRrule = Boolean(fromParam && toParam);
          const windowStart = fromParam || "1970-01-01T00:00:00.000Z";
          const windowEnd = toParam || "9999-12-31T23:59:59.999Z";

          const expandAndProject = (
            events: CalendarEventRecord[],
            resolveFlags: (evt: CalendarEventRecord) => {
              isOwnerOrOrganizer: boolean;
              isReadOnlyGrantee: boolean;
            },
          ): Array<Record<string, unknown>> => {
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
            projected.sort((a, b) =>
              String(a.startsAt ?? "").localeCompare(String(b.startsAt ?? "")),
            );
            return projected as unknown as Array<Record<string, unknown>>;
          };

          const calendarId = input.calendarId?.trim() || undefined;
          if (calendarId) {
            const accessLevel = await resolveCalendarAccessLevel(repos, actor, calendarId);
            if (rankCalendarAccess(accessLevel) < rankCalendarAccess("read")) {
              throw errors.FORBIDDEN({ message: "Access denied to requested calendar" });
            }
            const calendar = await repos.cal.getCalendarById(calendarId);
            const events = await repos.cal.listEventsInRange([calendarId], windowStart, windowEnd);
            return {
              events: expandAndProject(events, (evt) => {
                const isOwnerOrOrganizer =
                  evt.ownerUserId === actor.user.id || calendar?.ownerUserId === actor.user.id;
                const isReadOnlyGrantee =
                  !isOwnerOrOrganizer && accessLevel !== "write" && accessLevel !== "owner";
                return { isOwnerOrOrganizer, isReadOnlyGrantee };
              }),
            };
          }

          const userCalendars = (await repos.cal.listCalendarsForUser(actor.user.id)).filter(
            (cal) =>
              rankCalendarAccess(cal.permission) >= rankCalendarAccess("read") &&
              hasCalendarCollectionGrant(actor, cal.id, "read"),
          );
          if (userCalendars.length === 0) {
            return { events: [] };
          }
          const calendarMap = new Map(userCalendars.map((cal) => [cal.id, cal]));
          const events = await repos.cal.listEventsInRange(
            userCalendars.map((cal) => cal.id),
            windowStart,
            windowEnd,
          );
          return {
            events: expandAndProject(events, (evt) => {
              const cal = calendarMap.get(evt.calendarId);
              const isOwnerOrOrganizer =
                evt.ownerUserId === actor.user.id || cal?.ownerUserId === actor.user.id;
              const isReadOnlyGrantee =
                !isOwnerOrOrganizer && cal?.permission !== "write" && cal?.permission !== "owner";
              return { isOwnerOrOrganizer, isReadOnlyGrantee };
            }),
          };
        }),

        create: os.calendar.events.create.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "calendar:write",
          });
          const startMs = Date.parse(input.startsAt);
          const endMs = Date.parse(input.endsAt);
          if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) {
            throw errors.BAD_REQUEST({
              message: "endsAt must be a valid timestamp after startsAt",
            });
          }

          const calendar = await resolveWritableCalendarForActor(
            repos,
            actor,
            input.calendarId,
            errors,
          );

          const event = await repos.cal.createEvent({
            calendarId: calendar.id,
            ownerUserId: actor.user.id,
            title: input.title,
            description: input.description ?? "",
            location: input.location ?? "",
            startsAt: input.startsAt,
            endsAt: input.endsAt,
            allDay: input.allDay ?? false,
            timezone: input.timezone || calendar.timezone || "UTC",
            rrule: input.rrule ?? null,
            privacy: input.privacy ?? "default",
          });

          await runtime.appendAudit(repos, actor, "calendar.create", `event:${event.id}`, "ok", {
            calendarId: calendar.id,
          });
          return {
            event: mapEventToView(event) as unknown as Record<string, unknown>,
          };
        }),

        update: os.calendar.events.update.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "calendar:write",
          });
          const existing = await repos.cal.getEventById(input.id);
          if (!existing) {
            throw errors.NOT_FOUND({ message: "Calendar event not found" });
          }

          const accessLevel = await resolveCalendarAccessLevel(repos, actor, existing.calendarId);
          if (rankCalendarAccess(accessLevel) < rankCalendarAccess("write")) {
            throw errors.FORBIDDEN({ message: "Write permission required to update this event" });
          }

          const nextStartsAt = input.startsAt ?? existing.startsAt;
          const nextEndsAt = input.endsAt ?? existing.endsAt;
          const startMs = Date.parse(nextStartsAt);
          const endMs = Date.parse(nextEndsAt);
          if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) {
            throw errors.BAD_REQUEST({
              message: "endsAt must be a valid timestamp after startsAt",
            });
          }

          const result = await repos.cal.updateEvent(input.id, {
            title: input.title,
            description: input.description,
            location: input.location,
            startsAt: input.startsAt,
            endsAt: input.endsAt,
            allDay: input.allDay,
            timezone: input.timezone,
            rrule: input.rrule,
            privacy: input.privacy,
          });
          if (!result.ok) {
            if (result.reason === "etag_mismatch") {
              throw errors.CONFLICT({ message: "Calendar event was modified concurrently" });
            }
            throw errors.NOT_FOUND({ message: "Calendar event not found" });
          }

          await runtime.appendAudit(repos, actor, "calendar.update", `event:${input.id}`);
          return {
            event: mapEventToView(result.event) as unknown as Record<string, unknown>,
          };
        }),

        delete: os.calendar.events.delete.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "calendar:write",
          });
          const existing = await repos.cal.getEventById(input.id);
          if (!existing) {
            throw errors.NOT_FOUND({ message: "Calendar event not found" });
          }

          const accessLevel = await resolveCalendarAccessLevel(repos, actor, existing.calendarId);
          if (rankCalendarAccess(accessLevel) < rankCalendarAccess("write")) {
            throw errors.FORBIDDEN({ message: "Write permission required to delete this event" });
          }

          const deleted = await repos.cal.deleteEvent(input.id);
          if (!deleted.ok) {
            if (deleted.reason === "etag_mismatch") {
              throw errors.CONFLICT({ message: "Calendar event was modified concurrently" });
            }
            throw errors.NOT_FOUND({ message: "Calendar event not found" });
          }

          await runtime.appendAudit(repos, actor, "calendar.delete", `event:${input.id}`);
          return {
            deleted: true,
            id: input.id,
          };
        }),
      },

      tasks: {
        list: os.calendar.tasks.list.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "calendar:read",
          });

          const calendarId = input.calendarId?.trim() || undefined;
          if (calendarId) {
            const accessLevel = await resolveCalendarAccessLevel(repos, actor, calendarId);
            if (rankCalendarAccess(accessLevel) < rankCalendarAccess("read")) {
              throw errors.FORBIDDEN({ message: "Access denied to requested calendar" });
            }
            const tasks = await repos.cal.listTasksByCalendarId(calendarId, {
              status: input.status,
            });
            return {
              tasks: tasks as unknown as Array<Record<string, unknown>>,
            };
          }

          const userCalendars = (await repos.cal.listCalendarsForUser(actor.user.id)).filter(
            (cal) =>
              rankCalendarAccess(cal.permission) >= rankCalendarAccess("read") &&
              hasCalendarCollectionGrant(actor, cal.id, "read"),
          );
          if (userCalendars.length === 0) {
            return { tasks: [] };
          }

          const allTasks: CalendarTaskRecord[] = [];
          for (const cal of userCalendars) {
            const items = await repos.cal.listTasksByCalendarId(cal.id, {
              status: input.status,
            });
            allTasks.push(...items);
          }
          allTasks.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
          return {
            tasks: allTasks as unknown as Array<Record<string, unknown>>,
          };
        }),

        create: os.calendar.tasks.create.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "calendar:write",
          });
          const calendar = await resolveWritableCalendarForActor(
            repos,
            actor,
            input.calendarId,
            errors,
          );

          const task = await repos.cal.createTask({
            calendarId: calendar.id,
            ownerUserId: actor.user.id,
            summary: input.summary,
            description: input.description ?? "",
            status: input.status ?? "NEEDS-ACTION",
            priority: input.priority ?? 0,
            dueAt: input.dueAt ?? null,
            completedAt: input.status === "COMPLETED" ? nowIso() : null,
            percentComplete: input.percentComplete ?? (input.status === "COMPLETED" ? 100 : 0),
            timezone: input.timezone || calendar.timezone || "UTC",
            rrule: input.rrule ?? null,
          });

          await runtime.appendAudit(
            repos,
            actor,
            "calendar.tasks.create",
            `task:${task.id}`,
            "ok",
            { calendarId: calendar.id },
          );
          return {
            task: task as unknown as Record<string, unknown>,
          };
        }),

        update: os.calendar.tasks.update.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "calendar:write",
          });
          const existing = await repos.cal.getTaskById(input.id);
          if (!existing) {
            throw errors.NOT_FOUND({ message: "Calendar task not found" });
          }

          const accessLevel = await resolveCalendarAccessLevel(repos, actor, existing.calendarId);
          if (rankCalendarAccess(accessLevel) < rankCalendarAccess("write")) {
            throw errors.FORBIDDEN({ message: "Write permission required to update this task" });
          }

          const nextCompletedAt =
            input.completedAt !== undefined
              ? input.completedAt
              : input.status === "COMPLETED"
                ? (existing.completedAt ?? nowIso())
                : undefined;

          const result = await repos.cal.updateTask(input.id, {
            summary: input.summary,
            description: input.description,
            status: input.status,
            priority: input.priority,
            dueAt: input.dueAt,
            completedAt: nextCompletedAt,
            percentComplete: input.percentComplete,
            timezone: input.timezone,
            rrule: input.rrule,
          });
          if (!result.ok) {
            if (result.reason === "etag_mismatch") {
              throw errors.CONFLICT({ message: "Calendar task was modified concurrently" });
            }
            throw errors.NOT_FOUND({ message: "Calendar task not found" });
          }

          await runtime.appendAudit(repos, actor, "calendar.tasks.update", `task:${input.id}`);
          return {
            task: result.task as unknown as Record<string, unknown>,
          };
        }),

        delete: os.calendar.tasks.delete.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "calendar:write",
          });
          const existing = await repos.cal.getTaskById(input.id);
          if (!existing) {
            throw errors.NOT_FOUND({ message: "Calendar task not found" });
          }

          const accessLevel = await resolveCalendarAccessLevel(repos, actor, existing.calendarId);
          if (rankCalendarAccess(accessLevel) < rankCalendarAccess("write")) {
            throw errors.FORBIDDEN({ message: "Write permission required to delete this task" });
          }

          const deleted = await repos.cal.deleteTask(input.id);
          if (!deleted.ok) {
            if (deleted.reason === "etag_mismatch") {
              throw errors.CONFLICT({ message: "Calendar task was modified concurrently" });
            }
            throw errors.NOT_FOUND({ message: "Calendar task not found" });
          }

          await runtime.appendAudit(repos, actor, "calendar.tasks.delete", `task:${input.id}`);
          return {
            deleted: true,
            id: input.id,
          };
        }),
      },
    },

    meetings: {
      capabilities: os.meetings.capabilities.handler(async ({ context, errors }) => {
        await requireAuth(runtime, context, errors, {
          requiredScope: "meetings:read",
        });
        const env = runtime.getEnv();
        const realtimeConfigured = Boolean(
          buildRealtimeKitProviderConfig(env, runtime.getRealtimeFetch()),
        );
        return {
          realtimeConfigured,
          recordingSupported: realtimeConfigured,
          transcriptionGloballyEnabled: isTranscriptionGloballyEnabled(env),
          transcriptionModel: WHISPER_TRANSCRIPTION_MODEL,
          aiBound: Boolean(env.AI && typeof env.AI.run === "function"),
          idleTimeoutMinutes: MEETING_IDLE_TIMEOUT_MINUTES,
        };
      }),

      rooms: {
        list: os.meetings.rooms.list.handler(async ({ context, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "meetings:read",
          });
          const meetings = await listVisibleMeetingRooms(repos, actor, WORKSPACE_DIRECTORY_LIMIT);
          return {
            rooms: meetings.map(
              (room) =>
                ({
                  ...mapMeetingToView(room),
                  transcriptionEnabled: room.transcriptionEnabled,
                }) as unknown as Record<string, unknown>,
            ),
          };
        }),

        create: os.meetings.rooms.create.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "meetings:write",
          });
          const env = runtime.getEnv();
          const transcriptionGloballyEnabled = isTranscriptionGloballyEnabled(env);
          if (input.transcriptionEnabled === true && !transcriptionGloballyEnabled) {
            throw errors.FORBIDDEN({
              message: "Meeting transcription is disabled globally on this deployment",
            });
          }
          const effectiveTranscriptionEnabled =
            input.transcriptionEnabled === true && transcriptionGloballyEnabled;

          const room = await repos.cal.createMeetingRoom({
            title: input.title,
            hostUserId: actor.user.id,
            waitingRoomEnabled: input.lobbyEnabled ?? true,
            allowGuests: input.allowGuests ?? false,
            recordingEnabled: input.recordingEnabled ?? false,
            transcriptionEnabled: effectiveTranscriptionEnabled,
            scheduledEndAt: input.scheduledEndAt ?? null,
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

          const full = await repos.cal.getMeetingRoomById(room.id);
          await runtime.appendAudit(repos, actor, "meetings.create", `meeting:${room.id}`, "ok", {
            transcriptionEnabled: effectiveTranscriptionEnabled,
          });
          return {
            room: (full
              ? {
                  ...mapMeetingToView(full),
                  transcriptionEnabled: full.transcriptionEnabled,
                }
              : { id: room.id, title: room.title }) as Record<string, unknown>,
          };
        }),

        leave: os.meetings.rooms.leave.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors);
          if (!hasScope(actor, "meetings:read") && !hasScope(actor, "meetings:write")) {
            throw errors.FORBIDDEN({ message: "Missing meetings:read scope" });
          }

          const room = await repos.cal.getMeetingRoomRowOnly(input.id.trim());
          if (!room) {
            throw errors.NOT_FOUND({ message: "Meeting room not found" });
          }

          const leftParticipant = await repos.cal.leaveMeetingParticipantByIdentity(room.id, {
            userId: actor.user.id,
            participantId: null,
            guestTokenHash: null,
          });
          if (!leftParticipant) {
            throw errors.NOT_FOUND({ message: "Active meeting participant not found" });
          }

          await broadcastMeetingHubEvent(runtime.getEnv(), room.id, {
            type: "meeting.participant.left",
            participantId: leftParticipant.id,
            userId: leftParticipant.userId ?? actor.user.id,
            displayName: leftParticipant.displayName,
            role: leftParticipant.role,
          });

          await runtime.appendAudit(repos, actor, "meetings.leave", `meeting:${room.id}`, "ok", {
            participantId: leftParticipant.id,
          });

          return {
            ok: true,
            meetingId: room.id,
          };
        }),

        participants: os.meetings.rooms.participants.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "meetings:read",
          });
          const room = await repos.cal.getMeetingRoomById(input.id.trim());
          if (!room) {
            throw errors.NOT_FOUND({ message: "Meeting room not found" });
          }
          if (!isMeetingModerator(room, actor)) {
            throw errors.FORBIDDEN({
              message: "Only meeting hosts or admins can view the full participant roster",
            });
          }

          const participants = await repos.cal.listMeetingParticipants(room.id, {
            includeLeft: false,
          });
          return {
            meetingId: room.id,
            participants: participants.map(({ guestTokenHash: _redacted, ...rest }) => rest),
          };
        }),

        moderate: os.meetings.rooms.moderate.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "meetings:write",
          });
          const room = await repos.cal.getMeetingRoomById(input.id.trim());
          if (!room) {
            throw errors.NOT_FOUND({ message: "Meeting room not found" });
          }
          if (!isMeetingModerator(room, actor)) {
            throw errors.FORBIDDEN({
              message: "Only meeting hosts, cohosts, or admins can moderate this room",
            });
          }

          const { action, targetParticipantId, reason } = input;
          if (
            (action === "mute_participant" || action === "remove_participant") &&
            !targetParticipantId
          ) {
            throw errors.BAD_REQUEST({
              message: `targetParticipantId is required for ${action}`,
            });
          }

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
                throw errors.FORBIDDEN({
                  message: "Meeting transcription is disabled globally on this deployment",
                });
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
                  throw errors.SERVICE_UNAVAILABLE({
                    message:
                      err instanceof Error ? err.message : "Failed to start RealtimeKit recording",
                  });
                }
              }
              await repos.cal.updateMeetingRoomSettings(room.id, { recordingEnabled: true });
              const transcriptStatus =
                isTranscriptionGloballyEnabled(env) && room.transcriptionEnabled
                  ? "pending"
                  : "disabled";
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
                  throw errors.CONFLICT({ message: endTransition.reason });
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
                throw errors.NOT_FOUND({ message: "Active participant not found in meeting" });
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
                throw errors.NOT_FOUND({ message: "Participant not found in meeting" });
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
            locked: Boolean(updatedRoom?.locked ?? room.locked),
            recordingEnabled: Boolean(updatedRoom?.recordingEnabled ?? room.recordingEnabled),
            transcriptionEnabled: Boolean(
              updatedRoom?.transcriptionEnabled ?? room.transcriptionEnabled,
            ),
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

          return {
            ok: true,
            action,
            meetingId: room.id,
            ...(targetParticipantId ? { targetParticipantId } : {}),
            ...(recordingId ? { recordingId } : {}),
            ...(providerRevoked ? { providerRevoked } : {}),
            locked: Boolean(updatedRoom?.locked ?? room.locked),
            recordingEnabled: Boolean(updatedRoom?.recordingEnabled ?? room.recordingEnabled),
            transcriptionEnabled: Boolean(
              updatedRoom?.transcriptionEnabled ?? room.transcriptionEnabled,
            ),
            status: updatedRoom?.status ?? room.status,
            room: updatedRoom
              ? ({
                  ...mapMeetingToView(updatedRoom),
                  transcriptionEnabled: updatedRoom.transcriptionEnabled,
                } as unknown as Record<string, unknown>)
              : null,
          };
        }),

        recordings: {
          list: os.meetings.rooms.recordings.list.handler(async ({ context, input, errors }) => {
            const { repos, actor } = await requireAuth(runtime, context, errors, {
              requiredScope: "meetings:read",
            });
            const room = await repos.cal.getMeetingRoomRowOnly(input.id.trim());
            if (!room) {
              throw errors.NOT_FOUND({ message: "Meeting room not found" });
            }
            if (!(await canAccessMeetingArtifacts(repos, room, actor))) {
              throw errors.FORBIDDEN({
                message: "Not authorized to access recordings for this meeting",
              });
            }

            const recordings = await repos.cal.listMeetingRecordings(room.id);
            return {
              meetingId: room.id,
              recordings: recordings.map(mapMeetingRecordingToView),
            };
          }),

          transcript: os.meetings.rooms.recordings.transcript.handler(
            async ({ context, input, errors }) => {
              const { repos, actor } = await requireAuth(runtime, context, errors, {
                requiredScope: "meetings:read",
              });
              const room = await repos.cal.getMeetingRoomRowOnly(input.id.trim());
              if (!room) {
                throw errors.NOT_FOUND({ message: "Meeting room not found" });
              }
              if (!(await canAccessMeetingArtifacts(repos, room, actor))) {
                throw errors.FORBIDDEN({
                  message: "Not authorized to read transcripts for this meeting",
                });
              }

              const rec = await repos.cal.getMeetingRecordingById(input.recordingId.trim());
              if (!rec || rec.meetingId !== room.id) {
                throw errors.NOT_FOUND({ message: "Meeting recording not found" });
              }

              if (rec.transcriptStatus !== "ready" || !rec.transcriptTextEncrypted) {
                return {
                  recordingId: rec.id,
                  meetingId: room.id,
                  status: rec.transcriptStatus,
                  language: rec.transcriptLanguage,
                  text: null,
                  summary: null,
                  ...(rec.transcriptError ? { error: rec.transcriptError } : {}),
                };
              }

              try {
                const decrypted = await decryptMeetingTranscriptPayload(runtime, rec);
                return {
                  recordingId: rec.id,
                  meetingId: room.id,
                  status: rec.transcriptStatus,
                  language: rec.transcriptLanguage,
                  text: decrypted.text,
                  summary: decrypted.summary,
                };
              } catch (err) {
                throwHttpErrorAsOrpc(err, errors);
              }
            },
          ),

          transcribe: os.meetings.rooms.recordings.transcribe.handler(
            async ({ context, input, errors }) => {
              const { repos, actor } = await requireAuth(runtime, context, errors, {
                requiredScope: "meetings:write",
              });
              const env = runtime.getEnv();
              if (!isTranscriptionGloballyEnabled(env)) {
                throw errors.FORBIDDEN({
                  message: "Meeting transcription is disabled globally on this deployment",
                });
              }
              if (!env.AI || typeof env.AI.run !== "function") {
                throw errors.SERVICE_UNAVAILABLE({
                  message: "Workers AI binding (AI) is not configured",
                });
              }

              const room = await repos.cal.getMeetingRoomById(input.id.trim());
              if (!room) {
                throw errors.NOT_FOUND({ message: "Meeting room not found" });
              }
              if (!isMeetingModerator(room, actor)) {
                throw errors.FORBIDDEN({
                  message: "Only meeting hosts, cohosts, or admins can transcribe recordings",
                });
              }

              const rec = await repos.cal.getMeetingRecordingById(input.recordingId.trim());
              if (!rec || rec.meetingId !== room.id) {
                throw errors.NOT_FOUND({ message: "Meeting recording not found" });
              }
              if (!rec.r2ObjectKey || !rec.dekWrapped) {
                throw errors.CONFLICT({
                  message: "Recording media archive is not available yet",
                });
              }

              let mediaBytes: Uint8Array<ArrayBuffer>;
              try {
                const decrypted = await decryptMeetingRecordingBytes(runtime, rec);
                mediaBytes = decrypted.bytes;
              } catch (err) {
                if (err instanceof EncryptedObjectNotFoundError) {
                  throw errors.NOT_FOUND({
                    message: "Recording media object not found in archive",
                  });
                }
                if (err instanceof EncryptedObjectIntegrityError) {
                  throw errors.SERVICE_UNAVAILABLE({
                    message: "Recording archive integrity verification failed",
                  });
                }
                throwHttpErrorAsOrpc(err, errors);
              }

              if (mediaBytes.byteLength === 0) {
                throw errors.BAD_REQUEST({ message: "Recording audio payload is empty" });
              }
              if (mediaBytes.byteLength > WHISPER_MAX_AUDIO_BYTES) {
                throw errors.BAD_REQUEST({
                  message: "Recording exceeds 25 MiB Whisper transcription limit",
                });
              }

              await repos.cal.updateMeetingRecording(rec.id, {
                transcriptStatus: "processing",
                transcriptError: null,
              });

              try {
                const result = await transcribeAudioWithWhisper(env.AI, mediaBytes, {
                  ...(input.language ? { language: input.language } : {}),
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

                return {
                  ok: true,
                  recordingId: rec.id,
                  meetingId: room.id,
                  status: "ready",
                  model: result.model,
                  language: result.language,
                  wordCount: result.wordCount,
                  text: result.text,
                };
              } catch (err) {
                const errMsg =
                  err instanceof Error ? err.message.slice(0, 500) : "Transcription failed";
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
                throw errors.SERVICE_UNAVAILABLE({ message: "Whisper transcription failed" });
              }
            },
          ),
        },
      },
    },

    chat: {
      channels: {
        list: os.chat.channels.list.handler(async ({ context, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "chat:read",
          });
          const channels = await repos.chat.listChannelsForUser(actor.user.id);
          const visible =
            actor.kind === "agent" && actor.agentId
              ? channels.filter((ch) => ch.agents.some((a) => a.agentId === actor.agentId))
              : channels;
          return {
            channels: visible.map(
              (ch) => mapChannelToView(ch) as unknown as Record<string, unknown>,
            ),
          };
        }),

        create: os.chat.channels.create.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "chat:write",
          });
          const rawSlug =
            input.slug ??
            input.name
              .toLowerCase()
              .replace(/[^a-z0-9]+/g, "-")
              .replace(/^-|-$/g, "");
          const slug = rawSlug.trim().toLowerCase();
          if (!slug || !/^[a-z0-9][a-z0-9-_]*$/.test(slug)) {
            throw errors.BAD_REQUEST({ message: "Invalid channel slug" });
          }

          const existing = await repos.chat.getChannelBySlug(slug);
          if (existing) {
            throw errors.CONFLICT({ message: `Channel slug "${slug}" already exists` });
          }

          const created = await repos.chat.createChannel({
            name: input.name,
            slug,
            kind: input.isPrivate ? "private" : "public",
            description: input.description ?? "",
            createdBy: actor.user.id,
          });

          await runtime.appendAudit(repos, actor, "chat.channels.create", `channel:${created.id}`);
          return {
            channel: mapChannelToView({ ...created, agents: [] }) as unknown as Record<
              string,
              unknown
            >,
          };
        }),
      },

      messages: {
        list: os.chat.messages.list.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "chat:read",
          });
          const authz = await authorizeChannelAccess(repos, actor, input.channelId, "read");
          if (!authz.ok) {
            if (authz.status === 404) {
              throw errors.NOT_FOUND({ message: authz.error });
            }
            throw errors.FORBIDDEN({ message: authz.error });
          }

          const viewerId = actor.kind === "agent" && actor.agentId ? actor.agentId : actor.user.id;
          const threadRootId = input.threadRootId || undefined;
          let messages = await repos.chat.listMessages(input.channelId, {
            threadRootId,
            limit: input.limit,
          });

          if (actor.kind === "agent" && actor.agentId) {
            const agentMembership = authz.channel.agents.find((a) => a.agentId === actor.agentId);
            if (agentMembership?.visibility === "mention-only") {
              const handle = agentMembership.handle;
              if (threadRootId) {
                const rootMsg = await repos.chat.getMessageInChannel(input.channelId, threadRootId);
                const rootMentions =
                  rootMsg !== null &&
                  (rootMsg.authorId === actor.agentId ||
                    containsAgentHandleMention(rootMsg.body, handle));
                const anyReplyMentions = messages.some(
                  (m) => m.authorId === actor.agentId || containsAgentHandleMention(m.body, handle),
                );
                if (!rootMentions && !anyReplyMentions) {
                  messages = [];
                }
              } else {
                const candidateMessages =
                  input.limit < 200
                    ? await repos.chat.listMessages(input.channelId, { limit: 200 })
                    : messages;

                const { results: threadRows } = await repos.db
                  .prepare(
                    `SELECT id, thread_root_id, author_id, body
                     FROM chat_messages
                     WHERE channel_id = ? AND deleted_at IS NULL`,
                  )
                  .bind(input.channelId)
                  .all<{
                    id: string;
                    thread_root_id: string | null;
                    author_id: string;
                    body: string;
                  }>();

                const mentionedThreadRoots = new Set<string>();
                for (const row of threadRows) {
                  if (
                    row.author_id === actor.agentId ||
                    containsAgentHandleMention(row.body, handle)
                  ) {
                    mentionedThreadRoots.add(row.thread_root_id ?? row.id);
                  }
                }

                messages = candidateMessages
                  .filter(
                    (m) =>
                      m.authorId === actor.agentId ||
                      containsAgentHandleMention(m.body, handle) ||
                      mentionedThreadRoots.has(m.id) ||
                      (m.threadRootId !== null && mentionedThreadRoots.has(m.threadRootId)),
                  )
                  .slice(-input.limit);
              }
            }
          }

          return {
            channel: mapChannelToView(authz.channel) as unknown as Record<string, unknown>,
            messages: messages.map(
              (m) => mapChatMessageToView(m, viewerId) as unknown as Record<string, unknown>,
            ),
          };
        }),

        send: os.chat.messages.send.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "chat:write",
          });
          const authz = await authorizeChannelAccess(repos, actor, input.channelId, "write");
          if (!authz.ok) {
            if (authz.status === 404) {
              throw errors.NOT_FOUND({ message: authz.error });
            }
            throw errors.FORBIDDEN({ message: authz.error });
          }

          const threadRootId = input.threadRootId ?? input.parentMessageId ?? null;
          if (threadRootId !== null) {
            const rootMessage = await repos.chat.getMessageInChannel(input.channelId, threadRootId);
            if (!rootMessage) {
              throw errors.BAD_REQUEST({
                message: "Thread root message not found in this channel",
              });
            }
          }

          const body = input.body ?? "";
          const alsoSendToChannel = Boolean(input.alsoSendToChannel);
          const attachmentIds = input.attachmentIds ?? [];
          if (body.trim().length === 0 && attachmentIds.length === 0) {
            throw errors.BAD_REQUEST({
              message: "Message body or at least one attachment is required",
            });
          }

          const mentionedAgentIds = extractMentionedAgentIds(body, authz.channel.agents);

          if (actor.kind === "agent") {
            if (!actor.agentId) {
              throw errors.FORBIDDEN({ message: "Authenticated agent identity is missing" });
            }

            const policy = await enforceAgentPostingPolicy(
              repos,
              actor,
              authz.channel,
              body,
              threadRootId,
              attachmentIds.length > 0,
            );
            if (!policy.ok) {
              await runtime.appendAudit(
                repos,
                actor,
                "chat.messages.post",
                `channel:${input.channelId}`,
                "denied",
                {
                  agentId: actor.agentId,
                  reason: policy.error,
                },
              );
              if (policy.status === 400) {
                throw errors.BAD_REQUEST({ message: policy.error });
              }
              throw errors.FORBIDDEN({ message: policy.error });
            }

            const agent = await repos.chat.getAgentById(actor.agentId);
            if (!agent) {
              throw errors.NOT_FOUND({ message: "Agent identity not found" });
            }

            if (attachmentIds.length > 0) {
              const preCheck = await validateStagedChatAttachments(repos, {
                attachmentIds,
                channelId: input.channelId,
                uploadedById: agent.id,
              });
              if (!preCheck.ok) {
                throw errors.BAD_REQUEST({ message: preCheck.error });
              }
            }

            const created = await repos.chat.postMessage({
              channelId: input.channelId,
              threadRootId,
              authorId: agent.id,
              authorName: agent.displayName,
              authorHandle: agent.handle,
              authorType: "agent",
              body,
              alsoSendToChannel,
            });

            let boundAttachments: ChatAttachmentView[] = [];
            if (attachmentIds.length > 0) {
              const bindRes = await repos.chat.bindChatAttachmentsToMessage({
                attachmentIds,
                channelId: input.channelId,
                uploadedById: agent.id,
                messageId: created.id,
              });
              if (!bindRes.ok) {
                await repos.chat.deleteMessage(input.channelId, created.id, agent.id, true);
                throw errors.BAD_REQUEST({ message: bindRes.error });
              }
              boundAttachments = bindRes.attachments;
            }

            await runtime.appendAudit(
              repos,
              actor,
              "chat.messages.post",
              `channel:${input.channelId}`,
              "ok",
              {
                mentionedAgentIds,
                attachmentCount: boundAttachments.length,
                alsoSendToChannel,
              },
            );

            const agentMessageView = mapChatMessageToView(
              { ...created, attachments: boundAttachments, reactions: [], replyCount: 0 },
              agent.id,
            );
            broadcastToChatRoomHub(runtime.getEnv(), input.channelId, {
              type: "message.created",
              channelId: input.channelId,
              message: agentMessageView,
              mentionedAgentIds,
            });
            return {
              message: agentMessageView as unknown as Record<string, unknown>,
              mentionedAgentIds,
            };
          }

          if (attachmentIds.length > 0) {
            const preCheck = await validateStagedChatAttachments(repos, {
              attachmentIds,
              channelId: input.channelId,
              uploadedById: actor.user.id,
            });
            if (!preCheck.ok) {
              throw errors.BAD_REQUEST({ message: preCheck.error });
            }
          }

          const handle = actor.user.email.split("@")[0] ?? actor.user.id;
          const created = await repos.chat.postMessage({
            channelId: input.channelId,
            threadRootId,
            authorId: actor.user.id,
            authorName: actor.user.displayName,
            authorHandle: handle,
            authorType: "human",
            body,
            alsoSendToChannel,
          });

          let boundAttachments: ChatAttachmentView[] = [];
          if (attachmentIds.length > 0) {
            const bindRes = await repos.chat.bindChatAttachmentsToMessage({
              attachmentIds,
              channelId: input.channelId,
              uploadedById: actor.user.id,
              messageId: created.id,
            });
            if (!bindRes.ok) {
              await repos.chat.deleteMessage(input.channelId, created.id, actor.user.id, true);
              throw errors.BAD_REQUEST({ message: bindRes.error });
            }
            boundAttachments = bindRes.attachments;
          }

          await runtime.appendAudit(
            repos,
            actor,
            "chat.messages.post",
            `channel:${input.channelId}`,
            "ok",
            {
              mentionedAgentIds,
              attachmentCount: boundAttachments.length,
              alsoSendToChannel,
            },
          );
          const humanMessageView = mapChatMessageToView(
            { ...created, attachments: boundAttachments, reactions: [], replyCount: 0 },
            actor.user.id,
          );
          broadcastToChatRoomHub(runtime.getEnv(), input.channelId, {
            type: "message.created",
            channelId: input.channelId,
            message: humanMessageView,
            mentionedAgentIds,
          });
          const linkedMeetingIds = await repos.cal.listActiveMeetingIdsForChannel(input.channelId);
          for (const meetingId of linkedMeetingIds) {
            await broadcastMeetingHubEvent(runtime.getEnv(), meetingId, {
              type: "meeting.chat.message",
              channelId: input.channelId,
              channel: {
                id: authz.channel.id,
                slug: authz.channel.slug,
                name: authz.channel.name,
                kind: authz.channel.kind,
              },
              message: humanMessageView,
            });
          }
          return {
            message: humanMessageView as unknown as Record<string, unknown>,
            mentionedAgentIds,
          };
        }),
      },
    },

    agents: {
      list: os.agents.list.handler(async ({ context, errors }) => {
        const { repos, actor } = await requireAuth(runtime, context, errors);
        const visibleChannelIds = await getVisibleChannelIdSet(repos, actor);
        const boundedAgents = (await repos.chat.listAgentIdentities()).slice(
          0,
          WORKSPACE_DIRECTORY_LIMIT,
        );

        const sponsorIds = Array.from(new Set(boundedAgents.map((a) => a.sponsorUserId)));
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

        const mailboxAddressMap = await buildMailboxAddressMap(
          repos,
          boundedAgents.map((a) => a.mailboxId),
        );

        return {
          agents: boundedAgents.map(
            (a) =>
              mapAgentToView(
                {
                  ...a,
                  joinedChannels: a.joinedChannels.filter((jc) =>
                    visibleChannelIds.has(jc.channelId),
                  ),
                },
                userNameMap.get(a.sponsorUserId) ?? actor.user.displayName,
                a.mailboxId ? (mailboxAddressMap.get(a.mailboxId) ?? null) : null,
              ) as unknown as Record<string, unknown>,
          ),
        };
      }),

      create: os.agents.create.handler(async ({ context, input, errors }) => {
        const { repos, actor } = await requireAuth(runtime, context, errors, {
          requiredScope: "agents:manage",
        });

        if (input.webhookUrl && !isSafeWebhookUrl(input.webhookUrl)) {
          throw errors.BAD_REQUEST({ message: "Agent webhook URL must be safe HTTPS port 443" });
        }

        let validatedScopes: TowerScope[] | null = null;
        if (input.scopes && input.scopes.length > 0) {
          const checked: TowerScope[] = [];
          for (const scope of input.scopes) {
            if (scope.includes("*") || !VALID_SCOPE_SET.has(scope)) {
              throw errors.BAD_REQUEST({ message: `Invalid or wildcard scope: ${scope}` });
            }
            checked.push(scope as TowerScope);
          }
          validatedScopes = Array.from(new Set(checked));
          const missingScopes = validatedScopes.filter((s) => !hasScope(actor, s));
          if (missingScopes.length > 0) {
            await runtime.appendAudit(
              repos,
              actor,
              "agents.create",
              `agent:${input.name}`,
              "denied",
              {
                reason: "scope_ceiling_exceeded",
                missingScopes,
              },
            );
            throw errors.FORBIDDEN({
              message: `Cannot mint agent credential with scopes not held by issuer: ${missingScopes.join(", ")}`,
            });
          }
        }

        const normalizedBase = input.name
          .toLowerCase()
          .replace(/[^a-z0-9_-]+/g, "-")
          .replace(/^[-_]+|[-_]+$/g, "")
          .slice(0, 32);
        const handle =
          normalizedBase.length >= 2 ? normalizedBase : `agent-${createId("h").slice(-6)}`;

        const existing = await repos.chat.getAgentByHandle(handle);
        if (existing) {
          throw errors.CONFLICT({ message: `Handle @${handle} is already taken` });
        }

        const created = await repos.chat.createAgentIdentity({
          displayName: input.name,
          handle,
          description: input.description ?? "",
          sponsorUserId: actor.user.id,
          webhookUrl: input.webhookUrl ?? null,
          transportMode: input.webhookUrl ? "webhook" : "mcp+stream",
        });

        let credentialSecret: string | undefined;
        if (validatedScopes && validatedScopes.length > 0) {
          const secret = generateOpaqueToken("twr_agt", 24);
          await repos.chat.createAgentCredential({
            agentId: created.id,
            name: "Default Agent Token",
            prefix: secret.slice(0, 14),
            secretHash: await sha256Hex(secret),
            scopes: validatedScopes,
          });
          credentialSecret = secret;
        }

        await runtime.appendAudit(
          repos,
          { ...actor, agentId: created.id },
          "agents.create",
          `agent:${created.handle}`,
          "ok",
        );

        return {
          agent: mapAgentToView(
            { ...created, joinedChannels: [] },
            actor.user.displayName,
            null,
          ) as unknown as Record<string, unknown>,
          ...(credentialSecret ? { credentialSecret } : {}),
        };
      }),

      keys: {
        list: os.agents.keys.list.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "agents:manage",
          });
          const agent = await repos.chat.getAgentById(input.agentId);
          if (!agent) {
            throw errors.NOT_FOUND({ message: "Agent identity not found" });
          }
          if (!canManageAgentCredentials(actor, agent.sponsorUserId)) {
            throw errors.FORBIDDEN({
              message: "Only the agent sponsor or an admin can view credentials",
            });
          }

          const credentials = await repos.chat.listAgentCredentials(input.agentId);
          return {
            agentId: input.agentId,
            keys: credentials.map(sanitizeAgentCredential),
          };
        }),
      },
    },

    groups: {
      list: os.groups.list.handler(async ({ context, errors }) => {
        const { repos } = await requireAuth(runtime, context, errors, {
          requiredScope: "contacts:read",
        });
        const groups = await repos.ops.listWorkspaceGroups();
        return {
          groups: groups.map(mapWorkspaceGroup),
        };
      }),

      create: os.groups.create.handler(async ({ context, input, errors }) => {
        const { repos, actor } = await requireGroupAdmin(runtime, context, errors);
        const normalizedName = input.displayName.trim();

        const duplicate = await repos.db
          .prepare("SELECT id FROM scim_groups WHERE lower(display_name) = lower(?) LIMIT 1")
          .bind(normalizedName)
          .first<{ id: string }>();
        if (duplicate) {
          throw errors.CONFLICT({ message: `Group "${normalizedName}" already exists` });
        }

        await validateGroupLinkedResources(repos, input, errors);

        let created: WorkspaceGroupRecord;
        try {
          created = await repos.ops.createWorkspaceGroup({
            displayName: normalizedName,
            description: input.description,
            memberUserIds: input.memberUserIds,
            linkedDistributionListId: input.linkedDistributionListId,
            linkedChatChannelId: input.linkedChatChannelId,
          });
        } catch (err) {
          if (isUniqueConstraintError(err)) {
            throw errors.CONFLICT({ message: `Group "${normalizedName}" already exists` });
          }
          throw err;
        }

        await runtime.appendAudit(repos, actor, "groups.create", `group:${created.id}`, "ok", {
          displayName: created.displayName,
          memberCount: created.memberCount,
          linkedDistributionListId: created.linkedDistributionListId,
          linkedChatChannelId: created.linkedChatChannelId,
        });

        return {
          group: mapWorkspaceGroup(created),
        };
      }),

      update: os.groups.update.handler(async ({ context, input, errors }) => {
        const { repos, actor } = await requireGroupAdmin(runtime, context, errors);
        const existing = await repos.ops.getWorkspaceGroupById(input.id);
        if (!existing) {
          throw errors.NOT_FOUND({ message: "Workspace group not found" });
        }

        const nextDisplayName = input.displayName?.trim();
        if (nextDisplayName !== undefined) {
          const duplicate = await repos.db
            .prepare(
              "SELECT id FROM scim_groups WHERE lower(display_name) = lower(?) AND id != ? LIMIT 1",
            )
            .bind(nextDisplayName, input.id)
            .first<{ id: string }>();
          if (duplicate) {
            throw errors.CONFLICT({ message: `Group "${nextDisplayName}" already exists` });
          }
        }

        await validateGroupLinkedResources(repos, input, errors);

        let updated: WorkspaceGroupRecord | null;
        try {
          updated = await repos.ops.updateWorkspaceGroup(input.id, {
            displayName: nextDisplayName,
            description: input.description,
            linkedDistributionListId: input.linkedDistributionListId,
            linkedChatChannelId: input.linkedChatChannelId,
          });
        } catch (err) {
          if (isUniqueConstraintError(err)) {
            throw errors.CONFLICT({
              message: `Group "${nextDisplayName ?? existing.displayName}" already exists`,
            });
          }
          throw err;
        }
        if (!updated) {
          throw errors.NOT_FOUND({ message: "Workspace group not found" });
        }

        await runtime.appendAudit(repos, actor, "groups.update", `group:${updated.id}`, "ok", {
          displayName: updated.displayName,
          linkedDistributionListId: updated.linkedDistributionListId,
          linkedChatChannelId: updated.linkedChatChannelId,
        });

        return {
          group: mapWorkspaceGroup(updated),
        };
      }),

      members: {
        set: os.groups.members.set.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireGroupAdmin(runtime, context, errors);
          const updated = await repos.ops.setWorkspaceGroupMembers(input.id, input.memberUserIds);
          if (!updated) {
            throw errors.NOT_FOUND({ message: "Workspace group not found" });
          }

          await runtime.appendAudit(
            repos,
            actor,
            "groups.members.set",
            `group:${updated.id}`,
            "ok",
            {
              memberCount: updated.memberCount,
            },
          );

          return {
            group: mapWorkspaceGroup(updated),
          };
        }),
      },

      delete: os.groups.delete.handler(async ({ context, input, errors }) => {
        const { repos, actor } = await requireGroupAdmin(runtime, context, errors);
        const deleted = await repos.ops.deleteWorkspaceGroup(input.id);
        if (!deleted) {
          throw errors.NOT_FOUND({ message: "Workspace group not found" });
        }

        await runtime.appendAudit(repos, actor, "groups.delete", `group:${input.id}`, "ok");

        return {
          deleted: true,
          id: input.id,
        };
      }),
    },
  });
}

export type TowerOrpcRouter = ReturnType<typeof createTowerOrpcRouter>;
