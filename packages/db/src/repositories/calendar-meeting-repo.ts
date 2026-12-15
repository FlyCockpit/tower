import { createId, fromBool, nowIso, parseJson, toBool } from "../utils.ts";

export type EffectiveCalendarPermission = "owner" | "write" | "read" | "freebusy";

export type DavCollectionType = "calendar" | "addressbook";

export interface DavSyncTombstoneRecord {
  resourceUid: string;
  resourceHref: string;
  syncSeq: number;
  deletedAt: string;
}

export interface CalendarRecord {
  id: string;
  mailboxId: string | null;
  ownerUserId: string;
  name: string;
  description?: string;
  color: string;
  timezone: string;
  defaultPrivacy: "default" | "public" | "private";
  ctag: string;
  createdAt: string;
  updatedAt: string;
}

export interface UserCalendarRecord extends CalendarRecord {
  permission: EffectiveCalendarPermission;
}

export class CalendarEventConflictError extends Error {
  readonly status = 412 as const;
  readonly code = "CALENDAR_EVENT_CONFLICT" as const;
  readonly existingEventId?: string;

  constructor(message = "Calendar event UID or href already exists.", existingEventId?: string) {
    super(message);
    this.name = "CalendarEventConflictError";
    this.existingEventId = existingEventId;
  }
}

export class CalendarTaskConflictError extends Error {
  readonly status = 412 as const;
  readonly code = "CALENDAR_TASK_CONFLICT" as const;
  readonly existingTaskId?: string;

  constructor(message = "Calendar task UID or href already exists.", existingTaskId?: string) {
    super(message);
    this.name = "CalendarTaskConflictError";
    this.existingTaskId = existingTaskId;
  }
}

export type CalendarTaskStatus = "NEEDS-ACTION" | "IN-PROCESS" | "COMPLETED" | "CANCELLED";

export interface CalendarTaskRecord {
  id: string;
  calendarId: string;
  ownerUserId: string;
  uid: string;
  davHref: string | null;
  summary: string;
  description: string;
  status: CalendarTaskStatus;
  priority: number;
  dueAt: string | null;
  completedAt: string | null;
  percentComplete: number;
  timezone: string;
  rrule: string | null;
  rawIcs: string | null;
  etag: string;
  createdAt: string;
  updatedAt: string;
}

export class ContactCardEtagConflictError extends Error {
  readonly status = 412 as const;
  readonly code = "ETAG_MISMATCH" as const;
  readonly currentEtag?: string;

  constructor(message = "Contact card ETag mismatch.", currentEtag?: string) {
    super(message);
    this.name = "ContactCardEtagConflictError";
    this.currentEtag = currentEtag;
  }
}

export interface CalendarGrantRecord {
  id: string;
  calendarId: string;
  granteeType: "user" | "group";
  granteeId: string;
  permission: "freebusy" | "read" | "write";
  grantedByUserId: string;
  createdAt: string;
}

export interface CalendarEventAttendee {
  email: string;
  status: "accepted" | "tentative" | "declined" | "pending";
}

export interface CalendarEventRecord {
  id: string;
  calendarId: string;
  ownerUserId: string;
  uid: string;
  title: string;
  startsAt: string;
  endsAt: string;
  allDay: boolean;
  timezone: string;
  rrule: string | null;
  location: string;
  description: string;
  privacy: "default" | "public" | "private";
  attendees: CalendarEventAttendee[];
  hideGuestList: boolean;
  exdates: string[];
  meetingId: string | null;
  rawIcs?: string | null;
  davHref?: string | null;
  etag: string;
  createdAt: string;
  updatedAt: string;
}

export interface CalendarFreeBusyResult {
  calendarId: string;
  busy: Array<{ startsAt: string; endsAt: string }>;
}

export interface CalendarRsvpRecord {
  id: string;
  eventId: string;
  attendeeEmail: string;
  status: "accepted" | "tentative" | "declined" | "pending";
  comment: string;
  verifiedViaDkim: boolean;
  respondedAt: string | null;
  expiresAt: string | null;
  updatedAt: string;
}

export interface CalendarEventRevisionRecord {
  id: string;
  eventId: string;
  calendarId: string;
  uid: string;
  rawIcs: string;
  sizeBytes: number;
  createdAt: string;
}

export interface AddressBookRecord {
  id: string;
  mailboxId: string | null;
  ownerUserId: string;
  name: string;
  description: string;
  ctag: string;
  createdAt: string;
  updatedAt: string;
}

export interface ContactCardRecord {
  id: string;
  addressBookId: string;
  uid: string;
  fullName: string;
  email: string;
  phone: string;
  organization: string;
  rawVcard: string;
  davHref?: string | null;
  etag: string;
  createdAt: string;
  updatedAt: string;
}

export interface MeetingRoomRecord {
  id: string;
  title: string;
  hostUserId: string;
  channelId: string | null;
  calendarEventId: string | null;
  provider: "cloudflare-realtimekit" | "cloudflare-sfu-turn";
  providerMeetingId: string | null;
  providerClaimExpiresAt: string | null;
  status: "idle" | "live" | "ended";
  waitingRoomEnabled: boolean;
  allowGuests: boolean;
  recordingEnabled: boolean;
  transcriptionEnabled?: boolean;
  locked: boolean;
  lastActivityAt?: string | null;
  scheduledEndAt?: string | null;
  createdAt: string;
  endedAt: string | null;
}

export type MeetingRecordingStatus = "recording" | "processing" | "ready" | "failed";
export type MeetingTranscriptStatus = "disabled" | "pending" | "processing" | "ready" | "failed";

export interface MeetingRecordingRecord {
  id: string;
  meetingId: string;
  providerRecordingId: string | null;
  status: MeetingRecordingStatus;
  r2ObjectKey: string | null;
  dekWrapped: string | null;
  sizeBytes: number;
  durationSeconds: number;
  mimeType: string;
  transcriptStatus: MeetingTranscriptStatus;
  transcriptTextEncrypted: string | null;
  transcriptDekWrapped: string | null;
  transcriptSummaryEncrypted: string | null;
  transcriptLanguage: string | null;
  transcriptError: string | null;
  createdByUserId: string | null;
  startedAt: string;
  endedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface MeetingRecordingWithMeetingTitle extends MeetingRecordingRecord {
  meetingTitle: string;
  meetingHostUserId: string;
}

export interface SweepIdleEmptyMeetingsResult {
  endedAdhocIds: string[];
  pausedScheduledIds: string[];
  endedExpiredScheduledIds: string[];
}

export interface MeetingParticipantRecord {
  id: string;
  meetingId: string;
  userId: string | null;
  displayName: string;
  role: "host" | "cohost" | "participant" | "guest";
  admissionState: "admitted" | "waiting" | "denied" | "left";
  guestTokenHash: string | null;
  audioMuted: boolean;
  videoMuted: boolean;
  screenSharing: boolean;
  joinedAt: string;
  leftAt: string | null;
}

export interface MeetingRoomWithParticipants extends MeetingRoomRecord {
  participants: MeetingParticipantRecord[];
}

interface RawCalendarRow {
  id: string;
  mailbox_id: string | null;
  owner_user_id: string;
  name: string;
  description?: string;
  color: string;
  timezone: string;
  default_privacy: "default" | "public" | "private";
  ctag: string;
  created_at: string;
  updated_at: string;
}

interface RawCalendarGrantRow {
  id: string;
  calendar_id: string;
  grantee_type: "user" | "group";
  grantee_id: string;
  permission: "freebusy" | "read" | "write";
  granted_by_user_id: string;
  created_at: string;
}

interface RawEventRow {
  id: string;
  calendar_id: string;
  owner_user_id: string;
  uid: string;
  title: string;
  starts_at: string;
  ends_at: string;
  all_day: number;
  timezone: string;
  rrule: string | null;
  location: string;
  description: string;
  privacy: "default" | "public" | "private";
  attendees_json: string;
  hide_guest_list?: number;
  exdates_json?: string;
  meeting_id: string | null;
  raw_ics?: string | null;
  dav_href?: string | null;
  etag: string;
  created_at: string;
  updated_at: string;
}

interface RawRsvpRow {
  id: string;
  event_id: string;
  attendee_email: string;
  status: CalendarRsvpRecord["status"];
  comment: string;
  verified_via_dkim: number;
  responded_at: string | null;
  expires_at?: string | null;
  updated_at: string;
}

interface RawEventRevisionRow {
  id: string;
  event_id: string;
  calendar_id: string;
  uid: string;
  raw_ics: string;
  size_bytes: number;
  created_at: string;
}

interface RawAddressBookRow {
  id: string;
  mailbox_id: string | null;
  owner_user_id: string;
  name: string;
  description: string;
  ctag: string;
  created_at: string;
  updated_at: string;
}

interface RawCardRow {
  id: string;
  address_book_id: string;
  uid: string;
  full_name: string;
  email: string;
  phone: string;
  organization: string;
  raw_vcard: string;
  dav_href?: string | null;
  etag: string;
  created_at: string;
  updated_at: string;
}

interface RawDavSyncTombstoneRow {
  resource_uid: string;
  resource_href: string;
  sync_seq: number;
  deleted_at: string;
}

interface RawMeetingRow {
  id: string;
  title: string;
  host_user_id: string;
  channel_id: string | null;
  calendar_event_id: string | null;
  provider: "cloudflare-realtimekit" | "cloudflare-sfu-turn";
  provider_meeting_id: string | null;
  provider_claim_expires_at: string | null;
  status: "idle" | "live" | "ended";
  waiting_room_enabled: number;
  allow_guests: number;
  recording_enabled: number;
  transcription_enabled?: number;
  locked: number;
  last_activity_at?: string | null;
  scheduled_end_at?: string | null;
  created_at: string;
  ended_at: string | null;
}

interface RawMeetingRecordingRow {
  id: string;
  meeting_id: string;
  provider_recording_id: string | null;
  status: MeetingRecordingStatus;
  r2_object_key: string | null;
  dek_wrapped: string | null;
  size_bytes: number;
  duration_seconds: number;
  mime_type: string;
  transcript_status: MeetingTranscriptStatus;
  transcript_text_encrypted: string | null;
  transcript_dek_wrapped: string | null;
  transcript_summary_encrypted: string | null;
  transcript_language: string | null;
  transcript_error: string | null;
  created_by_user_id: string | null;
  started_at: string;
  ended_at: string | null;
  created_at: string;
  updated_at: string;
}

interface RawCalendarTaskRow {
  id: string;
  calendar_id: string;
  owner_user_id: string;
  uid: string;
  dav_href: string | null;
  summary: string;
  description: string;
  status: CalendarTaskStatus;
  priority: number;
  due_at: string | null;
  completed_at: string | null;
  percent_complete: number;
  timezone: string;
  rrule: string | null;
  raw_ics: string | null;
  etag: string;
  created_at: string;
  updated_at: string;
}

interface RawParticipantRow {
  id: string;
  meeting_id: string;
  user_id: string | null;
  display_name: string;
  role: MeetingParticipantRecord["role"];
  admission_state: MeetingParticipantRecord["admissionState"];
  guest_token_hash: string | null;
  audio_muted: number;
  video_muted: number;
  screen_sharing: number;
  joined_at: string;
  left_at: string | null;
}

function mapCalendar(row: RawCalendarRow): CalendarRecord {
  return {
    id: row.id,
    mailboxId: row.mailbox_id,
    ownerUserId: row.owner_user_id,
    name: row.name,
    description: row.description ?? "",
    color: row.color,
    timezone: row.timezone,
    defaultPrivacy: row.default_privacy,
    ctag: row.ctag,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapCalendarGrant(row: RawCalendarGrantRow): CalendarGrantRecord {
  return {
    id: row.id,
    calendarId: row.calendar_id,
    granteeType: row.grantee_type,
    granteeId: row.grantee_id,
    permission: row.permission,
    grantedByUserId: row.granted_by_user_id,
    createdAt: row.created_at,
  };
}

function mapEvent(row: RawEventRow): CalendarEventRecord {
  return {
    id: row.id,
    calendarId: row.calendar_id,
    ownerUserId: row.owner_user_id,
    uid: row.uid,
    title: row.title,
    startsAt: row.starts_at,
    endsAt: row.ends_at,
    allDay: toBool(row.all_day),
    timezone: row.timezone,
    rrule: row.rrule,
    location: row.location,
    description: row.description,
    privacy: row.privacy,
    attendees: parseJson<CalendarEventAttendee[]>(row.attendees_json, []),
    hideGuestList: toBool(row.hide_guest_list ?? 0),
    exdates: parseJson<string[]>(row.exdates_json, []),
    meetingId: row.meeting_id,
    rawIcs: row.raw_ics ?? null,
    davHref: row.dav_href ?? null,
    etag: row.etag,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapRsvp(row: RawRsvpRow): CalendarRsvpRecord {
  return {
    id: row.id,
    eventId: row.event_id,
    attendeeEmail: row.attendee_email,
    status: row.status,
    comment: row.comment,
    verifiedViaDkim: toBool(row.verified_via_dkim),
    respondedAt: row.responded_at,
    expiresAt: row.expires_at ?? null,
    updatedAt: row.updated_at,
  };
}

function mapEventRevision(row: RawEventRevisionRow): CalendarEventRevisionRecord {
  return {
    id: row.id,
    eventId: row.event_id,
    calendarId: row.calendar_id,
    uid: row.uid,
    rawIcs: row.raw_ics,
    sizeBytes: Number(row.size_bytes ?? 0),
    createdAt: row.created_at,
  };
}

function mapAddressBook(row: RawAddressBookRow): AddressBookRecord {
  return {
    id: row.id,
    mailboxId: row.mailbox_id,
    ownerUserId: row.owner_user_id,
    name: row.name,
    description: row.description,
    ctag: row.ctag,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapCard(row: RawCardRow): ContactCardRecord {
  return {
    id: row.id,
    addressBookId: row.address_book_id,
    uid: row.uid,
    fullName: row.full_name,
    email: row.email,
    phone: row.phone,
    organization: row.organization,
    rawVcard: row.raw_vcard,
    davHref: row.dav_href ?? null,
    etag: row.etag,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapMeeting(row: RawMeetingRow): MeetingRoomRecord {
  return {
    id: row.id,
    title: row.title,
    hostUserId: row.host_user_id,
    channelId: row.channel_id,
    calendarEventId: row.calendar_event_id,
    provider: row.provider,
    providerMeetingId: row.provider_meeting_id,
    providerClaimExpiresAt: row.provider_claim_expires_at ?? null,
    status: row.status,
    waitingRoomEnabled: toBool(row.waiting_room_enabled),
    allowGuests: toBool(row.allow_guests),
    recordingEnabled: toBool(row.recording_enabled),
    transcriptionEnabled: toBool(row.transcription_enabled ?? 0),
    locked: toBool(row.locked),
    lastActivityAt: row.last_activity_at ?? null,
    scheduledEndAt: row.scheduled_end_at ?? null,
    createdAt: row.created_at,
    endedAt: row.ended_at,
  };
}

function mapMeetingRecording(row: RawMeetingRecordingRow): MeetingRecordingRecord {
  return {
    id: row.id,
    meetingId: row.meeting_id,
    providerRecordingId: row.provider_recording_id ?? null,
    status: row.status,
    r2ObjectKey: row.r2_object_key ?? null,
    dekWrapped: row.dek_wrapped ?? null,
    sizeBytes: Number(row.size_bytes ?? 0),
    durationSeconds: Number(row.duration_seconds ?? 0),
    mimeType: row.mime_type,
    transcriptStatus: row.transcript_status,
    transcriptTextEncrypted: row.transcript_text_encrypted ?? null,
    transcriptDekWrapped: row.transcript_dek_wrapped ?? null,
    transcriptSummaryEncrypted: row.transcript_summary_encrypted ?? null,
    transcriptLanguage: row.transcript_language ?? null,
    transcriptError: row.transcript_error ?? null,
    createdByUserId: row.created_by_user_id ?? null,
    startedAt: row.started_at,
    endedAt: row.ended_at ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapTask(row: RawCalendarTaskRow): CalendarTaskRecord {
  return {
    id: row.id,
    calendarId: row.calendar_id,
    ownerUserId: row.owner_user_id,
    uid: row.uid,
    davHref: row.dav_href ?? null,
    summary: row.summary,
    description: row.description,
    status: row.status,
    priority: Number(row.priority ?? 0),
    dueAt: row.due_at ?? null,
    completedAt: row.completed_at ?? null,
    percentComplete: Number(row.percent_complete ?? 0),
    timezone: row.timezone,
    rrule: row.rrule ?? null,
    rawIcs: row.raw_ics ?? null,
    etag: row.etag,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapParticipant(row: RawParticipantRow): MeetingParticipantRecord {
  return {
    id: row.id,
    meetingId: row.meeting_id,
    userId: row.user_id,
    displayName: row.display_name,
    role: row.role,
    admissionState: row.admission_state,
    guestTokenHash: row.guest_token_hash ?? null,
    audioMuted: toBool(row.audio_muted),
    videoMuted: toBool(row.video_muted),
    screenSharing: toBool(row.screen_sharing),
    joinedAt: row.joined_at,
    leftAt: row.left_at,
  };
}

function isParticipantUniqueError(err: unknown): boolean {
  const message = err instanceof Error ? err.message : String(err);
  return /UNIQUE constraint failed|idx_meeting_participants_active_user|idx_meeting_participants_guest_token|SQLITE_CONSTRAINT_UNIQUE|SQLITE_CONSTRAINT_PRIMARYKEY/i.test(
    message,
  );
}

function isUniqueConstraintError(err: unknown): boolean {
  const message = err instanceof Error ? err.message : String(err);
  return /UNIQUE constraint failed|SQLITE_CONSTRAINT_UNIQUE|SQLITE_CONSTRAINT_PRIMARYKEY/i.test(
    message,
  );
}

export class CalendarMeetingRepository {
  readonly #db: D1Database;

  constructor(db: D1Database) {
    this.#db = db;
  }

  // ---- RFC 6578 DAV Sync Counters & Tombstones ----

  async bumpDavSyncSeq(collectionType: DavCollectionType, collectionId: string): Promise<number> {
    const now = nowIso();
    const res = await this.#db
      .prepare(
        `INSERT INTO dav_sync_counters (collection_type, collection_id, sync_seq, updated_at)
         VALUES (?, ?, 1, ?)
         ON CONFLICT(collection_type, collection_id) DO UPDATE SET
           sync_seq = dav_sync_counters.sync_seq + 1,
           updated_at = excluded.updated_at
         RETURNING sync_seq`,
      )
      .bind(collectionType, collectionId, now)
      .run<{ sync_seq: number }>();
    const nextSeq = res.results?.[0]?.sync_seq;
    if (nextSeq !== undefined) {
      return Number(nextSeq);
    }
    return this.getDavSyncSeq(collectionType, collectionId);
  }

  async getDavSyncSeq(collectionType: DavCollectionType, collectionId: string): Promise<number> {
    const row = await this.#db
      .prepare(
        "SELECT sync_seq FROM dav_sync_counters WHERE collection_type = ? AND collection_id = ?",
      )
      .bind(collectionType, collectionId)
      .first<{ sync_seq: number }>();
    return Number(row?.sync_seq ?? 0);
  }

  async recordDavTombstone(
    collectionType: DavCollectionType,
    collectionId: string,
    resourceUid: string,
    resourceHref: string,
  ): Promise<number> {
    const syncSeq = await this.bumpDavSyncSeq(collectionType, collectionId);
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO dav_sync_tombstones (
          id, collection_type, collection_id, resource_uid, resource_href, sync_seq, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(createId("dtmb"), collectionType, collectionId, resourceUid, resourceHref, syncSeq, now)
      .run();
    return syncSeq;
  }

  async listDavTombstonesSince(
    collectionType: DavCollectionType,
    collectionId: string,
    sinceSeq: number,
  ): Promise<DavSyncTombstoneRecord[]> {
    const safeSince = Number.isFinite(sinceSeq) ? Math.trunc(sinceSeq) : 0;
    const { results } = await this.#db
      .prepare(
        `SELECT resource_uid, resource_href, sync_seq, deleted_at
         FROM dav_sync_tombstones
         WHERE collection_type = ? AND collection_id = ? AND sync_seq > ?
         ORDER BY sync_seq ASC, rowid ASC`,
      )
      .bind(collectionType, collectionId, safeSince)
      .all<RawDavSyncTombstoneRow>();
    return results.map((row) => ({
      resourceUid: row.resource_uid,
      resourceHref: row.resource_href,
      syncSeq: Number(row.sync_seq),
      deletedAt: row.deleted_at,
    }));
  }

  // ---- Calendars & Events ----

  async createCalendar(input: {
    id?: string;
    mailboxId?: string | null;
    ownerUserId: string;
    name: string;
    description?: string;
    color?: string;
    timezone?: string;
    defaultPrivacy?: "default" | "public" | "private";
  }): Promise<CalendarRecord> {
    const id = input.id ?? createId("cal");
    const now = nowIso();
    const ctag = createId("ctag");
    await this.#db
      .prepare(
        `INSERT INTO calendars (
          id, mailbox_id, owner_user_id, name, description, color, timezone, default_privacy, ctag, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.mailboxId ?? null,
        input.ownerUserId,
        input.name.trim(),
        input.description ?? "",
        input.color ?? "#4f46e5",
        input.timezone ?? "UTC",
        input.defaultPrivacy ?? "default",
        ctag,
        now,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM calendars WHERE id = ?")
      .bind(id)
      .first<RawCalendarRow>();
    if (!row) throw new Error("Failed to load created calendar.");
    return mapCalendar(row);
  }

  async listCalendars(ownerUserId: string): Promise<CalendarRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM calendars WHERE owner_user_id = ? ORDER BY created_at ASC")
      .bind(ownerUserId)
      .all<RawCalendarRow>();
    return results.map(mapCalendar);
  }

  async listCalendarsForUser(userId: string): Promise<UserCalendarRecord[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT
           c.*,
           CASE
             WHEN c.owner_user_id = ? THEN 'owner'
             WHEN MAX(CASE g.permission WHEN 'write' THEN 3 WHEN 'read' THEN 2 WHEN 'freebusy' THEN 1 ELSE 0 END) = 3 THEN 'write'
             WHEN MAX(CASE g.permission WHEN 'write' THEN 3 WHEN 'read' THEN 2 WHEN 'freebusy' THEN 1 ELSE 0 END) = 2 THEN 'read'
             ELSE 'freebusy'
           END AS effective_permission
         FROM calendars c
         LEFT JOIN calendar_grants g
           ON g.calendar_id = c.id
           AND (
             (g.grantee_type = 'user' AND g.grantee_id = ?)
             OR (
               g.grantee_type = 'group'
               AND g.grantee_id IN (SELECT group_id FROM scim_group_members WHERE user_id = ?)
             )
           )
         WHERE c.owner_user_id = ? OR g.id IS NOT NULL
         GROUP BY c.id
         ORDER BY c.created_at ASC`,
      )
      .bind(userId, userId, userId, userId)
      .all<RawCalendarRow & { effective_permission: EffectiveCalendarPermission }>();
    return results.map((row) => ({
      ...mapCalendar(row),
      permission: row.effective_permission,
    }));
  }

  async getEffectiveCalendarPermission(
    calendarId: string,
    userId: string,
  ): Promise<EffectiveCalendarPermission | null> {
    const cal = await this.#db
      .prepare("SELECT id, owner_user_id FROM calendars WHERE id = ?")
      .bind(calendarId)
      .first<{ id: string; owner_user_id: string }>();
    if (!cal) return null;
    if (cal.owner_user_id === userId) return "owner";

    const { results } = await this.#db
      .prepare(
        `SELECT permission FROM calendar_grants
         WHERE calendar_id = ?
           AND (
             (grantee_type = 'user' AND grantee_id = ?)
             OR (
               grantee_type = 'group'
               AND grantee_id IN (SELECT group_id FROM scim_group_members WHERE user_id = ?)
             )
           )`,
      )
      .bind(calendarId, userId, userId)
      .all<{ permission: "freebusy" | "read" | "write" }>();

    let best: EffectiveCalendarPermission | null = null;
    for (const row of results) {
      if (row.permission === "write") return "write";
      if (row.permission === "read") best = "read";
      else if (row.permission === "freebusy" && best === null) best = "freebusy";
    }
    return best;
  }

  async getCalendarById(id: string): Promise<CalendarRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM calendars WHERE id = ?")
      .bind(id)
      .first<RawCalendarRow>();
    return row ? mapCalendar(row) : null;
  }

  async updateCalendar(
    id: string,
    patch: {
      name?: string;
      description?: string;
      color?: string;
      timezone?: string;
      defaultPrivacy?: "default" | "public" | "private";
    },
  ): Promise<CalendarRecord | null> {
    const existing = await this.getCalendarById(id);
    if (!existing) return null;
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE calendars SET
          name = ?,
          description = ?,
          color = ?,
          timezone = ?,
          default_privacy = ?,
          ctag = ?,
          updated_at = ?
         WHERE id = ?`,
      )
      .bind(
        patch.name !== undefined ? patch.name.trim() : existing.name,
        patch.description !== undefined ? patch.description : (existing.description ?? ""),
        patch.color ?? existing.color,
        patch.timezone ?? existing.timezone,
        patch.defaultPrivacy ?? existing.defaultPrivacy,
        createId("ctag"),
        now,
        id,
      )
      .run();
    await this.bumpDavSyncSeq("calendar", id);
    return this.getCalendarById(id);
  }

  async deleteCalendar(id: string): Promise<boolean> {
    const res = await this.#db.prepare("DELETE FROM calendars WHERE id = ?").bind(id).run();
    const deleted = (res.meta.changes ?? 0) > 0;
    if (deleted) {
      await this.#db
        .prepare(
          "DELETE FROM dav_sync_tombstones WHERE collection_type = 'calendar' AND collection_id = ?",
        )
        .bind(id)
        .run();
      await this.#db
        .prepare(
          "DELETE FROM dav_sync_counters WHERE collection_type = 'calendar' AND collection_id = ?",
        )
        .bind(id)
        .run();
    }
    return deleted;
  }

  async listCalendarGrants(calendarId: string): Promise<CalendarGrantRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM calendar_grants WHERE calendar_id = ? ORDER BY created_at ASC")
      .bind(calendarId)
      .all<RawCalendarGrantRow>();
    return results.map(mapCalendarGrant);
  }

  async upsertCalendarGrant(input: {
    id?: string;
    calendarId: string;
    granteeType?: "user" | "group";
    granteeId: string;
    permission: "freebusy" | "read" | "write";
    grantedByUserId: string;
  }): Promise<CalendarGrantRecord> {
    const id = input.id ?? createId("cgr");
    const granteeType = input.granteeType ?? "user";
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO calendar_grants (
          id, calendar_id, grantee_type, grantee_id, permission, granted_by_user_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(calendar_id, grantee_type, grantee_id) DO UPDATE SET
          permission = excluded.permission,
          granted_by_user_id = excluded.granted_by_user_id`,
      )
      .bind(
        id,
        input.calendarId,
        granteeType,
        input.granteeId,
        input.permission,
        input.grantedByUserId,
        now,
      )
      .run();
    const row = await this.#db
      .prepare(
        "SELECT * FROM calendar_grants WHERE calendar_id = ? AND grantee_type = ? AND grantee_id = ?",
      )
      .bind(input.calendarId, granteeType, input.granteeId)
      .first<RawCalendarGrantRow>();
    if (!row) throw new Error("Failed to load calendar grant.");
    return mapCalendarGrant(row);
  }

  async deleteCalendarGrant(calendarId: string, grantId: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM calendar_grants WHERE calendar_id = ? AND id = ?")
      .bind(calendarId, grantId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async createEvent(input: {
    id?: string;
    calendarId: string;
    ownerUserId: string;
    uid?: string;
    title: string;
    startsAt: string;
    endsAt: string;
    allDay?: boolean;
    timezone?: string;
    rrule?: string | null;
    location?: string;
    description?: string;
    privacy?: "default" | "public" | "private";
    attendees?: CalendarEventAttendee[];
    hideGuestList?: boolean;
    exdates?: string[];
    meetingId?: string | null;
    rawIcs?: string | null;
    davHref?: string | null;
  }): Promise<CalendarEventRecord> {
    const id = input.id ?? createId("evt");
    const uid = input.uid ?? `${id}@tower.local`;
    const etag = `"${createId("etag")}"`;
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO calendar_events (
          id, calendar_id, owner_user_id, uid, title, starts_at, ends_at, all_day, timezone,
          rrule, location, description, privacy, attendees_json, hide_guest_list, exdates_json,
          meeting_id, raw_ics, dav_href, etag, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.calendarId,
        input.ownerUserId,
        uid,
        input.title.trim(),
        input.startsAt,
        input.endsAt,
        fromBool(Boolean(input.allDay)),
        input.timezone ?? "UTC",
        input.rrule ?? null,
        input.location ?? "",
        input.description ?? "",
        input.privacy ?? "default",
        JSON.stringify(input.attendees ?? []),
        fromBool(Boolean(input.hideGuestList)),
        JSON.stringify(input.exdates ?? []),
        input.meetingId ?? null,
        input.rawIcs ?? null,
        input.davHref ?? null,
        etag,
        now,
        now,
      )
      .run();

    await this.#db
      .prepare("UPDATE calendars SET ctag = ?, updated_at = ? WHERE id = ?")
      .bind(createId("ctag"), now, input.calendarId)
      .run();
    await this.bumpDavSyncSeq("calendar", input.calendarId);

    const event = await this.getEventById(id);
    if (!event) throw new Error("Failed to load created calendar event.");
    return event;
  }

  /**
   * Insert-only event creation for CalDAV `PUT` with `If-None-Match: *`.
   * Throws `CalendarEventConflictError` atomically on `(calendar_id, uid)` or `(calendar_id, dav_href)` conflict.
   */
  async createEventStrict(input: {
    id?: string;
    calendarId: string;
    ownerUserId: string;
    uid?: string;
    title: string;
    startsAt: string;
    endsAt: string;
    allDay?: boolean;
    timezone?: string;
    rrule?: string | null;
    location?: string;
    description?: string;
    privacy?: "default" | "public" | "private";
    attendees?: CalendarEventAttendee[];
    hideGuestList?: boolean;
    exdates?: string[];
    meetingId?: string | null;
    rawIcs?: string | null;
    davHref?: string | null;
  }): Promise<CalendarEventRecord> {
    const id = input.id ?? createId("evt");
    const uid = input.uid ?? `${id}@tower.local`;
    const etag = `"${createId("etag")}"`;
    const now = nowIso();
    try {
      await this.#db
        .prepare(
          `INSERT INTO calendar_events (
            id, calendar_id, owner_user_id, uid, title, starts_at, ends_at, all_day, timezone,
            rrule, location, description, privacy, attendees_json, hide_guest_list, exdates_json,
            meeting_id, raw_ics, dav_href, etag, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          id,
          input.calendarId,
          input.ownerUserId,
          uid,
          input.title.trim(),
          input.startsAt,
          input.endsAt,
          fromBool(Boolean(input.allDay)),
          input.timezone ?? "UTC",
          input.rrule ?? null,
          input.location ?? "",
          input.description ?? "",
          input.privacy ?? "default",
          JSON.stringify(input.attendees ?? []),
          fromBool(Boolean(input.hideGuestList)),
          JSON.stringify(input.exdates ?? []),
          input.meetingId ?? null,
          input.rawIcs ?? null,
          input.davHref ?? null,
          etag,
          now,
          now,
        )
        .run();
    } catch (err) {
      if (isUniqueConstraintError(err)) {
        const existing =
          (await this.getEventByUid(input.calendarId, uid)) ??
          (input.davHref ? await this.getEventByDavHref(input.calendarId, input.davHref) : null);
        throw new CalendarEventConflictError(
          "Precondition failed: calendar event UID or href already exists.",
          existing?.id,
        );
      }
      throw err;
    }

    await this.#db
      .prepare("UPDATE calendars SET ctag = ?, updated_at = ? WHERE id = ?")
      .bind(createId("ctag"), now, input.calendarId)
      .run();
    await this.bumpDavSyncSeq("calendar", input.calendarId);

    const event = await this.getEventById(id);
    if (!event) throw new Error("Failed to load created calendar event.");
    return event;
  }

  async getEventById(id: string): Promise<CalendarEventRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM calendar_events WHERE id = ?")
      .bind(id)
      .first<RawEventRow>();
    return row ? mapEvent(row) : null;
  }

  async getEventByUid(calendarId: string, uid: string): Promise<CalendarEventRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM calendar_events WHERE calendar_id = ? AND uid = ?")
      .bind(calendarId, uid)
      .first<RawEventRow>();
    return row ? mapEvent(row) : null;
  }

  async getEventByDavHref(
    calendarId: string,
    davHref: string,
  ): Promise<CalendarEventRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM calendar_events WHERE calendar_id = ? AND dav_href = ?")
      .bind(calendarId, davHref)
      .first<RawEventRow>();
    return row ? mapEvent(row) : null;
  }

  /**
   * Lists all events belonging to `calendarId` regardless of which collaborator created them
   * (no `owner_user_id` filter), so shared-calendar events are visible over CalDAV.
   */
  async listEventsByCalendarId(
    calendarId: string,
    options: {
      start?: string;
      end?: string;
      limit?: number;
    } = {},
  ): Promise<CalendarEventRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(options.limit ?? 500), 1), 5000);
    const clauses = ["calendar_id = ?"];
    const params: unknown[] = [calendarId];
    if (options.start && options.end) {
      clauses.push("((ends_at >= ? AND starts_at <= ?) OR (rrule IS NOT NULL AND starts_at <= ?))");
      params.push(options.start, options.end, options.end);
    } else if (options.start) {
      clauses.push("(ends_at >= ? OR rrule IS NOT NULL)");
      params.push(options.start);
    } else if (options.end) {
      clauses.push("starts_at <= ?");
      params.push(options.end);
    }
    params.push(safeLimit);
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM calendar_events
         WHERE ${clauses.join(" AND ")}
         ORDER BY starts_at ASC, id ASC
         LIMIT ?`,
      )
      .bind(...params)
      .all<RawEventRow>();
    return results.map(mapEvent);
  }

  async listEventsInRange(
    calendarIds: string[],
    startsAt: string,
    endsAt: string,
    limit = 500,
  ): Promise<CalendarEventRecord[]> {
    const uniqueIds = Array.from(new Set(calendarIds.map((c) => c.trim()).filter(Boolean)));
    if (uniqueIds.length === 0) return [];
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 500);
    const rows: RawEventRow[] = [];
    const chunkSize = 50;
    for (let i = 0; i < uniqueIds.length; i += chunkSize) {
      const remaining = safeLimit - rows.length;
      if (remaining <= 0) break;
      const chunk = uniqueIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(",");
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM calendar_events
           WHERE calendar_id IN (${placeholders})
             AND ((ends_at >= ? AND starts_at <= ?) OR (rrule IS NOT NULL AND starts_at <= ?))
           ORDER BY starts_at ASC, id ASC
           LIMIT ?`,
        )
        .bind(...chunk, startsAt, endsAt, endsAt, remaining)
        .all<RawEventRow>();
      rows.push(...results);
    }
    rows.sort((a, b) => a.starts_at.localeCompare(b.starts_at) || a.id.localeCompare(b.id));
    return rows.slice(0, safeLimit).map(mapEvent);
  }

  async listEventsByUidsOrIds(calendarId: string, keys: string[]): Promise<CalendarEventRecord[]> {
    const uniqueKeys = Array.from(new Set(keys.map((k) => k.trim()).filter(Boolean))).slice(0, 100);
    if (uniqueKeys.length === 0) return [];
    const byId = new Map<string, CalendarEventRecord>();
    const chunkSize = 40;
    for (let i = 0; i < uniqueKeys.length; i += chunkSize) {
      const chunk = uniqueKeys.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(",");
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM calendar_events
           WHERE calendar_id = ?
             AND (uid IN (${placeholders}) OR id IN (${placeholders}))`,
        )
        .bind(calendarId, ...chunk, ...chunk)
        .all<RawEventRow>();
      for (const row of results) {
        const mapped = mapEvent(row);
        byId.set(mapped.id, mapped);
      }
    }
    return Array.from(byId.values());
  }

  async queryFreeBusy(
    calendarIds: string[],
    startsAt: string,
    endsAt: string,
  ): Promise<CalendarFreeBusyResult[]> {
    const uniqueIds = Array.from(new Set(calendarIds.map((c) => c.trim()).filter(Boolean)));
    if (uniqueIds.length === 0) return [];
    const busyByCalendar = new Map<string, Array<{ startsAt: string; endsAt: string }>>();
    for (const calId of uniqueIds) {
      busyByCalendar.set(calId, []);
    }

    const chunkSize = 50;
    for (let i = 0; i < uniqueIds.length; i += chunkSize) {
      const chunk = uniqueIds.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(",");
      const { results } = await this.#db
        .prepare(
          `SELECT calendar_id, starts_at, ends_at FROM calendar_events
           WHERE calendar_id IN (${placeholders})
             AND starts_at < ? AND ends_at > ?
           ORDER BY starts_at ASC, ends_at ASC`,
        )
        .bind(...chunk, endsAt, startsAt)
        .all<{ calendar_id: string; starts_at: string; ends_at: string }>();
      for (const row of results) {
        const slots = busyByCalendar.get(row.calendar_id);
        if (slots) {
          slots.push({ startsAt: row.starts_at, endsAt: row.ends_at });
        }
      }
    }

    return uniqueIds.map((calendarId) => ({
      calendarId,
      busy: busyByCalendar.get(calendarId) ?? [],
    }));
  }

  async listEvents(
    ownerUserId: string,
    options: {
      calendarId?: string;
      startsAfter?: string;
      endsBefore?: string;
      limit?: number;
    } = {},
  ): Promise<CalendarEventRecord[]> {
    const limit = Math.min(Math.max(options.limit ?? 50, 1), 500);
    const clauses = ["owner_user_id = ?"];
    const params: unknown[] = [ownerUserId];
    if (options.calendarId) {
      clauses.push("calendar_id = ?");
      params.push(options.calendarId);
    }
    if (options.startsAfter) {
      clauses.push("ends_at >= ?");
      params.push(options.startsAfter);
    }
    if (options.endsBefore) {
      clauses.push("starts_at <= ?");
      params.push(options.endsBefore);
    }
    params.push(limit);
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM calendar_events WHERE ${clauses.join(" AND ")} ORDER BY starts_at ASC LIMIT ?`,
      )
      .bind(...params)
      .all<RawEventRow>();
    return results.map(mapEvent);
  }

  /** Alias for `listEvents` with bounded `limit` (default 50). */
  async listCalendarEvents(
    ownerUserId: string,
    options: {
      calendarId?: string;
      startsAfter?: string;
      endsBefore?: string;
      limit?: number;
    } = {},
  ): Promise<CalendarEventRecord[]> {
    return this.listEvents(ownerUserId, options);
  }

  async updateEvent(
    id: string,
    patch: {
      title?: string;
      startsAt?: string;
      endsAt?: string;
      allDay?: boolean;
      timezone?: string;
      rrule?: string | null;
      location?: string;
      description?: string;
      privacy?: "default" | "public" | "private";
      attendees?: CalendarEventAttendee[];
      hideGuestList?: boolean;
      exdates?: string[];
      meetingId?: string | null;
      rawIcs?: string | null;
      davHref?: string | null;
    },
    expectedEtag?: string,
  ): Promise<
    | { ok: true; event: CalendarEventRecord }
    | { ok: false; reason: "not_found" | "etag_mismatch"; currentEtag?: string }
  > {
    const existing = await this.getEventById(id);
    if (!existing) return { ok: false, reason: "not_found" };
    if (expectedEtag !== undefined && existing.etag !== expectedEtag) {
      return { ok: false, reason: "etag_mismatch", currentEtag: existing.etag };
    }

    const nextEtag = `"${createId("etag")}"`;
    const now = nowIso();
    const whereClause = expectedEtag !== undefined ? "WHERE id = ? AND etag = ?" : "WHERE id = ?";
    const bindParams: unknown[] = [
      patch.title !== undefined ? patch.title.trim() : existing.title,
      patch.startsAt ?? existing.startsAt,
      patch.endsAt ?? existing.endsAt,
      fromBool(patch.allDay ?? existing.allDay),
      patch.timezone ?? existing.timezone,
      patch.rrule !== undefined ? patch.rrule : existing.rrule,
      patch.location ?? existing.location,
      patch.description ?? existing.description,
      patch.privacy ?? existing.privacy,
      JSON.stringify(patch.attendees ?? existing.attendees),
      fromBool(patch.hideGuestList ?? existing.hideGuestList),
      JSON.stringify(patch.exdates ?? existing.exdates),
      patch.meetingId !== undefined ? patch.meetingId : existing.meetingId,
      patch.rawIcs !== undefined ? patch.rawIcs : (existing.rawIcs ?? null),
      patch.davHref !== undefined ? patch.davHref : (existing.davHref ?? null),
      nextEtag,
      now,
      id,
    ];
    if (expectedEtag !== undefined) {
      bindParams.push(expectedEtag);
    }

    const res = await this.#db
      .prepare(
        `UPDATE calendar_events SET
          title = ?,
          starts_at = ?,
          ends_at = ?,
          all_day = ?,
          timezone = ?,
          rrule = ?,
          location = ?,
          description = ?,
          privacy = ?,
          attendees_json = ?,
          hide_guest_list = ?,
          exdates_json = ?,
          meeting_id = ?,
          raw_ics = ?,
          dav_href = ?,
          etag = ?,
          updated_at = ?
         ${whereClause}`,
      )
      .bind(...bindParams)
      .run();

    if ((res.meta.changes ?? 0) === 0) {
      const current = await this.getEventById(id);
      return current
        ? { ok: false, reason: "etag_mismatch", currentEtag: current.etag }
        : { ok: false, reason: "not_found" };
    }

    await this.#db
      .prepare("UPDATE calendars SET ctag = ?, updated_at = ? WHERE id = ?")
      .bind(createId("ctag"), now, existing.calendarId)
      .run();
    await this.bumpDavSyncSeq("calendar", existing.calendarId);

    const updated = await this.getEventById(id);
    if (!updated) return { ok: false, reason: "not_found" };
    return { ok: true, event: updated };
  }

  async updateEventWithEtag(
    id: string,
    expectedEtag: string,
    patch: {
      title?: string;
      startsAt?: string;
      endsAt?: string;
      allDay?: boolean;
      timezone?: string;
      rrule?: string | null;
      location?: string;
      description?: string;
      privacy?: "default" | "public" | "private";
      attendees?: CalendarEventAttendee[];
      hideGuestList?: boolean;
      exdates?: string[];
      meetingId?: string | null;
      rawIcs?: string | null;
      davHref?: string | null;
    },
  ): Promise<
    | { ok: true; event: CalendarEventRecord }
    | { ok: false; reason: "not_found" | "etag_mismatch"; currentEtag?: string }
  > {
    return this.updateEvent(id, patch, expectedEtag);
  }

  async deleteEvent(
    id: string,
    expectedEtag?: string,
  ): Promise<{ ok: boolean; reason?: "not_found" | "etag_mismatch" }> {
    const existing = await this.getEventById(id);
    if (!existing) return { ok: false, reason: "not_found" };
    if (expectedEtag && existing.etag !== expectedEtag) {
      return { ok: false, reason: "etag_mismatch" };
    }
    const res = expectedEtag
      ? await this.#db
          .prepare("DELETE FROM calendar_events WHERE id = ? AND etag = ?")
          .bind(id, expectedEtag)
          .run()
      : await this.#db.prepare("DELETE FROM calendar_events WHERE id = ?").bind(id).run();
    if ((res.meta.changes ?? 0) === 0) {
      return { ok: false, reason: "etag_mismatch" };
    }
    await this.#db
      .prepare("UPDATE calendars SET ctag = ?, updated_at = ? WHERE id = ?")
      .bind(createId("ctag"), nowIso(), existing.calendarId)
      .run();
    await this.recordDavTombstone(
      "calendar",
      existing.calendarId,
      existing.uid,
      existing.davHref ?? `${existing.uid}.ics`,
    );
    return { ok: true };
  }

  async upsertRsvp(input: {
    eventId: string;
    attendeeEmail: string;
    status: CalendarRsvpRecord["status"];
    comment?: string;
    verifiedViaDkim?: boolean;
    expiresAt?: string | null;
  }): Promise<CalendarRsvpRecord> {
    const now = nowIso();
    const email = input.attendeeEmail.trim().toLowerCase();
    await this.#db
      .prepare(
        `INSERT INTO calendar_rsvps (
          id, event_id, attendee_email, status, comment, verified_via_dkim, responded_at, expires_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(event_id, attendee_email) DO UPDATE SET
          status = excluded.status,
          comment = excluded.comment,
          verified_via_dkim = excluded.verified_via_dkim,
          responded_at = excluded.responded_at,
          expires_at = COALESCE(excluded.expires_at, calendar_rsvps.expires_at),
          updated_at = excluded.updated_at`,
      )
      .bind(
        createId("rsvp"),
        input.eventId,
        email,
        input.status,
        input.comment ?? "",
        fromBool(Boolean(input.verifiedViaDkim)),
        now,
        input.expiresAt ?? null,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM calendar_rsvps WHERE event_id = ? AND attendee_email = ?")
      .bind(input.eventId, email)
      .first<RawRsvpRow>();
    if (!row) throw new Error("Failed to load RSVP.");
    return mapRsvp(row);
  }

  async listRsvps(eventId: string): Promise<CalendarRsvpRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM calendar_rsvps WHERE event_id = ? ORDER BY attendee_email ASC")
      .bind(eventId)
      .all<RawRsvpRow>();
    return results.map(mapRsvp);
  }

  async findEventByUidAcrossCalendars(uid: string): Promise<CalendarEventRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM calendar_events WHERE uid = ? ORDER BY updated_at DESC LIMIT 1")
      .bind(uid.trim())
      .first<RawEventRow>();
    return row ? mapEvent(row) : null;
  }

  /**
   * Resolves a calendar event by UID strictly within calendars belonging to the receiving mailbox
   * (either explicitly linked via `calendars.mailbox_id = ?`, or the receiving mailbox owner's
   * default calendar where `calendars.mailbox_id IS NULL AND calendars.owner_user_id = ?`).
   * Never crosses into other users' or other mailboxes' calendars.
   */
  async findEventByUidForMailbox(
    uid: string,
    mailboxId: string,
    ownerUserId?: string | null,
  ): Promise<CalendarEventRecord | null> {
    const trimmedUid = uid.trim();
    const trimmedMailboxId = mailboxId.trim();
    if (!trimmedUid || !trimmedMailboxId) return null;

    const trimmedOwner = ownerUserId?.trim() || "";
    const row = trimmedOwner
      ? await this.#db
          .prepare(
            `SELECT e.*
             FROM calendar_events e
             INNER JOIN calendars c ON c.id = e.calendar_id
             WHERE e.uid = ?
               AND (
                 c.mailbox_id = ?
                 OR (c.mailbox_id IS NULL AND c.owner_user_id = ?)
               )
             ORDER BY CASE WHEN c.mailbox_id = ? THEN 0 ELSE 1 END, e.updated_at DESC
             LIMIT 1`,
          )
          .bind(trimmedUid, trimmedMailboxId, trimmedOwner, trimmedMailboxId)
          .first<RawEventRow>()
      : await this.#db
          .prepare(
            `SELECT e.*
             FROM calendar_events e
             INNER JOIN calendars c ON c.id = e.calendar_id
             WHERE e.uid = ? AND c.mailbox_id = ?
             ORDER BY e.updated_at DESC
             LIMIT 1`,
          )
          .bind(trimmedUid, trimmedMailboxId)
          .first<RawEventRow>();
    return row ? mapEvent(row) : null;
  }

  async recordEventRevision(input: {
    id?: string;
    eventId: string;
    calendarId: string;
    uid: string;
    rawIcs: string;
  }): Promise<CalendarEventRevisionRecord> {
    const id = input.id ?? createId("crev");
    const now = nowIso();
    const sizeBytes = new TextEncoder().encode(input.rawIcs).byteLength;
    await this.#db
      .prepare(
        `INSERT INTO calendar_event_revisions (
          id, event_id, calendar_id, uid, raw_ics, size_bytes, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(id, input.eventId, input.calendarId, input.uid, input.rawIcs, sizeBytes, now)
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM calendar_event_revisions WHERE id = ?")
      .bind(id)
      .first<RawEventRevisionRow>();
    if (!row) throw new Error("Failed to load calendar event revision.");
    return mapEventRevision(row);
  }

  async listEventRevisions(
    calendarId: string,
    limit = 100,
  ): Promise<CalendarEventRevisionRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 500);
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM calendar_event_revisions
         WHERE calendar_id = ?
         ORDER BY created_at DESC, rowid DESC
         LIMIT ?`,
      )
      .bind(calendarId, safeLimit)
      .all<RawEventRevisionRow>();
    return results.map(mapEventRevision);
  }

  async countEventRevisionsForEvent(eventId: string): Promise<number> {
    const row = await this.#db
      .prepare("SELECT COUNT(*) AS cnt FROM calendar_event_revisions WHERE event_id = ?")
      .bind(eventId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }

  async pruneEventRevisions(
    calendarId: string,
    options: { keepLast?: number; olderThanIso?: string } = {},
  ): Promise<{ deletedCount: number; remainingCount: number }> {
    let deletedCount = 0;

    if (options.olderThanIso) {
      const res = await this.#db
        .prepare(
          `DELETE FROM calendar_event_revisions
           WHERE calendar_id = ? AND created_at < ?`,
        )
        .bind(calendarId, options.olderThanIso)
        .run();
      deletedCount += res.meta.changes ?? 0;
    }

    if (options.keepLast !== undefined) {
      const keep = Math.max(0, Math.trunc(options.keepLast));
      const res = await this.#db
        .prepare(
          `DELETE FROM calendar_event_revisions
           WHERE calendar_id = ?
             AND id NOT IN (
               SELECT id FROM calendar_event_revisions
               WHERE calendar_id = ?
               ORDER BY created_at DESC, rowid DESC
               LIMIT ?
             )`,
        )
        .bind(calendarId, calendarId, keep)
        .run();
      deletedCount += res.meta.changes ?? 0;
    }

    const rem = await this.#db
      .prepare("SELECT COUNT(*) AS cnt FROM calendar_event_revisions WHERE calendar_id = ?")
      .bind(calendarId)
      .first<{ cnt: number }>();
    return {
      deletedCount,
      remainingCount: Number(rem?.cnt ?? 0),
    };
  }

  // ---- Address Books & Contact Cards ----

  async createAddressBook(input: {
    id?: string;
    mailboxId?: string | null;
    ownerUserId: string;
    name: string;
    description?: string;
  }): Promise<AddressBookRecord> {
    const id = input.id ?? createId("abk");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO address_books (id, mailbox_id, owner_user_id, name, description, ctag, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.mailboxId ?? null,
        input.ownerUserId,
        input.name.trim(),
        input.description ?? "",
        createId("ctag"),
        now,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM address_books WHERE id = ?")
      .bind(id)
      .first<RawAddressBookRow>();
    if (!row) throw new Error("Failed to load created address book.");
    return mapAddressBook(row);
  }

  async listAddressBooks(ownerUserId: string): Promise<AddressBookRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM address_books WHERE owner_user_id = ? ORDER BY name ASC")
      .bind(ownerUserId)
      .all<RawAddressBookRow>();
    return results.map(mapAddressBook);
  }

  async listAddressBooksForUser(userId: string): Promise<AddressBookRecord[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT DISTINCT a.* FROM address_books a
         LEFT JOIN address_book_grants g
           ON g.address_book_id = a.id
           AND (
             (g.grantee_type = 'user' AND g.grantee_id = ?)
             OR (
               g.grantee_type = 'group'
               AND g.grantee_id IN (SELECT group_id FROM scim_group_members WHERE user_id = ?)
             )
           )
         WHERE a.owner_user_id = ? OR g.id IS NOT NULL
         ORDER BY a.name ASC`,
      )
      .bind(userId, userId, userId)
      .all<RawAddressBookRow>();
    return results.map(mapAddressBook);
  }

  async getAddressBookById(id: string): Promise<AddressBookRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM address_books WHERE id = ?")
      .bind(id)
      .first<RawAddressBookRow>();
    return row ? mapAddressBook(row) : null;
  }

  async updateAddressBook(
    id: string,
    patch: {
      name?: string;
      description?: string;
    },
  ): Promise<AddressBookRecord | null> {
    const existing = await this.getAddressBookById(id);
    if (!existing) return null;
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE address_books SET
          name = ?,
          description = ?,
          ctag = ?,
          updated_at = ?
         WHERE id = ?`,
      )
      .bind(
        patch.name !== undefined ? patch.name.trim() : existing.name,
        patch.description ?? existing.description,
        createId("ctag"),
        now,
        id,
      )
      .run();
    await this.bumpDavSyncSeq("addressbook", id);
    return this.getAddressBookById(id);
  }

  async deleteAddressBook(id: string): Promise<boolean> {
    const res = await this.#db.prepare("DELETE FROM address_books WHERE id = ?").bind(id).run();
    const deleted = (res.meta.changes ?? 0) > 0;
    if (deleted) {
      await this.#db
        .prepare(
          "DELETE FROM dav_sync_tombstones WHERE collection_type = 'addressbook' AND collection_id = ?",
        )
        .bind(id)
        .run();
      await this.#db
        .prepare(
          "DELETE FROM dav_sync_counters WHERE collection_type = 'addressbook' AND collection_id = ?",
        )
        .bind(id)
        .run();
    }
    return deleted;
  }

  async getContactCardByUid(addressBookId: string, uid: string): Promise<ContactCardRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM contact_cards WHERE address_book_id = ? AND uid = ?")
      .bind(addressBookId, uid)
      .first<RawCardRow>();
    return row ? mapCard(row) : null;
  }

  async getContactCardByDavHref(
    addressBookId: string,
    davHref: string,
  ): Promise<ContactCardRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM contact_cards WHERE address_book_id = ? AND dav_href = ?")
      .bind(addressBookId, davHref)
      .first<RawCardRow>();
    return row ? mapCard(row) : null;
  }

  async listContactCardsByUidsOrIds(
    addressBookId: string,
    keys: string[],
  ): Promise<ContactCardRecord[]> {
    const uniqueKeys = Array.from(new Set(keys.map((k) => k.trim()).filter(Boolean))).slice(0, 100);
    if (uniqueKeys.length === 0) return [];
    const byId = new Map<string, ContactCardRecord>();
    const chunkSize = 40;
    for (let i = 0; i < uniqueKeys.length; i += chunkSize) {
      const chunk = uniqueKeys.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(",");
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM contact_cards
           WHERE address_book_id = ?
             AND (uid IN (${placeholders}) OR id IN (${placeholders}))`,
        )
        .bind(addressBookId, ...chunk, ...chunk)
        .all<RawCardRow>();
      for (const row of results) {
        const mapped = mapCard(row);
        byId.set(mapped.id, mapped);
      }
    }
    return Array.from(byId.values());
  }

  /**
   * Insert-only contact card creation. Rejects UID or `dav_href` collisions atomically without overwriting
   * existing cards, returning `{ ok: false, reason: "uid_conflict", existingCardId }`.
   */
  async createContactCardStrict(input: {
    id?: string;
    addressBookId: string;
    uid?: string;
    fullName: string;
    email?: string;
    phone?: string;
    organization?: string;
    rawVcard: string;
    davHref?: string | null;
  }): Promise<
    | { ok: true; card: ContactCardRecord }
    | { ok: false; reason: "uid_conflict"; existingCardId: string | null }
  > {
    const id = input.id ?? createId("crd");
    const uid = input.uid ?? `${id}@tower.local`;
    const now = nowIso();
    const etag = `"${createId("etag")}"`;
    try {
      await this.#db
        .prepare(
          `INSERT INTO contact_cards (
            id, address_book_id, uid, full_name, email, phone, organization, raw_vcard, dav_href, etag, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          id,
          input.addressBookId,
          uid,
          input.fullName.trim(),
          input.email?.trim().toLowerCase() ?? "",
          input.phone ?? "",
          input.organization ?? "",
          input.rawVcard,
          input.davHref ?? null,
          etag,
          now,
          now,
        )
        .run();
    } catch (err) {
      if (isUniqueConstraintError(err)) {
        const existing =
          (await this.getContactCardByUid(input.addressBookId, uid)) ??
          (input.davHref
            ? await this.getContactCardByDavHref(input.addressBookId, input.davHref)
            : null);
        return { ok: false, reason: "uid_conflict", existingCardId: existing?.id ?? null };
      }
      throw err;
    }

    await this.#db
      .prepare("UPDATE address_books SET ctag = ?, updated_at = ? WHERE id = ?")
      .bind(createId("ctag"), now, input.addressBookId)
      .run();
    await this.bumpDavSyncSeq("addressbook", input.addressBookId);

    const row = await this.#db
      .prepare("SELECT * FROM contact_cards WHERE address_book_id = ? AND id = ?")
      .bind(input.addressBookId, id)
      .first<RawCardRow>();
    if (!row) throw new Error("Failed to load created contact card.");
    return { ok: true, card: mapCard(row) };
  }

  async createContactCard(input: {
    id?: string;
    addressBookId: string;
    uid?: string;
    fullName: string;
    email?: string;
    phone?: string;
    organization?: string;
    rawVcard: string;
    davHref?: string | null;
  }): Promise<ContactCardRecord> {
    return this.upsertContactCard(input);
  }

  async updateContactCard(
    addressBookId: string,
    idOrUid: string,
    patch: {
      fullName?: string;
      email?: string;
      phone?: string;
      organization?: string;
      rawVcard?: string;
      davHref?: string | null;
    },
    expectedEtag?: string,
  ): Promise<ContactCardRecord | null> {
    const existingRow = await this.#db
      .prepare(
        "SELECT * FROM contact_cards WHERE address_book_id = ? AND (id = ? OR uid = ?) LIMIT 1",
      )
      .bind(addressBookId, idOrUid, idOrUid)
      .first<RawCardRow>();
    if (!existingRow) return null;
    const existing = mapCard(existingRow);
    return this.upsertContactCard({
      id: existing.id,
      addressBookId,
      uid: existing.uid,
      fullName: patch.fullName !== undefined ? patch.fullName : existing.fullName,
      email: patch.email !== undefined ? patch.email : existing.email,
      phone: patch.phone !== undefined ? patch.phone : existing.phone,
      organization: patch.organization !== undefined ? patch.organization : existing.organization,
      rawVcard: patch.rawVcard !== undefined ? patch.rawVcard : existing.rawVcard,
      davHref: patch.davHref !== undefined ? patch.davHref : (existing.davHref ?? null),
      expectedEtag,
    });
  }

  async upsertContactCard(input: {
    id?: string;
    addressBookId: string;
    uid?: string;
    fullName: string;
    email?: string;
    phone?: string;
    organization?: string;
    rawVcard: string;
    davHref?: string | null;
    expectedEtag?: string;
  }): Promise<ContactCardRecord> {
    const id = input.id ?? createId("crd");
    const uid = input.uid ?? `${id}@tower.local`;
    const now = nowIso();
    const etag = `"${createId("etag")}"`;
    const hasDavHref = input.davHref !== undefined;

    if (input.expectedEtag !== undefined) {
      const res = input.id
        ? await this.#db
            .prepare(
              `UPDATE contact_cards SET
                full_name = ?,
                email = ?,
                phone = ?,
                organization = ?,
                raw_vcard = ?,
                dav_href = CASE WHEN ? = 1 THEN ? ELSE dav_href END,
                etag = ?,
                updated_at = ?
               WHERE address_book_id = ? AND id = ? AND etag = ?`,
            )
            .bind(
              input.fullName.trim(),
              input.email?.trim().toLowerCase() ?? "",
              input.phone ?? "",
              input.organization ?? "",
              input.rawVcard,
              fromBool(hasDavHref),
              input.davHref ?? null,
              etag,
              now,
              input.addressBookId,
              input.id,
              input.expectedEtag,
            )
            .run()
        : await this.#db
            .prepare(
              `UPDATE contact_cards SET
                full_name = ?,
                email = ?,
                phone = ?,
                organization = ?,
                raw_vcard = ?,
                dav_href = CASE WHEN ? = 1 THEN ? ELSE dav_href END,
                etag = ?,
                updated_at = ?
               WHERE address_book_id = ? AND uid = ? AND etag = ?`,
            )
            .bind(
              input.fullName.trim(),
              input.email?.trim().toLowerCase() ?? "",
              input.phone ?? "",
              input.organization ?? "",
              input.rawVcard,
              fromBool(hasDavHref),
              input.davHref ?? null,
              etag,
              now,
              input.addressBookId,
              uid,
              input.expectedEtag,
            )
            .run();

      if ((res.meta.changes ?? 0) === 0) {
        const current = input.id
          ? await this.#db
              .prepare("SELECT etag FROM contact_cards WHERE address_book_id = ? AND id = ?")
              .bind(input.addressBookId, input.id)
              .first<{ etag: string }>()
          : await this.#db
              .prepare("SELECT etag FROM contact_cards WHERE address_book_id = ? AND uid = ?")
              .bind(input.addressBookId, uid)
              .first<{ etag: string }>();
        throw new ContactCardEtagConflictError(
          "Precondition failed: contact card ETag mismatch.",
          current?.etag,
        );
      }

      await this.#db
        .prepare("UPDATE address_books SET ctag = ?, updated_at = ? WHERE id = ?")
        .bind(createId("ctag"), now, input.addressBookId)
        .run();
      await this.bumpDavSyncSeq("addressbook", input.addressBookId);

      const updatedRow = input.id
        ? await this.#db
            .prepare("SELECT * FROM contact_cards WHERE address_book_id = ? AND id = ?")
            .bind(input.addressBookId, input.id)
            .first<RawCardRow>()
        : await this.#db
            .prepare("SELECT * FROM contact_cards WHERE address_book_id = ? AND uid = ?")
            .bind(input.addressBookId, uid)
            .first<RawCardRow>();
      if (!updatedRow) throw new Error("Failed to load updated contact card.");
      return mapCard(updatedRow);
    }

    await this.#db
      .prepare(
        `INSERT INTO contact_cards (
          id, address_book_id, uid, full_name, email, phone, organization, raw_vcard, dav_href, etag, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(address_book_id, uid) DO UPDATE SET
          full_name = excluded.full_name,
          email = excluded.email,
          phone = excluded.phone,
          organization = excluded.organization,
          raw_vcard = excluded.raw_vcard,
          dav_href = CASE WHEN ? = 1 THEN excluded.dav_href ELSE contact_cards.dav_href END,
          etag = excluded.etag,
          updated_at = excluded.updated_at`,
      )
      .bind(
        id,
        input.addressBookId,
        uid,
        input.fullName.trim(),
        input.email?.trim().toLowerCase() ?? "",
        input.phone ?? "",
        input.organization ?? "",
        input.rawVcard,
        input.davHref ?? null,
        etag,
        now,
        now,
        fromBool(hasDavHref),
      )
      .run();

    await this.#db
      .prepare("UPDATE address_books SET ctag = ?, updated_at = ? WHERE id = ?")
      .bind(createId("ctag"), now, input.addressBookId)
      .run();
    await this.bumpDavSyncSeq("addressbook", input.addressBookId);

    const row = await this.#db
      .prepare("SELECT * FROM contact_cards WHERE address_book_id = ? AND uid = ?")
      .bind(input.addressBookId, uid)
      .first<RawCardRow>();
    if (!row) throw new Error("Failed to load contact card.");
    return mapCard(row);
  }

  async listContactCards(
    addressBookId: string,
    q?: string,
    limit?: number,
  ): Promise<ContactCardRecord[]> {
    const safeLimit =
      limit !== undefined ? Math.min(Math.max(Math.trunc(limit), 1), 5000) : undefined;
    if (q && q.trim().length > 0) {
      const pattern = `%${q.trim().toLowerCase()}%`;
      const sql = `SELECT * FROM contact_cards
           WHERE address_book_id = ?
             AND (
               LOWER(full_name) LIKE ?
               OR LOWER(email) LIKE ?
               OR LOWER(organization) LIKE ?
               OR LOWER(phone) LIKE ?
             )
           ORDER BY full_name ASC${safeLimit !== undefined ? " LIMIT ?" : ""}`;
      const params: unknown[] = [addressBookId, pattern, pattern, pattern, pattern];
      if (safeLimit !== undefined) params.push(safeLimit);
      const { results } = await this.#db
        .prepare(sql)
        .bind(...params)
        .all<RawCardRow>();
      return results.map(mapCard);
    }
    const sql = `SELECT * FROM contact_cards WHERE address_book_id = ? ORDER BY full_name ASC${safeLimit !== undefined ? " LIMIT ?" : ""}`;
    const params: unknown[] = [addressBookId];
    if (safeLimit !== undefined) params.push(safeLimit);
    const { results } = await this.#db
      .prepare(sql)
      .bind(...params)
      .all<RawCardRow>();
    return results.map(mapCard);
  }

  async deleteContactCard(
    addressBookId: string,
    uidOrId: string,
    expectedEtag?: string,
  ): Promise<boolean> {
    const existing = await this.#db
      .prepare(
        "SELECT uid, dav_href FROM contact_cards WHERE address_book_id = ? AND (id = ? OR uid = ?) LIMIT 1",
      )
      .bind(addressBookId, uidOrId, uidOrId)
      .first<{ uid: string; dav_href?: string | null }>();
    const res =
      expectedEtag !== undefined
        ? await this.#db
            .prepare(
              "DELETE FROM contact_cards WHERE address_book_id = ? AND (id = ? OR uid = ?) AND etag = ?",
            )
            .bind(addressBookId, uidOrId, uidOrId, expectedEtag)
            .run()
        : await this.#db
            .prepare("DELETE FROM contact_cards WHERE address_book_id = ? AND (id = ? OR uid = ?)")
            .bind(addressBookId, uidOrId, uidOrId)
            .run();
    const deleted = (res.meta.changes ?? 0) > 0;
    if (deleted) {
      await this.#db
        .prepare("UPDATE address_books SET ctag = ?, updated_at = ? WHERE id = ?")
        .bind(createId("ctag"), nowIso(), addressBookId)
        .run();
      if (existing) {
        await this.recordDavTombstone(
          "addressbook",
          addressBookId,
          existing.uid,
          existing.dav_href ?? `${existing.uid}.vcf`,
        );
      }
    }
    return deleted;
  }

  // ---- Meeting Rooms & Participants ----

  async createMeetingRoom(input: {
    id?: string;
    title: string;
    hostUserId: string;
    channelId?: string | null;
    calendarEventId?: string | null;
    provider?: "cloudflare-realtimekit" | "cloudflare-sfu-turn";
    waitingRoomEnabled?: boolean;
    allowGuests?: boolean;
    passcodeHash?: string | null;
    recordingEnabled?: boolean;
    transcriptionEnabled?: boolean;
    scheduledEndAt?: string | null;
  }): Promise<MeetingRoomRecord> {
    const id = input.id ?? createId("mtg");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO meeting_rooms (
          id, title, host_user_id, channel_id, calendar_event_id, provider,
          status, waiting_room_enabled, allow_guests, passcode_hash,
          recording_enabled, transcription_enabled, locked, last_activity_at, scheduled_end_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'idle', ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
      )
      .bind(
        id,
        input.title.trim(),
        input.hostUserId,
        input.channelId ?? null,
        input.calendarEventId ?? null,
        input.provider ?? "cloudflare-realtimekit",
        fromBool(input.waitingRoomEnabled ?? true),
        fromBool(input.allowGuests ?? true),
        input.passcodeHash ?? null,
        fromBool(input.recordingEnabled ?? false),
        fromBool(input.transcriptionEnabled ?? false),
        now,
        input.scheduledEndAt ?? null,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM meeting_rooms WHERE id = ?")
      .bind(id)
      .first<RawMeetingRow>();
    if (!row) throw new Error("Failed to load created meeting room.");
    return mapMeeting(row);
  }

  async touchMeetingActivity(meetingId: string, at: string = nowIso()): Promise<boolean> {
    const res = await this.#db
      .prepare("UPDATE meeting_rooms SET last_activity_at = ? WHERE id = ?")
      .bind(at, meetingId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  /**
   * Lightweight single-row SELECT on `meeting_rooms` without loading the participant roster (COST-08).
   */
  async getMeetingRoomRowOnly(meetingId: string): Promise<MeetingRoomRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM meeting_rooms WHERE id = ?")
      .bind(meetingId)
      .first<RawMeetingRow>();
    return row ? mapMeeting(row) : null;
  }

  async getMeetingRoomById(id: string): Promise<MeetingRoomWithParticipants | null> {
    const room = await this.getMeetingRoomRowOnly(id);
    if (!room) return null;
    const { results: pRows } = await this.#db
      .prepare(
        "SELECT * FROM meeting_participants WHERE meeting_id = ? AND left_at IS NULL ORDER BY joined_at ASC",
      )
      .bind(id)
      .all<RawParticipantRow>();
    return {
      ...room,
      participants: pRows.map(mapParticipant),
    };
  }

  async listMeetingRooms(
    hostUserIdOrOptions?: string | { hostUserId?: string; limit?: number },
    limitArg?: number,
  ): Promise<MeetingRoomWithParticipants[]> {
    const hostUserId =
      typeof hostUserIdOrOptions === "string"
        ? hostUserIdOrOptions
        : hostUserIdOrOptions?.hostUserId;
    const rawLimit =
      typeof hostUserIdOrOptions === "object" && hostUserIdOrOptions !== null
        ? hostUserIdOrOptions.limit
        : limitArg;
    const limit = Math.min(Math.max(rawLimit ?? 50, 1), 200);

    const { results } = hostUserId
      ? await this.#db
          .prepare(
            "SELECT * FROM meeting_rooms WHERE host_user_id = ? ORDER BY created_at DESC LIMIT ?",
          )
          .bind(hostUserId, limit)
          .all<RawMeetingRow>()
      : await this.#db
          .prepare("SELECT * FROM meeting_rooms ORDER BY created_at DESC LIMIT ?")
          .bind(limit)
          .all<RawMeetingRow>();

    if (results.length === 0) return [];

    const roomIds = results.map((r) => r.id);
    const placeholders = roomIds.map(() => "?").join(",");
    const { results: pRows } = await this.#db
      .prepare(
        `SELECT * FROM meeting_participants
         WHERE meeting_id IN (${placeholders}) AND left_at IS NULL
         ORDER BY joined_at ASC`,
      )
      .bind(...roomIds)
      .all<RawParticipantRow>();

    const participantsByRoom = new Map<string, MeetingParticipantRecord[]>();
    for (const pRow of pRows) {
      const list = participantsByRoom.get(pRow.meeting_id) ?? [];
      list.push(mapParticipant(pRow));
      participantsByRoom.set(pRow.meeting_id, list);
    }

    return results.map((row) => ({
      ...mapMeeting(row),
      participants: participantsByRoom.get(row.id) ?? [],
    }));
  }

  /**
   * Atomically claims `provider_meeting_id` for a meeting room if unset, then re-reads and returns
   * the winning provider room ID so concurrent joiners converge on a single upstream Realtime room.
   */
  async claimRealtimeRoomId(
    meetingId: string,
    providerRoomId: string,
    options: { markLive?: boolean } = {},
  ): Promise<{
    claimed: boolean;
    providerMeetingId: string | null;
    room: MeetingRoomRecord | null;
  }> {
    const markLive = options.markLive ?? true;
    const res = await this.#db
      .prepare(
        `UPDATE meeting_rooms
         SET provider_meeting_id = ?,
             provider_claim_expires_at = NULL,
             status = CASE WHEN ? = 1 AND status = 'idle' THEN 'live' ELSE status END
         WHERE id = ? AND (provider_meeting_id IS NULL OR provider_meeting_id = '')`,
      )
      .bind(providerRoomId, fromBool(markLive), meetingId)
      .run();

    const row = await this.#db
      .prepare("SELECT * FROM meeting_rooms WHERE id = ?")
      .bind(meetingId)
      .first<RawMeetingRow>();
    const room = row ? mapMeeting(row) : null;
    return {
      claimed: (res.meta.changes ?? 0) > 0,
      providerMeetingId: room?.providerMeetingId ?? null,
      room,
    };
  }

  /**
   * Acquires a short-lived provisioning lease (`provider_meeting_id = 'claiming:' || leaseToken`)
   * BEFORE calling the upstream RealtimeKit API so concurrent first joins do not double-provision rooms (COST-08).
   */
  async acquireRealtimeRoomLease(
    meetingId: string,
    leaseToken: string,
    ttlSeconds = 30,
    now: string = nowIso(),
  ): Promise<{ acquired: boolean; existingRoomId: string | null }> {
    const nowMs = Date.parse(now);
    const expiresAt = new Date(
      (Number.isNaN(nowMs) ? Date.now() : nowMs) + Math.max(1, ttlSeconds) * 1000,
    ).toISOString();
    const claimValue = `claiming:${leaseToken}`;

    const res = await this.#db
      .prepare(
        `UPDATE meeting_rooms
         SET provider_meeting_id = ?, provider_claim_expires_at = ?
         WHERE id = ?
           AND (
             provider_meeting_id IS NULL
             OR provider_meeting_id = ''
             OR (
               provider_meeting_id LIKE 'claiming:%'
               AND (provider_claim_expires_at IS NULL OR provider_claim_expires_at <= ?)
             )
           )`,
      )
      .bind(claimValue, expiresAt, meetingId, now)
      .run();

    if ((res.meta.changes ?? 0) === 1) {
      return { acquired: true, existingRoomId: null };
    }

    const row = await this.#db
      .prepare("SELECT provider_meeting_id FROM meeting_rooms WHERE id = ?")
      .bind(meetingId)
      .first<{ provider_meeting_id: string | null }>();
    const currentId = row?.provider_meeting_id ?? null;
    const existingRoomId = currentId && !currentId.startsWith("claiming:") ? currentId : null;
    return { acquired: false, existingRoomId };
  }

  /**
   * Finalizes a held provisioning lease into the real upstream RealtimeKit room ID (COST-08).
   */
  async finalizeRealtimeRoomClaim(
    meetingId: string,
    leaseToken: string,
    realRoomId: string,
    options: { markLive?: boolean } = {},
  ): Promise<{
    finalized: boolean;
    providerMeetingId: string | null;
    room: MeetingRoomRecord | null;
  }> {
    const claimValue = `claiming:${leaseToken}`;
    const markLive = options.markLive ?? true;
    const res = await this.#db
      .prepare(
        `UPDATE meeting_rooms
         SET provider_meeting_id = ?,
             provider_claim_expires_at = NULL,
             status = CASE WHEN ? = 1 AND status = 'idle' THEN 'live' ELSE status END
         WHERE id = ? AND provider_meeting_id = ?`,
      )
      .bind(realRoomId, fromBool(markLive), meetingId, claimValue)
      .run();

    const row = await this.#db
      .prepare("SELECT * FROM meeting_rooms WHERE id = ?")
      .bind(meetingId)
      .first<RawMeetingRow>();
    const room = row ? mapMeeting(row) : null;
    return {
      finalized: (res.meta.changes ?? 0) === 1,
      providerMeetingId: room?.providerMeetingId ?? null,
      room,
    };
  }

  /**
   * Releases a held provisioning lease if upstream room creation failed (COST-08).
   */
  async releaseRealtimeRoomLease(meetingId: string, leaseToken: string): Promise<boolean> {
    const claimValue = `claiming:${leaseToken}`;
    const res = await this.#db
      .prepare(
        `UPDATE meeting_rooms
         SET provider_meeting_id = NULL, provider_claim_expires_at = NULL
         WHERE id = ? AND provider_meeting_id = ?`,
      )
      .bind(meetingId, claimValue)
      .run();
    return (res.meta.changes ?? 0) === 1;
  }

  async updateMeetingStatus(
    id: string,
    status: "idle" | "live" | "ended",
  ): Promise<MeetingRoomRecord | null> {
    const now = nowIso();
    const endedAt = status === "ended" ? now : null;
    await this.#db
      .prepare(
        `UPDATE meeting_rooms
         SET status = ?,
             ended_at = COALESCE(?, ended_at),
             last_activity_at = ?
         WHERE id = ?`,
      )
      .bind(status, endedAt, now, id)
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM meeting_rooms WHERE id = ?")
      .bind(id)
      .first<RawMeetingRow>();
    return row ? mapMeeting(row) : null;
  }

  /**
   * Inserts a new meeting participant or updates an existing active participant WITHOUT ever
   * overwriting `admission_state = 'denied'` (`WHERE id = ? AND admission_state != 'denied'`),
   * handles concurrent first-join collisions against `idx_meeting_participants_active_user`,
   * and always returns the actual persisted row from D1 (SEC-08).
   */
  async upsertMeetingParticipantRespectingDenial(input: {
    id?: string;
    meetingId: string;
    userId?: string | null;
    displayName: string;
    role?: MeetingParticipantRecord["role"];
    admissionState?: MeetingParticipantRecord["admissionState"];
    guestTokenHash?: string | null;
    audioMuted?: boolean;
    videoMuted?: boolean;
  }): Promise<MeetingParticipantRecord> {
    const updateExistingAndReload = async (
      target: RawParticipantRow,
    ): Promise<MeetingParticipantRecord> => {
      const nextAdmissionState = input.admissionState ?? target.admission_state;
      const nextAudioMuted =
        input.audioMuted !== undefined ? fromBool(input.audioMuted) : target.audio_muted;
      const nextVideoMuted =
        input.videoMuted !== undefined ? fromBool(input.videoMuted) : target.video_muted;

      await this.#db
        .prepare(
          `UPDATE meeting_participants
           SET display_name = ?,
               admission_state = ?,
               audio_muted = ?,
               video_muted = ?
           WHERE id = ? AND admission_state != 'denied'`,
        )
        .bind(
          input.displayName.trim(),
          nextAdmissionState,
          nextAudioMuted,
          nextVideoMuted,
          target.id,
        )
        .run();

      const persisted = await this.#db
        .prepare("SELECT * FROM meeting_participants WHERE id = ?")
        .bind(target.id)
        .first<RawParticipantRow>();
      if (!persisted) throw new Error("Failed to load meeting participant.");
      await this.touchMeetingActivity(input.meetingId);
      return mapParticipant(persisted);
    };

    let existing: RawParticipantRow | null = null;
    if (input.id) {
      existing = await this.#db
        .prepare("SELECT * FROM meeting_participants WHERE id = ?")
        .bind(input.id)
        .first<RawParticipantRow>();
    }
    if (!existing && input.userId) {
      existing = await this.#db
        .prepare(
          `SELECT * FROM meeting_participants
           WHERE meeting_id = ? AND user_id = ? AND left_at IS NULL
           ORDER BY joined_at DESC
           LIMIT 1`,
        )
        .bind(input.meetingId, input.userId)
        .first<RawParticipantRow>();
    }

    if (existing) {
      return updateExistingAndReload(existing);
    }

    const id = input.id ?? createId("mpt");
    const now = nowIso();
    try {
      await this.#db
        .prepare(
          `INSERT INTO meeting_participants (
            id, meeting_id, user_id, display_name, role, admission_state, guest_token_hash,
            audio_muted, video_muted, screen_sharing, joined_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
        )
        .bind(
          id,
          input.meetingId,
          input.userId ?? null,
          input.displayName.trim(),
          input.role ?? "participant",
          input.admissionState ?? "admitted",
          input.guestTokenHash ?? null,
          fromBool(Boolean(input.audioMuted)),
          fromBool(Boolean(input.videoMuted)),
          now,
        )
        .run();
    } catch (err) {
      if (isParticipantUniqueError(err)) {
        let conflicted: RawParticipantRow | null = null;
        if (input.userId) {
          conflicted = await this.#db
            .prepare(
              `SELECT * FROM meeting_participants
               WHERE meeting_id = ? AND user_id = ? AND left_at IS NULL
               ORDER BY joined_at DESC
               LIMIT 1`,
            )
            .bind(input.meetingId, input.userId)
            .first<RawParticipantRow>();
        }
        if (!conflicted && input.id) {
          conflicted = await this.#db
            .prepare("SELECT * FROM meeting_participants WHERE id = ?")
            .bind(input.id)
            .first<RawParticipantRow>();
        }
        if (!conflicted && input.guestTokenHash) {
          conflicted = await this.#db
            .prepare(
              `SELECT * FROM meeting_participants
               WHERE meeting_id = ? AND guest_token_hash = ?
               LIMIT 1`,
            )
            .bind(input.meetingId, input.guestTokenHash)
            .first<RawParticipantRow>();
        }
        if (conflicted) {
          return updateExistingAndReload(conflicted);
        }
      }
      throw err;
    }

    const row = await this.#db
      .prepare("SELECT * FROM meeting_participants WHERE id = ?")
      .bind(id)
      .first<RawParticipantRow>();
    if (!row) throw new Error("Failed to load meeting participant.");
    await this.touchMeetingActivity(input.meetingId, now);
    return mapParticipant(row);
  }

  async countActiveOrWaitingParticipants(meetingId: string): Promise<number> {
    const row = await this.#db
      .prepare(
        `SELECT COUNT(*) AS cnt
         FROM meeting_participants
         WHERE meeting_id = ?
           AND left_at IS NULL
           AND admission_state IN ('admitted', 'waiting')`,
      )
      .bind(meetingId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }

  /**
   * Atomically inserts a new meeting participant ONLY IF the room currently has strictly fewer
   * than `maxParticipants` active (`admitted` + `waiting`) participants, preventing unbounded
   * lobby/room growth under concurrent guest joins.
   */
  async insertMeetingParticipantIfUnderCapacity(
    input: {
      id?: string;
      meetingId: string;
      userId?: string | null;
      displayName: string;
      role?: MeetingParticipantRecord["role"];
      admissionState?: MeetingParticipantRecord["admissionState"];
      guestTokenHash?: string | null;
      audioMuted?: boolean;
      videoMuted?: boolean;
    },
    maxParticipants = 100,
  ): Promise<MeetingParticipantRecord | null> {
    const id = input.id ?? createId("mp");
    const now = nowIso();
    const cap = Math.max(1, Math.trunc(maxParticipants));
    const res = await this.#db
      .prepare(
        `INSERT INTO meeting_participants (
          id, meeting_id, user_id, display_name, role, admission_state, guest_token_hash,
          audio_muted, video_muted, screen_sharing, joined_at
        )
        SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?
        WHERE (
          SELECT COUNT(*)
          FROM meeting_participants
          WHERE meeting_id = ?
            AND left_at IS NULL
            AND admission_state IN ('admitted', 'waiting')
        ) < ?
        RETURNING *`,
      )
      .bind(
        id,
        input.meetingId,
        input.userId ?? null,
        input.displayName.trim(),
        input.role ?? "participant",
        input.admissionState ?? "admitted",
        input.guestTokenHash ?? null,
        fromBool(Boolean(input.audioMuted)),
        fromBool(Boolean(input.videoMuted)),
        now,
        input.meetingId,
        cap,
      )
      .run<RawParticipantRow>();
    const inserted = (res.results ?? [])[0] ?? null;
    if (inserted) {
      await this.touchMeetingActivity(input.meetingId, now);
    }
    return inserted ? mapParticipant(inserted) : null;
  }

  /**
   * Lightweight single-row SELECT on `meeting_participants` for post-lease re-verification
   * right before minting RealtimeKit media tokens (SEC-08).
   */
  async getParticipantById(
    meetingId: string,
    participantId: string,
  ): Promise<MeetingParticipantRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM meeting_participants WHERE meeting_id = ? AND id = ?")
      .bind(meetingId, participantId)
      .first<RawParticipantRow>();
    return row ? mapParticipant(row) : null;
  }

  async joinMeetingParticipant(input: {
    id?: string;
    meetingId: string;
    userId?: string | null;
    displayName: string;
    role?: MeetingParticipantRecord["role"];
    admissionState?: MeetingParticipantRecord["admissionState"];
    guestTokenHash?: string | null;
    audioMuted?: boolean;
    videoMuted?: boolean;
  }): Promise<MeetingParticipantRecord> {
    return this.upsertMeetingParticipantRespectingDenial(input);
  }

  /**
   * Looks up a guest participant by per-participant admission token hash via `idx_meeting_participants_guest_token` (SEC-08).
   */
  async findParticipantByGuestTokenHash(
    meetingId: string,
    guestTokenHash: string,
  ): Promise<MeetingParticipantRecord | null> {
    const row = await this.#db
      .prepare(
        `SELECT * FROM meeting_participants
         WHERE meeting_id = ? AND guest_token_hash = ?`,
      )
      .bind(meetingId, guestTokenHash)
      .first<RawParticipantRow>();
    return row ? mapParticipant(row) : null;
  }

  /**
   * Updates waiting-room admission status for an active participant in a meeting (SEC-08).
   */
  async updateParticipantAdmissionStatus(
    meetingId: string,
    participantId: string,
    status: "admitted" | "denied" | "waiting",
  ): Promise<MeetingParticipantRecord | null> {
    const res = await this.#db
      .prepare(
        `UPDATE meeting_participants
         SET admission_state = ?
         WHERE meeting_id = ? AND id = ? AND left_at IS NULL`,
      )
      .bind(status, meetingId, participantId)
      .run();
    if ((res.meta.changes ?? 0) === 0) return null;
    await this.touchMeetingActivity(meetingId);
    const row = await this.#db
      .prepare("SELECT * FROM meeting_participants WHERE meeting_id = ? AND id = ?")
      .bind(meetingId, participantId)
      .first<RawParticipantRow>();
    return row ? mapParticipant(row) : null;
  }

  async leaveMeetingParticipant(participantId: string): Promise<boolean> {
    const now = nowIso();
    const res = await this.#db
      .prepare(
        "UPDATE meeting_participants SET admission_state = 'left', left_at = ? WHERE id = ? AND left_at IS NULL",
      )
      .bind(now, participantId)
      .run();
    const changed = (res.meta.changes ?? 0) > 0;
    if (changed) {
      await this.#db
        .prepare(
          "UPDATE meeting_rooms SET last_activity_at = ? WHERE id = (SELECT meeting_id FROM meeting_participants WHERE id = ?)",
        )
        .bind(now, participantId)
        .run();
    }
    return changed;
  }

  async leaveMeetingParticipantByIdentity(
    meetingId: string,
    input: {
      userId?: string | null;
      participantId?: string | null;
      guestTokenHash?: string | null;
    },
  ): Promise<MeetingParticipantRecord | null> {
    let target: RawParticipantRow | null = null;
    if (input.participantId) {
      target = await this.#db
        .prepare(
          `SELECT * FROM meeting_participants
           WHERE meeting_id = ? AND id = ? AND left_at IS NULL
           LIMIT 1`,
        )
        .bind(meetingId, input.participantId)
        .first<RawParticipantRow>();
      if (target && input.userId && target.user_id && target.user_id !== input.userId) {
        return null;
      }
      if (
        target &&
        !input.userId &&
        input.guestTokenHash &&
        target.guest_token_hash !== input.guestTokenHash
      ) {
        return null;
      }
    } else if (input.userId) {
      target = await this.#db
        .prepare(
          `SELECT * FROM meeting_participants
           WHERE meeting_id = ? AND user_id = ? AND left_at IS NULL
           ORDER BY joined_at DESC
           LIMIT 1`,
        )
        .bind(meetingId, input.userId)
        .first<RawParticipantRow>();
    } else if (input.guestTokenHash) {
      target = await this.#db
        .prepare(
          `SELECT * FROM meeting_participants
           WHERE meeting_id = ? AND guest_token_hash = ? AND left_at IS NULL
           LIMIT 1`,
        )
        .bind(meetingId, input.guestTokenHash)
        .first<RawParticipantRow>();
    }

    if (!target) return null;
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE meeting_participants
         SET admission_state = 'left', left_at = ?
         WHERE id = ? AND left_at IS NULL`,
      )
      .bind(now, target.id)
      .run();
    await this.touchMeetingActivity(meetingId, now);

    const updated = await this.#db
      .prepare("SELECT * FROM meeting_participants WHERE id = ?")
      .bind(target.id)
      .first<RawParticipantRow>();
    return updated ? mapParticipant(updated) : null;
  }

  async listMeetingParticipants(
    meetingId: string,
    options: { includeLeft?: boolean } = {},
  ): Promise<MeetingParticipantRecord[]> {
    const sql = options.includeLeft
      ? "SELECT * FROM meeting_participants WHERE meeting_id = ? ORDER BY joined_at ASC"
      : "SELECT * FROM meeting_participants WHERE meeting_id = ? AND left_at IS NULL ORDER BY joined_at ASC";
    const { results } = await this.#db.prepare(sql).bind(meetingId).all<RawParticipantRow>();
    return results.map(mapParticipant);
  }

  async updateMeetingRoomSettings(
    meetingId: string,
    patch: {
      title?: string;
      locked?: boolean;
      recordingEnabled?: boolean;
      transcriptionEnabled?: boolean;
      waitingRoomEnabled?: boolean;
      allowGuests?: boolean;
      status?: "idle" | "live" | "ended";
      lastActivityAt?: string | null;
      scheduledEndAt?: string | null;
      endedAt?: string | null;
    },
  ): Promise<MeetingRoomRecord | null> {
    const existing = await this.getMeetingRoomRowOnly(meetingId);
    if (!existing) return null;

    const now = nowIso();
    const nextStatus = patch.status ?? existing.status;
    let nextEndedAt = patch.endedAt !== undefined ? patch.endedAt : existing.endedAt;
    if (patch.status === "ended" && nextEndedAt === null) {
      nextEndedAt = now;
    }
    const nextLastActivityAt = patch.lastActivityAt !== undefined ? patch.lastActivityAt : now;
    const nextScheduledEndAt =
      patch.scheduledEndAt !== undefined ? patch.scheduledEndAt : (existing.scheduledEndAt ?? null);

    await this.#db
      .prepare(
        `UPDATE meeting_rooms SET
          title = ?,
          locked = ?,
          recording_enabled = ?,
          transcription_enabled = ?,
          waiting_room_enabled = ?,
          allow_guests = ?,
          status = ?,
          last_activity_at = ?,
          scheduled_end_at = ?,
          ended_at = ?
         WHERE id = ?`,
      )
      .bind(
        patch.title !== undefined ? patch.title.trim() : existing.title,
        fromBool(patch.locked ?? existing.locked),
        fromBool(patch.recordingEnabled ?? existing.recordingEnabled),
        fromBool(patch.transcriptionEnabled ?? existing.transcriptionEnabled ?? false),
        fromBool(patch.waitingRoomEnabled ?? existing.waitingRoomEnabled),
        fromBool(patch.allowGuests ?? existing.allowGuests),
        nextStatus,
        nextLastActivityAt,
        nextScheduledEndAt,
        nextEndedAt,
        meetingId,
      )
      .run();
    return this.getMeetingRoomRowOnly(meetingId);
  }

  /**
   * Atomically links a chat channel to a meeting room. When `onlyIfCurrentChannelId` is specified
   * (including `null` for first-message lazy creation), performs a compare-and-swap to prevent
   * concurrent first messages from creating duplicate channels.
   */
  async setMeetingRoomChannelId(
    meetingId: string,
    channelId: string | null,
    options: { onlyIfCurrentChannelId?: string | null } = {},
  ): Promise<{ updated: boolean; channelId: string | null }> {
    const now = nowIso();
    let changes = 0;
    if ("onlyIfCurrentChannelId" in options) {
      if (options.onlyIfCurrentChannelId === null || options.onlyIfCurrentChannelId === undefined) {
        const res = await this.#db
          .prepare(
            `UPDATE meeting_rooms
             SET channel_id = ?, last_activity_at = ?
             WHERE id = ? AND (channel_id IS NULL OR channel_id = '')`,
          )
          .bind(channelId, now, meetingId)
          .run();
        changes = res.meta.changes ?? 0;
      } else {
        const res = await this.#db
          .prepare(
            `UPDATE meeting_rooms
             SET channel_id = ?, last_activity_at = ?
             WHERE id = ? AND channel_id = ?`,
          )
          .bind(channelId, now, meetingId, options.onlyIfCurrentChannelId)
          .run();
        changes = res.meta.changes ?? 0;
      }
    } else {
      const res = await this.#db
        .prepare("UPDATE meeting_rooms SET channel_id = ?, last_activity_at = ? WHERE id = ?")
        .bind(channelId, now, meetingId)
        .run();
      changes = res.meta.changes ?? 0;
    }

    const row = await this.#db
      .prepare("SELECT channel_id FROM meeting_rooms WHERE id = ?")
      .bind(meetingId)
      .first<{ channel_id: string | null }>();
    return {
      updated: changes > 0,
      channelId: row?.channel_id ?? null,
    };
  }

  async listActiveMeetingIdsForChannel(channelId: string): Promise<string[]> {
    const { results } = await this.#db
      .prepare("SELECT id FROM meeting_rooms WHERE channel_id = ? AND status != 'ended'")
      .bind(channelId)
      .all<{ id: string }>();
    return results.map((r) => r.id);
  }

  async removeMeetingParticipant(meetingId: string, participantId: string): Promise<boolean> {
    const now = nowIso();
    const res = await this.#db
      .prepare(
        `UPDATE meeting_participants
         SET admission_state = 'denied',
             left_at = COALESCE(left_at, ?)
         WHERE meeting_id = ? AND id = ?`,
      )
      .bind(now, meetingId, participantId)
      .run();
    const changed = (res.meta.changes ?? 0) > 0;
    if (changed) {
      await this.touchMeetingActivity(meetingId, now);
    }
    return changed;
  }

  /**
   * Sweeps `live` meeting rooms that have zero active (`admitted` or `waiting`, `left_at IS NULL`)
   * participants and have been idle for at least `idleMinutes` since `COALESCE(last_activity_at, created_at)`:
   * - Ad-hoc rooms (no `scheduled_end_at` and no linked calendar event): transitioned to `ended` (`recording_enabled = 0`).
   * - Scheduled/recurring rooms (explicit `scheduled_end_at` or linked `calendar_events.ends_at`):
   *   - If past `effective_scheduled_end_at` (and not recurring): transitioned to `ended`.
   *   - Otherwise: paused back to `idle` (`recording_enabled = 0`) so the room link stays reusable under `MEETING_ROOM_MACHINE`.
   */
  async sweepIdleEmptyMeetings(
    idleMinutes = 15,
    now: Date | string = new Date(),
  ): Promise<SweepIdleEmptyMeetingsResult> {
    const nowDate = typeof now === "string" ? new Date(now) : now;
    const effectiveNowMs = Number.isNaN(nowDate.getTime()) ? Date.now() : nowDate.getTime();
    const nowIsoStr = new Date(effectiveNowMs).toISOString();
    const safeIdleMinutes = Math.max(0, Number.isFinite(idleMinutes) ? idleMinutes : 15);
    const cutoffIso = new Date(effectiveNowMs - safeIdleMinutes * 60_000).toISOString();

    const { results } = await this.#db
      .prepare(
        `SELECT m.id,
                m.scheduled_end_at AS direct_scheduled_end_at,
                COALESCE(m.scheduled_end_at, ce.ends_at) AS effective_scheduled_end_at,
                ce.rrule AS calendar_event_rrule
         FROM meeting_rooms m
         LEFT JOIN calendar_events ce ON ce.id = m.calendar_event_id
         WHERE m.status = 'live'
           AND COALESCE(m.last_activity_at, m.created_at) <= ?
           AND NOT EXISTS (
             SELECT 1
             FROM meeting_participants p
             WHERE p.meeting_id = m.id
               AND p.left_at IS NULL
               AND p.admission_state IN ('admitted', 'waiting')
           )
         ORDER BY m.created_at ASC`,
      )
      .bind(cutoffIso)
      .all<{
        id: string;
        direct_scheduled_end_at: string | null;
        effective_scheduled_end_at: string | null;
        calendar_event_rrule: string | null;
      }>();

    const endedAdhocIds: string[] = [];
    const pausedScheduledIds: string[] = [];
    const endedExpiredScheduledIds: string[] = [];

    for (const row of results) {
      const hasSchedule =
        row.effective_scheduled_end_at !== null || row.calendar_event_rrule !== null;

      if (!hasSchedule) {
        const res = await this.#db
          .prepare(
            `UPDATE meeting_rooms
             SET status = 'ended',
                 recording_enabled = 0,
                 ended_at = COALESCE(ended_at, ?)
             WHERE id = ?
               AND status = 'live'
               AND NOT EXISTS (
                 SELECT 1
                 FROM meeting_participants p
                 WHERE p.meeting_id = meeting_rooms.id
                   AND p.left_at IS NULL
                   AND p.admission_state IN ('admitted', 'waiting')
               )`,
          )
          .bind(nowIsoStr, row.id)
          .run();
        if ((res.meta.changes ?? 0) > 0) {
          endedAdhocIds.push(row.id);
        }
        continue;
      }

      const isRecurringWithoutExplicitEnd =
        row.calendar_event_rrule !== null && row.direct_scheduled_end_at === null;
      const isExpired =
        !isRecurringWithoutExplicitEnd &&
        row.effective_scheduled_end_at !== null &&
        nowIsoStr > row.effective_scheduled_end_at;

      if (isExpired) {
        const res = await this.#db
          .prepare(
            `UPDATE meeting_rooms
             SET status = 'ended',
                 recording_enabled = 0,
                 ended_at = COALESCE(ended_at, ?)
             WHERE id = ?
               AND status = 'live'
               AND NOT EXISTS (
                 SELECT 1
                 FROM meeting_participants p
                 WHERE p.meeting_id = meeting_rooms.id
                   AND p.left_at IS NULL
                   AND p.admission_state IN ('admitted', 'waiting')
               )`,
          )
          .bind(nowIsoStr, row.id)
          .run();
        if ((res.meta.changes ?? 0) > 0) {
          endedExpiredScheduledIds.push(row.id);
        }
      } else {
        const res = await this.#db
          .prepare(
            `UPDATE meeting_rooms
             SET status = 'idle',
                 recording_enabled = 0
             WHERE id = ?
               AND status = 'live'
               AND NOT EXISTS (
                 SELECT 1
                 FROM meeting_participants p
                 WHERE p.meeting_id = meeting_rooms.id
                   AND p.left_at IS NULL
                   AND p.admission_state IN ('admitted', 'waiting')
               )`,
          )
          .bind(row.id)
          .run();
        if ((res.meta.changes ?? 0) > 0) {
          pausedScheduledIds.push(row.id);
        }
      }
    }

    return {
      endedAdhocIds,
      pausedScheduledIds,
      endedExpiredScheduledIds,
    };
  }

  // ---- Meeting Recordings & Encrypted Whisper Transcripts ----

  async createMeetingRecording(input: {
    id?: string;
    meetingId: string;
    providerRecordingId?: string | null;
    status?: MeetingRecordingStatus;
    r2ObjectKey?: string | null;
    dekWrapped?: string | null;
    sizeBytes?: number;
    durationSeconds?: number;
    mimeType?: string;
    transcriptStatus?: MeetingTranscriptStatus;
    transcriptTextEncrypted?: string | null;
    transcriptDekWrapped?: string | null;
    transcriptSummaryEncrypted?: string | null;
    transcriptLanguage?: string | null;
    transcriptError?: string | null;
    createdByUserId?: string | null;
    startedAt?: string;
    endedAt?: string | null;
  }): Promise<MeetingRecordingRecord> {
    const id = input.id ?? createId("mrec");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO meeting_recordings (
          id, meeting_id, provider_recording_id, status, r2_object_key, dek_wrapped,
          size_bytes, duration_seconds, mime_type,
          transcript_status, transcript_text_encrypted, transcript_dek_wrapped,
          transcript_summary_encrypted, transcript_language, transcript_error,
          created_by_user_id, started_at, ended_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.meetingId,
        input.providerRecordingId ?? null,
        input.status ?? "recording",
        input.r2ObjectKey ?? null,
        input.dekWrapped ?? null,
        Math.max(0, Math.trunc(input.sizeBytes ?? 0)),
        Math.max(0, Math.trunc(input.durationSeconds ?? 0)),
        input.mimeType ?? "video/mp4",
        input.transcriptStatus ?? "disabled",
        input.transcriptTextEncrypted ?? null,
        input.transcriptDekWrapped ?? null,
        input.transcriptSummaryEncrypted ?? null,
        input.transcriptLanguage ?? null,
        input.transcriptError ?? null,
        input.createdByUserId ?? null,
        input.startedAt ?? now,
        input.endedAt ?? null,
        now,
        now,
      )
      .run();
    const record = await this.getMeetingRecordingById(id);
    if (!record) throw new Error("Failed to load created meeting recording.");
    return record;
  }

  async getMeetingRecordingById(id: string): Promise<MeetingRecordingRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM meeting_recordings WHERE id = ?")
      .bind(id)
      .first<RawMeetingRecordingRow>();
    return row ? mapMeetingRecording(row) : null;
  }

  async getMeetingRecordingByProviderId(
    providerRecordingId: string,
  ): Promise<MeetingRecordingRecord | null> {
    const trimmed = providerRecordingId.trim();
    if (!trimmed) return null;
    const row = await this.#db
      .prepare(
        "SELECT * FROM meeting_recordings WHERE provider_recording_id = ? ORDER BY created_at DESC LIMIT 1",
      )
      .bind(trimmed)
      .first<RawMeetingRecordingRow>();
    return row ? mapMeetingRecording(row) : null;
  }

  async listMeetingRecordings(meetingId: string, limit = 100): Promise<MeetingRecordingRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 500);
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM meeting_recordings
         WHERE meeting_id = ?
         ORDER BY created_at DESC, rowid DESC
         LIMIT ?`,
      )
      .bind(meetingId, safeLimit)
      .all<RawMeetingRecordingRow>();
    return results.map(mapMeetingRecording);
  }

  async updateMeetingRecording(
    id: string,
    patch: {
      providerRecordingId?: string | null;
      status?: MeetingRecordingStatus;
      r2ObjectKey?: string | null;
      dekWrapped?: string | null;
      sizeBytes?: number;
      durationSeconds?: number;
      mimeType?: string;
      transcriptStatus?: MeetingTranscriptStatus;
      transcriptTextEncrypted?: string | null;
      transcriptDekWrapped?: string | null;
      transcriptSummaryEncrypted?: string | null;
      transcriptLanguage?: string | null;
      transcriptError?: string | null;
      endedAt?: string | null;
    },
  ): Promise<MeetingRecordingRecord | null> {
    const existing = await this.getMeetingRecordingById(id);
    if (!existing) return null;
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE meeting_recordings SET
          provider_recording_id = ?,
          status = ?,
          r2_object_key = ?,
          dek_wrapped = ?,
          size_bytes = ?,
          duration_seconds = ?,
          mime_type = ?,
          transcript_status = ?,
          transcript_text_encrypted = ?,
          transcript_dek_wrapped = ?,
          transcript_summary_encrypted = ?,
          transcript_language = ?,
          transcript_error = ?,
          ended_at = ?,
          updated_at = ?
         WHERE id = ?`,
      )
      .bind(
        patch.providerRecordingId !== undefined
          ? patch.providerRecordingId
          : existing.providerRecordingId,
        patch.status ?? existing.status,
        patch.r2ObjectKey !== undefined ? patch.r2ObjectKey : existing.r2ObjectKey,
        patch.dekWrapped !== undefined ? patch.dekWrapped : existing.dekWrapped,
        patch.sizeBytes !== undefined
          ? Math.max(0, Math.trunc(patch.sizeBytes))
          : existing.sizeBytes,
        patch.durationSeconds !== undefined
          ? Math.max(0, Math.trunc(patch.durationSeconds))
          : existing.durationSeconds,
        patch.mimeType ?? existing.mimeType,
        patch.transcriptStatus ?? existing.transcriptStatus,
        patch.transcriptTextEncrypted !== undefined
          ? patch.transcriptTextEncrypted
          : existing.transcriptTextEncrypted,
        patch.transcriptDekWrapped !== undefined
          ? patch.transcriptDekWrapped
          : existing.transcriptDekWrapped,
        patch.transcriptSummaryEncrypted !== undefined
          ? patch.transcriptSummaryEncrypted
          : existing.transcriptSummaryEncrypted,
        patch.transcriptLanguage !== undefined
          ? patch.transcriptLanguage
          : existing.transcriptLanguage,
        patch.transcriptError !== undefined ? patch.transcriptError : existing.transcriptError,
        patch.endedAt !== undefined ? patch.endedAt : existing.endedAt,
        now,
        id,
      )
      .run();
    return this.getMeetingRecordingById(id);
  }

  /**
   * Lists recordings with `transcript_status = 'ready'` visible to `userId`
   * (meetings hosted or attended by `userId`, or all meetings when `userId` is an admin/owner).
   */
  async listReadyTranscriptRecordingsForUser(
    userId: string,
    limitOrOptions: number | { limit?: number; isAdmin?: boolean } = 50,
  ): Promise<MeetingRecordingWithMeetingTitle[]> {
    const rawLimit =
      typeof limitOrOptions === "number" ? limitOrOptions : (limitOrOptions.limit ?? 50);
    const safeLimit = Math.min(Math.max(Math.trunc(rawLimit), 1), 200);

    let isAdmin: boolean;
    if (typeof limitOrOptions === "object" && limitOrOptions.isAdmin !== undefined) {
      isAdmin = limitOrOptions.isAdmin;
    } else {
      const userRow = await this.#db
        .prepare("SELECT role FROM users WHERE id = ?")
        .bind(userId)
        .first<{ role: string }>();
      const role = userRow?.role ?? "";
      isAdmin = role === "super_admin" || role === "owner" || role === "admin";
    }

    type JoinedRecordingRow = RawMeetingRecordingRow & {
      meeting_title: string;
      meeting_host_user_id: string;
    };

    const { results } = isAdmin
      ? await this.#db
          .prepare(
            `SELECT r.*, m.title AS meeting_title, m.host_user_id AS meeting_host_user_id
             FROM meeting_recordings r
             INNER JOIN meeting_rooms m ON m.id = r.meeting_id
             WHERE r.transcript_status = 'ready'
               AND r.transcript_text_encrypted IS NOT NULL
             ORDER BY r.created_at DESC, r.rowid DESC
             LIMIT ?`,
          )
          .bind(safeLimit)
          .all<JoinedRecordingRow>()
      : await this.#db
          .prepare(
            `SELECT r.*, m.title AS meeting_title, m.host_user_id AS meeting_host_user_id
             FROM meeting_recordings r
             INNER JOIN meeting_rooms m ON m.id = r.meeting_id
             WHERE r.transcript_status = 'ready'
               AND r.transcript_text_encrypted IS NOT NULL
               AND (
                 m.host_user_id = ?
                 OR EXISTS (
                   SELECT 1
                   FROM meeting_participants p
                   WHERE p.meeting_id = m.id
                     AND p.user_id = ?
                     AND p.admission_state IN ('admitted', 'left')
                 )
               )
             ORDER BY r.created_at DESC, r.rowid DESC
             LIMIT ?`,
          )
          .bind(userId, userId, safeLimit)
          .all<JoinedRecordingRow>();

    return results.map((row) => ({
      ...mapMeetingRecording(row),
      meetingTitle: row.meeting_title,
      meetingHostUserId: row.meeting_host_user_id,
    }));
  }

  // ---- CalDAV VTODO Tasks ----

  async listTasksByCalendarId(
    calendarId: string,
    options: {
      status?: CalendarTaskStatus;
      limit?: number;
    } = {},
  ): Promise<CalendarTaskRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(options.limit ?? 500), 1), 5000);
    const clauses = ["calendar_id = ?"];
    const params: unknown[] = [calendarId];
    if (options.status) {
      clauses.push("status = ?");
      params.push(options.status);
    }
    params.push(safeLimit);
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM calendar_tasks
         WHERE ${clauses.join(" AND ")}
         ORDER BY updated_at DESC, id ASC
         LIMIT ?`,
      )
      .bind(...params)
      .all<RawCalendarTaskRow>();
    return results.map(mapTask);
  }

  async getTaskById(taskId: string): Promise<CalendarTaskRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM calendar_tasks WHERE id = ?")
      .bind(taskId)
      .first<RawCalendarTaskRow>();
    return row ? mapTask(row) : null;
  }

  async getTaskByUid(calendarId: string, uid: string): Promise<CalendarTaskRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM calendar_tasks WHERE calendar_id = ? AND uid = ?")
      .bind(calendarId, uid)
      .first<RawCalendarTaskRow>();
    return row ? mapTask(row) : null;
  }

  async getTaskByDavHref(calendarId: string, davHref: string): Promise<CalendarTaskRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM calendar_tasks WHERE calendar_id = ? AND dav_href = ?")
      .bind(calendarId, davHref)
      .first<RawCalendarTaskRow>();
    return row ? mapTask(row) : null;
  }

  async createTask(input: {
    id?: string;
    calendarId: string;
    ownerUserId: string;
    uid?: string;
    davHref?: string | null;
    summary: string;
    description?: string;
    status?: CalendarTaskStatus;
    priority?: number;
    dueAt?: string | null;
    completedAt?: string | null;
    percentComplete?: number;
    timezone?: string;
    rrule?: string | null;
    rawIcs?: string | null;
  }): Promise<CalendarTaskRecord> {
    const id = input.id ?? createId("tsk");
    const uid = input.uid ?? `${id}@tower.local`;
    const etag = `"${createId("etag")}"`;
    const now = nowIso();
    const priority = Math.min(Math.max(Math.trunc(input.priority ?? 0), 0), 9);
    const percentComplete = Math.min(Math.max(Math.trunc(input.percentComplete ?? 0), 0), 100);
    await this.#db
      .prepare(
        `INSERT INTO calendar_tasks (
          id, calendar_id, owner_user_id, uid, dav_href, summary, description,
          status, priority, due_at, completed_at, percent_complete, timezone,
          rrule, raw_ics, etag, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.calendarId,
        input.ownerUserId,
        uid,
        input.davHref ?? null,
        input.summary.trim(),
        input.description ?? "",
        input.status ?? "NEEDS-ACTION",
        priority,
        input.dueAt ?? null,
        input.completedAt ?? null,
        percentComplete,
        input.timezone ?? "UTC",
        input.rrule ?? null,
        input.rawIcs ?? null,
        etag,
        now,
        now,
      )
      .run();

    await this.#db
      .prepare("UPDATE calendars SET ctag = ?, updated_at = ? WHERE id = ?")
      .bind(createId("ctag"), now, input.calendarId)
      .run();
    await this.bumpDavSyncSeq("calendar", input.calendarId);

    const task = await this.getTaskById(id);
    if (!task) throw new Error("Failed to load created calendar task.");
    return task;
  }

  /**
   * Insert-only task creation for CalDAV `PUT` with `If-None-Match: *`.
   * Throws `CalendarTaskConflictError` atomically on `(calendar_id, uid)` or `(calendar_id, dav_href)` conflict.
   */
  async createTaskStrict(input: {
    id?: string;
    calendarId: string;
    ownerUserId: string;
    uid?: string;
    davHref?: string | null;
    summary: string;
    description?: string;
    status?: CalendarTaskStatus;
    priority?: number;
    dueAt?: string | null;
    completedAt?: string | null;
    percentComplete?: number;
    timezone?: string;
    rrule?: string | null;
    rawIcs?: string | null;
  }): Promise<CalendarTaskRecord> {
    const id = input.id ?? createId("tsk");
    const uid = input.uid ?? `${id}@tower.local`;
    const etag = `"${createId("etag")}"`;
    const now = nowIso();
    const priority = Math.min(Math.max(Math.trunc(input.priority ?? 0), 0), 9);
    const percentComplete = Math.min(Math.max(Math.trunc(input.percentComplete ?? 0), 0), 100);
    try {
      await this.#db
        .prepare(
          `INSERT INTO calendar_tasks (
            id, calendar_id, owner_user_id, uid, dav_href, summary, description,
            status, priority, due_at, completed_at, percent_complete, timezone,
            rrule, raw_ics, etag, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          id,
          input.calendarId,
          input.ownerUserId,
          uid,
          input.davHref ?? null,
          input.summary.trim(),
          input.description ?? "",
          input.status ?? "NEEDS-ACTION",
          priority,
          input.dueAt ?? null,
          input.completedAt ?? null,
          percentComplete,
          input.timezone ?? "UTC",
          input.rrule ?? null,
          input.rawIcs ?? null,
          etag,
          now,
          now,
        )
        .run();
    } catch (err) {
      if (isUniqueConstraintError(err)) {
        const existing =
          (await this.getTaskByUid(input.calendarId, uid)) ??
          (input.davHref ? await this.getTaskByDavHref(input.calendarId, input.davHref) : null);
        throw new CalendarTaskConflictError(
          "Precondition failed: calendar task UID or href already exists.",
          existing?.id,
        );
      }
      throw err;
    }

    await this.#db
      .prepare("UPDATE calendars SET ctag = ?, updated_at = ? WHERE id = ?")
      .bind(createId("ctag"), now, input.calendarId)
      .run();
    await this.bumpDavSyncSeq("calendar", input.calendarId);

    const task = await this.getTaskById(id);
    if (!task) throw new Error("Failed to load created calendar task.");
    return task;
  }

  async updateTask(
    taskId: string,
    patch: {
      summary?: string;
      description?: string;
      status?: CalendarTaskStatus;
      priority?: number;
      dueAt?: string | null;
      completedAt?: string | null;
      percentComplete?: number;
      timezone?: string;
      rrule?: string | null;
      rawIcs?: string | null;
      davHref?: string | null;
    },
    expectedEtag?: string,
  ): Promise<
    | { ok: true; task: CalendarTaskRecord }
    | { ok: false; reason: "not_found" | "etag_mismatch"; currentEtag?: string }
  > {
    const existing = await this.getTaskById(taskId);
    if (!existing) return { ok: false, reason: "not_found" };
    if (expectedEtag !== undefined && existing.etag !== expectedEtag) {
      return { ok: false, reason: "etag_mismatch", currentEtag: existing.etag };
    }

    const nextEtag = `"${createId("etag")}"`;
    const now = nowIso();
    const whereClause = expectedEtag !== undefined ? "WHERE id = ? AND etag = ?" : "WHERE id = ?";
    const nextPriority =
      patch.priority !== undefined
        ? Math.min(Math.max(Math.trunc(patch.priority), 0), 9)
        : existing.priority;
    const nextPercent =
      patch.percentComplete !== undefined
        ? Math.min(Math.max(Math.trunc(patch.percentComplete), 0), 100)
        : existing.percentComplete;

    const bindParams: unknown[] = [
      patch.summary !== undefined ? patch.summary.trim() : existing.summary,
      patch.description ?? existing.description,
      patch.status ?? existing.status,
      nextPriority,
      patch.dueAt !== undefined ? patch.dueAt : existing.dueAt,
      patch.completedAt !== undefined ? patch.completedAt : existing.completedAt,
      nextPercent,
      patch.timezone ?? existing.timezone,
      patch.rrule !== undefined ? patch.rrule : existing.rrule,
      patch.rawIcs !== undefined ? patch.rawIcs : existing.rawIcs,
      patch.davHref !== undefined ? patch.davHref : existing.davHref,
      nextEtag,
      now,
      taskId,
    ];
    if (expectedEtag !== undefined) {
      bindParams.push(expectedEtag);
    }

    const res = await this.#db
      .prepare(
        `UPDATE calendar_tasks SET
          summary = ?,
          description = ?,
          status = ?,
          priority = ?,
          due_at = ?,
          completed_at = ?,
          percent_complete = ?,
          timezone = ?,
          rrule = ?,
          raw_ics = ?,
          dav_href = ?,
          etag = ?,
          updated_at = ?
         ${whereClause}`,
      )
      .bind(...bindParams)
      .run();

    if ((res.meta.changes ?? 0) === 0) {
      const current = await this.getTaskById(taskId);
      return current
        ? { ok: false, reason: "etag_mismatch", currentEtag: current.etag }
        : { ok: false, reason: "not_found" };
    }

    await this.#db
      .prepare("UPDATE calendars SET ctag = ?, updated_at = ? WHERE id = ?")
      .bind(createId("ctag"), now, existing.calendarId)
      .run();
    await this.bumpDavSyncSeq("calendar", existing.calendarId);

    const updated = await this.getTaskById(taskId);
    if (!updated) return { ok: false, reason: "not_found" };
    return { ok: true, task: updated };
  }

  async deleteTask(
    taskId: string,
    expectedEtag?: string,
  ): Promise<{ ok: boolean; reason?: "not_found" | "etag_mismatch" }> {
    const existing = await this.getTaskById(taskId);
    if (!existing) return { ok: false, reason: "not_found" };
    if (expectedEtag && existing.etag !== expectedEtag) {
      return { ok: false, reason: "etag_mismatch" };
    }
    const res = expectedEtag
      ? await this.#db
          .prepare("DELETE FROM calendar_tasks WHERE id = ? AND etag = ?")
          .bind(taskId, expectedEtag)
          .run()
      : await this.#db.prepare("DELETE FROM calendar_tasks WHERE id = ?").bind(taskId).run();
    if ((res.meta.changes ?? 0) === 0) {
      return { ok: false, reason: "etag_mismatch" };
    }
    await this.#db
      .prepare("UPDATE calendars SET ctag = ?, updated_at = ? WHERE id = ?")
      .bind(createId("ctag"), nowIso(), existing.calendarId)
      .run();
    await this.recordDavTombstone(
      "calendar",
      existing.calendarId,
      existing.uid,
      existing.davHref ?? `${existing.uid}.ics`,
    );
    return { ok: true };
  }
}
