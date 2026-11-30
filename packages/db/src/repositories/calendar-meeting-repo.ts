import { createId, fromBool, nowIso, parseJson, toBool } from "../utils.ts";

export interface CalendarRecord {
  id: string;
  mailboxId: string | null;
  ownerUserId: string;
  name: string;
  color: string;
  timezone: string;
  defaultPrivacy: "default" | "public" | "private";
  ctag: string;
  createdAt: string;
  updatedAt: string;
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
  meetingId: string | null;
  etag: string;
  createdAt: string;
  updatedAt: string;
}

export interface CalendarRsvpRecord {
  id: string;
  eventId: string;
  attendeeEmail: string;
  status: "accepted" | "tentative" | "declined" | "pending";
  comment: string;
  verifiedViaDkim: boolean;
  respondedAt: string | null;
  updatedAt: string;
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
  locked: boolean;
  createdAt: string;
  endedAt: string | null;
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
  color: string;
  timezone: string;
  default_privacy: "default" | "public" | "private";
  ctag: string;
  created_at: string;
  updated_at: string;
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
  meeting_id: string | null;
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
  updated_at: string;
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
  etag: string;
  created_at: string;
  updated_at: string;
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
  locked: number;
  created_at: string;
  ended_at: string | null;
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
    color: row.color,
    timezone: row.timezone,
    defaultPrivacy: row.default_privacy,
    ctag: row.ctag,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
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
    meetingId: row.meeting_id,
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
    updatedAt: row.updated_at,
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
    locked: toBool(row.locked),
    createdAt: row.created_at,
    endedAt: row.ended_at,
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

export class CalendarMeetingRepository {
  readonly #db: D1Database;

  constructor(db: D1Database) {
    this.#db = db;
  }

  // ---- Calendars & Events ----

  async createCalendar(input: {
    id?: string;
    mailboxId?: string | null;
    ownerUserId: string;
    name: string;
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
          id, mailbox_id, owner_user_id, name, color, timezone, default_privacy, ctag, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.mailboxId ?? null,
        input.ownerUserId,
        input.name.trim(),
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
    meetingId?: string | null;
  }): Promise<CalendarEventRecord> {
    const id = input.id ?? createId("evt");
    const uid = input.uid ?? `${id}@tower.local`;
    const etag = `"${createId("etag")}"`;
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO calendar_events (
          id, calendar_id, owner_user_id, uid, title, starts_at, ends_at, all_day, timezone,
          rrule, location, description, privacy, attendees_json, meeting_id, etag, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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
        input.meetingId ?? null,
        etag,
        now,
        now,
      )
      .run();

    await this.#db
      .prepare("UPDATE calendars SET ctag = ?, updated_at = ? WHERE id = ?")
      .bind(createId("ctag"), now, input.calendarId)
      .run();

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

  async updateEventWithEtag(
    id: string,
    expectedEtag: string,
    patch: {
      title?: string;
      startsAt?: string;
      endsAt?: string;
      location?: string;
      description?: string;
      attendees?: CalendarEventAttendee[];
      meetingId?: string | null;
    },
  ): Promise<
    | { ok: true; event: CalendarEventRecord }
    | { ok: false; reason: "not_found" | "etag_mismatch"; currentEtag?: string }
  > {
    const existing = await this.getEventById(id);
    if (!existing) return { ok: false, reason: "not_found" };
    if (existing.etag !== expectedEtag) {
      return { ok: false, reason: "etag_mismatch", currentEtag: existing.etag };
    }

    const nextEtag = `"${createId("etag")}"`;
    const now = nowIso();
    const res = await this.#db
      .prepare(
        `UPDATE calendar_events SET
          title = ?,
          starts_at = ?,
          ends_at = ?,
          location = ?,
          description = ?,
          attendees_json = ?,
          meeting_id = ?,
          etag = ?,
          updated_at = ?
         WHERE id = ? AND etag = ?`,
      )
      .bind(
        patch.title ?? existing.title,
        patch.startsAt ?? existing.startsAt,
        patch.endsAt ?? existing.endsAt,
        patch.location ?? existing.location,
        patch.description ?? existing.description,
        JSON.stringify(patch.attendees ?? existing.attendees),
        patch.meetingId !== undefined ? patch.meetingId : existing.meetingId,
        nextEtag,
        now,
        id,
        expectedEtag,
      )
      .run();

    if ((res.meta.changes ?? 0) === 0) {
      const current = await this.getEventById(id);
      return { ok: false, reason: "etag_mismatch", currentEtag: current?.etag };
    }

    const updated = await this.getEventById(id);
    if (!updated) return { ok: false, reason: "not_found" };
    return { ok: true, event: updated };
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
    return (res.meta.changes ?? 0) > 0 ? { ok: true } : { ok: false, reason: "etag_mismatch" };
  }

  async upsertRsvp(input: {
    eventId: string;
    attendeeEmail: string;
    status: CalendarRsvpRecord["status"];
    comment?: string;
    verifiedViaDkim?: boolean;
  }): Promise<CalendarRsvpRecord> {
    const now = nowIso();
    const email = input.attendeeEmail.trim().toLowerCase();
    await this.#db
      .prepare(
        `INSERT INTO calendar_rsvps (
          id, event_id, attendee_email, status, comment, verified_via_dkim, responded_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(event_id, attendee_email) DO UPDATE SET
          status = excluded.status,
          comment = excluded.comment,
          verified_via_dkim = excluded.verified_via_dkim,
          responded_at = excluded.responded_at,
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

  async upsertContactCard(input: {
    id?: string;
    addressBookId: string;
    uid?: string;
    fullName: string;
    email?: string;
    phone?: string;
    organization?: string;
    rawVcard: string;
  }): Promise<ContactCardRecord> {
    const id = input.id ?? createId("crd");
    const uid = input.uid ?? `${id}@tower.local`;
    const now = nowIso();
    const etag = `"${createId("etag")}"`;
    await this.#db
      .prepare(
        `INSERT INTO contact_cards (
          id, address_book_id, uid, full_name, email, phone, organization, raw_vcard, etag, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(address_book_id, uid) DO UPDATE SET
          full_name = excluded.full_name,
          email = excluded.email,
          phone = excluded.phone,
          organization = excluded.organization,
          raw_vcard = excluded.raw_vcard,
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
        etag,
        now,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM contact_cards WHERE address_book_id = ? AND uid = ?")
      .bind(input.addressBookId, uid)
      .first<RawCardRow>();
    if (!row) throw new Error("Failed to load contact card.");
    return mapCard(row);
  }

  async listContactCards(addressBookId: string, prefix?: string): Promise<ContactCardRecord[]> {
    if (prefix && prefix.trim().length > 0) {
      const pattern = `${prefix.trim().toLowerCase()}%`;
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM contact_cards
           WHERE address_book_id = ? AND (LOWER(full_name) LIKE ? OR LOWER(email) LIKE ?)
           ORDER BY full_name ASC`,
        )
        .bind(addressBookId, pattern, pattern)
        .all<RawCardRow>();
      return results.map(mapCard);
    }
    const { results } = await this.#db
      .prepare("SELECT * FROM contact_cards WHERE address_book_id = ? ORDER BY full_name ASC")
      .bind(addressBookId)
      .all<RawCardRow>();
    return results.map(mapCard);
  }

  async deleteContactCard(addressBookId: string, cardId: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM contact_cards WHERE address_book_id = ? AND id = ?")
      .bind(addressBookId, cardId)
      .run();
    return (res.meta.changes ?? 0) > 0;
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
    recordingEnabled?: boolean;
  }): Promise<MeetingRoomRecord> {
    const id = input.id ?? createId("mtg");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO meeting_rooms (
          id, title, host_user_id, channel_id, calendar_event_id, provider,
          status, waiting_room_enabled, allow_guests, recording_enabled, locked, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'idle', ?, ?, ?, 0, ?)`,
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
        fromBool(input.recordingEnabled ?? false),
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
    const endedAt = status === "ended" ? nowIso() : null;
    await this.#db
      .prepare("UPDATE meeting_rooms SET status = ?, ended_at = COALESCE(?, ended_at) WHERE id = ?")
      .bind(status, endedAt, id)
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
    return mapParticipant(row);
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
    const row = await this.#db
      .prepare("SELECT * FROM meeting_participants WHERE meeting_id = ? AND id = ?")
      .bind(meetingId, participantId)
      .first<RawParticipantRow>();
    return row ? mapParticipant(row) : null;
  }

  async leaveMeetingParticipant(participantId: string): Promise<boolean> {
    const res = await this.#db
      .prepare(
        "UPDATE meeting_participants SET admission_state = 'left', left_at = ? WHERE id = ? AND left_at IS NULL",
      )
      .bind(nowIso(), participantId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }
}
