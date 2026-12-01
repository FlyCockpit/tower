import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  AuthRepository,
  applyInitialMigration,
  CalendarEventConflictError,
  CalendarMeetingRepository,
  createLocalD1Database,
  type LocalD1Database,
} from "./index.ts";
import { DAV_SYNC_AND_RAW_ICS_MIGRATION_SQL } from "./schema-sql.ts";

describe("@tower/db — Migration 0003, rawIcs/davHref, Shared Calendar Listing & DAV Sync Tombstones", () => {
  let db: LocalD1Database;
  let authRepo: AuthRepository;
  let calRepo: CalendarMeetingRepository;

  beforeEach(async () => {
    db = createLocalD1Database();
    await applyInitialMigration(db);
    authRepo = new AuthRepository(db);
    calRepo = new CalendarMeetingRepository(db);
  });

  afterEach(() => {
    db.close();
  });

  it("keeps embedded DAV_SYNC_AND_RAW_ICS_MIGRATION_SQL byte-for-byte identical to migrations/core/0003_dav_sync_and_raw_ics.sql and applies schema objects", async () => {
    const migrationPath = resolve(
      import.meta.dirname,
      "../migrations/core/0003_dav_sync_and_raw_ics.sql",
    );
    const fileSql = readFileSync(migrationPath, "utf8");
    expect(DAV_SYNC_AND_RAW_ICS_MIGRATION_SQL).toBe(fileSql);

    const { results: tables } = await db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('dav_sync_counters', 'dav_sync_tombstones') ORDER BY name",
      )
      .all<{ name: string }>();
    expect(tables.map((t) => t.name)).toEqual(["dav_sync_counters", "dav_sync_tombstones"]);

    const { results: indexes } = await db
      .prepare(
        `SELECT name FROM sqlite_master WHERE type = 'index'
         AND name IN (
           'idx_dav_sync_tombstones_coll_seq',
           'idx_calendar_events_cal_href',
           'idx_contact_cards_book_href'
         ) ORDER BY name`,
      )
      .all<{ name: string }>();
    expect(indexes.map((i) => i.name)).toEqual([
      "idx_calendar_events_cal_href",
      "idx_contact_cards_book_href",
      "idx_dav_sync_tombstones_coll_seq",
    ]);
  });

  it("persists rawIcs & davHref on calendar events, returns collaborator events via listEventsByCalendarId, and enforces atomic createEventStrict conflicts", async () => {
    const owner = await authRepo.createUser({
      email: "owner@dav.example",
      displayName: "Calendar Owner",
    });
    const collaborator = await authRepo.createUser({
      email: "collab@dav.example",
      displayName: "Collaborator",
    });

    const cal = await calRepo.createCalendar({
      ownerUserId: owner.id,
      name: "Shared Ops",
      description: "Initial description",
      timezone: "America/New_York",
    });
    expect(cal.description).toBe("Initial description");

    const updatedCal = await calRepo.updateCalendar(cal.id, {
      name: "Shared Ops Updated",
      description: "Updated via PROPPATCH",
      color: "#10b981",
      timezone: "Europe/Berlin",
    });
    expect(updatedCal?.name).toBe("Shared Ops Updated");
    expect(updatedCal?.description).toBe("Updated via PROPPATCH");
    expect(updatedCal?.color).toBe("#10b981");
    expect(updatedCal?.timezone).toBe("Europe/Berlin");

    const rawIcsV1 = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//Apple Inc.//macOS//EN",
      "BEGIN:VEVENT",
      "UID:owner-evt-uid@dav.example",
      "DTSTART;TZID=America/New_York:20261201T090000",
      "DTEND;TZID=America/New_York:20261201T100000",
      "SUMMARY:Owner Planning",
      "X-APPLE-TRAVEL-ADVISORY-BEHAVIOR:AUTOMATIC",
      "END:VEVENT",
      "END:VCALENDAR",
    ].join("\r\n");

    const ownerEvt = await calRepo.createEvent({
      calendarId: cal.id,
      ownerUserId: owner.id,
      uid: "owner-evt-uid@dav.example",
      title: "Owner Planning",
      startsAt: "2026-12-01T14:00:00.000Z",
      endsAt: "2026-12-01T15:00:00.000Z",
      timezone: "America/New_York",
      rawIcs: rawIcsV1,
      davHref: "custom-apple-slug.ics",
    });
    expect(ownerEvt.rawIcs).toBe(rawIcsV1);
    expect(ownerEvt.davHref).toBe("custom-apple-slug.ics");

    const byHref = await calRepo.getEventByDavHref(cal.id, "custom-apple-slug.ics");
    expect(byHref?.id).toBe(ownerEvt.id);
    expect(byHref?.rawIcs).toBe(rawIcsV1);

    // Collaborator creates an event on the owner's shared calendar using createEventStrict
    const collabEvt = await calRepo.createEventStrict({
      calendarId: cal.id,
      ownerUserId: collaborator.id,
      uid: "collab-evt-uid@dav.example",
      title: "Collaborator Review",
      startsAt: "2026-12-02T16:00:00.000Z",
      endsAt: "2026-12-02T17:00:00.000Z",
      davHref: "collab-review.ics",
      rawIcs: "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n",
    });
    expect(collabEvt.ownerUserId).toBe(collaborator.id);
    expect(collabEvt.davHref).toBe("collab-review.ics");

    // Recurring event starting earlier must still appear in later range queries
    const recurringEvt = await calRepo.createEvent({
      calendarId: cal.id,
      ownerUserId: collaborator.id,
      uid: "recurring-standup@dav.example",
      title: "Weekly Standup",
      startsAt: "2026-11-01T14:00:00.000Z",
      endsAt: "2026-11-01T14:30:00.000Z",
      rrule: "FREQ=WEEKLY;BYDAY=MO",
    });

    // listEventsByCalendarId returns BOTH owner and collaborator events (unlike owner-filtered listEvents)
    const allCalEvents = await calRepo.listEventsByCalendarId(cal.id);
    expect(allCalEvents.map((e) => e.id)).toEqual([recurringEvt.id, ownerEvt.id, collabEvt.id]);

    const decRangeEvents = await calRepo.listEventsByCalendarId(cal.id, {
      start: "2026-12-01T00:00:00.000Z",
      end: "2026-12-01T23:59:59.000Z",
    });
    expect(decRangeEvents.map((e) => e.id)).toEqual([recurringEvt.id, ownerEvt.id]);

    // Update rawIcs & preserve davHref
    const updatedRes = await calRepo.updateEvent(ownerEvt.id, {
      title: "Owner Planning (Updated)",
      rawIcs: `${rawIcsV1}\r\n`,
    });
    expect(updatedRes.ok).toBe(true);
    if (updatedRes.ok) {
      expect(updatedRes.event.rawIcs).toBe(`${rawIcsV1}\r\n`);
      expect(updatedRes.event.davHref).toBe("custom-apple-slug.ics");
    }

    // createEventStrict rejects duplicate UID atomically with CalendarEventConflictError
    await expect(
      calRepo.createEventStrict({
        calendarId: cal.id,
        ownerUserId: owner.id,
        uid: "owner-evt-uid@dav.example",
        title: "Duplicate UID",
        startsAt: "2026-12-03T10:00:00.000Z",
        endsAt: "2026-12-03T11:00:00.000Z",
        davHref: "different-href.ics",
      }),
    ).rejects.toSatisfy((err: unknown) => {
      expect(err).toBeInstanceOf(CalendarEventConflictError);
      expect((err as CalendarEventConflictError).existingEventId).toBe(ownerEvt.id);
      return true;
    });

    // createEventStrict rejects duplicate davHref atomically with CalendarEventConflictError
    await expect(
      calRepo.createEventStrict({
        calendarId: cal.id,
        ownerUserId: owner.id,
        uid: "brand-new-uid@dav.example",
        title: "Duplicate Href",
        startsAt: "2026-12-03T10:00:00.000Z",
        endsAt: "2026-12-03T11:00:00.000Z",
        davHref: "collab-review.ics",
      }),
    ).rejects.toSatisfy((err: unknown) => {
      expect(err).toBeInstanceOf(CalendarEventConflictError);
      expect((err as CalendarEventConflictError).existingEventId).toBe(collabEvt.id);
      return true;
    });
  });

  it("tracks monotonic RFC 6578 sync_seq and records tombstones automatically on calendar event & contact card deletes", async () => {
    const owner = await authRepo.createUser({
      email: "sync@dav.example",
      displayName: "Sync User",
    });

    const cal = await calRepo.createCalendar({
      ownerUserId: owner.id,
      name: "Sync Calendar",
    });
    expect(await calRepo.getDavSyncSeq("calendar", cal.id)).toBe(0);

    const evtA = await calRepo.createEvent({
      calendarId: cal.id,
      ownerUserId: owner.id,
      uid: "evt-a@dav.example",
      title: "Event A",
      startsAt: "2026-12-01T10:00:00.000Z",
      endsAt: "2026-12-01T11:00:00.000Z",
      davHref: "custom-a.ics",
    });
    const seqAfterCreateA = await calRepo.getDavSyncSeq("calendar", cal.id);
    expect(seqAfterCreateA).toBe(1);

    const evtB = await calRepo.createEvent({
      calendarId: cal.id,
      ownerUserId: owner.id,
      uid: "evt-b@dav.example",
      title: "Event B",
      startsAt: "2026-12-02T10:00:00.000Z",
      endsAt: "2026-12-02T11:00:00.000Z",
    });
    const seqBeforeDeletes = await calRepo.getDavSyncSeq("calendar", cal.id);
    expect(seqBeforeDeletes).toBe(2);

    // Delete evtA -> bumps sync_seq & records tombstone with custom davHref
    expect((await calRepo.deleteEvent(evtA.id)).ok).toBe(true);
    const seqAfterDeleteA = await calRepo.getDavSyncSeq("calendar", cal.id);
    expect(seqAfterDeleteA).toBe(3);

    // Delete evtB (no davHref) -> records tombstone with fallback `${uid}.ics`
    expect((await calRepo.deleteEvent(evtB.id)).ok).toBe(true);
    const seqAfterDeleteB = await calRepo.getDavSyncSeq("calendar", cal.id);
    expect(seqAfterDeleteB).toBe(4);

    const tombstonesSince2 = await calRepo.listDavTombstonesSince("calendar", cal.id, 2);
    expect(tombstonesSince2).toHaveLength(2);
    expect(tombstonesSince2[0]).toMatchObject({
      resourceUid: "evt-a@dav.example",
      resourceHref: "custom-a.ics",
      syncSeq: 3,
    });
    expect(tombstonesSince2[1]).toMatchObject({
      resourceUid: "evt-b@dav.example",
      resourceHref: "evt-b@dav.example.ics",
      syncSeq: 4,
    });

    const tombstonesSince3 = await calRepo.listDavTombstonesSince("calendar", cal.id, 3);
    expect(tombstonesSince3).toHaveLength(1);
    expect(tombstonesSince3[0]?.resourceUid).toBe("evt-b@dav.example");

    // Address book davHref round-trip + tombstone logging
    const book = await calRepo.createAddressBook({
      ownerUserId: owner.id,
      name: "Contacts",
    });
    expect(await calRepo.getDavSyncSeq("addressbook", book.id)).toBe(0);

    const strictRes = await calRepo.createContactCardStrict({
      addressBookId: book.id,
      uid: "card-1@dav.example",
      fullName: "Ada Lovelace",
      email: "ada@dav.example",
      rawVcard:
        "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:card-1@dav.example\r\nFN:Ada Lovelace\r\nEND:VCARD\r\n",
      davHref: "ada-custom.vcf",
    });
    expect(strictRes.ok).toBe(true);
    if (!strictRes.ok) throw new Error("expected ok");
    expect(strictRes.card.davHref).toBe("ada-custom.vcf");
    expect((await calRepo.getContactCardByDavHref(book.id, "ada-custom.vcf"))?.id).toBe(
      strictRes.card.id,
    );

    // Duplicate davHref rejected by createContactCardStrict
    const dupHref = await calRepo.createContactCardStrict({
      addressBookId: book.id,
      uid: "card-2@dav.example",
      fullName: "Grace Hopper",
      rawVcard:
        "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:card-2@dav.example\r\nFN:Grace Hopper\r\nEND:VCARD\r\n",
      davHref: "ada-custom.vcf",
    });
    expect(dupHref).toEqual({
      ok: false,
      reason: "uid_conflict",
      existingCardId: strictRes.card.id,
    });

    // updateContactCard preserves & updates davHref and bumps sync_seq
    const updatedCard = await calRepo.updateContactCard(
      book.id,
      strictRes.card.id,
      { fullName: "Ada King", davHref: "ada-king.vcf" },
      strictRes.card.etag,
    );
    expect(updatedCard?.fullName).toBe("Ada King");
    expect(updatedCard?.davHref).toBe("ada-king.vcf");

    const bookSeqBeforeDelete = await calRepo.getDavSyncSeq("addressbook", book.id);
    expect(bookSeqBeforeDelete).toBe(2);

    // Deleting contact card automatically records tombstone using current davHref
    expect(await calRepo.deleteContactCard(book.id, strictRes.card.id)).toBe(true);
    const cardTombstones = await calRepo.listDavTombstonesSince(
      "addressbook",
      book.id,
      bookSeqBeforeDelete,
    );
    expect(cardTombstones).toHaveLength(1);
    expect(cardTombstones[0]).toMatchObject({
      resourceUid: "card-1@dav.example",
      resourceHref: "ada-king.vcf",
      syncSeq: bookSeqBeforeDelete + 1,
    });

    // Deleting calendar / address book cleans up sync counters and tombstones
    expect(await calRepo.deleteCalendar(cal.id)).toBe(true);
    expect(await calRepo.getDavSyncSeq("calendar", cal.id)).toBe(0);
    expect(await calRepo.listDavTombstonesSince("calendar", cal.id, 0)).toEqual([]);

    expect(await calRepo.deleteAddressBook(book.id)).toBe(true);
    expect(await calRepo.getDavSyncSeq("addressbook", book.id)).toBe(0);
    expect(await calRepo.listDavTombstonesSince("addressbook", book.id, 0)).toEqual([]);
  });
});
