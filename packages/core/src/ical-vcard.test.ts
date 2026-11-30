import { describe, expect, it } from "vitest";
import {
  buildVcard,
  createItipCancel,
  createItipInvitation,
  createItipReply,
  expandRruleOccurrences,
  extractVcardSearchKeys,
  generateIcalendar,
  type IcalEvent,
  parseIcalendar,
  parseVcard,
  parseVcards,
} from "./index.ts";

describe("@tower/core iCalendar (RFC 5545) & vCard 3.0/4.0", () => {
  it("round-trips VEVENT and iTIP REQUEST/REPLY/CANCEL payloads", () => {
    const event: IcalEvent = {
      uid: "evt-2026-001@tower.example",
      summary: "Architecture Sync, Phase 2; Review",
      description: "Agenda:\n1. Mail engine\n2. IdP",
      location: "https://tower.example/meet/arch-sync",
      dtstart: "2026-12-01T15:00:00.000Z",
      dtend: "2026-12-01T16:00:00.000Z",
      sequence: 1,
      organizer: { email: "alice@tower.example", name: "Alice" },
      attendees: [
        { email: "bob@tower.example", name: "Bob", partstat: "NEEDS-ACTION", rsvp: true },
      ],
      rrule: { freq: "WEEKLY", interval: 1, byday: ["TU", "TH"], count: 6 },
    };

    const inviteIcs = createItipInvitation(event);
    const parsedInvite = parseIcalendar(inviteIcs);
    expect(parsedInvite.method).toBe("REQUEST");
    expect(parsedInvite.events).toHaveLength(1);
    expect(parsedInvite.events[0]?.summary).toBe("Architecture Sync, Phase 2; Review");
    expect(parsedInvite.events[0]?.description).toBe("Agenda:\n1. Mail engine\n2. IdP");
    expect(parsedInvite.events[0]?.organizer?.email).toBe("alice@tower.example");
    expect(parsedInvite.events[0]?.attendees?.[0]?.email).toBe("bob@tower.example");
    expect(parsedInvite.events[0]?.rrule).toEqual({
      freq: "WEEKLY",
      byday: ["TU", "TH"],
      count: 6,
    });

    const replyIcs = createItipReply(event, "bob@tower.example", "ACCEPTED", "Bob");
    const parsedReply = parseIcalendar(replyIcs);
    expect(parsedReply.method).toBe("REPLY");
    expect(parsedReply.events[0]?.attendees?.[0]?.partstat).toBe("ACCEPTED");

    const cancelIcs = createItipCancel(event);
    const parsedCancel = parseIcalendar(cancelIcs);
    expect(parsedCancel.method).toBe("CANCEL");
    expect(parsedCancel.events[0]?.status).toBe("CANCELLED");
    expect(parsedCancel.events[0]?.sequence).toBe(2);

    const allDayIcs = generateIcalendar({
      events: [
        {
          uid: "all-day-1",
          summary: "Company Offsite",
          dtstart: "2026-12-10T00:00:00.000Z",
          dtend: "2026-12-11T00:00:00.000Z",
          allDay: true,
        },
      ],
    });
    const parsedAllDay = parseIcalendar(allDayIcs);
    expect(parsedAllDay.events[0]?.allDay).toBe(true);
  });

  it("expands DAILY, WEEKLY, and MONTHLY RRULEs over bounded date windows honoring EXDATE, COUNT, UNTIL and cap", () => {
    // DAILY every 2 days with EXDATE
    const daily: IcalEvent = {
      uid: "d1",
      summary: "Standup",
      dtstart: "2026-12-01T09:00:00.000Z",
      dtend: "2026-12-01T09:30:00.000Z",
      rrule: { freq: "DAILY", interval: 2 },
      exdates: ["2026-12-03T09:00:00.000Z"],
    };
    const dailyOcc = expandRruleOccurrences(
      daily,
      "2026-12-01T00:00:00.000Z",
      "2026-12-08T00:00:00.000Z",
    );
    expect(dailyOcc.map((o) => o.start)).toEqual([
      "2026-12-01T09:00:00.000Z",
      "2026-12-05T09:00:00.000Z",
      "2026-12-07T09:00:00.000Z",
    ]);

    // WEEKLY MO/WE/FR with COUNT=4 starting Mon Dec 7, 2026
    const weekly: IcalEvent = {
      uid: "w1",
      summary: "Gym",
      dtstart: "2026-12-07T18:00:00.000Z",
      dtend: "2026-12-07T19:00:00.000Z",
      rrule: { freq: "WEEKLY", byday: ["MO", "WE", "FR"], count: 4 },
    };
    const weeklyOcc = expandRruleOccurrences(
      weekly,
      "2026-12-01T00:00:00.000Z",
      "2026-12-31T23:59:59.000Z",
    );
    expect(weeklyOcc.map((o) => o.start)).toEqual([
      "2026-12-07T18:00:00.000Z",
      "2026-12-09T18:00:00.000Z",
      "2026-12-11T18:00:00.000Z",
      "2026-12-14T18:00:00.000Z",
    ]);

    // MONTHLY on 31st skips February cleanly
    const monthly: IcalEvent = {
      uid: "m1",
      summary: "Month-end close",
      dtstart: "2027-01-31T10:00:00.000Z",
      dtend: "2027-01-31T11:00:00.000Z",
      rrule: { freq: "MONTHLY", until: "2027-06-01T00:00:00.000Z" },
    };
    const monthlyOcc = expandRruleOccurrences(
      monthly,
      "2027-01-01T00:00:00.000Z",
      "2027-06-30T00:00:00.000Z",
    );
    expect(monthlyOcc.map((o) => o.start)).toEqual([
      "2027-01-31T10:00:00.000Z",
      "2027-03-31T10:00:00.000Z",
      "2027-05-31T10:00:00.000Z",
    ]);

    // Bounded maxOccurrences cap prevents runaway infinite rule
    const capped = expandRruleOccurrences(
      {
        uid: "inf",
        summary: "Forever",
        dtstart: "2026-01-01T00:00:00.000Z",
        dtend: "2026-01-01T01:00:00.000Z",
        rrule: { freq: "DAILY" },
      },
      "2026-01-01T00:00:00.000Z",
      "2035-01-01T00:00:00.000Z",
      15,
    );
    expect(capped).toHaveLength(15);
  });

  it("losslessly round-trips vCard 3.0/4.0 with custom properties and extracts lowercased search keys", () => {
    const rawVcf = [
      "BEGIN:VCARD",
      "VERSION:4.0",
      "UID:urn:uuid:contact-42",
      "FN:Dr. Ada Lovelace",
      "N:Lovelace;Ada;Augusta;Dr.;",
      "item1.EMAIL;TYPE=work;PREF=1:Ada.Lovelace@Engine.Example",
      "TEL;TYPE=cell:+1 (555) 234-5678",
      "ORG:Analytical Engines Ltd.",
      "TITLE:Chief Mathematician",
      "X-GITHUB-HANDLE:@adalovelace",
      "ADR;TYPE=work:;;10 Downing St;London;;SW1A;UK",
      "END:VCARD",
      "BEGIN:VCARD",
      "VERSION:3.0",
      "UID:contact-99",
      "FN:Grace Hopper",
      "EMAIL;TYPE=work:grace@navy.mil",
      "END:VCARD",
    ].join("\r\n");

    const allCards = parseVcards(rawVcf);
    expect(allCards).toHaveLength(2);
    expect(allCards[1]?.version).toBe("3.0");

    const ada = parseVcard(rawVcf);
    expect(ada.fn).toBe("Dr. Ada Lovelace");
    expect(ada.n?.family).toBe("Lovelace");
    expect(ada.n?.given).toBe("Ada");
    expect(ada.emails[0]).toEqual({
      value: "Ada.Lovelace@Engine.Example",
      types: ["work"],
      pref: 1,
      group: "item1",
    });
    expect(ada.extraProperties).toHaveLength(2);

    // Lossless round-trip preserves unknown X-* and ADR properties
    const rebuilt = buildVcard(ada);
    expect(rebuilt).toContain("X-GITHUB-HANDLE:@adalovelace");
    expect(rebuilt).toContain("ADR;TYPE=work:;;10 Downing St;London;;SW1A;UK");
    expect(rebuilt).toContain("item1.EMAIL;TYPE=work;PREF=1:Ada.Lovelace@Engine.Example");

    const reparsed = parseVcard(rebuilt);
    expect(reparsed).toEqual(ada);

    const keys = extractVcardSearchKeys(ada);
    expect(keys).toContain("dr. ada lovelace");
    expect(keys).toContain("lovelace");
    expect(keys).toContain("ada");
    expect(keys).toContain("ada.lovelace@engine.example");
    expect(keys).toContain("engine.example");
    expect(keys).toContain("15552345678");
    expect(keys).toContain("urn:uuid:contact-42");
  });
});
