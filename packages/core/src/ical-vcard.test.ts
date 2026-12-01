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
  mergeVcardFields,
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

  it("expands FREQ=YEARLY and positional BYDAY (2MO, -1FR, 1SU) accurately", () => {
    // MONTHLY positional 2MO (2nd Monday) and -1FR (last Friday) in Jan-Mar 2027
    const monthlyPositional: IcalEvent = {
      uid: "pos-m1",
      summary: "Ops Review",
      dtstart: "2027-01-01T14:00:00.000Z",
      dtend: "2027-01-01T15:00:00.000Z",
      rrule: { freq: "MONTHLY", byday: ["2MO", "-1FR"] },
    };
    const monthlyPosOcc = expandRruleOccurrences(
      monthlyPositional,
      "2027-01-01T00:00:00.000Z",
      "2027-03-31T23:59:59.000Z",
    );
    expect(monthlyPosOcc.map((o) => o.start)).toEqual([
      "2027-01-11T14:00:00.000Z", // 2nd Mon Jan 2027
      "2027-01-29T14:00:00.000Z", // last Fri Jan 2027
      "2027-02-08T14:00:00.000Z", // 2nd Mon Feb 2027
      "2027-02-26T14:00:00.000Z", // last Fri Feb 2027
      "2027-03-08T14:00:00.000Z", // 2nd Mon Mar 2027
      "2027-03-26T14:00:00.000Z", // last Fri Mar 2027
    ]);

    // YEARLY with BYMONTH=11;BYDAY=1SU (1st Sunday of November)
    const yearlyByMonthPos: IcalEvent = {
      uid: "y-nov-1su",
      summary: "Clocks Fall Back",
      dtstart: "2026-11-01T02:00:00.000Z",
      dtend: "2026-11-01T03:00:00.000Z",
      rrule: { freq: "YEARLY", bymonth: [11], byday: ["1SU"], count: 3 },
    };
    const yearlyPosOcc = expandRruleOccurrences(
      yearlyByMonthPos,
      "2026-01-01T00:00:00.000Z",
      "2030-12-31T23:59:59.000Z",
    );
    expect(yearlyPosOcc.map((o) => o.start)).toEqual([
      "2026-11-01T02:00:00.000Z",
      "2027-11-07T02:00:00.000Z",
      "2028-11-05T02:00:00.000Z",
    ]);

    // Plain YEARLY on leap day Feb 29 skips non-leap years cleanly
    const leapYearly: IcalEvent = {
      uid: "y-leap",
      summary: "Leap Day",
      dtstart: "2024-02-29T12:00:00.000Z",
      dtend: "2024-02-29T13:00:00.000Z",
      rrule: { freq: "YEARLY" },
    };
    const leapOcc = expandRruleOccurrences(
      leapYearly,
      "2024-01-01T00:00:00.000Z",
      "2033-01-01T00:00:00.000Z",
    );
    expect(leapOcc.map((o) => o.start)).toEqual([
      "2024-02-29T12:00:00.000Z",
      "2028-02-29T12:00:00.000Z",
      "2032-02-29T12:00:00.000Z",
    ]);

    // Round-trip parsing of FREQ=YEARLY + positional BYDAY + BYMONTH in iCalendar
    const ics = generateIcalendar({ events: [yearlyByMonthPos] });
    expect(ics).toContain("RRULE:FREQ=YEARLY;COUNT=3;BYMONTH=11;BYDAY=1SU");
    const reparsed = parseIcalendar(ics);
    expect(reparsed.events[0]?.rrule).toEqual({
      freq: "YEARLY",
      count: 3,
      bymonth: [11],
      byday: ["1SU"],
    });
  });

  it("preserves TZID parameter on DTSTART and DTEND during parseIcalendar and generateIcalendar", () => {
    const tzIcs = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//Test//Calendar//EN",
      "BEGIN:VEVENT",
      "UID:tz-evt-1@tower.example",
      "DTSTART;TZID=America/New_York:20261201T093000",
      "DTEND;TZID=America/Los_Angeles:20261201T080000",
      "SUMMARY:Cross-Coast Briefing",
      "END:VEVENT",
      "END:VCALENDAR",
    ].join("\r\n");

    const parsed = parseIcalendar(tzIcs);
    expect(parsed.events).toHaveLength(1);
    const ev = parsed.events[0];
    expect(ev?.dtstart).toBe("2026-12-01T09:30:00.000Z");
    expect(ev?.dtend).toBe("2026-12-01T08:00:00.000Z");
    expect(ev?.dtstartTzid).toBe("America/New_York");
    expect(ev?.dtendTzid).toBe("America/Los_Angeles");
    expect(ev?.tzid).toBe("America/New_York");

    const regenerated = generateIcalendar({ events: parsed.events });
    expect(regenerated).toContain("DTSTART;TZID=America/New_York:20261201T093000");
    expect(regenerated).toContain("DTEND;TZID=America/Los_Angeles:20261201T080000");

    const reparsed = parseIcalendar(regenerated);
    expect(reparsed.events[0]?.dtstartTzid).toBe("America/New_York");
    expect(reparsed.events[0]?.dtendTzid).toBe("America/Los_Angeles");
  });

  it("merges patched vCard fields cleanly without wiping VERSION, UID, N, ADR, PHOTO, BDAY, URL, or extraProperties", () => {
    const existingVcf = [
      "BEGIN:VCARD",
      "VERSION:3.0",
      "UID:urn:uuid:ada-1815",
      "FN:Ada Lovelace",
      "N:Lovelace;Ada;Augusta;Countess;",
      "item1.EMAIL;TYPE=work;PREF=1:ada@engine.example",
      "TEL;TYPE=cell:+44-20-7946-0001",
      "ORG:Analytical Engines",
      "TITLE:Mathematician",
      "NOTE:Original note",
      "ADR;TYPE=work:;;12 St James Sq;London;;SW1Y;UK",
      "PHOTO;ENCODING=b;TYPE=JPEG:/9j/4AAQSkZJRgABAQAAAQABAAD/2wBD",
      "BDAY:18151210",
      "URL:https://analytical.example/ada",
      "X-CUSTOM-BADGE:gold-tier",
      "END:VCARD",
    ].join("\r\n");

    const mergedRaw = mergeVcardFields(existingVcf, {
      fullName: "Ada King, Countess of Lovelace",
      emails: ["ada@engine.example", "ada.king@royal.example"],
      title: "Chief Analytical Architect",
      note: "Updated bio note",
    });

    const reparsed = parseVcard(mergedRaw);
    // Original identity, version, structured name, untouched fields & extra properties preserved!
    expect(reparsed.version).toBe("3.0");
    expect(reparsed.uid).toBe("urn:uuid:ada-1815");
    expect(reparsed.n).toEqual({
      family: "Lovelace",
      given: "Ada",
      additional: "Augusta",
      prefix: "Countess",
      suffix: "",
    });
    expect(reparsed.org).toBe("Analytical Engines");
    expect(reparsed.tels).toEqual([{ value: "+44-20-7946-0001", types: ["cell"] }]);

    // Patched fields updated cleanly (and existing email metadata preserved)
    expect(reparsed.fn).toBe("Ada King, Countess of Lovelace");
    expect(reparsed.title).toBe("Chief Analytical Architect");
    expect(reparsed.note).toBe("Updated bio note");
    expect(reparsed.emails).toEqual([
      { value: "ada@engine.example", types: ["work"], pref: 1, group: "item1" },
      { value: "ada.king@royal.example", types: [] },
    ]);

    // All unmodeled properties preserved verbatim
    expect(mergedRaw).toContain("ADR;TYPE=work:;;12 St James Sq;London;;SW1Y;UK");
    expect(mergedRaw).toContain("PHOTO;ENCODING=b;TYPE=JPEG:/9j/4AAQSkZJRgABAQAAAQABAAD/2wBD");
    expect(mergedRaw).toContain("BDAY:18151210");
    expect(mergedRaw).toContain("URL:https://analytical.example/ada");
    expect(mergedRaw).toContain("X-CUSTOM-BADGE:gold-tier");
  });
});
