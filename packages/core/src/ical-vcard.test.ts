import { describe, expect, it } from "vitest";
import {
  buildVcard,
  createItipCancel,
  createItipInvitation,
  createItipReply,
  expandRruleOccurrences,
  extractVcardSearchKeys,
  formatRrule,
  generateCaldavScheduleResponseXml,
  generateIcalendar,
  generateVfreebusyIcalendar,
  generateVtodoIcalendar,
  type IcalEvent,
  type IcalTodo,
  mergeVcardFields,
  parseIcalendar,
  parseRrule,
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
    // 09:30 EST (UTC-5) -> 14:30Z; 08:00 PST (UTC-8) -> 16:00Z
    expect(ev?.dtstart).toBe("2026-12-01T14:30:00.000Z");
    expect(ev?.dtend).toBe("2026-12-01T16:00:00.000Z");
    expect(ev?.dtstartTzid).toBe("America/New_York");
    expect(ev?.dtendTzid).toBe("America/Los_Angeles");
    expect(ev?.tzid).toBe("America/New_York");

    const regenerated = generateIcalendar({ events: parsed.events });
    expect(regenerated).toContain("DTSTART;TZID=America/New_York:20261201T093000");
    expect(regenerated).toContain("DTEND;TZID=America/Los_Angeles:20261201T080000");

    const reparsed = parseIcalendar(regenerated);
    expect(reparsed.events[0]?.dtstart).toBe("2026-12-01T14:30:00.000Z");
    expect(reparsed.events[0]?.dtend).toBe("2026-12-01T16:00:00.000Z");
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

  it("guards VEVENT properties from nested VALARM blocks and captures alarms cleanly", () => {
    const icsWithAlarms = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//Test//Calendar//EN",
      "BEGIN:VEVENT",
      "UID:valarm-guard-1@tower.example",
      "DTSTART:20261201T150000Z",
      "DTEND:20261201T160000Z",
      "SUMMARY:Real Meeting Title",
      "DESCRIPTION:Real meeting agenda",
      "BEGIN:VALARM",
      "ACTION:DISPLAY",
      "TRIGGER:-PT15M",
      "DURATION:PT5M",
      "REPEAT:2",
      "SUMMARY:Alarm Popup Title (MUST NOT OVERWRITE)",
      "DESCRIPTION:Reminder: 15 minutes before (MUST NOT OVERWRITE)",
      "END:VALARM",
      "BEGIN:VALARM",
      "ACTION:EMAIL",
      "TRIGGER:-PT1H",
      "SUMMARY:Email Alarm Subject",
      "DESCRIPTION:Email Alarm Body",
      "END:VALARM",
      "END:VEVENT",
      "END:VCALENDAR",
    ].join("\r\n");

    const parsed = parseIcalendar(icsWithAlarms);
    expect(parsed.events).toHaveLength(1);
    const ev = parsed.events[0];
    expect(ev?.summary).toBe("Real Meeting Title");
    expect(ev?.description).toBe("Real meeting agenda");
    expect(ev?.dtstart).toBe("2026-12-01T15:00:00.000Z");
    expect(ev?.dtend).toBe("2026-12-01T16:00:00.000Z");
    expect(ev?.alarms).toHaveLength(2);
    expect(ev?.alarms?.[0]).toEqual({
      ACTION: "DISPLAY",
      TRIGGER: "-PT15M",
      DURATION: "PT5M",
      REPEAT: "2",
      SUMMARY: "Alarm Popup Title (MUST NOT OVERWRITE)",
      DESCRIPTION: "Reminder: 15 minutes before (MUST NOT OVERWRITE)",
    });
    expect(ev?.alarms?.[1]?.ACTION).toBe("EMAIL");
  });

  it("converts TZID wall-clock times accurately across DST/offsets, falls back safely on invalid TZID, and computes DURATION when DTEND is omitted", () => {
    const ics = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//Test//Calendar//EN",
      // Winter EST (UTC-5) with DURATION PT1H30M
      "BEGIN:VEVENT",
      "UID:dur-ny-winter@tower.example",
      "DTSTART;TZID=America/New_York:20261201T090000",
      "DURATION:PT1H30M",
      "SUMMARY:Winter Standup",
      "BEGIN:VALARM",
      "ACTION:DISPLAY",
      "TRIGGER:-PT10M",
      "DURATION:PT2M",
      "END:VALARM",
      "END:VEVENT",
      // Summer EDT (UTC-4) with DURATION PT30M
      "BEGIN:VEVENT",
      "UID:dur-ny-summer@tower.example",
      "DTSTART;TZID=America/New_York:20260715T090000",
      "DURATION:PT30M",
      "SUMMARY:Summer Standup",
      "END:VEVENT",
      // Multi-day duration P1DT2H30M in Asia/Tokyo (UTC+9)
      "BEGIN:VEVENT",
      "UID:dur-tokyo@tower.example",
      "DTSTART;TZID=Asia/Tokyo:20261201T090000",
      "DURATION:P1DT2H30M",
      "SUMMARY:Tokyo Workshop",
      "END:VEVENT",
      // P1D duration
      "BEGIN:VEVENT",
      "UID:dur-p1d@tower.example",
      "DTSTART:20261205T120000Z",
      "DURATION:P1D",
      "SUMMARY:24h Maintenance",
      "END:VEVENT",
      // Unknown/invalid TZID safe fallback (does not throw)
      "BEGIN:VEVENT",
      "UID:invalid-tz@tower.example",
      "DTSTART;TZID=Mars/Olympus_Mons:20261201T090000",
      "DURATION:PT1H",
      "SUMMARY:Martian Sync",
      "END:VEVENT",
      "END:VCALENDAR",
    ].join("\r\n");

    const parsed = parseIcalendar(ics);
    expect(parsed.events).toHaveLength(5);

    const winter = parsed.events[0];
    expect(winter?.tzid).toBe("America/New_York");
    expect(winter?.dtstart).toBe("2026-12-01T14:00:00.000Z");
    expect(winter?.dtend).toBe("2026-12-01T15:30:00.000Z");

    const summer = parsed.events[1];
    expect(summer?.tzid).toBe("America/New_York");
    expect(summer?.dtstart).toBe("2026-07-15T13:00:00.000Z");
    expect(summer?.dtend).toBe("2026-07-15T13:30:00.000Z");

    const tokyo = parsed.events[2];
    expect(tokyo?.dtstart).toBe("2026-12-01T00:00:00.000Z");
    expect(tokyo?.dtend).toBe("2026-12-02T02:30:00.000Z");

    const p1d = parsed.events[3];
    expect(p1d?.dtstart).toBe("2026-12-05T12:00:00.000Z");
    expect(p1d?.dtend).toBe("2026-12-06T12:00:00.000Z");

    const invalidTz = parsed.events[4];
    expect(invalidTz?.tzid).toBe("Mars/Olympus_Mons");
    expect(invalidTz?.dtstart).toBe("2026-12-01T09:00:00.000Z");
    expect(invalidTz?.dtend).toBe("2026-12-01T10:00:00.000Z");

    // UTC tzid emits clean Z timestamps (no TZID=UTC), while invalid tzid falls back to UTC Z
    const utcGenerated = generateIcalendar({
      events: [
        {
          uid: "utc-ev",
          summary: "UTC Event",
          dtstart: "2026-12-01T15:00:00.000Z",
          dtend: "2026-12-01T16:00:00.000Z",
          tzid: "UTC",
        },
        ...(invalidTz ? [invalidTz] : []),
      ],
    });
    expect(utcGenerated).toContain("DTSTART:20261201T150000Z");
    expect(utcGenerated).toContain("DTEND:20261201T160000Z");
    expect(utcGenerated).not.toContain("TZID=UTC");
    expect(utcGenerated).not.toContain("TZID=Mars/Olympus_Mons");
  });

  it("exports canonical parseRrule and formatRrule supporting positional BYDAY, BYMONTH, negative BYMONTHDAY, and WKST", () => {
    const parsed = parseRrule(
      "RRULE:FREQ=MONTHLY;INTERVAL=2;COUNT=5;BYMONTH=1,6,12;BYDAY=2MO,-1FR;BYMONTHDAY=-1;WKST=SU",
    );
    expect(parsed).toEqual({
      freq: "MONTHLY",
      interval: 2,
      count: 5,
      bymonth: [1, 6, 12],
      byday: ["2MO", "-1FR"],
      bymonthday: [-1],
      wkst: "SU",
    });

    if (!parsed) throw new Error("expected parsed RRULE");
    const formatted = formatRrule(parsed);
    expect(formatted).toBe(
      "FREQ=MONTHLY;INTERVAL=2;COUNT=5;BYMONTH=1,6,12;BYDAY=2MO,-1FR;BYMONTHDAY=-1;WKST=SU",
    );
    expect(parseRrule(formatted)).toEqual(parsed);

    const untilRule = parseRrule("FREQ=YEARLY;UNTIL=20301231;BYMONTH=11;BYDAY=4TH");
    expect(untilRule).toEqual({
      freq: "YEARLY",
      until: "2030-12-31T23:59:59.000Z",
      bymonth: [11],
      byday: ["4TH"],
    });

    expect(parseRrule(null)).toBeUndefined();
    expect(parseRrule("FREQ=HOURLY")).toBeUndefined();

    // WKST affects INTERVAL=2 weekly expansion when dtstart is Sunday
    const baseEvent: Omit<IcalEvent, "rrule"> = {
      uid: "wkst-test",
      summary: "Biweekly Sync",
      dtstart: "2026-12-06T10:00:00.000Z", // Sunday
      dtend: "2026-12-06T11:00:00.000Z",
    };
    const wkstMo = expandRruleOccurrences(
      { ...baseEvent, rrule: { freq: "WEEKLY", interval: 2, byday: ["SU", "MO"], wkst: "MO" } },
      "2026-12-01T00:00:00.000Z",
      "2026-12-25T00:00:00.000Z",
    );
    const wkstSu = expandRruleOccurrences(
      { ...baseEvent, rrule: { freq: "WEEKLY", interval: 2, byday: ["SU", "MO"], wkst: "SU" } },
      "2026-12-01T00:00:00.000Z",
      "2026-12-25T00:00:00.000Z",
    );
    expect(wkstMo.map((o) => o.start)).toEqual([
      "2026-12-06T10:00:00.000Z",
      "2026-12-14T10:00:00.000Z",
      "2026-12-20T10:00:00.000Z",
    ]);
    expect(wkstSu.map((o) => o.start)).toEqual([
      "2026-12-06T10:00:00.000Z",
      "2026-12-07T10:00:00.000Z",
      "2026-12-20T10:00:00.000Z",
      "2026-12-21T10:00:00.000Z",
    ]);
  });

  it("generates RFC 4791 / RFC 5545 VFREEBUSY iCalendar responses", () => {
    const vfb = generateVfreebusyIcalendar({
      dtstart: "2026-12-01T00:00:00.000Z",
      dtend: "2026-12-02T00:00:00.000Z",
      dtstamp: "2026-12-01T00:00:00.000Z",
      organizer: { email: "alice@tower.example", name: "Alice" },
      busySlots: [
        { start: "2026-12-01T14:00:00.000Z", end: "2026-12-01T15:00:00.000Z" },
        { start: "2026-12-01T09:00:00.000Z", end: "2026-12-01T10:30:00.000Z" },
        // Invalid / zero-length slot must be omitted
        { start: "2026-12-01T12:00:00.000Z", end: "2026-12-01T12:00:00.000Z" },
      ],
    });

    expect(vfb).toContain("BEGIN:VCALENDAR\r\n");
    expect(vfb).toContain("BEGIN:VFREEBUSY\r\n");
    expect(vfb).toContain("DTSTART:20261201T000000Z\r\n");
    expect(vfb).toContain("DTEND:20261202T000000Z\r\n");
    expect(vfb).toContain("ORGANIZER;CN=Alice:mailto:alice@tower.example\r\n");
    const firstBusyIdx = vfb.indexOf("FREEBUSY;FBTYPE=BUSY:20261201T090000Z/20261201T103000Z");
    const secondBusyIdx = vfb.indexOf("FREEBUSY;FBTYPE=BUSY:20261201T140000Z/20261201T150000Z");
    expect(firstBusyIdx).toBeGreaterThan(-1);
    expect(secondBusyIdx).toBeGreaterThan(firstBusyIdx);
    expect(vfb).not.toContain("20261201T120000Z/20261201T120000Z");
    expect(vfb).toContain("END:VFREEBUSY\r\nEND:VCALENDAR\r\n");
  });

  it("preserves valueless vCard 3.0 parameters, unescaped structured ORG semicolons, and folds strictly by 75 UTF-8 octets without splitting surrogate pairs", () => {
    const v3Raw = [
      "BEGIN:VCARD",
      "VERSION:3.0",
      "UID:v3-card-1",
      "FN:Alice Example 🚀✨🎉",
      "EMAIL;INTERNET;WORK:alice@example.com",
      "TEL;CELL;VOICE;PREF:+15551234567",
      "ORG:Acme Corp;Engineering;Platform",
      `NOTE:${"日本語テスト🚀".repeat(15)}`,
      "END:VCARD",
    ].join("\r\n");

    const parsed = parseVcard(v3Raw);
    expect(parsed.emails).toEqual([{ value: "alice@example.com", types: ["internet", "work"] }]);
    expect(parsed.tels).toEqual([{ value: "+15551234567", types: ["cell", "voice", "pref"] }]);
    expect(parsed.org).toBe("Acme Corp;Engineering;Platform");

    const rebuilt = buildVcard(parsed);
    // Structured ORG keeps raw `;` separators unescaped
    expect(rebuilt).toContain("ORG:Acme Corp;Engineering;Platform\r\n");
    expect(rebuilt).not.toContain("ORG:Acme Corp\\;Engineering");

    // Verify EVERY physical line is <= 75 UTF-8 octets and has ZERO unpaired UTF-16 surrogates
    const encoder = new TextEncoder();
    const physicalLines = rebuilt.split("\r\n").filter((l) => l.length > 0);
    for (const line of physicalLines) {
      expect(encoder.encode(line).byteLength).toBeLessThanOrEqual(75);
      // Ensure no lone high or low UTF-16 surrogate
      for (let i = 0; i < line.length; i++) {
        const code = line.charCodeAt(i);
        if (code >= 0xd800 && code <= 0xdbff) {
          const next = line.charCodeAt(i + 1);
          expect(next).toBeGreaterThanOrEqual(0xdc00);
          expect(next).toBeLessThanOrEqual(0xdfff);
          i += 1;
        } else {
          expect(code < 0xdc00 || code > 0xdfff).toBe(true);
        }
      }
    }

    // Round-trip unfolds losslessly with exact emojis & CJK intact
    const reparsed = parseVcard(rebuilt);
    expect(reparsed.fn).toBe("Alice Example 🚀✨🎉");
    expect(reparsed.note).toBe("日本語テスト🚀".repeat(15));
    expect(reparsed.org).toBe("Acme Corp;Engineering;Platform");
    expect(reparsed.emails).toEqual(parsed.emails);
    expect(reparsed.tels).toEqual(parsed.tels);

    // Also verify iCalendar UTF-8 octet folding with emojis and CJK
    const icsEmoji = generateIcalendar({
      events: [
        {
          uid: "fold-emoji-1",
          summary: `${"🚀".repeat(25)} Launch Plan 日本語`,
          description: `${"🎉".repeat(30)} Celebration`,
          dtstart: "2026-12-01T10:00:00.000Z",
          dtend: "2026-12-01T11:00:00.000Z",
        },
      ],
    });
    for (const line of icsEmoji.split("\r\n").filter((l) => l.length > 0)) {
      expect(encoder.encode(line).byteLength).toBeLessThanOrEqual(75);
    }
    const reparsedEmoji = parseIcalendar(icsEmoji);
    expect(reparsedEmoji.events[0]?.summary).toBe(`${"🚀".repeat(25)} Launch Plan 日本語`);
    expect(reparsedEmoji.events[0]?.description).toBe(`${"🎉".repeat(30)} Celebration`);
  });

  it("parses VTODO components with VALARM nesting guard, DUE;TZID, VALUE=DATE, PRIORITY, STATUS, PERCENT-COMPLETE, and RRULE", () => {
    const ics = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//Test//Tasks//EN",
      "BEGIN:VEVENT",
      "UID:evt-mixed-1@tower.example",
      "DTSTART:20261202T100000Z",
      "DTEND:20261202T110000Z",
      "SUMMARY:Keep VEVENT Compatible",
      "END:VEVENT",
      "BEGIN:VTODO",
      "UID:todo-1@tower.example",
      "DTSTAMP:20261201T120000Z",
      "SUMMARY:Ship Q4 Security Audit\\, Phase 2; Final",
      "DESCRIPTION:Checklist:\\n1. Verify HMAC\\n2. Check boundaries",
      "STATUS:IN-PROCESS",
      "PRIORITY:2",
      "PERCENT-COMPLETE:65",
      "DUE;TZID=America/New_York:20261201T170000",
      "RRULE:FREQ=WEEKLY;BYDAY=MO,FR",
      "BEGIN:VALARM",
      "ACTION:DISPLAY",
      "TRIGGER:-PT30M",
      "SUMMARY:Alarm Summary (MUST NOT CLOBBER VTODO)",
      "DESCRIPTION:Alarm Description (MUST NOT CLOBBER VTODO)",
      "END:VALARM",
      "END:VTODO",
      "BEGIN:VTODO",
      "UID:todo-2@tower.example",
      "SUMMARY:Archive Old Backups",
      "STATUS:COMPLETED",
      "PRIORITY:9",
      "PERCENT-COMPLETE:100",
      "DUE;VALUE=DATE:20261215",
      "COMPLETED:20261210T183000Z",
      "END:VTODO",
      "END:VCALENDAR",
    ].join("\r\n");

    const parsed = parseIcalendar(ics);
    expect(parsed.prodId).toBe("-//Test//Tasks//EN");
    expect(parsed.events).toHaveLength(1);
    expect(parsed.events[0]?.uid).toBe("evt-mixed-1@tower.example");
    expect(parsed.todos).toHaveLength(2);

    const t1 = parsed.todos[0];
    expect(t1).toEqual({
      uid: "todo-1@tower.example",
      summary: "Ship Q4 Security Audit, Phase 2; Final",
      description: "Checklist:\n1. Verify HMAC\n2. Check boundaries",
      status: "IN-PROCESS",
      priority: 2,
      percentComplete: 65,
      due: "2026-12-01T22:00:00.000Z",
      dueTzid: "America/New_York",
      dtstamp: "2026-12-01T12:00:00.000Z",
      rrule: "FREQ=WEEKLY;BYDAY=MO,FR",
      alarms: [
        {
          ACTION: "DISPLAY",
          TRIGGER: "-PT30M",
          SUMMARY: "Alarm Summary (MUST NOT CLOBBER VTODO)",
          DESCRIPTION: "Alarm Description (MUST NOT CLOBBER VTODO)",
        },
      ],
    });

    const t2 = parsed.todos[1];
    expect(t2).toEqual({
      uid: "todo-2@tower.example",
      summary: "Archive Old Backups",
      status: "COMPLETED",
      priority: 9,
      percentComplete: 100,
      due: "2026-12-15T00:00:00.000Z",
      completed: "2026-12-10T18:30:00.000Z",
    });
  });

  it("round-trips generateVtodoIcalendar with folding, escaping, TZID, and VALARM intact", () => {
    const todos: IcalTodo[] = [
      {
        uid: "vtodo-rt-1@tower.example",
        summary: `Prepare Release Notes, v2; 日本語 ${"🚀".repeat(15)}`,
        description: "Line 1: alpha\\beta\nLine 2: gamma, delta; epsilon",
        status: "NEEDS-ACTION",
        priority: 1,
        due: "2026-12-01T22:00:00.000Z",
        dueTzid: "America/New_York",
        percentComplete: 25,
        dtstamp: "2026-12-01T08:00:00.000Z",
        rrule: "FREQ=MONTHLY;BYMONTHDAY=1",
        alarms: [{ ACTION: "DISPLAY", TRIGGER: "-PT15M", DESCRIPTION: "Due soon!" }],
      },
      {
        uid: "vtodo-rt-2@tower.example",
        summary: "Completed task",
        status: "COMPLETED",
        completed: "2026-12-01T09:15:00.000Z",
        percentComplete: 100,
        dtstamp: "2026-12-01T09:15:00.000Z",
      },
    ];

    const ics = generateVtodoIcalendar(todos, {
      prodid: "-//Tower//Tasks//EN",
      calName: "Engineering Tasks, Q4",
    });

    expect(ics).toContain("BEGIN:VCALENDAR\r\n");
    expect(ics).toContain("PRODID:-//Tower//Tasks//EN\r\n");
    expect(ics).toContain("X-WR-CALNAME:Engineering Tasks\\, Q4\r\n");
    expect(ics).toContain("DUE;TZID=America/New_York:20261201T170000\r\n");
    expect(ics).toContain("COMPLETED:20261201T091500Z\r\n");
    expect(ics).toContain("END:VTODO\r\nEND:VCALENDAR\r\n");

    // Verify strict <= 75 UTF-8 octet folding on every physical line
    const encoder = new TextEncoder();
    for (const line of ics.split("\r\n").filter((l) => l.length > 0)) {
      expect(encoder.encode(line).byteLength).toBeLessThanOrEqual(75);
    }

    const reparsed = parseIcalendar(ics);
    expect(reparsed.prodId).toBe("-//Tower//Tasks//EN");
    expect(reparsed.events).toHaveLength(0);
    expect(reparsed.todos).toEqual(todos);
  });

  it("builds RFC 6638 CalDAV schedule-response XML with strict XML escaping", () => {
    const xml = generateCaldavScheduleResponseXml([
      {
        recipient: "bob@tower.example",
        requestStatus: "2.0;Success",
        calendarData: "BEGIN:VCALENDAR\r\nSUMMARY:A & B <Draft> \"quoted\" 'ok'\r\nEND:VCALENDAR",
      },
      {
        recipient: "mailto:carol@tower.example",
        requestStatus: "3.7;Invalid calendar user: <carol&co>",
      },
    ]);

    expect(xml).toContain('<?xml version="1.0" encoding="utf-8"?>');
    expect(xml).toContain(
      '<c:schedule-response xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">',
    );
    expect(xml).toContain("<c:recipient><d:href>mailto:bob@tower.example</d:href></c:recipient>");
    expect(xml).toContain("<c:request-status>2.0;Success</c:request-status>");
    expect(xml).toContain(
      "<c:calendar-data>BEGIN:VCALENDAR\r\nSUMMARY:A &amp; B &lt;Draft&gt; &quot;quoted&quot; &apos;ok&apos;\r\nEND:VCALENDAR</c:calendar-data>",
    );
    expect(xml).toContain("<c:recipient><d:href>mailto:carol@tower.example</d:href></c:recipient>");
    expect(xml).toContain(
      "<c:request-status>3.7;Invalid calendar user: &lt;carol&amp;co&gt;</c:request-status>",
    );
    expect(xml).toContain("</c:schedule-response>");

    const emptyXml = generateCaldavScheduleResponseXml([]);
    expect(emptyXml).toBe(
      '<?xml version="1.0" encoding="utf-8"?>\n<c:schedule-response xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"></c:schedule-response>',
    );
  });
});
