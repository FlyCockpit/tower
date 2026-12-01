import { sha256Hex } from "@tower/core";
import {
  AuthRepository,
  CalendarMeetingRepository,
  createLocalD1Database,
  seedDemoWorkspace,
  type TowerEnvBindings,
} from "@tower/db";
import { describe, expect, it } from "vitest";
import { createTowerApi } from "./index.ts";

function basicAuth(user: string, pass: string): string {
  return `Basic ${btoa(`${user}:${pass}`)}`;
}

async function setupStrictDavTestEnv() {
  const db = createLocalD1Database({ migrate: true });
  await seedDemoWorkspace(db);
  const api = createTowerApi(() => ({ TOWER_STRICT_AUTH: "true" }) as unknown as TowerEnvBindings, {
    db,
    seedDemo: false,
  });

  const authRepo = new AuthRepository(db);
  const calRepo = new CalendarMeetingRepository(db);

  const calendars = await calRepo.listCalendars("usr_demo_admin");
  const primaryCal = calendars[0];
  if (!primaryCal) throw new Error("Expected seeded primary calendar");

  const primaryBook = await calRepo.createAddressBook({
    ownerUserId: "usr_demo_admin",
    mailboxId: "mbx_demo_admin",
    name: "Contacts",
    description: "Main team directory",
  });

  const adminPass = "devpass_dav_admin_123456";
  await authRepo.createApiKey({
    userId: "usr_demo_admin",
    name: "Admin DAV Device",
    kind: "device_password",
    prefix: "dev_da",
    secretHash: await sha256Hex(adminPass),
    scopes: ["dav:access", "calendar:read", "calendar:write", "contacts:read", "contacts:write"],
    collectionGrants: {
      [primaryCal.id]: "write",
      [primaryBook.id]: "write",
      "team-trips": "write",
      vendors: "write",
    },
  });

  const collab = await authRepo.createUser({
    email: "collab@demo.tower.local",
    displayName: "Collab User",
    role: "user",
    passwordHash: "unused",
  });
  const collabPass = "devpass_dav_collab_123456";
  await authRepo.createApiKey({
    userId: collab.id,
    name: "Collab DAV Device",
    kind: "device_password",
    prefix: "dev_dc",
    secretHash: await sha256Hex(collabPass),
    scopes: ["dav:access", "calendar:read", "calendar:write", "contacts:read", "contacts:write"],
    collectionGrants: {
      [primaryCal.id]: "write",
      [primaryBook.id]: "write",
      "team-trips": "write",
    },
  });

  return {
    db,
    api,
    authRepo,
    calRepo,
    primaryCal,
    primaryBook,
    adminAuth: basicAuth("admin@demo.tower.local", adminPass),
    collab,
    collabAuth: basicAuth(collab.email, collabPass),
  };
}

describe("Lane D2: CalDAV & CardDAV Native-Client Hardening", () => {
  it("challenges unauthenticated DAV requests with RFC-compliant WWW-Authenticate header", async () => {
    const { api } = await setupStrictDavTestEnv();

    for (const [method, path] of [
      ["PROPFIND", "/"],
      ["PROPFIND", "/dav/"],
      ["PROPFIND", "/dav/calendars/"],
      ["PROPFIND", "/dav/addressbooks/"],
    ] as const) {
      const res = await api.request(`https://tower.example.com${path}`, {
        method,
        headers: { Depth: "0" },
      });
      expect(res.status).toBe(401);
      const wwwAuth = res.headers.get("WWW-Authenticate") ?? "";
      expect(wwwAuth).toContain('Basic realm="Cockpit Tower"');
      expect(wwwAuth).toContain('Bearer realm="Cockpit Tower"');
    }

    // Invalid Bearer token on well-known also receives WWW-Authenticate
    const badWellKnown = await api.request("https://tower.example.com/.well-known/caldav", {
      method: "PROPFIND",
      headers: { Authorization: "Bearer invalid_token_12345678" },
    });
    expect(badWellKnown.status).toBe(401);
    expect(badWellKnown.headers.get("WWW-Authenticate")).toContain('Basic realm="Cockpit Tower"');
  });

  it("supports RFC 6764 discovery, bare-domain PROPFIND /, accurate DAV headers, and complete collection properties", async () => {
    const { api, primaryCal, primaryBook, adminAuth, collab, collabAuth, calRepo } =
      await setupStrictDavTestEnv();

    // 1. OPTIONS headers omit unsupported class 2 and advertise extended-mkcol + PROPPATCH
    const optRoot = await api.request("https://tower.example.com/", { method: "OPTIONS" });
    expect(optRoot.status).toBe(200);
    const davHeader = optRoot.headers.get("DAV") ?? "";
    expect(davHeader).toContain("calendar-access");
    expect(davHeader).toContain("addressbook");
    expect(davHeader).toContain("extended-mkcol");
    expect(davHeader.split(",").map((s) => s.trim())).not.toContain("2");
    expect(optRoot.headers.get("Allow") ?? "").toContain("PROPPATCH");

    // 2. Well-known endpoints support OPTIONS, GET, HEAD, PROPFIND
    for (const path of ["/.well-known/caldav", "/.well-known/carddav"]) {
      for (const method of ["OPTIONS", "GET", "HEAD", "PROPFIND"] as const) {
        const res = await api.request(`https://tower.example.com${path}`, {
          method,
          redirect: "manual",
        });
        expect(res.status).toBe(301);
        expect(res.headers.get("Location")).toBeTruthy();
      }
    }

    // 3. Bare-domain PROPFIND / returns current-user-principal -> /dav/
    const rootPropfind = await api.request("https://tower.example.com/", {
      method: "PROPFIND",
      headers: { Authorization: adminAuth, Depth: "0" },
    });
    expect(rootPropfind.status).toBe(207);
    const rootXml = await rootPropfind.text();
    expect(rootXml).toContain(
      "<d:current-user-principal><d:href>/dav/</d:href></d:current-user-principal>",
    );

    // 4. PROPFIND /dav/ includes <d:principal/> and home sets
    const davRoot = await api.request("https://tower.example.com/dav/", {
      method: "PROPFIND",
      headers: { Authorization: adminAuth, Depth: "0" },
    });
    expect(davRoot.status).toBe(207);
    const davRootXml = await davRoot.text();
    expect(davRootXml).toContain("<d:collection/><d:principal/>");
    expect(davRootXml).toContain(
      "<d:current-user-principal><d:href>/dav/</d:href></d:current-user-principal>",
    );
    expect(davRootXml).toContain(
      "<c:calendar-home-set><d:href>/dav/calendars/</d:href></c:calendar-home-set>",
    );
    expect(davRootXml).toContain(
      "<card:addressbook-home-set><d:href>/dav/addressbooks/</d:href></card:addressbook-home-set>",
    );

    // 5. PROPFIND /dav/calendars/ includes current-user-principal + full CalDAV properties
    const calsHome = await api.request("https://tower.example.com/dav/calendars/", {
      method: "PROPFIND",
      headers: { Authorization: adminAuth, Depth: "1" },
    });
    expect(calsHome.status).toBe(207);
    const calsHomeXml = await calsHome.text();
    expect(calsHomeXml).toContain(
      "<d:current-user-principal><d:href>/dav/</d:href></d:current-user-principal>",
    );
    expect(calsHomeXml).toContain(
      '<c:supported-calendar-component-set><c:comp name="VEVENT"/><c:comp name="VTODO"/></c:supported-calendar-component-set>',
    );
    expect(calsHomeXml).toContain('<apple:calendar-color xmlns:apple="http://apple.com/ns/ical/">');
    expect(calsHomeXml).toContain("<c:max-resource-size>5242880</c:max-resource-size>");
    expect(calsHomeXml).toContain("<d:current-user-privilege-set>");
    expect(calsHomeXml).toContain("<d:privilege><d:write/></d:privilege>");
    expect(calsHomeXml).toContain("<c:free-busy-query/>");
    expect(calsHomeXml).toContain("<d:sync-collection/>");
    expect(calsHomeXml).toContain(
      `https://tower.local/dav/sync/calendar/${encodeURIComponent(primaryCal.id)}/`,
    );

    // Read-only collaborator sees read privilege without write privilege
    await calRepo.upsertCalendarGrant({
      calendarId: primaryCal.id,
      granteeId: collab.id,
      permission: "read",
      grantedByUserId: "usr_demo_admin",
    });
    const collabCalPropfind = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      {
        method: "PROPFIND",
        headers: { Authorization: collabAuth, Depth: "0" },
      },
    );
    expect(collabCalPropfind.status).toBe(207);
    const collabCalXml = await collabCalPropfind.text();
    expect(collabCalXml).toContain("<d:privilege><d:read/></d:privilege>");
    expect(collabCalXml).not.toContain("<d:privilege><d:write/></d:privilege>");

    // 6. PROPFIND /dav/addressbooks/ includes current-user-principal + full CardDAV properties
    const booksHome = await api.request("https://tower.example.com/dav/addressbooks/", {
      method: "PROPFIND",
      headers: { Authorization: adminAuth, Depth: "1" },
    });
    expect(booksHome.status).toBe(207);
    const booksHomeXml = await booksHome.text();
    expect(booksHomeXml).toContain(
      "<d:current-user-principal><d:href>/dav/</d:href></d:current-user-principal>",
    );
    expect(booksHomeXml).toContain(
      '<card:address-data-type content-type="text/vcard" version="3.0"/>',
    );
    expect(booksHomeXml).toContain(
      '<card:address-data-type content-type="text/vcard" version="4.0"/>',
    );
    expect(booksHomeXml).toContain("<card:max-resource-size>5242880</card:max-resource-size>");
    expect(booksHomeXml).toContain(
      "<card:addressbook-description>Main team directory</card:addressbook-description>",
    );
    expect(booksHomeXml).toContain(
      `https://tower.local/dav/sync/addressbook/${encodeURIComponent(primaryBook.id)}/`,
    );
  });

  it("preserves raw_ics losslessly (VALARM, TZID, FREQ=YEARLY, X-APPLE-*), custom davHref, atomic If-None-Match:*, multi-ETag If-Match, and 304 Not Modified", async () => {
    const { api, primaryCal, adminAuth, collab, collabAuth, calRepo } =
      await setupStrictDavTestEnv();

    const richIcs = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//Apple Inc.//macOS 15.0//EN",
      "BEGIN:VTIMEZONE",
      "TZID:America/New_York",
      "END:VTIMEZONE",
      "BEGIN:VEVENT",
      "UID:apple-annual-board-2026@tower.local",
      "DTSTAMP:20261201T000000Z",
      "DTSTART;TZID=America/New_York:20261126T090000",
      "DTEND;TZID=America/New_York:20261126T103000",
      "SUMMARY:Annual Board Offsite",
      "DESCRIPTION:Bring Q4 budget decks",
      "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=4TH;WKST=MO",
      "X-APPLE-TRAVEL-ADVISORY-BEHAVIOR:AUTOMATIC",
      "BEGIN:VALARM",
      "ACTION:DISPLAY",
      "TRIGGER:-PT15M",
      "DESCRIPTION:Board offsite in 15m",
      "END:VALARM",
      "END:VEVENT",
      "END:VCALENDAR",
      "",
    ].join("\r\n");

    const customUrl = `https://tower.example.com/dav/calendars/${primaryCal.id}/custom-apple-slug.ics`;

    // 1. Atomic create with If-None-Match: *
    const put1 = await api.request(customUrl, {
      method: "PUT",
      headers: {
        Authorization: adminAuth,
        "Content-Type": "text/calendar; charset=utf-8",
        "If-None-Match": "*",
      },
      body: richIcs,
    });
    expect(put1.status).toBe(201);
    const etag1 = put1.headers.get("ETag") ?? "";
    expect(etag1).toBeTruthy();

    // 2. Duplicate create with If-None-Match: * fails atomically with 412
    const dupPut = await api.request(customUrl, {
      method: "PUT",
      headers: {
        Authorization: adminAuth,
        "Content-Type": "text/calendar; charset=utf-8",
        "If-None-Match": "*",
      },
      body: richIcs,
    });
    expect(dupPut.status).toBe(412);

    // 3. Verify persisted timezone, rrule (FREQ=YEARLY;BYDAY=4TH;BYMONTH=11;WKST=MO), and davHref
    const stored = await calRepo.getEventByDavHref(primaryCal.id, "custom-apple-slug.ics");
    expect(stored).not.toBeNull();
    expect(stored?.timezone).toBe("America/New_York");
    expect(stored?.rrule).toContain("FREQ=YEARLY");
    expect(stored?.rrule).toContain("BYDAY=4TH");
    expect(stored?.rrule).toContain("BYMONTH=11");
    expect(stored?.rrule).toContain("WKST=MO");

    // 4. GET returns verbatim raw_ics (VALARM, VTIMEZONE, X-APPLE-*, TZID intact!)
    const getRes = await api.request(customUrl, {
      headers: { Authorization: adminAuth },
    });
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get("ETag")).toBe(etag1);
    const getText = await getRes.text();
    expect(getText).toBe(richIcs);
    expect(getText).toContain("BEGIN:VALARM");
    expect(getText).toContain("X-APPLE-TRAVEL-ADVISORY-BEHAVIOR:AUTOMATIC");

    // 5. GET with matching If-None-Match returns 304 Not Modified
    const notModRes = await api.request(customUrl, {
      headers: { Authorization: adminAuth, "If-None-Match": etag1 },
    });
    expect(notModRes.status).toBe(304);
    expect(notModRes.headers.get("ETag")).toBe(etag1);

    // 6. Multi-ETag If-Match succeeds when one of the tags matches
    const updatedIcs = richIcs.replace("Annual Board Offsite", "Annual Board Offsite v2");
    const multiIfMatch = await api.request(customUrl, {
      method: "PUT",
      headers: {
        Authorization: adminAuth,
        "Content-Type": "text/calendar; charset=utf-8",
        "If-Match": `"stale-etag-1", ${etag1}, "stale-etag-2"`,
      },
      body: updatedIcs,
    });
    expect(multiIfMatch.status).toBe(204);
    const etag2 = multiIfMatch.headers.get("ETag") ?? "";
    expect(etag2).toBeTruthy();
    expect(etag2).not.toBe(etag1);

    // 7. calendar-multiget resolves custom davHref cleanly
    const multigetRes = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      {
        method: "REPORT",
        headers: {
          Authorization: adminAuth,
          "Content-Type": "application/xml; charset=utf-8",
        },
        body: `<?xml version="1.0" encoding="utf-8"?>
<c:calendar-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop><d:getetag/><c:calendar-data/></d:prop>
  <d:href>/dav/calendars/${primaryCal.id}/custom-apple-slug.ics</d:href>
</c:calendar-multiget>`,
      },
    );
    expect(multigetRes.status).toBe(207);
    const multigetXml = await multigetRes.text();
    expect(multigetXml).toContain("Annual Board Offsite v2");
    expect(multigetXml).toContain("BEGIN:VALARM");

    // 8. Private event with rawIcs falls back to redacted ICS (with TZID) for read-only viewer
    const privEv = await calRepo.createEvent({
      calendarId: primaryCal.id,
      ownerUserId: "usr_demo_admin",
      uid: "private-raw-ics@tower.local",
      title: "Secret M&A Call",
      startsAt: "2026-12-18T14:00:00.000Z",
      endsAt: "2026-12-18T15:00:00.000Z",
      timezone: "America/New_York",
      location: "Boardroom 9",
      description: "Confidential merger terms",
      privacy: "private",
      rawIcs:
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:private-raw-ics@tower.local\r\nDTSTART:20261218T140000Z\r\nDTEND:20261218T150000Z\r\nSUMMARY:Secret M&A Call\r\nDESCRIPTION:Confidential merger terms\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
      davHref: "private-raw-ics.ics",
    });
    expect(privEv.id).toBeTruthy();

    // Grant collab read-only access and verify private raw_ics is redacted instead of leaked
    await calRepo.upsertCalendarGrant({
      calendarId: primaryCal.id,
      granteeId: collab.id,
      permission: "read",
      grantedByUserId: "usr_demo_admin",
    });
    const privGetRes = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/private-raw-ics.ics`,
      { headers: { Authorization: collabAuth } },
    );
    expect(privGetRes.status).toBe(200);
    const privGetText = await privGetRes.text();
    expect(privGetText).toContain("SUMMARY:Busy");
    expect(privGetText).toContain("TZID=America/New_York");
    expect(privGetText).not.toContain("Secret M&A Call");
    expect(privGetText).not.toContain("Confidential merger terms");
  });

  it("exposes collaborator-created events on shared calendars over CalDAV PROPFIND and REPORT", async () => {
    const { api, primaryCal, adminAuth, collab, collabAuth, calRepo } =
      await setupStrictDavTestEnv();

    await calRepo.upsertCalendarGrant({
      calendarId: primaryCal.id,
      granteeId: collab.id,
      permission: "write",
      grantedByUserId: "usr_demo_admin",
    });

    // Collaborator creates an event directly with ownerUserId = collab.id (e.g., via web UI / oRPC)
    const collabEv = await calRepo.createEvent({
      calendarId: primaryCal.id,
      ownerUserId: collab.id,
      uid: "collab-shared-event@tower.local",
      title: "Collaborator Release Sync",
      startsAt: "2026-12-10T14:00:00.000Z",
      endsAt: "2026-12-10T15:00:00.000Z",
    });

    // Owner sees collaborator's event in PROPFIND and calendar-query REPORT
    const ownerPropfind = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      {
        method: "PROPFIND",
        headers: { Authorization: adminAuth, Depth: "1" },
      },
    );
    expect(ownerPropfind.status).toBe(207);
    expect(await ownerPropfind.text()).toContain(`${encodeURIComponent(collabEv.uid)}.ics`);

    const collabReport = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      {
        method: "REPORT",
        headers: {
          Authorization: collabAuth,
          "Content-Type": "application/xml; charset=utf-8",
        },
        body: `<?xml version="1.0" encoding="utf-8"?>
<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop><d:getetag/><c:calendar-data/></d:prop>
</c:calendar-query>`,
      },
    );
    expect(collabReport.status).toBe(207);
    expect(await collabReport.text()).toContain("Collaborator Release Sync");
  });

  it("implements RFC 6578 sync-collection with 404 tombstones, ETag-only prop filtering, and 403 valid-sync-token errors for CalDAV & CardDAV", async () => {
    const { api, primaryCal, primaryBook, adminAuth } = await setupStrictDavTestEnv();

    // --- CalDAV sync-collection ---
    const evUrl = `https://tower.example.com/dav/calendars/${primaryCal.id}/sync-demo-ev.ics`;
    const evPut = await api.request(evUrl, {
      method: "PUT",
      headers: { Authorization: adminAuth, "Content-Type": "text/calendar; charset=utf-8" },
      body: [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "BEGIN:VEVENT",
        "UID:sync-demo-ev@tower.local",
        "DTSTART:20261212T100000Z",
        "DTEND:20261212T110000Z",
        "SUMMARY:Sync Tracked Event",
        "END:VEVENT",
        "END:VCALENDAR",
      ].join("\r\n"),
    });
    expect(evPut.status).toBe(201);

    // 1. Initial sync (empty sync-token, ETag-only <d:prop>)
    const initSync = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      {
        method: "REPORT",
        headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
        body: `<?xml version="1.0" encoding="utf-8"?>
<d:sync-collection xmlns:d="DAV:">
  <d:sync-token/>
  <d:sync-level>1</d:sync-level>
  <d:prop><d:getetag/></d:prop>
</d:sync-collection>`,
      },
    );
    expect(initSync.status).toBe(207);
    const initXml = await initSync.text();
    expect(initXml).toContain("/sync-demo-ev.ics");
    expect(initXml).not.toContain("<c:calendar-data>");
    const token1 = /<d:sync-token>([^<]+)<\/d:sync-token>/.exec(initXml)?.[1] ?? "";
    expect(token1).toMatch(/^https:\/\/tower\.local\/dav\/sync\/calendar\/[^/]+\/\d+$/);

    // 2. Repeat sync with same token -> empty 207
    const noopSync = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      {
        method: "REPORT",
        headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
        body: `<?xml version="1.0" encoding="utf-8"?>
<d:sync-collection xmlns:d="DAV:">
  <d:sync-token>${token1}</d:sync-token>
  <d:sync-level>1</d:sync-level>
  <d:prop><d:getetag/></d:prop>
</d:sync-collection>`,
      },
    );
    expect(noopSync.status).toBe(207);
    const noopXml = await noopSync.text();
    expect(noopXml).not.toContain("<d:response>");
    expect(noopXml).toContain(`<d:sync-token>${token1}</d:sync-token>`);

    // 3. Delete event -> delta sync emits 404 Not Found tombstone for custom href + new token
    const delEv = await api.request(evUrl, {
      method: "DELETE",
      headers: { Authorization: adminAuth },
    });
    expect(delEv.status).toBe(204);

    const deltaSync = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      {
        method: "REPORT",
        headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
        body: `<?xml version="1.0" encoding="utf-8"?>
<d:sync-collection xmlns:d="DAV:">
  <d:sync-token>${token1}</d:sync-token>
  <d:sync-level>1</d:sync-level>
  <d:prop><d:getetag/></d:prop>
</d:sync-collection>`,
      },
    );
    expect(deltaSync.status).toBe(207);
    const deltaXml = await deltaSync.text();
    expect(deltaXml).toContain(
      `<d:href>/dav/calendars/${encodeURIComponent(primaryCal.id)}/sync-demo-ev.ics</d:href>`,
    );
    expect(deltaXml).toContain("<d:status>HTTP/1.1 404 Not Found</d:status>");
    const token2 = /<d:sync-token>([^<]+)<\/d:sync-token>/.exec(deltaXml)?.[1] ?? "";
    expect(token2).not.toBe(token1);

    // 4. Invalid sync tokens return 403 with <d:valid-sync-token/>
    for (const badToken of [
      "https://tower.local/not-a-valid-token",
      `https://tower.local/dav/sync/calendar/other-cal/0`,
      `https://tower.local/dav/sync/calendar/${encodeURIComponent(primaryCal.id)}/999999`,
    ]) {
      const badRes = await api.request(
        `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
        {
          method: "REPORT",
          headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
          body: `<?xml version="1.0" encoding="utf-8"?>
<d:sync-collection xmlns:d="DAV:">
  <d:sync-token>${badToken}</d:sync-token>
  <d:prop><d:getetag/></d:prop>
</d:sync-collection>`,
        },
      );
      expect(badRes.status).toBe(403);
      expect(await badRes.text()).toContain("<d:valid-sync-token/>");
    }

    // --- CardDAV sync-collection + 5 MiB photo cap ---
    const largePhotoPayload = "A".repeat(1_300_000); // > 1 MiB, < 5 MiB
    const cardUrl = `https://tower.example.com/dav/addressbooks/${primaryBook.id}/alice-photo.vcf`;
    const cardPut = await api.request(cardUrl, {
      method: "PUT",
      headers: { Authorization: adminAuth, "Content-Type": "text/vcard; charset=utf-8" },
      body: [
        "BEGIN:VCARD",
        "VERSION:3.0",
        "UID:alice-photo-uid",
        "FN:Alice HighRes",
        "EMAIL;INTERNET;WORK:alice@example.com",
        `PHOTO;ENCODING=b;TYPE=JPEG:${largePhotoPayload}`,
        "END:VCARD",
      ].join("\r\n"),
    });
    expect(cardPut.status).toBe(201);

    const cardInitSync = await api.request(
      `https://tower.example.com/dav/addressbooks/${primaryBook.id}/`,
      {
        method: "REPORT",
        headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
        body: `<?xml version="1.0" encoding="utf-8"?>
<d:sync-collection xmlns:d="DAV:">
  <d:sync-token/>
  <d:prop><d:getetag/></d:prop>
</d:sync-collection>`,
      },
    );
    expect(cardInitSync.status).toBe(207);
    const cardInitXml = await cardInitSync.text();
    expect(cardInitXml).toContain("/alice-photo.vcf");
    expect(cardInitXml).not.toContain("<card:address-data>");
    const cardToken1 = /<d:sync-token>([^<]+)<\/d:sync-token>/.exec(cardInitXml)?.[1] ?? "";

    const delCard = await api.request(cardUrl, {
      method: "DELETE",
      headers: { Authorization: adminAuth },
    });
    expect(delCard.status).toBe(204);

    const cardDeltaSync = await api.request(
      `https://tower.example.com/dav/addressbooks/${primaryBook.id}/`,
      {
        method: "REPORT",
        headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
        body: `<?xml version="1.0" encoding="utf-8"?>
<d:sync-collection xmlns:d="DAV:">
  <d:sync-token>${cardToken1}</d:sync-token>
  <d:prop><d:getetag/></d:prop>
</d:sync-collection>`,
      },
    );
    expect(cardDeltaSync.status).toBe(207);
    const cardDeltaXml = await cardDeltaSync.text();
    expect(cardDeltaXml).toContain("/alice-photo.vcf");
    expect(cardDeltaXml).toContain("<d:status>HTTP/1.1 404 Not Found</d:status>");
  });

  it("supports MKCALENDAR/extended MKCOL, PROPPATCH rename/recolor, and collection DELETE (protecting primary & shared calendars)", async () => {
    const { api, primaryCal, adminAuth, collab, collabAuth, calRepo } =
      await setupStrictDavTestEnv();

    // 1. Extended MKCOL with <c:calendar/> creates a calendar with color & description
    const mkcolCal = await api.request("https://tower.example.com/dav/calendars/team-trips/", {
      method: "MKCOL",
      headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
      body: `<?xml version="1.0" encoding="utf-8"?>
<d:mkcol xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:apple="http://apple.com/ns/ical/">
  <d:set><d:prop>
    <d:resourcetype><d:collection/><c:calendar/></d:resourcetype>
    <d:displayname>Team Trips</d:displayname>
    <apple:calendar-color>#F97316FF</apple:calendar-color>
    <c:calendar-description>Travel itinerary</c:calendar-description>
  </d:prop></d:set>
</d:mkcol>`,
    });
    expect(mkcolCal.status).toBe(201);

    // 2. PROPPATCH renames, recolors, and updates description
    const patchCal = await api.request("https://tower.example.com/dav/calendars/team-trips/", {
      method: "PROPPATCH",
      headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
      body: `<?xml version="1.0" encoding="utf-8"?>
<d:propertyupdate xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:apple="http://apple.com/ns/ical/">
  <d:set><d:prop>
    <d:displayname>Executive Travel</d:displayname>
    <apple:calendar-color>#10B981FF</apple:calendar-color>
    <c:calendar-description>Updated travel calendar</c:calendar-description>
  </d:prop></d:set>
</d:propertyupdate>`,
    });
    expect(patchCal.status).toBe(207);

    const updatedCal = await calRepo.getCalendarById("team-trips");
    expect(updatedCal?.name).toBe("Executive Travel");
    expect(updatedCal?.color).toBe("#10B981FF");
    expect(updatedCal?.description).toBe("Updated travel calendar");

    // 3. Cannot DELETE primary calendar or a shared calendar owned by someone else
    const delPrimary = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      { method: "DELETE", headers: { Authorization: adminAuth } },
    );
    expect(delPrimary.status).toBe(403);

    await calRepo.upsertCalendarGrant({
      calendarId: "team-trips",
      granteeId: collab.id,
      permission: "write",
      grantedByUserId: "usr_demo_admin",
    });
    const collabDel = await api.request("https://tower.example.com/dav/calendars/team-trips/", {
      method: "DELETE",
      headers: { Authorization: collabAuth },
    });
    expect(collabDel.status).toBe(403);

    // 4. Owner can DELETE non-primary calendar
    const ownerDel = await api.request("https://tower.example.com/dav/calendars/team-trips/", {
      method: "DELETE",
      headers: { Authorization: adminAuth },
    });
    expect(ownerDel.status).toBe(204);
    expect(await calRepo.getCalendarById("team-trips")).toBeNull();

    // 5. CardDAV MKCOL + PROPPATCH + DELETE
    const mkBook = await api.request("https://tower.example.com/dav/addressbooks/vendors/", {
      method: "MKCOL",
      headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
      body: `<d:mkcol xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:set><d:prop><d:displayname>Vendors</d:displayname></d:prop></d:set></d:mkcol>`,
    });
    expect(mkBook.status).toBe(201);

    const patchBook = await api.request("https://tower.example.com/dav/addressbooks/vendors/", {
      method: "PROPPATCH",
      headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
      body: `<d:propertyupdate xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:set><d:prop><d:displayname>Approved Vendors</d:displayname><card:addressbook-description>Procurement contacts</card:addressbook-description></d:prop></d:set></d:propertyupdate>`,
    });
    expect(patchBook.status).toBe(207);
    const updatedBook = await calRepo.getAddressBookById("vendors");
    expect(updatedBook?.name).toBe("Approved Vendors");
    expect(updatedBook?.description).toBe("Procurement contacts");

    const delBook = await api.request("https://tower.example.com/dav/addressbooks/vendors/", {
      method: "DELETE",
      headers: { Authorization: adminAuth },
    });
    expect(delBook.status).toBe(204);
    expect(await calRepo.getAddressBookById("vendors")).toBeNull();
  });

  it("handles free-busy-query REPORT (including for freebusy-only grants), open-ended time-range, VTODO comp-filter, and ETag-only queries", async () => {
    const { api, primaryCal, primaryBook, adminAuth, collab, collabAuth, calRepo } =
      await setupStrictDavTestEnv();

    // Seed two events at distinct dates
    await calRepo.createEvent({
      calendarId: primaryCal.id,
      ownerUserId: "usr_demo_admin",
      uid: "early-event@tower.local",
      title: "Early October Review",
      startsAt: "2026-10-05T10:00:00.000Z",
      endsAt: "2026-10-05T11:00:00.000Z",
    });
    await calRepo.createEvent({
      calendarId: primaryCal.id,
      ownerUserId: "usr_demo_admin",
      uid: "late-event@tower.local",
      title: "Late December Planning",
      startsAt: "2026-12-20T15:00:00.000Z",
      endsAt: "2026-12-20T16:30:00.000Z",
    });

    // Grant collaborator freebusy-only access
    await calRepo.upsertCalendarGrant({
      calendarId: primaryCal.id,
      granteeId: collab.id,
      permission: "freebusy",
      grantedByUserId: "usr_demo_admin",
    });

    // Collaborator with freebusy-only grant is still denied PROPFIND (403)...
    const deniedPropfind = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      { method: "PROPFIND", headers: { Authorization: collabAuth, Depth: "1" } },
    );
    expect(deniedPropfind.status).toBe(403);

    // ...but succeeds on RFC 4791 §7.10 free-busy-query REPORT and gets VFREEBUSY without titles!
    const fbRes = await api.request(`https://tower.example.com/dav/calendars/${primaryCal.id}/`, {
      method: "REPORT",
      headers: { Authorization: collabAuth, "Content-Type": "application/xml; charset=utf-8" },
      body: `<?xml version="1.0" encoding="utf-8"?>
<c:free-busy-query xmlns:c="urn:ietf:params:xml:ns:caldav">
  <c:time-range start="20261220T000000Z" end="20261221T000000Z"/>
</c:free-busy-query>`,
    });
    expect(fbRes.status).toBe(200);
    expect(fbRes.headers.get("Content-Type")).toContain("text/calendar");
    const fbText = await fbRes.text();
    expect(fbText).toContain("BEGIN:VFREEBUSY");
    expect(fbText).toContain("FREEBUSY;FBTYPE=BUSY:20261220T150000Z/20261220T163000Z");
    expect(fbText).not.toContain("Late December Planning");

    // Open-ended time-range (start-only) + ETag-only <d:prop> omits <c:calendar-data> and excludes October event
    const openRangeRes = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      {
        method: "REPORT",
        headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
        body: `<?xml version="1.0" encoding="utf-8"?>
<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop><d:getetag/></d:prop>
  <c:filter>
    <c:comp-filter name="VCALENDAR">
      <c:comp-filter name="VEVENT">
        <c:time-range start="20261215T000000Z"/>
      </c:comp-filter>
    </c:comp-filter>
  </c:filter>
</c:calendar-query>`,
      },
    );
    expect(openRangeRes.status).toBe(207);
    const openRangeXml = await openRangeRes.text();
    expect(openRangeXml).toContain("late-event%40tower.local.ics");
    expect(openRangeXml).not.toContain("early-event%40tower.local.ics");
    expect(openRangeXml).not.toContain("<c:calendar-data>");

    // comp-filter name="VTODO" returns empty 207 instead of VEVENTs
    const vtodoRes = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      {
        method: "REPORT",
        headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
        body: `<?xml version="1.0" encoding="utf-8"?>
<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop><d:getetag/><c:calendar-data/></d:prop>
  <c:filter>
    <c:comp-filter name="VCALENDAR">
      <c:comp-filter name="VTODO"/>
    </c:comp-filter>
  </c:filter>
</c:calendar-query>`,
      },
    );
    expect(vtodoRes.status).toBe(207);
    expect(await vtodoRes.text()).not.toContain("<d:response>");

    // ETag-only addressbook-query omits <card:address-data>
    await calRepo.upsertContactCard({
      addressBookId: primaryBook.id,
      uid: "bob-query@tower.local",
      fullName: "Bob Query",
      email: "bob@example.com",
      rawVcard:
        "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:bob-query@tower.local\r\nFN:Bob Query\r\nEND:VCARD\r\n",
    });
    const cardQueryRes = await api.request(
      `https://tower.example.com/dav/addressbooks/${primaryBook.id}/`,
      {
        method: "REPORT",
        headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
        body: `<?xml version="1.0" encoding="utf-8"?>
<card:addressbook-query xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:prop><d:getetag/></d:prop>
</card:addressbook-query>`,
      },
    );
    expect(cardQueryRes.status).toBe(207);
    const cardQueryXml = await cardQueryRes.text();
    expect(cardQueryXml).toContain("bob-query%40tower.local.vcf");
    expect(cardQueryXml).not.toContain("<card:address-data>");
  });
});
