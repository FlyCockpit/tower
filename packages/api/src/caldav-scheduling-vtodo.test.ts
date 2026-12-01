import { generateKey256, resolveKekRing, sealAesGcm, sha256Hex } from "@tower/core";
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

async function setupSchedulingVtodoEnv(extraEnv: Partial<TowerEnvBindings> = {}) {
  const db = createLocalD1Database({ migrate: true });
  await seedDemoWorkspace(db);
  const kekSecret = "tower-test-kek-primary-secret-2026-abcdef";
  const api = createTowerApi(
    () =>
      ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: kekSecret,
        ...extraEnv,
      }) as unknown as TowerEnvBindings,
    {
      db,
      seedDemo: false,
    },
  );

  const authRepo = new AuthRepository(db);
  const calRepo = new CalendarMeetingRepository(db);

  const calendars = await calRepo.listCalendars("usr_demo_admin");
  const primaryCal = calendars[0];
  if (!primaryCal) throw new Error("Expected seeded primary calendar");

  const adminPass = "devpass_sched_admin_123456";
  await authRepo.createApiKey({
    userId: "usr_demo_admin",
    name: "Admin Scheduling DAV",
    kind: "device_password",
    prefix: "dev_sa",
    secretHash: await sha256Hex(adminPass),
    scopes: ["dav:access", "calendar:read", "calendar:write"],
    collectionGrants: {
      [primaryCal.id]: "write",
    },
  });

  const teammate = await authRepo.createUser({
    email: "teammate@demo.tower.local",
    displayName: "Teammate User",
    role: "user",
    passwordHash: "unused",
  });
  const teammateCal = await calRepo.createCalendar({
    ownerUserId: teammate.id,
    name: "Teammate Primary",
    timezone: "UTC",
  });
  const teammatePass = "devpass_sched_team_123456";
  await authRepo.createApiKey({
    userId: teammate.id,
    name: "Teammate Scheduling DAV",
    kind: "device_password",
    prefix: "dev_st",
    secretHash: await sha256Hex(teammatePass),
    scopes: ["dav:access", "calendar:read", "calendar:write"],
    collectionGrants: {
      [teammateCal.id]: "write",
    },
  });

  return {
    db,
    api,
    authRepo,
    calRepo,
    kekSecret,
    primaryCal,
    teammate,
    teammateCal,
    adminAuth: basicAuth("admin@demo.tower.local", adminPass),
    teammateAuth: basicAuth(teammate.email, teammatePass),
  };
}

describe("Lane A2: RFC 6638 CalDAV Scheduling, Full VTODO Support & MCP Transcript Search", () => {
  it("advertises calendar-auto-schedule + POST in OPTIONS, principal schedule URLs on /dav/, and inbox/outbox resourcetypes", async () => {
    const { api, adminAuth, primaryCal } = await setupSchedulingVtodoEnv();

    // 1. OPTIONS exposes calendar-auto-schedule and Allow: POST
    const optRes = await api.request("https://tower.example.com/dav/", { method: "OPTIONS" });
    expect(optRes.status).toBe(200);
    const davHeader = optRes.headers.get("DAV") ?? "";
    const allowHeader = optRes.headers.get("Allow") ?? "";
    expect(davHeader).toContain("calendar-auto-schedule");
    expect(davHeader).toContain("calendar-access");
    expect(allowHeader.split(",").map((s) => s.trim())).toContain("POST");

    // 2. Principal /dav/ PROPFIND advertises calendar-user-address-set, schedule-inbox-URL, schedule-outbox-URL
    const principalRes = await api.request("https://tower.example.com/dav/", {
      method: "PROPFIND",
      headers: { Authorization: adminAuth, Depth: "0" },
    });
    expect(principalRes.status).toBe(207);
    const principalXml = await principalRes.text();
    expect(principalXml).toContain(
      "<c:calendar-user-address-set><d:href>mailto:admin@tower.local</d:href></c:calendar-user-address-set>",
    );
    expect(principalXml).toContain(
      "<c:schedule-inbox-URL><d:href>/dav/calendars/inbox/</d:href></c:schedule-inbox-URL>",
    );
    expect(principalXml).toContain(
      "<c:schedule-outbox-URL><d:href>/dav/calendars/outbox/</d:href></c:schedule-outbox-URL>",
    );

    // 3. Calendar home PROPFIND advertises BOTH VEVENT and VTODO in supported-calendar-component-set
    const calsRes = await api.request("https://tower.example.com/dav/calendars/", {
      method: "PROPFIND",
      headers: { Authorization: adminAuth, Depth: "1" },
    });
    expect(calsRes.status).toBe(207);
    const calsXml = await calsRes.text();
    expect(calsXml).toContain(
      '<c:supported-calendar-component-set><c:comp name="VEVENT"/><c:comp name="VTODO"/></c:supported-calendar-component-set>',
    );
    expect(calsXml).toContain(`/dav/calendars/${encodeURIComponent(primaryCal.id)}/`);

    // 4. PROPFIND on /dav/calendars/inbox/ and /dav/calendars/outbox/
    const inboxRes = await api.request("https://tower.example.com/dav/calendars/inbox/", {
      method: "PROPFIND",
      headers: { Authorization: adminAuth, Depth: "0" },
    });
    expect(inboxRes.status).toBe(207);
    const inboxXml = await inboxRes.text();
    expect(inboxXml).toContain("<d:collection/><c:schedule-inbox/>");

    const outboxRes = await api.request("https://tower.example.com/dav/calendars/outbox/", {
      method: "PROPFIND",
      headers: { Authorization: adminAuth, Depth: "0" },
    });
    expect(outboxRes.status).toBe(207);
    const outboxXml = await outboxRes.text();
    expect(outboxXml).toContain("<d:collection/><c:schedule-outbox/>");

    // 5. OPTIONS on inbox and outbox both return DAV compliance headers
    const outboxOpt = await api.request("https://tower.example.com/dav/calendars/outbox/", {
      method: "OPTIONS",
    });
    expect(outboxOpt.status).toBe(200);
    expect(outboxOpt.headers.get("DAV")).toContain("calendar-auto-schedule");
  });

  it("handles POST /dav/calendars/outbox/ VFREEBUSY queries (busy slots for Tower user, 3.7 for unknown) and Schedule-Tag + RSVPs on VEVENT PUT/DELETE", async () => {
    const { api, calRepo, primaryCal, teammate, teammateCal, adminAuth, teammateAuth } =
      await setupSchedulingVtodoEnv();

    // Seed a busy event on teammate's primary calendar and a private-calendar event that must NOT leak
    await calRepo.createEvent({
      calendarId: teammateCal.id,
      ownerUserId: teammate.id,
      uid: "teammate-busy-slot@tower.local",
      title: "Confidential Board Sync",
      startsAt: "2026-12-22T14:00:00.000Z",
      endsAt: "2026-12-22T15:30:00.000Z",
    });

    const teammatePrivateCal = await calRepo.createCalendar({
      ownerUserId: teammate.id,
      name: "Personal Private",
      defaultPrivacy: "private",
    });
    await calRepo.createEvent({
      calendarId: teammatePrivateCal.id,
      ownerUserId: teammate.id,
      uid: "teammate-private-cal-slot@tower.local",
      title: "Private Doctor Visit",
      startsAt: "2026-12-22T17:00:00.000Z",
      endsAt: "2026-12-22T18:00:00.000Z",
    });

    // 1. POST /dav/calendars/outbox/ with METHOD:REQUEST VFREEBUSY for Tower user + unknown external address
    const vfbReq = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//Apple Inc.//macOS 15.0//EN",
      "METHOD:REQUEST",
      "BEGIN:VFREEBUSY",
      "UID:vfb-query-2026-1@tower.local",
      "DTSTAMP:20261201T000000Z",
      "DTSTART:20261222T000000Z",
      "DTEND:20261223T000000Z",
      "ORGANIZER:mailto:admin@tower.local",
      `ATTENDEE:mailto:${teammate.email}`,
      "ATTENDEE:mailto:nobody@unknown-external.example",
      "END:VFREEBUSY",
      "END:VCALENDAR",
      "",
    ].join("\r\n");

    const fbPost = await api.request("https://tower.example.com/dav/calendars/outbox/", {
      method: "POST",
      headers: {
        Authorization: adminAuth,
        "Content-Type": "text/calendar; charset=utf-8",
      },
      body: vfbReq,
    });
    expect(fbPost.status).toBe(200);
    expect(fbPost.headers.get("Content-Type")).toContain("application/xml");
    const fbXml = await fbPost.text();
    expect(fbXml).toContain("<c:schedule-response");
    expect(fbXml).toContain(`<d:href>mailto:${teammate.email}</d:href>`);
    expect(fbXml).toContain("<c:request-status>2.0;Success</c:request-status>");
    expect(fbXml).toContain("BEGIN:VFREEBUSY");
    expect(fbXml).toContain("FREEBUSY;FBTYPE=BUSY:20261222T140000Z/20261222T153000Z");
    // Must NOT leak event titles or unshared defaultPrivacy='private' calendar slots
    expect(fbXml).not.toContain("Confidential Board Sync");
    expect(fbXml).not.toContain("20261222T170000Z/20261222T180000Z");
    // Unknown recipient returns 3.7;Invalid calendar user
    expect(fbXml).toContain("<d:href>mailto:nobody@unknown-external.example</d:href>");
    expect(fbXml).toContain("<c:request-status>3.7;Invalid calendar user</c:request-status>");

    // 2. CalDAV PUT of VEVENT with attendee emits Schedule-Tag, records RSVP, and shows in attendee's inbox
    const invitedEventUrl = `https://tower.example.com/dav/calendars/${primaryCal.id}/kickoff-invite.ics`;
    const inviteIcs = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//Tower Test//EN",
      "BEGIN:VEVENT",
      "UID:kickoff-invite@tower.local",
      "DTSTAMP:20261201T000000Z",
      "DTSTART:20261224T100000Z",
      "DTEND:20261224T110000Z",
      "SUMMARY:Q1 Kickoff Invite",
      "ORGANIZER:mailto:admin@tower.local",
      `ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:${teammate.email}`,
      "END:VEVENT",
      "END:VCALENDAR",
      "",
    ].join("\r\n");

    const putEv = await api.request(invitedEventUrl, {
      method: "PUT",
      headers: {
        Authorization: adminAuth,
        "Content-Type": "text/calendar; charset=utf-8",
      },
      body: inviteIcs,
    });
    expect(putEv.status).toBe(201);
    const evEtag = putEv.headers.get("ETag") ?? "";
    expect(evEtag).toBeTruthy();
    expect(putEv.headers.get("Schedule-Tag")).toBe(evEtag);

    // Teammate's schedule-inbox lists the pending invitation
    const teammateInbox = await api.request("https://tower.example.com/dav/calendars/inbox/", {
      method: "PROPFIND",
      headers: { Authorization: teammateAuth, Depth: "1" },
    });
    expect(teammateInbox.status).toBe(207);
    const teammateInboxXml = await teammateInbox.text();
    expect(teammateInboxXml).toContain("kickoff-invite%40tower.local.ics");

    // 3. POST /dav/calendars/outbox/ with VEVENT METHOD:REPLY updates RSVP to accepted
    const replyIcs = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "METHOD:REPLY",
      "BEGIN:VEVENT",
      "UID:kickoff-invite@tower.local",
      "DTSTAMP:20261201T010000Z",
      "DTSTART:20261224T100000Z",
      "DTEND:20261224T110000Z",
      "SUMMARY:Q1 Kickoff Invite",
      "ORGANIZER:mailto:admin@tower.local",
      `ATTENDEE;PARTSTAT=ACCEPTED:mailto:${teammate.email}`,
      "END:VEVENT",
      "END:VCALENDAR",
      "",
    ].join("\r\n");
    const replyRes = await api.request("https://tower.example.com/dav/calendars/outbox/", {
      method: "POST",
      headers: {
        Authorization: teammateAuth,
        "Content-Type": "text/calendar; charset=utf-8",
      },
      body: replyIcs,
    });
    expect(replyRes.status).toBe(200);
    const replyXml = await replyRes.text();
    expect(replyXml).toContain("<c:request-status>2.0;Success</c:request-status>");

    const savedEv = await calRepo.getEventByUid(primaryCal.id, "kickoff-invite@tower.local");
    expect(savedEv).not.toBeNull();
    const rsvps = await calRepo.listRsvps(savedEv?.id ?? "");
    expect(rsvps.find((r) => r.attendeeEmail === teammate.email)?.status).toBe("accepted");

    // 4. DELETE scheduled VEVENT emits Schedule-Tag and succeeds cleanly without outbound queue bound
    const delEv = await api.request(invitedEventUrl, {
      method: "DELETE",
      headers: { Authorization: adminAuth },
    });
    expect(delEv.status).toBe(204);
    expect(delEv.headers.get("Schedule-Tag")).toBe(evEtag);
  });

  it("supports full CalDAV VTODO lifecycle (lossless PUT/GET/304, If-None-Match:*, If-Match, PROPFIND, comp-filter isolation, multiget, DELETE -> RFC 6578 tombstone)", async () => {
    const { api, calRepo, primaryCal, adminAuth } = await setupSchedulingVtodoEnv();

    // Seed a regular VEVENT alongside our VTODO to verify comp-filter separation
    await calRepo.createEvent({
      calendarId: primaryCal.id,
      ownerUserId: "usr_demo_admin",
      uid: "coexisting-vevent@tower.local",
      title: "Coexisting VEVENT",
      startsAt: "2026-12-26T10:00:00.000Z",
      endsAt: "2026-12-26T11:00:00.000Z",
    });

    const richVtodoIcs = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//Apple Inc.//Reminders 15.0//EN",
      "BEGIN:VTODO",
      "UID:apple-reminder-ship-q4@tower.local",
      "DTSTAMP:20261201T000000Z",
      "SUMMARY:Ship Q4 Security Audit",
      "DESCRIPTION:Finalize SOC2 evidence binder",
      "STATUS:IN-PROCESS",
      "PRIORITY:1",
      "PERCENT-COMPLETE:45",
      "DUE;TZID=America/New_York:20261228T170000",
      "X-APPLE-SORT-ORDER:100",
      "BEGIN:VALARM",
      "ACTION:DISPLAY",
      "TRIGGER:-PT30M",
      "DESCRIPTION:Security audit due in 30m",
      "END:VALARM",
      "END:VTODO",
      "END:VCALENDAR",
      "",
    ].join("\r\n");

    const taskUrl = `https://tower.example.com/dav/calendars/${primaryCal.id}/apple-reminder-ship-q4.ics`;

    // 1. PUT VTODO with If-None-Match: * -> 201 Created + ETag
    const put1 = await api.request(taskUrl, {
      method: "PUT",
      headers: {
        Authorization: adminAuth,
        "Content-Type": "text/calendar; charset=utf-8",
        "If-None-Match": "*",
      },
      body: richVtodoIcs,
    });
    expect(put1.status).toBe(201);
    const etag1 = put1.headers.get("ETag") ?? "";
    expect(etag1).toBeTruthy();

    // 2. Duplicate PUT with If-None-Match: * -> 412 Precondition Failed
    const dupPut = await api.request(taskUrl, {
      method: "PUT",
      headers: {
        Authorization: adminAuth,
        "Content-Type": "text/calendar; charset=utf-8",
        "If-None-Match": "*",
      },
      body: richVtodoIcs,
    });
    expect(dupPut.status).toBe(412);

    // Verify structured fields stored in DB
    const storedTask = await calRepo.getTaskByDavHref(primaryCal.id, "apple-reminder-ship-q4.ics");
    expect(storedTask).not.toBeNull();
    expect(storedTask?.summary).toBe("Ship Q4 Security Audit");
    expect(storedTask?.status).toBe("IN-PROCESS");
    expect(storedTask?.priority).toBe(1);
    expect(storedTask?.percentComplete).toBe(45);
    expect(storedTask?.timezone).toBe("America/New_York");
    expect(storedTask?.dueAt).toBe("2026-12-28T22:00:00.000Z");

    // 3. GET lossless round-trip (VALARM, DUE;TZID, PERCENT-COMPLETE, X-APPLE-*)
    const getRes = await api.request(taskUrl, {
      headers: { Authorization: adminAuth },
    });
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get("ETag")).toBe(etag1);
    const getBody = await getRes.text();
    expect(getBody).toBe(richVtodoIcs);
    expect(getBody).toContain("BEGIN:VALARM");
    expect(getBody).toContain("DUE;TZID=America/New_York:20261228T170000");
    expect(getBody).toContain("PERCENT-COMPLETE:45");

    // 4. GET with matching If-None-Match -> 304 Not Modified
    const notModRes = await api.request(taskUrl, {
      headers: { Authorization: adminAuth, "If-None-Match": etag1 },
    });
    expect(notModRes.status).toBe(304);
    expect(notModRes.headers.get("ETag")).toBe(etag1);

    // 5. PUT update with multi-ETag If-Match -> 204
    const updatedVtodoIcs = richVtodoIcs
      .replace("PERCENT-COMPLETE:45", "PERCENT-COMPLETE:100")
      .replace("STATUS:IN-PROCESS", "STATUS:COMPLETED");
    const putUpdate = await api.request(taskUrl, {
      method: "PUT",
      headers: {
        Authorization: adminAuth,
        "Content-Type": "text/calendar; charset=utf-8",
        "If-Match": `"stale-a", ${etag1}, "stale-b"`,
      },
      body: updatedVtodoIcs,
    });
    expect(putUpdate.status).toBe(204);
    const etag2 = putUpdate.headers.get("ETag") ?? "";
    expect(etag2).toBeTruthy();
    expect(etag2).not.toBe(etag1);

    // 6. PROPFIND Depth 1 lists VTODO alongside VEVENT
    const propfind1 = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      {
        method: "PROPFIND",
        headers: { Authorization: adminAuth, Depth: "1" },
      },
    );
    expect(propfind1.status).toBe(207);
    const propfind1Xml = await propfind1.text();
    expect(propfind1Xml).toContain("/apple-reminder-ship-q4.ics");
    expect(propfind1Xml).toContain("/coexisting-vevent%40tower.local.ics");

    // 7. calendar-query with comp-filter name="VTODO" returns ONLY VTODOs
    const vtodoOnlyRes = await api.request(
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
    expect(vtodoOnlyRes.status).toBe(207);
    const vtodoOnlyXml = await vtodoOnlyRes.text();
    expect(vtodoOnlyXml).toContain("/apple-reminder-ship-q4.ics");
    expect(vtodoOnlyXml).toContain("PERCENT-COMPLETE:100");
    expect(vtodoOnlyXml).not.toContain("coexisting-vevent");
    expect(vtodoOnlyXml).not.toContain("BEGIN:VEVENT");

    // 8. calendar-query with comp-filter name="VEVENT" returns ONLY VEVENTs
    const veventOnlyRes = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      {
        method: "REPORT",
        headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
        body: `<?xml version="1.0" encoding="utf-8"?>
<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop><d:getetag/><c:calendar-data/></d:prop>
  <c:filter>
    <c:comp-filter name="VCALENDAR">
      <c:comp-filter name="VEVENT"/>
    </c:comp-filter>
  </c:filter>
</c:calendar-query>`,
      },
    );
    expect(veventOnlyRes.status).toBe(207);
    const veventOnlyXml = await veventOnlyRes.text();
    expect(veventOnlyXml).toContain("Coexisting VEVENT");
    expect(veventOnlyXml).not.toContain("apple-reminder-ship-q4");
    expect(veventOnlyXml).not.toContain("BEGIN:VTODO");

    // 9. calendar-multiget fetches VTODO by href
    const multigetRes = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      {
        method: "REPORT",
        headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
        body: `<?xml version="1.0" encoding="utf-8"?>
<c:calendar-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop><d:getetag/><c:calendar-data/></d:prop>
  <d:href>/dav/calendars/${primaryCal.id}/apple-reminder-ship-q4.ics</d:href>
</c:calendar-multiget>`,
      },
    );
    expect(multigetRes.status).toBe(207);
    const multigetXml = await multigetRes.text();
    expect(multigetXml).toContain("Ship Q4 Security Audit");

    // 10. Initial sync-collection captures VTODO + token; DELETE VTODO emits 404 tombstone on delta sync!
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
    const initSyncXml = await initSync.text();
    expect(initSyncXml).toContain("/apple-reminder-ship-q4.ics");
    const syncToken1 = /<d:sync-token>([^<]+)<\/d:sync-token>/.exec(initSyncXml)?.[1] ?? "";
    expect(syncToken1).toBeTruthy();

    const delTask = await api.request(taskUrl, {
      method: "DELETE",
      headers: { Authorization: adminAuth, "If-Match": etag2 },
    });
    expect(delTask.status).toBe(204);

    const deltaSync = await api.request(
      `https://tower.example.com/dav/calendars/${primaryCal.id}/`,
      {
        method: "REPORT",
        headers: { Authorization: adminAuth, "Content-Type": "application/xml; charset=utf-8" },
        body: `<?xml version="1.0" encoding="utf-8"?>
<d:sync-collection xmlns:d="DAV:">
  <d:sync-token>${syncToken1}</d:sync-token>
  <d:sync-level>1</d:sync-level>
  <d:prop><d:getetag/></d:prop>
</d:sync-collection>`,
      },
    );
    expect(deltaSync.status).toBe(207);
    const deltaSyncXml = await deltaSync.text();
    expect(deltaSyncXml).toContain(
      `<d:href>/dav/calendars/${encodeURIComponent(primaryCal.id)}/apple-reminder-ship-q4.ics</d:href>`,
    );
    expect(deltaSyncXml).toContain("<d:status>HTTP/1.1 404 Not Found</d:status>");
  });

  it("exposes MCP search_meeting_transcripts with decrypted excerpts, transcriptionGloballyEnabled status, and strict authorization", async () => {
    const { api, authRepo, calRepo, kekSecret, teammate } = await setupSchedulingVtodoEnv({
      TOWER_ENABLE_TRANSCRIPTION: "false",
    });

    const outsider = await authRepo.createUser({
      email: "outsider@demo.tower.local",
      displayName: "Outsider User",
      role: "user",
      passwordHash: "unused",
    });

    const adminMcpKey = "tk_admin_transcript_secret_123456";
    await authRepo.createApiKey({
      userId: "usr_demo_admin",
      name: "Admin MCP Key",
      kind: "agent_api_key",
      prefix: "tk_ad",
      secretHash: await sha256Hex(adminMcpKey),
      scopes: ["mcp:access", "meetings:read"],
    });

    const teammateMcpKey = "tk_team_transcript_secret_123456";
    await authRepo.createApiKey({
      userId: teammate.id,
      name: "Teammate MCP Key",
      kind: "agent_api_key",
      prefix: "tk_tm",
      secretHash: await sha256Hex(teammateMcpKey),
      scopes: ["mcp:access", "meetings:read"],
    });

    const outsiderMcpKey = "tk_out_transcript_secret_123456";
    await authRepo.createApiKey({
      userId: outsider.id,
      name: "Outsider MCP Key",
      kind: "agent_api_key",
      prefix: "tk_ou",
      secretHash: await sha256Hex(outsiderMcpKey),
      scopes: ["mcp:access", "meetings:read"],
    });

    const noScopeMcpKey = "tk_noscope_transcript_secret_123456";
    await authRepo.createApiKey({
      userId: teammate.id,
      name: "No Meetings Scope MCP Key",
      kind: "agent_api_key",
      prefix: "tk_ns",
      secretHash: await sha256Hex(noScopeMcpKey),
      scopes: ["mcp:access", "calendar:read"],
    });

    const callMcp = (token: string, method: string, params?: Record<string, unknown>) =>
      api.request("https://tower.example.com/mcp", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "MCP-Protocol-Version": "2025-06-18",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method,
          ...(params ? { params } : {}),
        }),
      });

    // 1. tools/list advertises search_meeting_transcripts as read-only
    const listRes = await callMcp(adminMcpKey, "tools/list");
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      result: { tools: Array<{ name: string; annotations: { readOnlyHint: boolean } }> };
    };
    const searchTool = listJson.result.tools.find((t) => t.name === "search_meeting_transcripts");
    expect(searchTool).toBeDefined();
    expect(searchTool?.annotations.readOnlyHint).toBe(true);

    // 2. When global transcription is disabled and no transcripts exist -> clean empty response with transcriptionGloballyEnabled: false
    const emptyRes = await callMcp(adminMcpKey, "tools/call", {
      name: "search_meeting_transcripts",
      arguments: { query: "roadmap" },
    });
    expect(emptyRes.status).toBe(200);
    const emptyBody = (await emptyRes.json()) as {
      result: { content: Array<{ text: string }> };
    };
    const emptyData = JSON.parse(emptyBody.result.content[0]?.text ?? "{}") as {
      matches: unknown[];
      transcriptionGloballyEnabled: boolean;
    };
    expect(emptyData.matches).toEqual([]);
    expect(emptyData.transcriptionGloballyEnabled).toBe(false);

    // 3. Missing meetings:read scope is denied with 403 / -32003
    const deniedScopeRes = await callMcp(noScopeMcpKey, "tools/call", {
      name: "search_meeting_transcripts",
      arguments: { query: "roadmap" },
    });
    expect(deniedScopeRes.status).toBe(403);
    const deniedScopeJson = (await deniedScopeRes.json()) as {
      error: { code: number; message: string };
    };
    expect(deniedScopeJson.error.code).toBe(-32003);

    // 4. Create a meeting hosted by admin, attended by teammate, with an AES-GCM encrypted transcript
    const meeting = await calRepo.createMeetingRoom({
      title: "Q4 Architecture Review",
      hostUserId: "usr_demo_admin",
      recordingEnabled: true,
      transcriptionEnabled: true,
    });
    await calRepo.joinMeetingParticipant({
      meetingId: meeting.id,
      userId: teammate.id,
      displayName: teammate.displayName,
      role: "participant",
      admissionState: "admitted",
    });

    const rec = await calRepo.createMeetingRecording({
      meetingId: meeting.id,
      status: "ready",
      transcriptStatus: "pending",
      createdByUserId: "usr_demo_admin",
    });

    const ring = await resolveKekRing({ TOWER_KEK_PRIMARY: kekSecret });
    if (!ring.primary) throw new Error("Expected primary KEK");
    const transcriptDek = generateKey256();
    const wrappedDek = await sealAesGcm(
      ring.primary,
      "kek_v1",
      transcriptDek,
      `meeting_transcript_dek:${meeting.id}:${rec.id}`,
    );
    const sealedTranscript = await sealAesGcm(
      transcriptDek,
      "tdek_v1",
      "We agreed to ship the CalDAV auto-schedule milestone before December 15 and enable Whisper transcripts opt-in per room.",
      `meeting_transcript_text:${meeting.id}:${rec.id}`,
    );

    await calRepo.updateMeetingRecording(rec.id, {
      transcriptStatus: "ready",
      transcriptDekWrapped: JSON.stringify(wrappedDek),
      transcriptTextEncrypted: JSON.stringify(sealedTranscript),
      transcriptLanguage: "en",
    });

    // 5. Authorized attendee (teammate) receives decrypted matching excerpt (case-insensitive query)
    const teamSearchRes = await callMcp(teammateMcpKey, "tools/call", {
      name: "search_meeting_transcripts",
      arguments: { query: "WHISPER TRANSCRIPTS", limit: 5 },
    });
    expect(teamSearchRes.status).toBe(200);
    const teamSearchBody = (await teamSearchRes.json()) as {
      result: { content: Array<{ text: string }> };
    };
    const teamSearchData = JSON.parse(teamSearchBody.result.content[0]?.text ?? "{}") as {
      matches: Array<{
        recordingId: string;
        meetingId: string;
        meetingTitle: string;
        startedAt: string;
        language: string | null;
        excerpt: string;
      }>;
    };
    expect(teamSearchData.matches).toHaveLength(1);
    expect(teamSearchData.matches[0]?.recordingId).toBe(rec.id);
    expect(teamSearchData.matches[0]?.meetingId).toBe(meeting.id);
    expect(teamSearchData.matches[0]?.meetingTitle).toBe("Q4 Architecture Review");
    expect(teamSearchData.matches[0]?.language).toBe("en");
    expect(teamSearchData.matches[0]?.excerpt).toContain("Whisper transcripts");

    // 6. Unauthorized outsider (not host, not attendee, not admin) gets 0 matches
    const outsiderSearchRes = await callMcp(outsiderMcpKey, "tools/call", {
      name: "search_meeting_transcripts",
      arguments: { query: "Whisper transcripts" },
    });
    expect(outsiderSearchRes.status).toBe(200);
    const outsiderSearchBody = (await outsiderSearchRes.json()) as {
      result: { content: Array<{ text: string }> };
    };
    const outsiderSearchData = JSON.parse(outsiderSearchBody.result.content[0]?.text ?? "{}") as {
      matches: unknown[];
    };
    expect(outsiderSearchData.matches).toHaveLength(0);
  });
});
