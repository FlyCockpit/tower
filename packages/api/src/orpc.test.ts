import { ORPCError } from "@orpc/server";
import type { TowerRouterClient } from "@tower/contracts";
import { deriveKekKey, hashPassword, sealAesGcm, WHISPER_TRANSCRIPTION_MODEL } from "@tower/core";
import {
  AuthRepository,
  CalendarMeetingRepository,
  createLocalD1Database,
  EncryptedObjectStore,
  generateStorageDek,
  MailRepository,
  MemoryR2Bucket,
  seedDemoWorkspace,
} from "@tower/db";
import { describe, expect, it } from "vitest";
import {
  createTowerApi,
  isReservedBackendPath,
  RESERVED_BACKEND_PREFIXES,
  ROUTE_POLICY_MANIFEST,
} from "./index.ts";

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) throw new Error(`Missing tower_session cookie in: ${setCookie}`);
  return match[1];
}

/**
 * Strongly-typed `TowerRouterClient` proxy backed by real HTTP requests to `/rpc/*`
 * speaking the standard oRPC fetch wire protocol (`{ json }` envelopes and `ORPCError` errors).
 */
function createHttpOrpcClient(options: {
  baseUrl: string;
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  headers?: () => Record<string, string>;
}): TowerRouterClient {
  const makeProxy = (path: string[]): unknown =>
    new Proxy(() => {}, {
      get(_target, prop) {
        if (typeof prop !== "string" || prop === "then") return undefined;
        return makeProxy([...path, prop]);
      },
      async apply(_target, _thisArg, args) {
        const input = args[0];
        const url = `${options.baseUrl.replace(/\/+$/, "")}/${path.join("/")}`;
        const res = await options.fetch(url, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(options.headers ? options.headers() : {}),
          },
          body: JSON.stringify(input === undefined ? {} : { json: input }),
        });
        const text = await res.text();
        let parsed: Record<string, unknown> | null = null;
        try {
          parsed = text ? (JSON.parse(text) as Record<string, unknown>) : null;
        } catch {
          parsed = null;
        }
        const payload =
          parsed && "json" in parsed && typeof parsed.json === "object" && parsed.json !== null
            ? (parsed.json as Record<string, unknown>)
            : parsed;

        if (!res.ok) {
          const code =
            typeof payload?.code === "string" ? payload.code : `HTTP_${String(res.status)}`;
          const message =
            typeof payload?.message === "string"
              ? payload.message
              : typeof payload?.error === "string"
                ? payload.error
                : res.statusText;
          throw new ORPCError(code, {
            status: res.status,
            message,
            data: payload?.data,
            defined: Boolean(payload?.defined),
          });
        }
        return parsed && "json" in parsed ? parsed.json : parsed;
      },
    });

  return makeProxy([]) as TowerRouterClient;
}

describe("@tower/api Track 2 — oRPC Contracts, /rpc/*, /api/v2/* & OpenAPI 3.1.1", () => {
  it("reserves /rpc and /api/v2 backend paths and registers explicit zero-wildcard manifest entries", () => {
    expect(RESERVED_BACKEND_PREFIXES).toContain("/rpc");
    expect(RESERVED_BACKEND_PREFIXES).toContain("/api/v2/");
    expect(isReservedBackendPath("/rpc")).toBe(true);
    expect(isReservedBackendPath("/rpc/system/health")).toBe(true);
    expect(isReservedBackendPath("/rpc-docs")).toBe(false);
    expect(isReservedBackendPath("/api/v2")).toBe(true);
    expect(isReservedBackendPath("/api/v2/system/health")).toBe(true);

    const registered = new Set(ROUTE_POLICY_MANIFEST.map((r) => `${r.method} ${r.path}`));
    const requiredManifestRoutes = [
      "GET /api/v1/rpc/openapi.json",
      "GET /api/v2/system/health",
      "GET /api/v2/workspace/overview",
      "GET /api/v2/mail/messages/:id",
      "PATCH /api/v2/mail/messages/:id",
      "POST /api/v2/mail/messages/bulk",
      "GET /api/v2/mail/drafts",
      "POST /api/v2/mail/drafts",
      "DELETE /api/v2/mail/drafts/:id",
      "POST /api/v2/contacts/address-books",
      "PATCH /api/v2/contacts/address-books/:id",
      "DELETE /api/v2/contacts/address-books/:id",
      "POST /api/v2/contacts/address-books/:bookId/cards",
      "PATCH /api/v2/contacts/address-books/:bookId/cards/:cardId",
      "DELETE /api/v2/contacts/address-books/:bookId/cards/:cardId",
      "GET /api/v2/contacts/personal",
      "POST /api/v2/calendar/calendars",
      "PATCH /api/v2/calendar/calendars/:id",
      "DELETE /api/v2/calendar/calendars/:id",
      "POST /api/v2/calendar/events",
      "PATCH /api/v2/calendar/events/:id",
      "DELETE /api/v2/calendar/events/:id",
      "GET /api/v2/calendar/tasks",
      "POST /api/v2/calendar/tasks",
      "PATCH /api/v2/calendar/tasks/:id",
      "DELETE /api/v2/calendar/tasks/:id",
      "GET /api/v2/meetings/capabilities",
      "POST /api/v2/meetings/rooms",
      "GET /api/v2/meetings/rooms/:id/participants",
      "POST /api/v2/meetings/rooms/:id/moderate",
      "GET /api/v2/meetings/rooms/:id/recordings",
      "GET /api/v2/meetings/rooms/:id/recordings/:recordingId/transcript",
      "POST /api/v2/meetings/rooms/:id/recordings/:recordingId/transcribe",
      "POST /api/v2/chat/channels",
      "GET /api/v2/chat/channels/:channelId/messages",
      "POST /api/v2/chat/channels/:channelId/messages",
      "POST /api/v2/agents",
      "GET /api/v2/agents/:agentId/keys",
    ];
    for (const routeKey of requiredManifestRoutes) {
      expect(registered.has(routeKey), `Missing manifest entry ${routeKey}`).toBe(true);
    }

    for (const route of ROUTE_POLICY_MANIFEST) {
      for (const scope of route.scopes) {
        expect(scope).not.toContain("*");
      }
    }
  });

  it("serves typed oRPC procedures over /rpc/* with strict auth, CSRF checks, and full CRUD mutations", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const calRepo = new CalendarMeetingRepository(db);
    const user = await authRepo.createUser({
      email: "orpc-admin@tower.local",
      displayName: "oRPC Admin",
      passwordHash: await hashPassword("OrpcStrongPass!2026"),
      role: "super_admin",
    });

    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: "orpc-test-kek-material-0123456789",
      }),
      { db },
    );

    // 1. Unauthenticated client: health succeeds, protected procedures throw typed ORPCError UNAUTHORIZED (401)
    const anonClient = createHttpOrpcClient({
      baseUrl: "https://tower.example.com/rpc",
      fetch: (url, init) => Promise.resolve(api.request(url, init)),
    });

    const health = await anonClient.system.health();
    expect(health.status).toBe("ok");
    expect(health.service).toBe("flycockpit-tower");
    expect(health.runtime).toBe("cloudflare-workers");
    expect(health.d1Bound).toBe(true);
    expect(typeof health.r2MailBound).toBe("boolean");
    expect(typeof health.realtimeConfigured).toBe("boolean");
    expect(typeof health.realtimeWs).toBe("boolean");
    expect(typeof health.timestamp).toBe("string");

    let caughtErr: unknown = null;
    try {
      await anonClient.mail.folders.list();
    } catch (err) {
      caughtErr = err;
    }
    expect(caughtErr).toBeInstanceOf(ORPCError);
    expect((caughtErr as ORPCError<string, unknown>).code).toBe("UNAUTHORIZED");
    expect((caughtErr as ORPCError<string, unknown>).status).toBe(401);

    // 2. Authenticate via session login and provision a primary mailbox for the test user
    const mailRepo = new MailRepository(db);
    const domain = (await mailRepo.listDomains())[0];
    expect(domain).toBeDefined();
    const mailbox = await mailRepo.createMailbox({
      domainId: domain?.id ?? "",
      localPart: "orpc-admin",
      displayName: "oRPC Admin",
      ownerUserId: user.id,
    });

    const seededMsg = await mailRepo.createMessage({
      mailboxId: mailbox.id,
      direction: "inbound",
      status: "received",
      fromAddress: "sender@example.org",
      fromName: "Sender",
      to: ["orpc-admin@tower.local"],
      subject: "oRPC Message Test",
      textBody: "Hello from oRPC mail test",
      read: false,
      starred: false,
    });

    const loginRes = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: user.email, password: "OrpcStrongPass!2026" }),
    });
    expect(loginRes.status).toBe(200);
    const cookie = extractSessionCookie(loginRes);

    // 3. Cross-origin cookie POST to /rpc/* is blocked by CSRF middleware (403)
    const csrfBlocked = await api.request(
      "https://tower.example.com/rpc/contacts/addressBooks/create",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          Origin: "https://evil.example.org",
        },
        body: JSON.stringify({ json: { name: "Evil Book" } }),
      },
    );
    expect(csrfBlocked.status).toBe(403);
    expect(((await csrfBlocked.json()) as { code?: string }).code).toBe("CSRF_ORIGIN_MISMATCH");

    // 4. Authenticated same-origin typed client exercises every workspace domain
    const authedClient = createHttpOrpcClient({
      baseUrl: "https://tower.example.com/rpc",
      fetch: (url, init) => Promise.resolve(api.request(url, init)),
      headers: () => ({
        Cookie: cookie,
        Origin: "https://tower.example.com",
      }),
    });

    const overview = await authedClient.workspace.overview();
    expect(overview.user.email).toBe(user.email);
    expect(Array.isArray(overview.folders)).toBe(true);
    expect(Array.isArray(overview.domains)).toBe(true);
    expect(typeof overview.unreadCount).toBe("number");
    expect(typeof overview.mailSetupIncomplete).toBe("boolean");

    // ---- Mail: folders, domains, messages get/update/bulk, drafts CRUD ----
    const foldersRes = await authedClient.mail.folders.list();
    expect(foldersRes.folders.length).toBeGreaterThan(0);
    expect(foldersRes.folders.some((f) => f.id === "inbox")).toBe(true);

    const domainsRes = await authedClient.mail.domains.list();
    expect(domainsRes.domains.length).toBeGreaterThan(0);

    let missingDomainErr: unknown = null;
    try {
      await authedClient.mail.domains.verifyDns({ id: "dom_does_not_exist" });
    } catch (err) {
      missingDomainErr = err;
    }
    expect(missingDomainErr).toBeInstanceOf(ORPCError);
    expect((missingDomainErr as ORPCError<string, unknown>).code).toBe("NOT_FOUND");
    expect((missingDomainErr as ORPCError<string, unknown>).status).toBe(404);

    const messagesRes = await authedClient.mail.messages.list({ limit: 10 });
    expect(messagesRes.messages.some((m) => m.id === seededMsg.id)).toBe(true);

    const singleMsgRes = await authedClient.mail.messages.get({ id: seededMsg.id });
    expect(singleMsgRes.message.id).toBe(seededMsg.id);
    expect(singleMsgRes.message.subject).toBe("oRPC Message Test");

    const updatedMsgRes = await authedClient.mail.messages.update({
      id: seededMsg.id,
      read: true,
      starred: true,
    });
    expect(updatedMsgRes.message.read).toBe(true);
    expect(updatedMsgRes.message.starred).toBe(true);

    const bulkRes = await authedClient.mail.messages.bulk({
      messageIds: [seededMsg.id],
      action: "unstar",
    });
    expect(bulkRes.processedIds).toEqual([seededMsg.id]);
    const afterBulk = await authedClient.mail.messages.get({ id: seededMsg.id });
    expect(afterBulk.message.starred).toBe(false);

    const savedDraftRes = await authedClient.mail.drafts.save({
      to: ["colleague@example.org"],
      subject: "Draft Subject",
      bodyText: "Draft body text",
    });
    const draftId = String(savedDraftRes.draft.id);
    expect(draftId.length).toBeGreaterThan(0);

    const draftsListRes = await authedClient.mail.drafts.list();
    expect(draftsListRes.drafts.some((d) => d.id === draftId)).toBe(true);

    const deletedDraftRes = await authedClient.mail.drafts.delete({ id: draftId });
    expect(deletedDraftRes).toEqual({ deleted: true, id: draftId });

    // ---- Contacts: addressBooks CRUD, cards CRUD, personal list ----
    const createdBookRes = await authedClient.contacts.addressBooks.create({
      name: "oRPC Address Book",
      description: "Created via typed oRPC",
    });
    const bookId = String(createdBookRes.addressBook.id);
    expect(bookId.length).toBeGreaterThan(0);

    const updatedBookRes = await authedClient.contacts.addressBooks.update({
      id: bookId,
      name: "oRPC Address Book Renamed",
      description: "Updated description",
    });
    expect(updatedBookRes.addressBook.name).toBe("oRPC Address Book Renamed");

    const booksRes = await authedClient.contacts.addressBooks.list();
    expect(
      booksRes.addressBooks.some((b) => b.id === bookId && b.name === "oRPC Address Book Renamed"),
    ).toBe(true);

    const createdCardRes = await authedClient.contacts.cards.create({
      bookId,
      fullName: "Ada Lovelace",
      email: "ada@example.org",
      phone: "+1-555-0100",
      organization: "Analytical Engine",
      title: "Mathematician",
      notes: "First programmer",
    });
    const cardId = String(createdCardRes.card.id);
    expect(createdCardRes.card.fullName).toBe("Ada Lovelace");
    expect(createdCardRes.card.email).toBe("ada@example.org");
    expect(createdCardRes.card.title).toBe("Mathematician");

    const updatedCardRes = await authedClient.contacts.cards.update({
      bookId,
      cardId,
      fullName: "Augusta Ada King",
      title: "Countess of Lovelace",
      notes: "Updated note",
    });
    expect(updatedCardRes.card.fullName).toBe("Augusta Ada King");
    expect(updatedCardRes.card.title).toBe("Countess of Lovelace");

    const cardsRes = await authedClient.contacts.cards.list({ bookId });
    expect(cardsRes.cards.some((c) => c.id === cardId && c.fullName === "Augusta Ada King")).toBe(
      true,
    );

    const deletedCardRes = await authedClient.contacts.cards.delete({ bookId, cardId });
    expect(deletedCardRes).toEqual({ deleted: true, cardId });

    const cardsAfterDelete = await authedClient.contacts.cards.list({ bookId });
    expect(cardsAfterDelete.cards).toHaveLength(0);

    const deletedBookRes = await authedClient.contacts.addressBooks.delete({ id: bookId });
    expect(deletedBookRes).toEqual({ deleted: true, id: bookId });

    const personalContactsRes = await authedClient.contacts.personal.list({});
    expect(Array.isArray(personalContactsRes.contacts)).toBe(true);

    // ---- Calendar: calendars CRUD, events CRUD, VTODO tasks full CRUD ----
    const createdCalRes = await authedClient.calendar.calendars.create({
      name: "Work Calendar",
      color: "#0ea5e9",
      description: "Engineering schedule",
      timezone: "America/Chicago",
    });
    const calId = String(createdCalRes.calendar.id);
    expect(createdCalRes.calendar.name).toBe("Work Calendar");

    const updatedCalRes = await authedClient.calendar.calendars.update({
      id: calId,
      name: "Core Engineering",
      color: "#10b981",
    });
    expect(updatedCalRes.calendar.name).toBe("Core Engineering");

    const calendarsRes = await authedClient.calendar.calendars.list();
    expect(calendarsRes.calendars.some((c) => c.id === calId)).toBe(true);

    const createdEvtRes = await authedClient.calendar.events.create({
      calendarId: calId,
      title: "Architecture Sync",
      description: "Review oRPC expansion",
      location: "Tower Room 1",
      startsAt: "2026-12-10T15:00:00.000Z",
      endsAt: "2026-12-10T16:00:00.000Z",
      privacy: "default",
    });
    const eventId = String(createdEvtRes.event.id);
    expect(createdEvtRes.event.title).toBe("Architecture Sync");

    const updatedEvtRes = await authedClient.calendar.events.update({
      id: eventId,
      title: "Architecture Deep Dive",
      location: "Tower Room 2",
    });
    expect(updatedEvtRes.event.title).toBe("Architecture Deep Dive");

    const eventsRes = await authedClient.calendar.events.list({ calendarId: calId });
    expect(eventsRes.events.some((e) => e.id === eventId)).toBe(true);

    const deletedEvtRes = await authedClient.calendar.events.delete({ id: eventId });
    expect(deletedEvtRes).toEqual({ deleted: true, id: eventId });

    // Calendar VTODO Tasks full CRUD
    const createdTaskRes = await authedClient.calendar.tasks.create({
      calendarId: calId,
      summary: "Ship oRPC OpenAPI 3.1.1 expansion",
      description: "Ensure all 49 procedures pass",
      status: "NEEDS-ACTION",
      priority: 1,
      dueAt: "2026-12-15T18:00:00.000Z",
      percentComplete: 25,
    });
    const taskId = String(createdTaskRes.task.id);
    expect(createdTaskRes.task.summary).toBe("Ship oRPC OpenAPI 3.1.1 expansion");
    expect(createdTaskRes.task.status).toBe("NEEDS-ACTION");

    const tasksListRes = await authedClient.calendar.tasks.list({
      calendarId: calId,
      status: "NEEDS-ACTION",
    });
    expect(tasksListRes.tasks.some((t) => t.id === taskId)).toBe(true);

    const updatedTaskRes = await authedClient.calendar.tasks.update({
      id: taskId,
      status: "COMPLETED",
      percentComplete: 100,
    });
    expect(updatedTaskRes.task.status).toBe("COMPLETED");
    expect(updatedTaskRes.task.percentComplete).toBe(100);
    expect(typeof updatedTaskRes.task.completedAt).toBe("string");

    const completedTasksRes = await authedClient.calendar.tasks.list({
      calendarId: calId,
      status: "COMPLETED",
    });
    expect(completedTasksRes.tasks.some((t) => t.id === taskId)).toBe(true);

    const deletedTaskRes = await authedClient.calendar.tasks.delete({ id: taskId });
    expect(deletedTaskRes).toEqual({ deleted: true, id: taskId });

    const tasksAfterDelete = await authedClient.calendar.tasks.list({ calendarId: calId });
    expect(tasksAfterDelete.tasks.some((t) => t.id === taskId)).toBe(false);

    const deletedCalRes = await authedClient.calendar.calendars.delete({ id: calId });
    expect(deletedCalRes).toEqual({ deleted: true, id: calId });

    // ---- Meetings: capabilities, create (opt-in gate), participants, moderate, recordings, leave ----
    const caps = await authedClient.meetings.capabilities();
    expect(caps.transcriptionGloballyEnabled).toBe(false);
    expect(caps.transcriptionModel).toBe(WHISPER_TRANSCRIPTION_MODEL);
    expect(caps.aiBound).toBe(false);
    expect(caps.idleTimeoutMinutes).toBe(15);

    let transcriptionBlockedErr: unknown = null;
    try {
      await authedClient.meetings.rooms.create({
        title: "Blocked Transcription Room",
        transcriptionEnabled: true,
      });
    } catch (err) {
      transcriptionBlockedErr = err;
    }
    expect(transcriptionBlockedErr).toBeInstanceOf(ORPCError);
    expect((transcriptionBlockedErr as ORPCError<string, unknown>).code).toBe("FORBIDDEN");
    expect((transcriptionBlockedErr as ORPCError<string, unknown>).status).toBe(403);

    const createdRoomRes = await authedClient.meetings.rooms.create({
      title: "oRPC Standup",
      lobbyEnabled: false,
      allowGuests: false,
    });
    const roomId = String(createdRoomRes.room.id);
    expect(roomId.length).toBeGreaterThan(0);

    const roomsRes = await authedClient.meetings.rooms.list();
    expect(roomsRes.rooms.some((r) => r.id === roomId)).toBe(true);

    const participantsRes = await authedClient.meetings.rooms.participants({ id: roomId });
    expect(participantsRes.meetingId).toBe(roomId);
    expect(participantsRes.participants.length).toBeGreaterThanOrEqual(1);

    let enableTranscriptModErr: unknown = null;
    try {
      await authedClient.meetings.rooms.moderate({
        id: roomId,
        action: "enable_transcription",
      });
    } catch (err) {
      enableTranscriptModErr = err;
    }
    expect(enableTranscriptModErr).toBeInstanceOf(ORPCError);
    expect((enableTranscriptModErr as ORPCError<string, unknown>).code).toBe("FORBIDDEN");

    const lockedModRes = await authedClient.meetings.rooms.moderate({
      id: roomId,
      action: "lock_room",
    });
    expect(lockedModRes.ok).toBe(true);
    expect(lockedModRes.locked).toBe(true);

    const startRecRes = await authedClient.meetings.rooms.moderate({
      id: roomId,
      action: "start_recording",
    });
    expect(startRecRes.ok).toBe(true);
    expect(startRecRes.recordingEnabled).toBe(true);
    const recordingId = String(startRecRes.recordingId ?? "");
    expect(recordingId.length).toBeGreaterThan(0);

    const recordingsListRes = await authedClient.meetings.rooms.recordings.list({ id: roomId });
    expect(recordingsListRes.recordings.some((r) => r.id === recordingId)).toBe(true);

    const emptyTranscriptRes = await authedClient.meetings.rooms.recordings.transcript({
      id: roomId,
      recordingId,
    });
    expect(emptyTranscriptRes.recordingId).toBe(recordingId);
    expect(emptyTranscriptRes.text).toBeNull();

    let transcribeDisabledErr: unknown = null;
    try {
      await authedClient.meetings.rooms.recordings.transcribe({
        id: roomId,
        recordingId,
      });
    } catch (err) {
      transcribeDisabledErr = err;
    }
    expect(transcribeDisabledErr).toBeInstanceOf(ORPCError);
    expect((transcribeDisabledErr as ORPCError<string, unknown>).code).toBe("FORBIDDEN");

    const stopRecRes = await authedClient.meetings.rooms.moderate({
      id: roomId,
      action: "stop_recording",
    });
    expect(stopRecRes.ok).toBe(true);
    expect(stopRecRes.recordingEnabled).toBe(false);

    const leaveRes = await authedClient.meetings.rooms.leave({ id: roomId });
    expect(leaveRes).toEqual({ ok: true, meetingId: roomId });

    // Verify a seeded room also remains leaveable (backwards-compat check)
    const legacyRoom = await calRepo.createMeetingRoom({
      title: "Legacy Room",
      hostUserId: user.id,
      waitingRoomEnabled: false,
      allowGuests: false,
    });
    await calRepo.joinMeetingParticipant({
      meetingId: legacyRoom.id,
      userId: user.id,
      displayName: user.displayName,
      role: "host",
      admissionState: "admitted",
    });
    const legacyLeave = await authedClient.meetings.rooms.leave({ id: legacyRoom.id });
    expect(legacyLeave).toEqual({ ok: true, meetingId: legacyRoom.id });

    // ---- Chat: channels.create, messages.send, messages.list ----
    const createdChannelRes = await authedClient.chat.channels.create({
      name: "oRPC Launch",
      description: "Contract-first RPC channel",
      isPrivate: false,
    });
    const channelId = String(createdChannelRes.channel.id);
    expect(createdChannelRes.channel.slug).toBe("orpc-launch");

    const channelsRes = await authedClient.chat.channels.list();
    expect(channelsRes.channels.some((ch) => ch.id === channelId)).toBe(true);

    const sentMsgRes = await authedClient.chat.messages.send({
      channelId,
      body: "Hello oRPC chat!",
    });
    const rootMsgId = String(sentMsgRes.message.id);
    expect(sentMsgRes.message.body).toBe("Hello oRPC chat!");

    const replyMsgRes = await authedClient.chat.messages.send({
      channelId,
      body: "Threaded reply",
      parentMessageId: rootMsgId,
    });
    expect(replyMsgRes.message.threadRootId).toBe(rootMsgId);

    const chatMsgsRes = await authedClient.chat.messages.list({ channelId, limit: 20 });
    expect(chatMsgsRes.messages.some((m) => m.id === rootMsgId)).toBe(true);

    // ---- Agents: create + keys.list ----
    const createdAgentRes = await authedClient.agents.create({
      name: "Release Bot",
      description: "Automated release assistant",
      scopes: ["chat:read", "chat:write"],
    });
    const agentId = String(createdAgentRes.agent.id);
    expect(createdAgentRes.agent.handle).toBe("release-bot");
    expect(typeof createdAgentRes.credentialSecret).toBe("string");

    const agentsRes = await authedClient.agents.list();
    expect(agentsRes.agents.some((a) => a.id === agentId)).toBe(true);

    const agentKeysRes = await authedClient.agents.keys.list({ agentId });
    expect(agentKeysRes.agentId).toBe(agentId);
    expect(agentKeysRes.keys.length).toBe(1);
    expect(agentKeysRes.keys[0]).not.toHaveProperty("secretHash");
  });

  it("enforces Whisper transcription AI binding gate and decrypts transcripts over /rpc/*", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const archiveBucket = new MemoryR2Bucket();
    const kek = "orpc-whisper-kek-material-0123456789";

    const authRepo = new AuthRepository(db);
    const calRepo = new CalendarMeetingRepository(db);
    const user = await authRepo.createUser({
      email: "whisper-admin@tower.local",
      displayName: "Whisper Admin",
      passwordHash: await hashPassword("WhisperPass!2026"),
      role: "super_admin",
    });

    // 1. Transcription enabled globally, but AI binding absent -> SERVICE_UNAVAILABLE (503)
    const apiNoAi = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: kek,
        TOWER_ENABLE_TRANSCRIPTION: "true",
      }),
      { db, buckets: { ARCHIVE_BUCKET: archiveBucket } },
    );

    const loginRes = await apiNoAi.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: user.email, password: "WhisperPass!2026" }),
    });
    expect(loginRes.status).toBe(200);
    const cookie = extractSessionCookie(loginRes);

    const noAiClient = createHttpOrpcClient({
      baseUrl: "https://tower.example.com/rpc",
      fetch: (url, init) => Promise.resolve(apiNoAi.request(url, init)),
      headers: () => ({ Cookie: cookie, Origin: "https://tower.example.com" }),
    });

    const capsNoAi = await noAiClient.meetings.capabilities();
    expect(capsNoAi.transcriptionGloballyEnabled).toBe(true);
    expect(capsNoAi.aiBound).toBe(false);

    const roomRes = await noAiClient.meetings.rooms.create({
      title: "Transcribed Sync",
      transcriptionEnabled: true,
    });
    const roomId = String(roomRes.room.id);

    const rec = await calRepo.createMeetingRecording({
      meetingId: roomId,
      status: "ready",
      transcriptStatus: "pending",
      mimeType: "audio/mp4",
      sizeBytes: 12,
      createdByUserId: user.id,
    });

    // Store encrypted recording bytes using Lane A1 exact DEK AAD & kind: "recording"
    const derivedKek = await deriveKekKey(kek);
    const recordingDek = generateStorageDek();
    const wrappedDek = await sealAesGcm(
      derivedKek,
      "kek_v1",
      recordingDek,
      `meeting_recording_dek:${roomId}:${rec.id}`,
    );
    const r2ObjectKey = `recordings/${roomId}/${rec.id}.bin`;
    const archiveStore = new EncryptedObjectStore(archiveBucket, {
      namespace: "archive",
      worm: true,
    });
    await archiveStore.putEncryptedObject(
      `meeting:${roomId}`,
      recordingDek,
      "recording",
      new TextEncoder().encode("fake-m4a-bin"),
      "audio/mp4",
      { key: r2ObjectKey },
    );
    await calRepo.updateMeetingRecording(rec.id, {
      r2ObjectKey,
      dekWrapped: JSON.stringify(wrappedDek),
    });

    let aiMissingErr: unknown = null;
    try {
      await noAiClient.meetings.rooms.recordings.transcribe({
        id: roomId,
        recordingId: rec.id,
      });
    } catch (err) {
      aiMissingErr = err;
    }
    expect(aiMissingErr).toBeInstanceOf(ORPCError);
    expect((aiMissingErr as ORPCError<string, unknown>).code).toBe("SERVICE_UNAVAILABLE");
    expect((aiMissingErr as ORPCError<string, unknown>).status).toBe(503);

    // 2. With mock AI binding -> transcribes, encrypts with exact AADs, and decrypts via transcript procedure
    const apiWithAi = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: kek,
        TOWER_ENABLE_TRANSCRIPTION: "true",
        AI: {
          run: async () => ({
            text: "Hello world from oRPC Whisper transcription",
            language: "en",
          }),
        },
      }),
      { db, buckets: { ARCHIVE_BUCKET: archiveBucket } },
    );

    const aiClient = createHttpOrpcClient({
      baseUrl: "https://tower.example.com/rpc",
      fetch: (url, init) => Promise.resolve(apiWithAi.request(url, init)),
      headers: () => ({ Cookie: cookie, Origin: "https://tower.example.com" }),
    });

    const transcribeRes = await aiClient.meetings.rooms.recordings.transcribe({
      id: roomId,
      recordingId: rec.id,
      language: "en",
    });
    expect(transcribeRes.ok).toBe(true);
    expect(transcribeRes.status).toBe("ready");
    expect(transcribeRes.text).toBe("Hello world from oRPC Whisper transcription");

    const transcriptRes = await aiClient.meetings.rooms.recordings.transcript({
      id: roomId,
      recordingId: rec.id,
    });
    expect(transcriptRes.status).toBe("ready");
    expect(transcriptRes.text).toBe("Hello world from oRPC Whisper transcription");
  });

  it("mounts expanded OpenAPI REST handlers at /api/v2/* and generates valid OpenAPI 3.1.1 spec at /api/v1/rpc/openapi.json", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const user = await authRepo.createUser({
      email: "openapi-v2@tower.local",
      displayName: "OpenAPI v2 User",
      passwordHash: await hashPassword("OpenApiV2Pass!2026"),
      role: "super_admin",
    });

    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: "openapi-v2-kek-material-0123456789",
      }),
      { db },
    );

    // 1. OpenAPI REST GET /api/v2/system/health
    const healthRes = await api.request("https://tower.example.com/api/v2/system/health");
    expect(healthRes.status).toBe(200);
    const healthJson = (await healthRes.json()) as {
      status: string;
      service: string;
      d1Bound: boolean;
    };
    expect(healthJson.status).toBe("ok");
    expect(healthJson.service).toBe("flycockpit-tower");
    expect(healthJson.d1Bound).toBe(true);

    // 2. OpenAPI REST auth enforcement on /api/v2/contacts/address-books
    const unauthBooks = await api.request(
      "https://tower.example.com/api/v2/contacts/address-books",
    );
    expect(unauthBooks.status).toBe(401);

    const loginRes = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: user.email, password: "OpenApiV2Pass!2026" }),
    });
    expect(loginRes.status).toBe(200);
    const cookie = extractSessionCookie(loginRes);
    const authedHeaders = {
      "Content-Type": "application/json",
      Cookie: cookie,
      Origin: "https://tower.example.com",
    };

    // Cross-origin cookie POST to /api/v2/* is blocked by CSRF middleware
    const v2CsrfBlocked = await api.request(
      "https://tower.example.com/api/v2/contacts/address-books",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          Origin: "https://attacker.example",
        },
        body: JSON.stringify({ name: "CSRF Book" }),
      },
    );
    expect(v2CsrfBlocked.status).toBe(403);

    // Contacts CRUD over /api/v2/*
    const createBookV2 = await api.request(
      "https://tower.example.com/api/v2/contacts/address-books",
      {
        method: "POST",
        headers: authedHeaders,
        body: JSON.stringify({ name: "v2 REST Book", description: "OpenAPI v2" }),
      },
    );
    expect(createBookV2.status).toBe(200);
    const createdV2Json = (await createBookV2.json()) as {
      addressBook: { id: string; name: string };
    };
    expect(createdV2Json.addressBook.name).toBe("v2 REST Book");

    const patchBookV2 = await api.request(
      `https://tower.example.com/api/v2/contacts/address-books/${createdV2Json.addressBook.id}`,
      {
        method: "PATCH",
        headers: authedHeaders,
        body: JSON.stringify({ name: "v2 REST Book Updated" }),
      },
    );
    expect(patchBookV2.status).toBe(200);
    expect(((await patchBookV2.json()) as { addressBook: { name: string } }).addressBook.name).toBe(
      "v2 REST Book Updated",
    );

    const createCardV2 = await api.request(
      `https://tower.example.com/api/v2/contacts/address-books/${createdV2Json.addressBook.id}/cards`,
      {
        method: "POST",
        headers: authedHeaders,
        body: JSON.stringify({ fullName: "Grace Hopper", email: "grace@example.org" }),
      },
    );
    expect(createCardV2.status).toBe(200);
    const cardV2Id = ((await createCardV2.json()) as { card: { id: string } }).card.id;

    const patchCardV2 = await api.request(
      `https://tower.example.com/api/v2/contacts/address-books/${createdV2Json.addressBook.id}/cards/${cardV2Id}`,
      {
        method: "PATCH",
        headers: authedHeaders,
        body: JSON.stringify({ title: "Rear Admiral" }),
      },
    );
    expect(patchCardV2.status).toBe(200);
    expect(((await patchCardV2.json()) as { card: { title: string } }).card.title).toBe(
      "Rear Admiral",
    );

    // Calendar VTODO Tasks CRUD over /api/v2/*
    const createTaskV2 = await api.request("https://tower.example.com/api/v2/calendar/tasks", {
      method: "POST",
      headers: authedHeaders,
      body: JSON.stringify({ summary: "v2 REST Task", priority: 2 }),
    });
    expect(createTaskV2.status).toBe(200);
    const taskV2Id = ((await createTaskV2.json()) as { task: { id: string } }).task.id;

    const listTasksV2 = await api.request("https://tower.example.com/api/v2/calendar/tasks", {
      headers: { Cookie: cookie },
    });
    expect(listTasksV2.status).toBe(200);
    const listTasksJson = (await listTasksV2.json()) as { tasks: Array<{ id: string }> };
    expect(listTasksJson.tasks.some((t) => t.id === taskV2Id)).toBe(true);

    const patchTaskV2 = await api.request(
      `https://tower.example.com/api/v2/calendar/tasks/${taskV2Id}`,
      {
        method: "PATCH",
        headers: authedHeaders,
        body: JSON.stringify({ status: "COMPLETED", percentComplete: 100 }),
      },
    );
    expect(patchTaskV2.status).toBe(200);
    expect(((await patchTaskV2.json()) as { task: { status: string } }).task.status).toBe(
      "COMPLETED",
    );

    const deleteTaskV2 = await api.request(
      `https://tower.example.com/api/v2/calendar/tasks/${taskV2Id}`,
      {
        method: "DELETE",
        headers: authedHeaders,
      },
    );
    expect(deleteTaskV2.status).toBe(200);

    // Chat channels + messages over /api/v2/*
    const createChanV2 = await api.request("https://tower.example.com/api/v2/chat/channels", {
      method: "POST",
      headers: authedHeaders,
      body: JSON.stringify({ name: "v2 General" }),
    });
    expect(createChanV2.status).toBe(200);
    const chanV2Id = ((await createChanV2.json()) as { channel: { id: string } }).channel.id;

    const sendMsgV2 = await api.request(
      `https://tower.example.com/api/v2/chat/channels/${chanV2Id}/messages`,
      {
        method: "POST",
        headers: authedHeaders,
        body: JSON.stringify({ body: "Hello v2 REST chat" }),
      },
    );
    expect(sendMsgV2.status).toBe(200);

    const listMsgsV2 = await api.request(
      `https://tower.example.com/api/v2/chat/channels/${chanV2Id}/messages`,
      {
        headers: { Cookie: cookie },
      },
    );
    expect(listMsgsV2.status).toBe(200);
    expect(
      ((await listMsgsV2.json()) as { messages: Array<{ body: string }> }).messages.some(
        (m) => m.body === "Hello v2 REST chat",
      ),
    ).toBe(true);

    // Meetings capabilities & fail-closed transcription gate over /api/v2/*
    const capsV2 = await api.request("https://tower.example.com/api/v2/meetings/capabilities", {
      headers: { Cookie: cookie },
    });
    expect(capsV2.status).toBe(200);
    expect(
      ((await capsV2.json()) as { transcriptionGloballyEnabled: boolean })
        .transcriptionGloballyEnabled,
    ).toBe(false);

    const blockedRoomV2 = await api.request("https://tower.example.com/api/v2/meetings/rooms", {
      method: "POST",
      headers: authedHeaders,
      body: JSON.stringify({ title: "Blocked v2 Room", transcriptionEnabled: true }),
    });
    expect(blockedRoomV2.status).toBe(403);

    const createdRoomV2 = await api.request("https://tower.example.com/api/v2/meetings/rooms", {
      method: "POST",
      headers: authedHeaders,
      body: JSON.stringify({ title: "Allowed v2 Room" }),
    });
    expect(createdRoomV2.status).toBe(200);
    const roomV2Id = ((await createdRoomV2.json()) as { room: { id: string } }).room.id;

    const recordingsV2 = await api.request(
      `https://tower.example.com/api/v2/meetings/rooms/${roomV2Id}/recordings`,
      { headers: { Cookie: cookie } },
    );
    expect(recordingsV2.status).toBe(200);
    expect(
      Array.isArray(((await recordingsV2.json()) as { recordings: unknown[] }).recordings),
    ).toBe(true);

    const mailRepo = new MailRepository(db);
    const domain = (await mailRepo.listDomains())[0];
    if (domain) {
      await mailRepo.createMailbox({
        domainId: domain.id,
        localPart: "openapi-v2",
        displayName: "OpenAPI v2 User",
        ownerUserId: user.id,
      });
    }
    const messagesV2 = await api.request("https://tower.example.com/api/v2/mail/messages?limit=5", {
      headers: { Cookie: cookie },
    });
    expect(messagesV2.status).toBe(200);
    const messagesV2Json = (await messagesV2.json()) as { messages: unknown[] };
    expect(Array.isArray(messagesV2Json.messages)).toBe(true);

    // 3. OpenAPI 3.1.1 spec endpoint at GET /api/v1/rpc/openapi.json
    const specRes = await api.request("https://tower.example.com/api/v1/rpc/openapi.json");
    expect(specRes.status).toBe(200);
    const spec = (await specRes.json()) as {
      openapi: string;
      info: { title: string; version: string };
      servers: Array<{ url: string }>;
      paths: Record<string, Record<string, unknown>>;
    };
    expect(spec.openapi).toBe("3.1.1");
    expect(spec.info.title).toBe("Cockpit Tower Typed oRPC & OpenAPI 3.1");
    expect(spec.info.version).toBe("2.0.0");
    expect(spec.servers).toEqual([{ url: "/api/v2" }]);

    const expectedPaths = [
      "/system/health",
      "/workspace/overview",
      "/mail/domains",
      "/mail/domains/{id}/verify-dns",
      "/mail/folders",
      "/mail/messages",
      "/mail/messages/{id}",
      "/mail/messages/bulk",
      "/mail/drafts",
      "/mail/drafts/{id}",
      "/contacts/address-books",
      "/contacts/address-books/{id}",
      "/contacts/address-books/{bookId}/cards",
      "/contacts/address-books/{bookId}/cards/{cardId}",
      "/contacts/personal",
      "/calendar/calendars",
      "/calendar/calendars/{id}",
      "/calendar/events",
      "/calendar/events/{id}",
      "/calendar/tasks",
      "/calendar/tasks/{id}",
      "/meetings/capabilities",
      "/meetings/rooms",
      "/meetings/rooms/{id}/leave",
      "/meetings/rooms/{id}/participants",
      "/meetings/rooms/{id}/moderate",
      "/meetings/rooms/{id}/recordings",
      "/meetings/rooms/{id}/recordings/{recordingId}/transcript",
      "/meetings/rooms/{id}/recordings/{recordingId}/transcribe",
      "/chat/channels",
      "/chat/channels/{channelId}/messages",
      "/agents",
      "/agents/{agentId}/keys",
    ];
    for (const p of expectedPaths) {
      expect(spec.paths[p], `Missing OpenAPI path ${p}`).toBeDefined();
    }

    const totalOperations = Object.values(spec.paths).reduce(
      (count, ops) => count + Object.keys(ops).length,
      0,
    );
    expect(totalOperations).toBeGreaterThanOrEqual(49);

    // Verify Zod-derived JSON schemas are present on request/response definitions
    const healthOp = spec.paths["/system/health"]?.get as {
      responses?: {
        "200"?: {
          content?: { "application/json"?: { schema?: { properties?: Record<string, unknown> } } };
        };
      };
    };
    expect(
      healthOp?.responses?.["200"]?.content?.["application/json"]?.schema?.properties,
    ).toHaveProperty("d1Bound");
  });
});
