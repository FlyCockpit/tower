import { ORPCError } from "@orpc/server";
import type { TowerRouterClient } from "@tower/contracts";
import { hashPassword } from "@tower/core";
import {
  AuthRepository,
  CalendarMeetingRepository,
  createLocalD1Database,
  MailRepository,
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
    expect(registered.has("GET /api/v1/rpc/openapi.json")).toBe(true);
    expect(registered.has("GET /api/v2/system/health")).toBe(true);
    expect(registered.has("GET /api/v2/workspace/overview")).toBe(true);
    expect(registered.has("POST /api/v2/contacts/address-books")).toBe(true);
    expect(registered.has("DELETE /api/v2/contacts/address-books/:bookId/cards/:cardId")).toBe(
      true,
    );

    for (const route of ROUTE_POLICY_MANIFEST) {
      for (const scope of route.scopes) {
        expect(scope).not.toContain("*");
      }
    }
  });

  it("serves typed oRPC procedures over /rpc/* with strict auth, CSRF checks, and CRUD mutations", async () => {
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
    await mailRepo.createMailbox({
      domainId: domain?.id ?? "",
      localPart: "orpc-admin",
      displayName: "oRPC Admin",
      ownerUserId: user.id,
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

    // 4. Authenticated same-origin typed client exercises every workspace procedure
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
    expect(Array.isArray(messagesRes.messages)).toBe(true);

    const createdBookRes = await authedClient.contacts.addressBooks.create({
      name: "oRPC Address Book",
      description: "Created via typed oRPC",
    });
    const bookId = String(createdBookRes.addressBook.id);
    expect(bookId.length).toBeGreaterThan(0);

    const booksRes = await authedClient.contacts.addressBooks.list();
    expect(
      booksRes.addressBooks.some((b) => b.id === bookId && b.name === "oRPC Address Book"),
    ).toBe(true);

    const seededCard = await calRepo.upsertContactCard({
      addressBookId: bookId,
      uid: "orpc-card-1@tower.local",
      fullName: "Ada Lovelace",
      email: "ada@example.org",
      phone: "+1-555-0100",
      organization: "Analytical Engine",
      rawVcard:
        "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:orpc-card-1@tower.local\r\nFN:Ada Lovelace\r\nEMAIL:ada@example.org\r\nEND:VCARD",
    });

    const cardsRes = await authedClient.contacts.cards.list({ bookId });
    expect(cardsRes.cards.some((c) => c.id === seededCard.id)).toBe(true);

    const deletedCardRes = await authedClient.contacts.cards.delete({
      bookId,
      cardId: seededCard.id,
    });
    expect(deletedCardRes).toEqual({ deleted: true, cardId: seededCard.id });

    const cardsAfterDelete = await authedClient.contacts.cards.list({ bookId });
    expect(cardsAfterDelete.cards).toHaveLength(0);

    const calendarsRes = await authedClient.calendar.calendars.list();
    expect(Array.isArray(calendarsRes.calendars)).toBe(true);

    const eventsRes = await authedClient.calendar.events.list({});
    expect(Array.isArray(eventsRes.events)).toBe(true);

    const room = await calRepo.createMeetingRoom({
      title: "oRPC Standup",
      hostUserId: user.id,
      waitingRoomEnabled: false,
      allowGuests: false,
    });
    await calRepo.joinMeetingParticipant({
      meetingId: room.id,
      userId: user.id,
      displayName: user.displayName,
      role: "host",
      admissionState: "admitted",
    });

    const roomsRes = await authedClient.meetings.rooms.list();
    expect(roomsRes.rooms.some((r) => r.id === room.id)).toBe(true);

    const leaveRes = await authedClient.meetings.rooms.leave({ id: room.id });
    expect(leaveRes).toEqual({ ok: true, meetingId: room.id });

    const channelsRes = await authedClient.chat.channels.list();
    expect(Array.isArray(channelsRes.channels)).toBe(true);

    const agentsRes = await authedClient.agents.list();
    expect(Array.isArray(agentsRes.agents)).toBe(true);
  });

  it("mounts OpenAPI REST handler at /api/v2/* and generates valid OpenAPI 3.1.1 spec at /api/v1/rpc/openapi.json", async () => {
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

    const createBookV2 = await api.request(
      "https://tower.example.com/api/v2/contacts/address-books",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ name: "v2 REST Book", description: "OpenAPI v2" }),
      },
    );
    expect(createBookV2.status).toBe(200);
    const createdV2Json = (await createBookV2.json()) as {
      addressBook: { id: string; name: string };
    };
    expect(createdV2Json.addressBook.name).toBe("v2 REST Book");

    const listBooksV2 = await api.request(
      "https://tower.example.com/api/v2/contacts/address-books",
      {
        headers: { Cookie: cookie },
      },
    );
    expect(listBooksV2.status).toBe(200);
    const listBooksJson = (await listBooksV2.json()) as {
      addressBooks: Array<{ id: string; name: string }>;
    };
    expect(listBooksJson.addressBooks.some((b) => b.id === createdV2Json.addressBook.id)).toBe(
      true,
    );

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
      "/contacts/address-books",
      "/contacts/address-books/{bookId}/cards",
      "/contacts/address-books/{bookId}/cards/{cardId}",
      "/calendar/calendars",
      "/calendar/events",
      "/meetings/rooms",
      "/meetings/rooms/{id}/leave",
      "/chat/channels",
      "/agents",
    ];
    for (const p of expectedPaths) {
      expect(spec.paths[p], `Missing OpenAPI path ${p}`).toBeDefined();
    }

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
