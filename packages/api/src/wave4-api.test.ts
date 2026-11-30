import { hashPassword, sha256Hex } from "@tower/core";
import { AuthRepository, createLocalD1Database, seedDemoWorkspace } from "@tower/db";
import { describe, expect, it } from "vitest";
import { createTowerApi, ROUTE_POLICY_MANIFEST } from "./index.ts";

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) throw new Error(`Missing tower_session cookie in: ${setCookie}`);
  return match[1];
}

describe("@tower/api Wave 4 (UI/API parity, workspace/security routes & strict auth)", () => {
  it("registers all Wave 4 routes and UI aliases explicitly in ROUTE_POLICY_MANIFEST with zero wildcards", async () => {
    const expectedWave4Routes = [
      "POST /api/v1/compliance/dlp/reviews/:id/decide",
      "POST /api/v1/compliance/dlp/reviews/:id/decision",
      "GET /api/v1/rsvp/:token",
      "POST /api/v1/rsvp/:token",
      "GET /api/v1/calendar/rsvp/:token",
      "POST /api/v1/calendar/rsvp/:token",
      "GET /api/v1/meetings/:id/public",
      "POST /api/v1/meetings/:id/guest-join",
      "POST /api/v1/chat/messages/:id/reactions",
      "PATCH /api/v1/chat/messages/:id/pin",
      "GET /api/v1/mail/remote-image",
      "GET /api/v1/mail/settings",
      "PATCH /api/v1/mail/settings",
      "POST /api/v1/auth/password/change",
      "POST /api/v1/auth/recovery-email",
      "GET /api/v1/auth/passkeys",
      "POST /api/v1/auth/passkeys",
      "DELETE /api/v1/auth/passkeys/:id",
    ];

    const registered = new Set(ROUTE_POLICY_MANIFEST.map((r) => `${r.method} ${r.path}`));
    for (const entry of expectedWave4Routes) {
      expect(registered.has(entry), `Missing manifest route: ${entry}`).toBe(true);
    }

    for (const route of ROUTE_POLICY_MANIFEST) {
      for (const scope of route.scopes) {
        expect(scope).not.toContain("*");
      }
    }

    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });
    const specRes = await api.request("https://tower.example.com/api/openapi.json");
    expect(specRes.status).toBe(200);
    const spec = (await specRes.json()) as {
      paths: Record<string, unknown>;
      "x-tower-route-count": number;
    };
    expect(spec["x-tower-route-count"]).toBe(ROUTE_POLICY_MANIFEST.length);
    expect(spec.paths["/api/v1/compliance/dlp/reviews/{id}/decision"]).toBeDefined();
    expect(spec.paths["/api/v1/calendar/rsvp/{token}"]).toBeDefined();
    expect(spec.paths["/api/v1/meetings/{id}/public"]).toBeDefined();
    expect(spec.paths["/api/v1/meetings/{id}/guest-join"]).toBeDefined();
    expect(spec.paths["/api/v1/mail/remote-image"]).toBeDefined();
  });

  it("supports both /dlp/reviews/:id/decide and /decision aliases with normalization and audit chainValid", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });

    const authRepo = new AuthRepository(db);
    const reviewer = await authRepo.createUser({
      email: "dlp-reviewer@tower.local",
      displayName: "DLP Peer Reviewer",
      passwordHash: await hashPassword("ReviewerPass!2026"),
      role: "dlp_reviewer",
    });
    const loginRes = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: reviewer.email, password: "ReviewerPass!2026" }),
    });
    const reviewerCookie = extractSessionCookie(loginRes);

    // Create require-approval DLP policy
    const polRes = await api.request("https://tower.example.com/api/v1/compliance/dlp/policies", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Approve Secret Codename",
        verdict: "require-approval",
        rules: [
          { id: "r1", type: "literal", pattern: "CODENAME-OMEGA", action: "require-approval" },
        ],
      }),
    });
    expect(polRes.status).toBe(201);

    // Queue two outbound sends
    const held1 = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "dlp-alias-001" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["partner@example.org"],
        subject: "Omega Update 1",
        text: "Sharing CODENAME-OMEGA metrics",
      }),
    });
    expect(held1.status).toBe(202);
    const { reviewId: reviewId1 } = (await held1.json()) as { reviewId: string };

    const held2 = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "dlp-alias-002" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["partner@example.org"],
        subject: "Omega Update 2",
        text: "Sharing CODENAME-OMEGA roadmap",
      }),
    });
    expect(held2.status).toBe(202);
    const { reviewId: reviewId2 } = (await held2.json()) as { reviewId: string };

    // Self-approval blocked on UI alias /decision
    const selfDecision = await api.request(
      `https://tower.example.com/api/v1/compliance/dlp/reviews/${reviewId1}/decision`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decision: "approve", note: "Self attempt" }),
      },
    );
    expect(selfDecision.status).toBe(403);

    // Approve via UI alias /decision with "approve" -> normalized to "approved" + chainValid
    const approveRes = await api.request(
      `https://tower.example.com/api/v1/compliance/dlp/reviews/${reviewId1}/decision`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: reviewerCookie },
        body: JSON.stringify({ decision: "approve", note: "Approved via UI alias" }),
      },
    );
    expect(approveRes.status).toBe(200);
    const approveJson = (await approveRes.json()) as {
      review: { id: string; status: string; reviewerNote: string };
      chainValid: boolean;
    };
    expect(approveJson.review.status).toBe("approved");
    expect(approveJson.review.reviewerNote).toBe("Approved via UI alias");
    expect(approveJson.chainValid).toBe(true);

    // Reject via original /decide with "reject" -> normalized to "rejected" + chainValid
    const rejectRes = await api.request(
      `https://tower.example.com/api/v1/compliance/dlp/reviews/${reviewId2}/decide`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: reviewerCookie },
        body: JSON.stringify({ decision: "reject", note: "Too sensitive" }),
      },
    );
    expect(rejectRes.status).toBe(200);
    const rejectJson = (await rejectRes.json()) as {
      review: { id: string; status: string; reviewerNote: string };
      chainValid: boolean;
    };
    expect(rejectJson.review.status).toBe("rejected");
    expect(rejectJson.review.reviewerNote).toBe("Too sensitive");
    expect(rejectJson.chainValid).toBe(true);
  });

  it("handles public GET/POST RSVP on both /calendar/rsvp/:token and /rsvp/:token plus demo-token and 404s", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });

    // 1. Seeded demo-token works cleanly on GET & POST via UI path /api/v1/calendar/rsvp/:token
    const demoGet = await api.request("https://tower.example.com/api/v1/calendar/rsvp/demo-token");
    expect(demoGet.status).toBe(200);
    const demoJson = (await demoGet.json()) as {
      invitation: {
        eventTitle: string;
        startsAt: string;
        endsAt: string;
        organizerAuthAligned: boolean;
        expired: boolean;
        currentStatus: string | null;
        videoMeetingUrl: string | null;
      };
    };
    expect(demoJson.invitation.eventTitle).toBe("Daily Operations Standup");
    expect(demoJson.invitation.startsAt).toBeTruthy();
    expect(demoJson.invitation.endsAt).toBeTruthy();
    expect(demoJson.invitation.organizerAuthAligned).toBe(false);
    expect(demoJson.invitation.expired).toBe(false);
    expect(demoJson.invitation.currentStatus).toBeNull();
    expect(demoJson.invitation.videoMeetingUrl).toBe("/meet/mtg_demo_standup");

    const demoPost = await api.request(
      "https://tower.example.com/api/v1/calendar/rsvp/demo-token",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "accepted", comment: "See you there!" }),
      },
    );
    expect(demoPost.status).toBe(200);

    // Subsequent GET reflects persisted currentStatus from D1
    const demoGet2 = await api.request("https://tower.example.com/api/v1/rsvp/demo-token");
    expect(demoGet2.status).toBe(200);
    expect(
      ((await demoGet2.json()) as { invitation: { currentStatus: string } }).invitation
        .currentStatus,
    ).toBe("accepted");

    // 2. Real event RSVP token works on both /calendar/rsvp/:token and /rsvp/:token
    const start = new Date(Date.now() + 3_600_000).toISOString();
    const end = new Date(Date.now() + 5_400_000).toISOString();
    const evtRes = await api.request("https://tower.example.com/api/v1/calendar/events", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: "Wave 4 Launch Sync",
        startsAt: start,
        endsAt: end,
        attendees: ["external-guest@partner.org"],
        attachVideoMeeting: true,
      }),
    });
    expect(evtRes.status).toBe(201);
    const evtData = (await evtRes.json()) as {
      event: { id: string };
      rsvpTokens: Record<string, string>;
    };
    const token = evtData.rsvpTokens["external-guest@partner.org"] ?? "";
    expect(token.length).toBeGreaterThan(10);

    const getReal = await api.request(
      `https://tower.example.com/api/v1/calendar/rsvp/${encodeURIComponent(token)}`,
    );
    expect(getReal.status).toBe(200);
    const getRealJson = (await getReal.json()) as {
      invitation: { eventTitle: string; attendeeEmail: string; currentStatus: string | null };
    };
    expect(getRealJson.invitation.eventTitle).toBe("Wave 4 Launch Sync");
    expect(getRealJson.invitation.attendeeEmail).toBe("external-guest@partner.org");
    expect(getRealJson.invitation.currentStatus).toBeNull();

    const postAlias = await api.request(
      `https://tower.example.com/api/v1/calendar/rsvp/${encodeURIComponent(token)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "tentative", comment: "Joining if flight lands" }),
      },
    );
    expect(postAlias.status).toBe(200);
    expect(((await postAlias.json()) as { currentStatus: string }).currentStatus).toBe("tentative");

    // 3. Unknown non-demo tokens return 404 on both GET and POST
    const unknownGet = await api.request(
      "https://tower.example.com/api/v1/calendar/rsvp/not-a-real-token",
    );
    expect(unknownGet.status).toBe(404);
    const unknownPost = await api.request(
      "https://tower.example.com/api/v1/calendar/rsvp/not-a-real-token",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "declined" }),
      },
    );
    expect(unknownPost.status).toBe(404);
  });

  it("serves public guest meeting metadata and guest-join with lobby, passcode, and allowGuests checks", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });

    // 1. Seeded room (waitingRoomEnabled: false, allowGuests: true) -> direct admitted + joinToken
    const pubRes = await api.request(
      "https://tower.example.com/api/v1/meetings/mtg_demo_standup/public",
    );
    expect(pubRes.status).toBe(200);
    const pubJson = (await pubRes.json()) as {
      room: {
        id: string;
        title: string;
        hostName: string;
        waitingRoomEnabled: boolean;
        lobbyRequired: boolean;
        allowGuests: boolean;
        participantCount: number;
        scheduledStart: string;
      };
    };
    expect(pubJson.room.id).toBe("mtg_demo_standup");
    expect(pubJson.room.title).toBe("Daily Operations Standup");
    expect(pubJson.room.hostName).toBe("Tower Operator");
    expect(pubJson.room.waitingRoomEnabled).toBe(false);
    expect(pubJson.room.lobbyRequired).toBe(false);
    expect(pubJson.room.allowGuests).toBe(true);
    expect(pubJson.room.scheduledStart).toBeTruthy();

    const directJoin = await api.request(
      "https://tower.example.com/api/v1/meetings/mtg_demo_standup/guest-join",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "Jane Guest", audioMuted: true, videoMuted: false }),
      },
    );
    expect(directJoin.status).toBe(200);
    const directJson = (await directJoin.json()) as {
      status: string;
      admissionState: string;
      participantId: string;
      joinToken: string | null;
    };
    expect(directJson.status).toBe("admitted");
    expect(directJson.admissionState).toBe("admitted");
    expect(directJson.joinToken).toMatch(/^gst_/);

    // Verify guest participant persisted in D1
    const guestRow = await db
      .prepare(
        "SELECT display_name, role, admission_state, audio_muted FROM meeting_participants WHERE id = ?",
      )
      .bind(directJson.participantId)
      .first<{
        display_name: string;
        role: string;
        admission_state: string;
        audio_muted: number;
      }>();
    expect(guestRow).toEqual({
      display_name: "Jane Guest",
      role: "guest",
      admission_state: "admitted",
      audio_muted: 1,
    });

    // 2. Room with waiting room + passcode -> requires passcode and places guest in waiting lobby
    const lobbyRoomRes = await api.request("https://tower.example.com/api/v1/meetings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: "Board Review",
        waitingRoomEnabled: true,
        allowGuests: true,
      }),
    });
    expect(lobbyRoomRes.status).toBe(201);
    const lobbyRoomId = ((await lobbyRoomRes.json()) as { meeting: { id: string } }).meeting.id;
    await db
      .prepare("UPDATE meeting_rooms SET passcode_hash = ? WHERE id = ?")
      .bind(await sha256Hex("secret-42"), lobbyRoomId)
      .run();

    const badPasscode = await api.request(
      `https://tower.example.com/api/v1/meetings/${lobbyRoomId}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "Board Guest", passcode: "wrong" }),
      },
    );
    expect(badPasscode.status).toBe(403);

    const lobbyJoin = await api.request(
      `https://tower.example.com/api/v1/meetings/${lobbyRoomId}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "Board Guest", passcode: "secret-42" }),
      },
    );
    expect(lobbyJoin.status).toBe(200);
    const lobbyJson = (await lobbyJoin.json()) as {
      status: string;
      admissionState: string;
      lobbyToken?: string;
    };
    expect(lobbyJson.status).toBe("waiting");
    expect(lobbyJson.admissionState).toBe("waiting");
    expect(lobbyJson.lobbyToken).toMatch(/^lby_/);

    // 3. Room with allowGuests: false -> 403, and unknown room -> 404
    const privateRoomRes = await api.request("https://tower.example.com/api/v1/meetings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title: "Internal Only", allowGuests: false }),
    });
    const privateRoomId = ((await privateRoomRes.json()) as { meeting: { id: string } }).meeting.id;
    const deniedGuest = await api.request(
      `https://tower.example.com/api/v1/meetings/${privateRoomId}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "Outside Visitor" }),
      },
    );
    expect(deniedGuest.status).toBe(403);

    const missingRoom = await api.request(
      "https://tower.example.com/api/v1/meetings/mtg_does_not_exist/public",
    );
    expect(missingRoom.status).toBe(404);
  });

  it("persists chat message reactions and pinning in D1 and exposes them in channel message listings", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });

    // Toggle reaction ON
    const reactOn = await api.request(
      "https://tower.example.com/api/v1/chat/messages/cmsg_demo_1/reactions",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ emoji: "🚀" }),
      },
    );
    expect(reactOn.status).toBe(200);
    expect(await reactOn.json()).toEqual({
      messageId: "cmsg_demo_1",
      emoji: "🚀",
      active: true,
      reactions: [{ emoji: "🚀", count: 1, reactedByMe: true }],
    });

    // Pin message
    const pinRes = await api.request(
      "https://tower.example.com/api/v1/chat/messages/cmsg_demo_1/pin",
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pinned: true }),
      },
    );
    expect(pinRes.status).toBe(200);
    expect(await pinRes.json()).toEqual({ messageId: "cmsg_demo_1", pinned: true });

    // Verify channel listing includes persisted reactions + pinned boolean from D1
    const listRes = await api.request(
      "https://tower.example.com/api/v1/chat/channels/chn_demo_general/messages",
    );
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      messages: Array<{
        id: string;
        pinned: boolean;
        reactions: Array<{ emoji: string; count: number; reactedByMe: boolean }>;
      }>;
    };
    const msg = listJson.messages.find((m) => m.id === "cmsg_demo_1");
    expect(msg?.pinned).toBe(true);
    expect(msg?.reactions).toEqual([{ emoji: "🚀", count: 1, reactedByMe: true }]);

    // Toggle reaction OFF and toggle pin OFF (omitting pinned toggles it)
    const reactOff = await api.request(
      "https://tower.example.com/api/v1/chat/messages/cmsg_demo_1/reactions",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ emoji: "🚀" }),
      },
    );
    expect(reactOff.status).toBe(200);
    expect(await reactOff.json()).toEqual({
      messageId: "cmsg_demo_1",
      emoji: "🚀",
      active: false,
      reactions: [],
    });

    const unpinRes = await api.request(
      "https://tower.example.com/api/v1/chat/messages/cmsg_demo_1/pin",
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      },
    );
    expect(unpinRes.status).toBe(200);
    expect(await unpinRes.json()).toEqual({ messageId: "cmsg_demo_1", pinned: false });
  });

  it("blocks SSRF, unsafe redirects, SVG/HTML, and >5 MiB in remote-image proxy while passing valid raster PNG with hardened headers", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const fetchedUrls: string[] = [];
    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01]);
    const svgBytes = new TextEncoder().encode(
      '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>',
    );

    const mockImageFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      fetchedUrls.push(url);
      if (url.endsWith("/logo.png")) {
        return new Response(pngBytes, {
          status: 200,
          headers: { "Content-Type": "application/octet-stream" },
        });
      }
      if (url.endsWith("/evil.svg")) {
        // Pretends to be image/png via Content-Type, but magic bytes are SVG!
        return new Response(svgBytes, {
          status: 200,
          headers: { "Content-Type": "image/png" },
        });
      }
      if (url.endsWith("/huge.png")) {
        const big = new Uint8Array(5 * 1024 * 1024 + 16);
        big.set(pngBytes, 0);
        return new Response(big, { status: 200, headers: { "Content-Type": "image/png" } });
      }
      if (url.endsWith("/redirect-ssrf")) {
        return new Response(null, {
          status: 302,
          headers: { Location: "http://127.0.0.1/secret.png" },
        });
      }
      return new Response("Not found", { status: 404 });
    };

    const api = createTowerApi(() => ({}), { db, imageFetch: mockImageFetch });

    // 1. SSRF URLs blocked before fetch is ever invoked (400)
    const ssrfUrls = [
      "http://cdn.example.com/logo.png",
      "https://127.0.0.1/logo.png",
      "https://169.254.169.254/latest/meta-data",
      "https://localhost/logo.png",
      "https://user:pass@cdn.example.com/logo.png",
    ];
    for (const badUrl of ssrfUrls) {
      const res = await api.request(
        `https://tower.example.com/api/v1/mail/remote-image?url=${encodeURIComponent(badUrl)}`,
      );
      expect(res.status, `Expected 400 for ${badUrl}`).toBe(400);
    }
    expect(fetchedUrls).toHaveLength(0);

    // 2. Unsafe redirect target blocked with 400
    const redirRes = await api.request(
      `https://tower.example.com/api/v1/mail/remote-image?url=${encodeURIComponent("https://cdn.example.com/redirect-ssrf")}`,
    );
    expect(redirRes.status).toBe(400);

    // 3. SVG rejected with 415 regardless of spoofed Content-Type
    const svgRes = await api.request(
      `https://tower.example.com/api/v1/mail/remote-image?url=${encodeURIComponent("https://cdn.example.com/evil.svg")}`,
    );
    expect(svgRes.status).toBe(415);

    // 4. Oversized > 5 MiB image rejected with 413
    const hugeRes = await api.request(
      `https://tower.example.com/api/v1/mail/remote-image?url=${encodeURIComponent("https://cdn.example.com/huge.png")}`,
    );
    expect(hugeRes.status).toBe(413);

    // 5. Valid PNG passes through with sniffed Content-Type, nosniff, and sandbox CSP
    const okRes = await api.request(
      `https://tower.example.com/api/v1/mail/remote-image?url=${encodeURIComponent("https://cdn.example.com/logo.png")}`,
    );
    expect(okRes.status).toBe(200);
    expect(okRes.headers.get("content-type")).toBe("image/png");
    expect(okRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(okRes.headers.get("content-security-policy")).toBe("default-src 'none'; sandbox");
    expect(okRes.headers.get("cache-control")).toBe("private, max-age=300");
    const returned = new Uint8Array(await okRes.arrayBuffer());
    expect(Array.from(returned)).toEqual(Array.from(pngBytes));
  });

  it("handles password change (auth_generation bump + session revocation), recovery email anti-lockout, passkey CRUD, and mail settings persistence", async () => {
    const db = createLocalD1Database({ migrate: true });
    const api = createTowerApi(() => ({}), { db });

    // Bootstrap fresh user
    const bootRes = await api.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "owner@acme.io",
        displayName: "Acme Owner",
        password: "InitialPassword!2026",
      }),
    });
    expect(bootRes.status).toBe(201);
    const cookie1 = extractSessionCookie(bootRes);

    // Create a second session via login
    const login2 = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "owner@acme.io", password: "InitialPassword!2026" }),
    });
    expect(login2.status).toBe(200);
    const cookie2 = extractSessionCookie(login2);

    // 1. Password change validation & execution
    const shortPwd = await api.request("https://tower.example.com/api/v1/auth/password/change", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie1 },
      body: JSON.stringify({ currentPassword: "InitialPassword!2026", newPassword: "short" }),
    });
    expect(shortPwd.status).toBe(400);

    const wrongPwd = await api.request("https://tower.example.com/api/v1/auth/password/change", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie1 },
      body: JSON.stringify({
        currentPassword: "WrongPassword!2026",
        newPassword: "RotatedPassword!2026",
      }),
    });
    expect(wrongPwd.status).toBe(401);

    const changePwd = await api.request("https://tower.example.com/api/v1/auth/password/change", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie1 },
      body: JSON.stringify({
        currentPassword: "InitialPassword!2026",
        newPassword: "RotatedPassword!2026",
      }),
    });
    expect(changePwd.status).toBe(200);
    const changeJson = (await changePwd.json()) as {
      ok: boolean;
      authGeneration: number;
      revokedOtherSessions: number;
    };
    expect(changeJson.ok).toBe(true);
    expect(changeJson.authGeneration).toBe(2);
    expect(changeJson.revokedOtherSessions).toBe(1);

    // Other session is revoked (401), current session stays active (200), new password works
    expect(
      (
        await api.request("https://tower.example.com/api/v1/auth/me", {
          headers: { Cookie: cookie2 },
        })
      ).status,
    ).toBe(401);
    expect(
      (
        await api.request("https://tower.example.com/api/v1/auth/me", {
          headers: { Cookie: cookie1 },
        })
      ).status,
    ).toBe(200);

    const newPwdLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "owner@acme.io", password: "RotatedPassword!2026" }),
    });
    expect(newPwdLogin.status).toBe(200);

    // 2. Recovery email anti-lockout enforcement
    const sameEmailRes = await api.request("https://tower.example.com/api/v1/auth/recovery-email", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie1 },
      body: JSON.stringify({ recoveryEmail: "OWNER@acme.io" }),
    });
    expect(sameEmailRes.status).toBe(400);

    const validRecoveryRes = await api.request(
      "https://tower.example.com/api/v1/auth/recovery-email",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie1 },
        body: JSON.stringify({ recoveryEmail: "backup-owner@external.org" }),
      },
    );
    expect(validRecoveryRes.status).toBe(200);
    expect(await validRecoveryRes.json()).toMatchObject({
      ok: true,
      recoveryEmail: "backup-owner@external.org",
      recoveryEmailVerified: false,
    });

    const userRow = await db
      .prepare("SELECT recovery_email, auth_generation FROM users WHERE email = ?")
      .bind("owner@acme.io")
      .first<{ recovery_email: string; auth_generation: number }>();
    expect(userRow).toEqual({
      recovery_email: "backup-owner@external.org",
      auth_generation: 2,
    });

    // 3. Passkey CRUD persisted in D1 user_passkeys
    const pkCreate = await api.request("https://tower.example.com/api/v1/auth/passkeys", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie1 },
      body: JSON.stringify({ label: "YubiKey 5C", authenticatorType: "roaming" }),
    });
    expect(pkCreate.status).toBe(201);
    const createdPk = (await pkCreate.json()) as {
      passkey: { id: string; label: string; authenticatorType: string };
    };
    expect(createdPk.passkey.label).toBe("YubiKey 5C");
    expect(createdPk.passkey.authenticatorType).toBe("roaming");

    const pkList = await api.request("https://tower.example.com/api/v1/auth/passkeys", {
      headers: { Cookie: cookie1 },
    });
    expect(pkList.status).toBe(200);
    expect(
      ((await pkList.json()) as { passkeys: Array<{ id: string }> }).passkeys.map((p) => p.id),
    ).toContain(createdPk.passkey.id);

    const pkDelete = await api.request(
      `https://tower.example.com/api/v1/auth/passkeys/${createdPk.passkey.id}`,
      { method: "DELETE", headers: { Cookie: cookie1 } },
    );
    expect(pkDelete.status).toBe(200);

    const pkListAfter = await api.request("https://tower.example.com/api/v1/auth/passkeys", {
      headers: { Cookie: cookie1 },
    });
    expect(
      ((await pkListAfter.json()) as { passkeys: Array<{ id: string }> }).passkeys,
    ).toHaveLength(0);

    // 4. Mail settings GET & PATCH persistence (including D1 mailboxes columns & mailbox_preferences_json when present)
    const patchSettings = await api.request("https://tower.example.com/api/v1/mail/settings", {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: cookie1 },
      body: JSON.stringify({
        signatureText: "Acme Owner\nVP Engineering",
        signatureEnabled: true,
        oooEnabled: true,
        oooSubject: "Out of Office",
        oooBody: "Back on Monday.",
        blockRemoteImages: false,
        defaultDensity: "compact",
      }),
    });
    expect(patchSettings.status).toBe(200);

    const getSettings = await api.request("https://tower.example.com/api/v1/mail/settings", {
      headers: { Cookie: cookie1 },
    });
    expect(getSettings.status).toBe(200);
    expect(await getSettings.json()).toMatchObject({
      settings: {
        signatureText: "Acme Owner\nVP Engineering",
        signatureEnabled: true,
        oooEnabled: true,
        oooSubject: "Out of Office",
        oooBody: "Back on Monday.",
        blockRemoteImages: false,
        defaultDensity: "compact",
      },
    });

    // Also verify D1 mailbox_preferences_json column persistence when column exists on schema
    const dbWithPrefsCol = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(dbWithPrefsCol);
    const { results: cols } = await dbWithPrefsCol
      .prepare("PRAGMA table_info(mailboxes)")
      .all<{ name: string }>();
    if (!cols.some((c) => c.name === "mailbox_preferences_json")) {
      await dbWithPrefsCol.exec(
        "ALTER TABLE mailboxes ADD COLUMN mailbox_preferences_json TEXT NOT NULL DEFAULT '{}'",
      );
    }
    const apiWithCol = createTowerApi(() => ({}), { db: dbWithPrefsCol });
    const patchColRes = await apiWithCol.request("https://tower.example.com/api/v1/mail/settings", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        signatureText: "Persisted in D1 JSON",
        defaultDensity: "spacious",
        blockRemoteImages: true,
      }),
    });
    expect(patchColRes.status).toBe(200);
    const rawMbx = await dbWithPrefsCol
      .prepare(
        "SELECT signature_text, mailbox_preferences_json FROM mailboxes WHERE id = 'mbx_demo_admin'",
      )
      .first<{ signature_text: string; mailbox_preferences_json: string }>();
    expect(rawMbx?.signature_text).toBe("Persisted in D1 JSON");
    expect(JSON.parse(rawMbx?.mailbox_preferences_json ?? "{}")).toMatchObject({
      defaultDensity: "spacious",
      blockRemoteImages: true,
    });
  });

  it("enforces TOWER_STRICT_AUTH=true by disabling demo fallback (401 AUTH_REQUIRED) while allowing valid sessions/API keys and public routes", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    // Give demo admin a real PBKDF2 password so we can authenticate via login under strict mode
    const authRepo = new AuthRepository(db);
    await authRepo.updateUser("usr_demo_admin", {
      passwordHash: await hashPassword("StrictAdminPass!2026"),
    });

    const strictEnv = () =>
      ({
        TOWER_STRICT_AUTH: "true",
      }) as Record<string, unknown>;
    const strictApi = createTowerApi(strictEnv, { db });

    // Unauthenticated protected routes MUST return 401 { error: "Authentication required", code: "AUTH_REQUIRED" }
    const protectedPaths = [
      "/api/v1/workspace",
      "/api/v1/mail/messages",
      "/api/v1/mail/settings",
      "/api/v1/chat/channels",
      "/api/v1/admin/overview",
    ];
    for (const path of protectedPaths) {
      const res = await strictApi.request(`https://tower.example.com${path}`);
      expect(res.status, `Expected 401 on ${path}`).toBe(401);
      expect(await res.json()).toEqual({
        error: "Authentication required",
        code: "AUTH_REQUIRED",
      });
    }

    // Public routes continue to work without auth under TOWER_STRICT_AUTH=true,
    // while synthetic demo-token RSVP fixture is blocked (SEC-01)
    expect((await strictApi.request("https://tower.example.com/api/health")).status).toBe(200);
    expect(
      (await strictApi.request("https://tower.example.com/api/v1/meetings/mtg_demo_standup/public"))
        .status,
    ).toBe(200);
    expect(
      (await strictApi.request("https://tower.example.com/api/v1/calendar/rsvp/demo-token")).status,
    ).toBe(404);

    // Real persisted RSVP tokens still work publicly without auth under TOWER_STRICT_AUTH=true
    const realStrictRsvpToken = "rsvp_strict_real_public_token_001";
    await db
      .prepare(
        `INSERT INTO calendar_rsvps (
          id, event_id, attendee_email, status, rsvp_token_hash, comment, verified_via_dkim, updated_at
        ) VALUES ('rsvp_strict_1', 'evt_demo_standup', 'strict-guest@example.org', 'pending', ?, '', 0, ?)`,
      )
      .bind(await sha256Hex(realStrictRsvpToken), new Date().toISOString())
      .run();
    expect(
      (
        await strictApi.request(
          `https://tower.example.com/api/v1/calendar/rsvp/${realStrictRsvpToken}`,
        )
      ).status,
    ).toBe(200);

    // Authenticate with real session cookie -> protected routes return 200
    const loginRes = await strictApi.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "admin@tower.local", password: "StrictAdminPass!2026" }),
    });
    expect(loginRes.status).toBe(200);
    const cookie = extractSessionCookie(loginRes);

    expect(
      (
        await strictApi.request("https://tower.example.com/api/v1/workspace", {
          headers: { Cookie: cookie },
        })
      ).status,
    ).toBe(200);

    // Mint an API key with the session and verify Bearer auth returns 200 under strict mode
    const keyRes = await strictApi.request("https://tower.example.com/api/v1/connections/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        name: "Strict Mode Key",
        kind: "agent_api_key",
        scopes: ["mail:read"],
        mailboxAllowlist: ["mbx_demo_admin"],
      }),
    });
    expect(keyRes.status).toBe(201);
    const { secret } = (await keyRes.json()) as { secret: string };

    const bearerRes = await strictApi.request("https://tower.example.com/api/v1/mail/messages", {
      headers: { Authorization: `Bearer ${secret}` },
    });
    expect(bearerRes.status).toBe(200);

    // Non-strict preview mode (TOWER_STRICT_AUTH unset) still allows demo fallback (200)
    const previewApi = createTowerApi(() => ({}), { db });
    expect((await previewApi.request("https://tower.example.com/api/v1/workspace")).status).toBe(
      200,
    );
  });
});
