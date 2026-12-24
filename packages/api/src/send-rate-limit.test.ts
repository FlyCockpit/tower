import { hashPassword } from "@tower/core";
import {
  AuthRepository,
  CalendarMeetingRepository,
  createLocalD1Database,
  IdpOpsRepository,
  MailRepository,
  seedDemoWorkspace,
} from "@tower/db";
import { describe, expect, it } from "vitest";
import { createTowerApi } from "./index.ts";

describe("atomic outbound send rate-limit reservation (POST /messages/send)", () => {
  it("never lets parallel distinct-key sends exceed the per-minute cap, and charges idempotent retries once", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const opsRepo = new IdpOpsRepository(db);
    const mailRepo = new MailRepository(db);
    const api = createTowerApi(() => ({}), { db });

    // Tiny per-minute cap; hour/day unlimited (0).
    await opsRepo.updateWorkspaceSettings({
      sendingLimitPerMinute: 2,
      sendingLimitPerHour: 0,
      sendingLimitPerDay: 0,
    });

    const sendOnce = (key: string, subject: string) =>
      api.request("https://tower.example.com/api/v1/mail/messages/send", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify({
          mailboxId: "mbx_demo_admin",
          to: ["partner@external.io"],
          subject,
          text: "Rate limit race probe",
        }),
      });

    // Five parallel sends with distinct idempotency keys, one recipient each.
    const responses = await Promise.all([
      sendOnce("rate-race-key-1", "Race 1"),
      sendOnce("rate-race-key-2", "Race 2"),
      sendOnce("rate-race-key-3", "Race 3"),
      sendOnce("rate-race-key-4", "Race 4"),
      sendOnce("rate-race-key-5", "Race 5"),
    ]);

    const accepted = responses.filter((r) => r.status === 201);
    const rejected = responses.filter((r) => r.status === 429);
    expect(accepted).toHaveLength(2);
    expect(rejected).toHaveLength(3);

    for (const res of rejected) {
      expect(res.headers.get("Retry-After")).toBe("60");
      const body = (await res.json()) as { error: string; code: string };
      expect(body.code).toBe("RATE_LIMIT_EXCEEDED");
      expect(body.error).toBe("Sending rate limit per minute exceeded");
    }

    const acceptedBodies = await Promise.all(
      accepted.map(async (r) => (await r.json()) as { messageId: string; replayed: boolean }),
    );
    expect(new Set(acceptedBodies.map((b) => b.messageId)).size).toBe(2);

    // Exactly the cap was charged — rejected sends leave no stale charge behind.
    const counts = await mailRepo.getSendRateCounts("usr_demo_admin", "mbx_demo_admin");
    expect(counts.userLastMinute).toBe(2);

    // Idempotent retry of an accepted send is not double-charged, even at the cap.
    const acceptedKeys = [
      "rate-race-key-1",
      "rate-race-key-2",
      "rate-race-key-3",
      "rate-race-key-4",
      "rate-race-key-5",
    ];
    const retryIndex = responses.findIndex((r) => r.status === 201);
    const retryKey = acceptedKeys[retryIndex];
    if (!retryKey) throw new Error("Expected an accepted send to retry");
    const retryRes = await sendOnce(retryKey, `Race ${retryIndex + 1}`);
    expect(retryRes.status).toBe(200);
    const retryBody = (await retryRes.json()) as { messageId: string; replayed: boolean };
    expect(retryBody.replayed).toBe(true);
    expect(retryBody.messageId).toBe(
      acceptedBodies.find((b) => b.messageId === retryBody.messageId)?.messageId,
    );

    const countsAfterRetry = await mailRepo.getSendRateCounts("usr_demo_admin", "mbx_demo_admin");
    expect(countsAfterRetry.userLastMinute).toBe(2);
  });

  it("enforces workspace send rate limits when DLP-held mail is approved and preserves pending state on 429", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);
    const mailRepo = new MailRepository(db);
    const api = createTowerApi(() => ({}), { db });

    await opsRepo.updateWorkspaceSettings({
      sendingLimitPerMinute: 1,
      sendingLimitPerHour: 0,
      sendingLimitPerDay: 0,
    });
    await opsRepo.createDlpPolicy({
      name: "Hold Confidential Keyword",
      verdict: "require-approval",
      rules: [
        {
          id: "rule_kw",
          type: "literal",
          pattern: "HOLD-FOR-REVIEW",
          action: "require-approval",
        },
      ],
    });

    // Create a distinct reviewer with session cookie (no self-approval)
    const reviewer = await authRepo.createUser({
      email: "dlp-reviewer-rate@tower.local",
      displayName: "DLP Reviewer",
      passwordHash: await hashPassword("ReviewerRate!2026"),
      role: "dlp_reviewer",
    });
    const reviewerLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: reviewer.email, password: "ReviewerRate!2026" }),
    });
    expect(reviewerLogin.status).toBe(200);
    const setCookie = reviewerLogin.headers.get("set-cookie") ?? "";
    const cookieMatch = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
    if (!cookieMatch?.[1]) throw new Error(`Missing session cookie in: ${setCookie}`);
    const reviewerCookie = cookieMatch[1];

    const submitHeld = (key: string, subject: string) =>
      api.request("https://tower.example.com/api/v1/mail/messages/send", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Idempotency-Key": key },
        body: JSON.stringify({
          mailboxId: "mbx_demo_admin",
          to: ["partner@external.io"],
          subject,
          text: "Body containing HOLD-FOR-REVIEW token",
        }),
      });

    const heldRes1 = await submitHeld("dlp-rate-hold-1", "Held 1");
    const heldRes2 = await submitHeld("dlp-rate-hold-2", "Held 2");
    expect(heldRes1.status).toBe(202);
    expect(heldRes2.status).toBe(202);
    const held1 = (await heldRes1.json()) as {
      reviewId: string;
      sendJobId: string;
      messageId: string;
    };
    const held2 = (await heldRes2.json()) as {
      reviewId: string;
      sendJobId: string;
      messageId: string;
    };

    // Holding does not consume send quota before approval
    expect(
      (await mailRepo.getSendRateCounts("usr_demo_admin", "mbx_demo_admin")).userLastMinute,
    ).toBe(0);

    // Concurrent approval of both held sends honors per-minute cap = 1
    const approve = (reviewId: string) =>
      api.request(`https://tower.example.com/api/v1/compliance/dlp/reviews/${reviewId}/decide`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: reviewerCookie },
        body: JSON.stringify({ decision: "approved", note: "Release checked" }),
      });

    const [dec1, dec2] = await Promise.all([approve(held1.reviewId), approve(held2.reviewId)]);
    const okDecision = [dec1, dec2].find((r) => r.status === 200);
    const rateLimitedDecision = [dec1, dec2].find((r) => r.status === 429);
    expect(okDecision).toBeDefined();
    expect(rateLimitedDecision).toBeDefined();
    expect(rateLimitedDecision?.headers.get("Retry-After")).toBe("60");
    const limitBody = (await rateLimitedDecision?.json()) as { code: string; error: string };
    expect(limitBody.code).toBe("RATE_LIMIT_EXCEEDED");

    // Exactly 1 send event recorded; denied held message remains pending / awaiting_dlp
    expect(
      (await mailRepo.getSendRateCounts("usr_demo_admin", "mbx_demo_admin")).userLastMinute,
    ).toBe(1);
    const deniedHeld = dec1.status === 429 ? held1 : held2;
    expect(
      await db
        .prepare("SELECT status FROM dlp_reviews WHERE id = ?")
        .bind(deniedHeld.reviewId)
        .first<{ status: string }>(),
    ).toEqual({ status: "pending" });
    expect(
      await db
        .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
        .bind(deniedHeld.sendJobId)
        .first<{ status: string }>(),
    ).toEqual({ status: "awaiting_dlp" });
    expect(
      await db
        .prepare("SELECT status FROM mail_messages WHERE id = ?")
        .bind(deniedHeld.messageId)
        .first<{ status: string }>(),
    ).toEqual({ status: "awaiting_dlp" });

    // Once at the cap, submitting another held send is also rejected with 429
    const heldAtCap = await submitHeld("dlp-rate-hold-3", "Held 3 at cap");
    expect(heldAtCap.status).toBe(429);
    expect(heldAtCap.headers.get("Retry-After")).toBe("60");
  });

  it("accounts transactional HTTP sends against workspace send rate limits and releases transactional quota on 429", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const opsRepo = new IdpOpsRepository(db);
    const mailRepo = new MailRepository(db);
    const api = createTowerApi(() => ({}), { db });

    await opsRepo.updateWorkspaceSettings({
      sendingLimitPerMinute: 1,
      sendingLimitPerHour: 0,
      sendingLimitPerDay: 0,
    });

    const txAccount = await opsRepo.createTransactionalAccount({
      name: "Workspace Rate Account",
      ownerUserId: "usr_demo_admin",
      approvedFrom: ["admin@tower.local"],
      rateLimitPerMinute: 100,
      dailyQuota: 100,
    });
    const credRes = await api.request(
      `https://tower.example.com/api/v1/transactional/accounts/${txAccount.id}/credentials`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind: "http", label: "HTTP Rate Key" }),
      },
    );
    expect(credRes.status).toBe(201);
    const credBody = (await credRes.json()) as { secret: string };

    const sendTx = (subject: string) =>
      api.request("https://tower.example.com/api/v1/transactional/send", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${credBody.secret}`,
        },
        body: JSON.stringify({
          from: "admin@tower.local",
          to: ["customer@external.io"],
          subject,
          text: "Transactional workspace accounting test",
        }),
      });

    // First transactional HTTP send succeeds and records workspace rate usage
    const firstRes = await sendTx("Receipt #1");
    expect(firstRes.status).toBe(202);
    expect(
      (await mailRepo.getSendRateCounts("usr_demo_admin", "mbx_demo_admin")).userLastMinute,
    ).toBe(1);

    // Second transactional HTTP send hits workspace per-minute cap and releases transactional quota
    const secondRes = await sendTx("Receipt #2");
    expect(secondRes.status).toBe(429);
    expect(secondRes.headers.get("Retry-After")).toBe("60");
    const secondBody = (await secondRes.json()) as { code: string; error: string };
    expect(secondBody.code).toBe("RATE_LIMIT_EXCEEDED");

    const updatedAccount = await opsRepo.getTransactionalAccount(txAccount.id);
    expect(updatedAccount?.sentToday).toBe(1);
    expect(
      (await mailRepo.getSendRateCounts("usr_demo_admin", "mbx_demo_admin")).userLastMinute,
    ).toBe(1);

    // Standard mail send also observes the workspace quota consumed by the transactional send
    const standardSend = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": "tx-shared-workspace-cap",
      },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["partner@external.io"],
        subject: "Blocked by shared workspace cap",
        text: "Should observe transactional usage",
      }),
    });
    expect(standardSend.status).toBe(429);
    expect(standardSend.headers.get("Retry-After")).toBe("60");
  });

  it("does not create or modify calendar events when an RSVP reply hits 429 RATE_LIMIT_EXCEEDED", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const opsRepo = new IdpOpsRepository(db);
    const mailRepo = new MailRepository(db);
    const calRepo = new CalendarMeetingRepository(db);
    const api = createTowerApi(() => ({}), { db });

    await opsRepo.updateWorkspaceSettings({
      sendingLimitPerMinute: 1,
      sendingLimitPerHour: 0,
      sendingLimitPerDay: 0,
    });

    const inviteUid = "rsvp-rate-limit-uid-1@external.io";
    const inviteIcs = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//Test//EN",
      "METHOD:REQUEST",
      "BEGIN:VEVENT",
      `UID:${inviteUid}`,
      "DTSTART:20261220T150000Z",
      "DTEND:20261220T160000Z",
      "SUMMARY:Architecture Sync",
      "ORGANIZER;CN=Organizer:mailto:organizer@external.io",
      "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:admin@tower.local",
      "END:VEVENT",
      "END:VCALENDAR",
    ].join("\r\n");

    const inviteMsg = await mailRepo.insertMessage({
      mailboxId: "mbx_demo_admin",
      direction: "inbound",
      status: "received",
      fromName: "Organizer",
      fromAddress: "organizer@external.io",
      to: ["admin@tower.local"],
      subject: "Invitation: Architecture Sync",
      textBody: inviteIcs,
    });

    // Clear any pre-seeded events for this UID and consume the single per-minute send slot
    const initialCals = await calRepo.listCalendars("usr_demo_admin");
    const initialCalCount = initialCals.length;
    await mailRepo.recordSendRateEvent("usr_demo_admin", "mbx_demo_admin", 1);

    // 1. Accepted RSVP at the cap returns 429 and creates NO calendar event
    const rsvpBlocked = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${inviteMsg.id}/rsvp`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": "rsvp-rate-blocked-create",
        },
        body: JSON.stringify({
          mailboxId: "mbx_demo_admin",
          status: "accepted",
        }),
      },
    );
    expect(rsvpBlocked.status).toBe(429);
    expect(rsvpBlocked.headers.get("Retry-After")).toBe("60");
    const blockedBody = (await rsvpBlocked.json()) as { code: string };
    expect(blockedBody.code).toBe("RATE_LIMIT_EXCEEDED");

    const calsAfterBlocked = await calRepo.listCalendars("usr_demo_admin");
    expect(calsAfterBlocked).toHaveLength(initialCalCount);
    for (const cal of calsAfterBlocked) {
      expect(await calRepo.getEventByUid(cal.id, inviteUid)).toBeNull();
    }

    // 2. Existing calendar event is NOT modified when a tentative RSVP hits 429
    const primaryCal =
      calsAfterBlocked[0] ??
      (await calRepo.createCalendar({
        mailboxId: "mbx_demo_admin",
        ownerUserId: "usr_demo_admin",
        name: "Primary",
      }));
    const existingEvt = await calRepo.createEvent({
      calendarId: primaryCal.id,
      ownerUserId: "usr_demo_admin",
      uid: inviteUid,
      title: "Original Unchanged Title",
      startsAt: "2026-12-20T15:00:00.000Z",
      endsAt: "2026-12-20T16:00:00.000Z",
      attendees: [{ email: "admin@tower.local", status: "pending" }],
    });

    const rsvpBlockedUpdate = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${inviteMsg.id}/rsvp`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": "rsvp-rate-blocked-update",
        },
        body: JSON.stringify({
          mailboxId: "mbx_demo_admin",
          status: "tentative",
        }),
      },
    );
    expect(rsvpBlockedUpdate.status).toBe(429);
    expect(rsvpBlockedUpdate.headers.get("Retry-After")).toBe("60");

    const evtAfterBlocked = await calRepo.getEventByUid(primaryCal.id, inviteUid);
    expect(evtAfterBlocked?.id).toBe(existingEvt.id);
    expect(evtAfterBlocked?.title).toBe("Original Unchanged Title");
    expect(evtAfterBlocked?.attendees).toEqual([{ email: "admin@tower.local", status: "pending" }]);

    // 3. When quota is available, accepted RSVP succeeds, updates event once, and idempotent replay at cap preserves calendarEventId
    await opsRepo.updateWorkspaceSettings({
      sendingLimitPerMinute: 2,
      sendingLimitPerHour: 0,
      sendingLimitPerDay: 0,
    });
    const rsvpOk = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${inviteMsg.id}/rsvp`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": "rsvp-rate-ok-key",
        },
        body: JSON.stringify({
          mailboxId: "mbx_demo_admin",
          status: "accepted",
        }),
      },
    );
    expect(rsvpOk.status).toBe(200);
    const rsvpOkBody = (await rsvpOk.json()) as {
      replayed: boolean;
      calendarEventId: string | null;
      replyMessageId: string;
    };
    expect(rsvpOkBody.replayed).toBe(false);
    expect(rsvpOkBody.calendarEventId).toBe(existingEvt.id);

    const rsvpReplay = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${inviteMsg.id}/rsvp`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": "rsvp-rate-ok-key",
        },
        body: JSON.stringify({
          mailboxId: "mbx_demo_admin",
          status: "accepted",
        }),
      },
    );
    expect(rsvpReplay.status).toBe(200);
    const rsvpReplayBody = (await rsvpReplay.json()) as {
      replayed: boolean;
      calendarEventId: string | null;
      replyMessageId: string;
    };
    expect(rsvpReplayBody.replayed).toBe(true);
    expect(rsvpReplayBody.calendarEventId).toBe(existingEvt.id);
    expect(rsvpReplayBody.replyMessageId).toBe(rsvpOkBody.replyMessageId);
    expect(
      (await mailRepo.getSendRateCounts("usr_demo_admin", "mbx_demo_admin")).userLastMinute,
    ).toBe(2);

    // 4. Early existingIdem replay still resolves calendarEventId via read-only lookup even if response_json stored null
    const rsvpIdempotencyKey = `rsvp:mbx_demo_admin:${inviteMsg.id}:accepted`;
    const nullPatchResult = await db
      .prepare(
        `UPDATE mail_idempotency_keys
         SET response_json = ?
         WHERE mailbox_id = ? AND idempotency_key = ?`,
      )
      .bind(
        JSON.stringify({
          ok: true,
          uid: inviteUid,
          status: "accepted",
          calendarEventId: null,
          replyMessageId: rsvpOkBody.replyMessageId,
        }),
        "mbx_demo_admin",
        rsvpIdempotencyKey,
      )
      .run();
    expect(nullPatchResult.meta?.changes).toBe(1);
    const rsvpNullFallbackReplay = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${inviteMsg.id}/rsvp`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": "rsvp-rate-ok-key",
        },
        body: JSON.stringify({
          mailboxId: "mbx_demo_admin",
          status: "accepted",
        }),
      },
    );
    expect(rsvpNullFallbackReplay.status).toBe(200);
    const rsvpNullFallbackBody = (await rsvpNullFallbackReplay.json()) as {
      replayed: boolean;
      calendarEventId: string | null;
      replyMessageId: string;
    };
    expect(rsvpNullFallbackBody.replayed).toBe(true);
    expect(rsvpNullFallbackBody.calendarEventId).toBe(existingEvt.id);
    expect(rsvpNullFallbackBody.replyMessageId).toBe(rsvpOkBody.replyMessageId);
  });
});
