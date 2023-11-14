import {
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
});
