import { isAllowedPushEndpoint } from "@tower/contracts";
import { describe, expect, it } from "vitest";
import {
  assertSafeHeaderValue,
  buildVapidAuthHeader,
  computeAuditChainHash,
  encryptWebPushPayload,
  generateEmailOtp,
  generateKey256,
  generateTotpCode,
  generateVapidKeyPair,
  hashPassword,
  normalizeCollisionAddress,
  openAesGcmText,
  randomBytes,
  sanitizeEmailHtml,
  sealAesGcm,
  verifyPassword,
  verifyTotpCode,
} from "./index.ts";

describe("@tower/core crypto & safety", () => {
  it("seals and opens AES-256-GCM envelopes with strict AAD binding", async () => {
    const key = generateKey256();
    const env = await sealAesGcm(key, "kek-v1", "hello tower", "mailbox:mb_1:msg:m_1");
    const plain = await openAesGcmText(key, env, "mailbox:mb_1:msg:m_1");
    expect(plain).toBe("hello tower");

    await expect(openAesGcmText(key, env, "mailbox:mb_2:msg:m_1")).rejects.toThrow();
  });

  it("hashes and verifies passwords with constant-time PBKDF2", async () => {
    const hash = await hashPassword("correct-horse-battery-staple", 10_000);
    expect(await verifyPassword("correct-horse-battery-staple", hash)).toBe(true);
    expect(await verifyPassword("wrong-password", hash)).toBe(false);
  });

  it("generates and verifies RFC 6238 TOTP codes and 6-digit email OTPs", async () => {
    const secret = randomBytes(20);
    const now = 1_764_350_000_000;
    const code = await generateTotpCode(secret, now);
    expect(code).toMatch(/^\d{6}$/);
    expect(await verifyTotpCode(secret, code, now)).toBe(true);
    expect(await verifyTotpCode(secret, "000000", now)).toBe(false);
    expect(generateEmailOtp()).toMatch(/^\d{6}$/);
  });

  it("generates VAPID keys, signs ES256 auth headers, and encrypts RFC 8291 payloads", async () => {
    const vapidKeys = await generateVapidKeyPair();
    const authHeader = await buildVapidAuthHeader("https://web.push.apple.com/Q12345", {
      ...vapidKeys,
      subject: "mailto:ops@tower.local",
    });
    expect(authHeader.startsWith("vapid t=")).toBe(true);
    expect(authHeader).toContain(`, k=${vapidKeys.publicKey}`);

    const clientPair = await generateVapidKeyPair();
    const authSecret = Buffer.from(randomBytes(16)).toString("base64url");
    const encrypted = await encryptWebPushPayload(
      {
        endpoint: "https://web.push.apple.com/Q12345",
        keys: { p256dh: clientPair.publicKey, auth: authSecret },
      },
      JSON.stringify({ title: "Tower", body: "New mention in #engineering" }),
    );
    expect(encrypted.byteLength).toBeGreaterThan(86);
  });

  it("enforces strict SSRF-safe push endpoint allowlist", () => {
    expect(isAllowedPushEndpoint("https://web.push.apple.com/abc")).toBe(true);
    expect(isAllowedPushEndpoint("https://fcm.googleapis.com/fcm/send/123")).toBe(true);
    expect(isAllowedPushEndpoint("http://fcm.googleapis.com/fcm/send/123")).toBe(false);
    expect(isAllowedPushEndpoint("https://127.0.0.1/push")).toBe(false);
    expect(isAllowedPushEndpoint("https://evil.example.com/push")).toBe(false);
  });

  it("sanitizes email HTML, strips tracking pixels, and validates RFC 5322 headers", () => {
    const result = sanitizeEmailHtml(
      `<p>Hello <a href="https://flycockpit.app">link</a></p><script>alert(1)</script><img width="1" height="1" src="https://track.example/p.gif"><img src="https://cdn.example/banner.png">`,
    );
    expect(result.html).not.toContain("<script");
    expect(result.strippedTrackingPixels).toBe(1);
    expect(result.hasRemoteImages).toBe(true);
    expect(result.html).toContain('rel="noopener noreferrer"');
    expect(result.html).toContain('data-blocked-remote-src="1"');

    expect(() => assertSafeHeaderValue("Subject", "Hello\r\nBcc: leak@evil.com")).toThrow();
    expect(() => assertSafeHeaderValue("Bcc", "secret@example.com")).toThrow();
    expect(() => assertSafeHeaderValue("Subject", "Quarterly Update")).not.toThrow();
    expect(normalizeCollisionAddress("A.lice+billing@Example.com")).toBe("alice@example.com");
  });

  it("computes deterministic audit chain links", async () => {
    const h1 = await computeAuditChainHash(
      "GENESIS",
      1,
      "actor_1",
      "auth.login",
      "user:1",
      "2026-11-28T00:00:00Z",
      "{}",
    );
    const h2 = await computeAuditChainHash(
      "GENESIS",
      1,
      "actor_1",
      "auth.login",
      "user:1",
      "2026-11-28T00:00:00Z",
      "{}",
    );
    expect(h1).toBe(h2);
    expect(h1).toHaveLength(64);
  });
});
