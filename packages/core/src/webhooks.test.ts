import { describe, expect, it } from "vitest";
import {
  clearSnsCertificateCache,
  deriveCanonicalWebhookEventId,
  extractSpkiFromX509Pem,
  isValidSnsSigningCertUrl,
  parseProviderFeedback,
  SNS_CERT_MAX_BYTES,
  shouldSuppressAfterSoftBounces,
  signWebhookPayload,
  verifyAndParseProviderFeedback,
  verifySnsWebhookSignature,
  verifyStandardWebhookSignature,
  verifyTowerWebhookSignature,
  verifyWebhookSignature,
} from "./webhooks.ts";

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i] ?? 0);
  return btoa(bin);
}

function derLen(len: number): number[] {
  if (len < 0x80) return [len];
  const out: number[] = [];
  let n = len;
  while (n > 0) {
    out.unshift(n & 0xff);
    n >>= 8;
  }
  return [0x80 | out.length, ...out];
}

function derTlv(tag: number, content: Uint8Array): Uint8Array {
  const l = derLen(content.length);
  const res = new Uint8Array(1 + l.length + content.length);
  res[0] = tag;
  res.set(l, 1);
  res.set(content, 1 + l.length);
  return res;
}

function concatArrays(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/**
 * Generates an ephemeral RSA-2048 keypair + minimal DER X.509 v3 PEM certificate
 * using pure Web Crypto for testing AWS SNS signature verification.
 */
async function generateTestRsaSnsCert(): Promise<{
  privateKey: CryptoKey;
  certPem: string;
}> {
  const kp = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
  // sha256WithRSAEncryption OID 1.2.840.113549.1.1.11 + NULL
  const sigAlg = derTlv(
    0x30,
    new Uint8Array([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00]),
  );
  const version = derTlv(0xa0, derTlv(0x02, new Uint8Array([0x02])));
  const serial = derTlv(0x02, new Uint8Array([0x01, 0x02, 0x03]));
  const cn = derTlv(
    0x30,
    derTlv(
      0x31,
      derTlv(
        0x30,
        concatArrays([
          new Uint8Array([0x06, 0x03, 0x55, 0x04, 0x03]),
          derTlv(0x0c, new TextEncoder().encode("sns.us-east-1.amazonaws.com")),
        ]),
      ),
    ),
  );
  const validity = derTlv(
    0x30,
    concatArrays([
      derTlv(0x17, new TextEncoder().encode("260101000000Z")),
      derTlv(0x17, new TextEncoder().encode("300101000000Z")),
    ]),
  );
  const tbs = derTlv(0x30, concatArrays([version, serial, sigAlg, cn, validity, cn, spki]));
  const tbsCopy = new Uint8Array(new ArrayBuffer(tbs.byteLength));
  tbsCopy.set(tbs);
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, kp.privateKey, tbsCopy),
  );
  const bitString = derTlv(0x03, concatArrays([new Uint8Array([0x00]), sig]));
  const certDer = derTlv(0x30, concatArrays([tbs, sigAlg, bitString]));
  const b64 = bytesToBase64(certDer);
  const certPem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----`;
  return { privateKey: kp.privateKey, certPem };
}

async function signSnsNotificationEnvelope(
  envelope: Record<string, string>,
  privateKey: CryptoKey,
): Promise<Record<string, string>> {
  const keys = ["Message", "MessageId"];
  if (envelope.Subject !== undefined) keys.push("Subject");
  keys.push("Timestamp", "TopicArn", "Type");
  let canonical = "";
  for (const k of keys) {
    canonical += `${k}\n${envelope[k] ?? ""}\n`;
  }
  const bytes = new TextEncoder().encode(canonical);
  const buf = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  buf.set(bytes);
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, privateKey, buf),
  );
  return {
    ...envelope,
    SignatureVersion: "2",
    Signature: bytesToBase64(sig),
  };
}

async function signSvixTestHeader(
  id: string,
  timestamp: string,
  body: string,
  secretBase64: string,
): Promise<string> {
  const binary = atob(secretBase64);
  const keyBytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) keyBytes[i] = binary.charCodeAt(i);

  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const data = new TextEncoder().encode(`${id}.${timestamp}.${body}`);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, data));
  let sigBin = "";
  for (let i = 0; i < sig.length; i++) sigBin += String.fromCharCode(sig[i] ?? 0);
  return `v1,${btoa(sigBin)}`;
}

describe("@tower/core webhooks & provider feedback", () => {
  describe("outbound webhook HMAC-SHA256 signing & rotation overlap", () => {
    it("signs and verifies exact payload bytes and detects tampering", async () => {
      const payload = new TextEncoder().encode('{"event":"message.inbound","id":"msg_1"}');
      const now = 1_764_350_000;

      const signed = await signWebhookPayload(payload, "wh_secret_active", now);
      expect(signed.headerValue).toBe(`t=${now},v1=${signed.signature}`);

      const ok = await verifyWebhookSignature(payload, signed.headerValue, "wh_secret_active", {
        nowSeconds: now + 120,
      });
      expect(ok).toEqual({ valid: true, matchedSlot: "active", timestamp: now });

      // Tampering a single byte fails verification
      const tampered = new Uint8Array(payload);
      tampered[tampered.length - 1] = 0x20;
      const bad = await verifyWebhookSignature(tampered, signed.headerValue, "wh_secret_active", {
        nowSeconds: now + 10,
      });
      expect(bad.valid).toBe(false);
      expect(bad.reason).toBe("signature_mismatch");
    });

    it("supports secret rotation overlap windows (active + previous)", async () => {
      const body = '{"event":"webhook.test"}';
      const now = 1_764_350_000;

      // Signed with old secret before receiver updated, verified against ring { active, previous }
      const oldSigned = await signWebhookPayload(body, "secret-v1", now);
      const verifiedOld = await verifyWebhookSignature(
        body,
        oldSigned.headerValue,
        { active: "secret-v2", previous: "secret-v1" },
        { nowSeconds: now + 5 },
      );
      expect(verifiedOld).toEqual({ valid: true, matchedSlot: "previous", timestamp: now });

      // Dual-signed with both active and previous: receiver holding only previous still verifies!
      const dualSigned = await signWebhookPayload(
        body,
        { active: "secret-v2", previous: "secret-v1" },
        now,
      );
      expect(dualSigned.signatures).toHaveLength(2);
      const verifiedByOldReceiver = await verifyWebhookSignature(
        body,
        dualSigned.headerValue,
        "secret-v1",
        { nowSeconds: now + 5 },
      );
      expect(verifiedByOldReceiver.valid).toBe(true);
    });

    it("enforces timestamp tolerance (default 300s)", async () => {
      const body = '{"event":"message.outbound"}';
      const signedAt = 1_764_350_000;
      const signed = await signWebhookPayload(body, "sec-1", signedAt);

      const expired = await verifyWebhookSignature(body, signed.headerValue, "sec-1", {
        nowSeconds: signedAt + 301,
      });
      expect(expired.valid).toBe(false);
      expect(expired.reason).toBe("timestamp_out_of_tolerance");

      const withinCustom = await verifyWebhookSignature(body, signed.headerValue, "sec-1", {
        nowSeconds: signedAt + 301,
        toleranceSeconds: 600,
      });
      expect(withinCustom.valid).toBe(true);
    });
  });

  describe("inbound provider bounce/complaint feedback normalizer", () => {
    it("fails closed by default on unsigned AWS SNS/SES and Resend payloads (SEC-07)", async () => {
      const unsignedSns = JSON.stringify({
        Type: "Notification",
        MessageId: "sns-unsigned-1",
        TopicArn: "arn:aws:sns:us-east-1:123456789012:ses-bounces",
        Timestamp: "2026-11-28T14:00:01.000Z",
        Message: JSON.stringify({
          notificationType: "Bounce",
          bounce: {
            bounceType: "Permanent",
            feedbackId: "fb-1",
            bouncedRecipients: [{ emailAddress: "victim@example.com" }],
          },
        }),
      });

      await expect(parseProviderFeedback(unsignedSns)).rejects.toThrow(
        /signature verification required/i,
      );

      const snsResult = await verifyAndParseProviderFeedback(unsignedSns);
      expect(snsResult.verified).toBe(false);
      expect(snsResult.events).toEqual([]);
      expect(snsResult.reason).toBe("missing_webhook_signature_verification");

      const unsignedResend = JSON.stringify({
        type: "email.bounced",
        created_at: "2026-11-28T14:20:00Z",
        data: {
          email_id: "re_unsigned",
          to: ["victim@example.org"],
          bounce: { type: "Permanent" },
        },
      });

      await expect(parseProviderFeedback(unsignedResend)).rejects.toThrow(
        /signature verification required/i,
      );

      const resendResult = await verifyAndParseProviderFeedback(unsignedResend);
      expect(resendResult.verified).toBe(false);
      expect(resendResult.events).toEqual([]);
    });

    it("verifies signed AWS SNS-wrapped SES notifications, enforces TopicArn & SigningCertURL, and rejects tampering (SEC-07)", async () => {
      const { privateKey, certPem } = await generateTestRsaSnsCert();
      expect(extractSpkiFromX509Pem(certPem).byteLength).toBeGreaterThan(200);

      expect(
        isValidSnsSigningCertUrl(
          "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-12345.pem",
        ),
      ).toBe(true);
      expect(
        isValidSnsSigningCertUrl(
          "http://sns.us-east-1.amazonaws.com/SimpleNotificationService-12345.pem",
        ),
      ).toBe(false);
      expect(
        isValidSnsSigningCertUrl("https://evil.example/sns.us-east-1.amazonaws.com/cert.pem"),
      ).toBe(false);
      expect(isValidSnsSigningCertUrl("https://sns.us-east-1.amazonaws.com/cert.txt")).toBe(false);

      const topicArn = "arn:aws:sns:us-east-1:123456789012:tower-ses-feedback";
      const sesMessage = {
        notificationType: "Bounce",
        bounce: {
          bounceType: "Permanent",
          feedbackId: "ses-fb-100",
          timestamp: "2026-11-28T14:00:00.000Z",
          bouncedRecipients: [
            {
              emailAddress: "Ghost@Example.COM",
              diagnosticCode: "smtp; 550 5.1.1 user unknown",
            },
            {
              emailAddress: "bad@example.com",
            },
          ],
        },
        mail: { messageId: "mail-1" },
      };

      const signedEnvelopeObj = await signSnsNotificationEnvelope(
        {
          Type: "Notification",
          MessageId: "sns-msg-1",
          TopicArn: topicArn,
          Timestamp: "2026-11-28T14:00:01.000Z",
          SigningCertURL: "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-test.pem",
          Message: JSON.stringify(sesMessage),
        },
        privateKey,
      );
      const snsEnvelope = JSON.stringify(signedEnvelopeObj);

      const directSnsVerify = await verifySnsWebhookSignature(signedEnvelopeObj, {
        expectedTopicArn: topicArn,
        certificatePem: certPem,
        nowSeconds: Math.floor(Date.parse("2026-11-28T14:01:00.000Z") / 1000),
      });
      expect(directSnsVerify.valid).toBe(true);

      const events = await parseProviderFeedback(snsEnvelope, {
        snsWebhook: {
          expectedTopicArn: topicArn,
          fetchCertificate: async () => certPem,
          nowSeconds: Math.floor(Date.parse("2026-11-28T14:01:00.000Z") / 1000),
        },
      });
      expect(events).toEqual([
        {
          eventType: "hard_bounce",
          recipient: "ghost@example.com",
          providerEventId: "ses-fb-100:ghost@example.com",
          occurredAt: "2026-11-28T14:00:00.000Z",
          provider: "aws_ses",
          diagnosticCode: "smtp; 550 5.1.1 user unknown",
        },
        {
          eventType: "hard_bounce",
          recipient: "bad@example.com",
          providerEventId: "ses-fb-100:bad@example.com",
          occurredAt: "2026-11-28T14:00:00.000Z",
          provider: "aws_ses",
        },
      ]);

      // Rejects unexpected TopicArn
      await expect(
        parseProviderFeedback(snsEnvelope, {
          snsWebhook: {
            expectedTopicArn: "arn:aws:sns:us-east-1:123456789012:other-topic",
            certificatePem: certPem,
          },
        }),
      ).rejects.toThrow(/Invalid AWS SNS webhook signature: sns_topic_arn_mismatch/);

      // Rejects spoofed SigningCertURL
      const spoofedCertEnvelope = JSON.stringify({
        ...signedEnvelopeObj,
        SigningCertURL: "https://attacker.example/fake.pem",
      });
      await expect(
        parseProviderFeedback(spoofedCertEnvelope, {
          snsWebhook: {
            expectedTopicArn: topicArn,
            certificatePem: certPem,
          },
        }),
      ).rejects.toThrow(/Invalid AWS SNS webhook signature: invalid_sns_signing_cert_url/);

      // Rejects tampered SNS Message body
      const tamperedEnvelope = JSON.stringify({
        ...signedEnvelopeObj,
        Message: JSON.stringify({
          ...sesMessage,
          mail: { messageId: "tampered" },
        }),
      });
      await expect(
        parseProviderFeedback(tamperedEnvelope, {
          snsWebhook: {
            expectedTopicArn: topicArn,
            certificatePem: certPem,
          },
        }),
      ).rejects.toThrow(/Invalid AWS SNS webhook signature: sns_signature_mismatch/);

      // Explicit allowUnsignedForTesting opt-in parses unsigned fixture payloads
      const softEvents = await parseProviderFeedback(
        {
          notificationType: "Bounce",
          bounce: {
            bounceType: "Transient",
            feedbackId: "ses-soft-1",
            timestamp: "2026-11-28T14:05:00Z",
            bouncedRecipients: [{ emailAddress: "full@example.com" }],
          },
        },
        { allowUnsignedForTesting: true },
      );
      expect(softEvents[0]?.eventType).toBe("soft_bounce");
    });

    it("parses AWS SES complaint notifications when explicitly verified or opted-in for testing", async () => {
      const payload = JSON.stringify({
        eventType: "Complaint",
        complaint: {
          feedbackId: "ses-cmp-7",
          timestamp: "2026-11-28T14:10:00Z",
          complainedRecipients: [{ emailAddress: "Alice <alice@example.org>" }],
        },
      });

      // Rejected without signature
      await expect(parseProviderFeedback(payload)).rejects.toThrow(/signature/i);

      // Accepted when signed via Tower relay HMAC
      const now = 1_764_350_000;
      const signed = await signWebhookPayload(payload, "relay-secret", now);
      const events = await parseProviderFeedback(payload, {
        towerWebhook: {
          secrets: "relay-secret",
          signatureHeader: signed.headerValue,
          nowSeconds: now + 5,
        },
      });
      expect(events).toEqual([
        {
          eventType: "complaint",
          recipient: "alice@example.org",
          providerEventId: "ses-cmp-7",
          occurredAt: "2026-11-28T14:10:00.000Z",
          provider: "aws_ses",
        },
      ]);
    });

    it("verifies Resend / Svix Standard Webhooks signatures, enforces 5-minute replay window, and normalizes payloads (SEC-07)", async () => {
      const secretB64 = btoa("0123456789abcdef0123456789abcdef");
      const whsec = `whsec_${secretB64}`;
      const ts = "1764350000";
      const id = "msg_svix_42";

      const rawBounce = JSON.stringify({
        type: "email.bounced",
        created_at: "2026-11-28T14:20:00Z",
        data: {
          email_id: "re_email_1",
          to: ["BounceUser@Example.org"],
          bounce: { type: "Permanent", message: "550 mailbox unavailable" },
        },
      });

      const sigHeader = await signSvixTestHeader(id, ts, rawBounce, secretB64);

      const directVerify = await verifyStandardWebhookSignature(
        rawBounce,
        { id, timestamp: ts, signature: sigHeader },
        whsec,
        { nowSeconds: 1_764_350_010 },
      );
      expect(directVerify.valid).toBe(true);

      const verifiedResult = await verifyAndParseProviderFeedback(rawBounce, {
        standardWebhook: {
          secret: whsec,
          headers: { id, timestamp: ts, signature: sigHeader },
          nowSeconds: 1_764_350_010,
        },
      });
      expect(verifiedResult.verified).toBe(true);
      expect(verifiedResult.events).toEqual([
        {
          eventType: "hard_bounce",
          recipient: "bounceuser@example.org",
          providerEventId: "msg_svix_42",
          occurredAt: "2026-11-28T14:20:00.000Z",
          provider: "resend",
          diagnosticCode: "550 mailbox unavailable",
        },
      ]);

      // Reject tampered signature
      await expect(
        parseProviderFeedback(rawBounce, {
          standardWebhook: {
            secret: whsec,
            headers: { id, timestamp: ts, signature: "v1,AAAAAAAAAAAAAAAAAAAAAA==" },
            nowSeconds: 1_764_350_010,
          },
        }),
      ).rejects.toThrow(/Invalid Standard Webhook signature/);

      // Reject expired replay timestamp (> 5 minutes = 300s)
      await expect(
        parseProviderFeedback(rawBounce, {
          standardWebhook: {
            secret: whsec,
            headers: { id, timestamp: ts, signature: sigHeader },
            nowSeconds: 1_764_350_301,
          },
        }),
      ).rejects.toThrow(/timestamp_out_of_tolerance/);

      // Reject missing secret or signature header
      await expect(
        parseProviderFeedback(rawBounce, {
          standardWebhook: {
            secret: "",
            headers: { id, timestamp: ts, signature: sigHeader },
            nowSeconds: 1_764_350_010,
          },
        }),
      ).rejects.toThrow(/missing_secret/);

      // Signed Resend complaint & transient delay
      const rawComplaint = JSON.stringify({
        type: "email.complained",
        created_at: "2026-11-28T14:25:00Z",
        data: { email_id: "re_email_2", to: ["victim@example.org"] },
      });
      const complaintSig = await signSvixTestHeader("msg_svix_43", ts, rawComplaint, secretB64);
      const complaintEvents = await parseProviderFeedback(rawComplaint, {
        standardWebhook: {
          secret: whsec,
          headers: { id: "msg_svix_43", timestamp: ts, signature: complaintSig },
          nowSeconds: 1_764_350_010,
        },
      });
      expect(complaintEvents[0]?.eventType).toBe("complaint");

      const rawDelayed = JSON.stringify({
        type: "email.delivery_delayed",
        created_at: "2026-11-28T14:30:00Z",
        data: { email_id: "re_email_3", to: ["delayed@example.org"] },
      });
      const delayedSig = await signSvixTestHeader("msg_svix_44", ts, rawDelayed, secretB64);
      const delayedEvents = await parseProviderFeedback(rawDelayed, {
        standardWebhook: {
          secret: whsec,
          headers: { id: "msg_svix_44", timestamp: ts, signature: delayedSig },
          nowSeconds: 1_764_350_010,
        },
      });
      expect(delayedEvents[0]?.eventType).toBe("soft_bounce");
    });

    it("evaluates soft-bounce auto-suppression threshold (>= 5 within 24h)", () => {
      expect(shouldSuppressAfterSoftBounces(0)).toBe(false);
      expect(shouldSuppressAfterSoftBounces(4)).toBe(false);
      expect(shouldSuppressAfterSoftBounces(5)).toBe(true);
      expect(shouldSuppressAfterSoftBounces(12)).toBe(true);
      expect(shouldSuppressAfterSoftBounces(Number.NaN)).toBe(false);
    });

    it("caches SNS signing certs in-isolate, forbids redirects, and enforces 64 KiB cap (NEW-COST-03)", async () => {
      clearSnsCertificateCache();
      const { privateKey, certPem } = await generateTestRsaSnsCert();
      const topicArn = "arn:aws:sns:us-east-1:123456789012:tower-cache-test";
      const certUrl =
        "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-cache-test.pem";
      const nowSec = Math.floor(Date.parse("2026-11-28T14:01:00.000Z") / 1000);

      const signedEnvelope = await signSnsNotificationEnvelope(
        {
          Type: "Notification",
          MessageId: "sns-cache-1",
          TopicArn: topicArn,
          Timestamp: "2026-11-28T14:00:01.000Z",
          SigningCertURL: certUrl,
          Message: JSON.stringify({ notificationType: "Bounce" }),
        },
        privateKey,
      );

      let fetchCalls = 0;
      let seenRedirect: RequestRedirect | undefined;
      let seenSignal: AbortSignal | null | undefined;
      const cachingFetch: typeof fetch = async (_url, init) => {
        fetchCalls += 1;
        seenRedirect = init?.redirect;
        seenSignal = init?.signal;
        return new Response(certPem, {
          status: 200,
          headers: { "content-type": "application/x-pem-file" },
        });
      };

      const first = await verifySnsWebhookSignature(signedEnvelope, {
        expectedTopicArn: topicArn,
        fetchImpl: cachingFetch,
        nowSeconds: nowSec,
      });
      expect(first.valid).toBe(true);
      expect(fetchCalls).toBe(1);
      expect(seenRedirect).toBe("manual");
      expect(seenSignal).toBeInstanceOf(AbortSignal);

      // Second verification within 1h TTL reuses cached PEM with zero extra fetches
      const second = await verifySnsWebhookSignature(signedEnvelope, {
        expectedTopicArn: topicArn,
        fetchImpl: cachingFetch,
        nowSeconds: nowSec + 10,
      });
      expect(second.valid).toBe(true);
      expect(fetchCalls).toBe(1);

      // Redirect response is rejected and never cached
      clearSnsCertificateCache();
      const redirectFetch: typeof fetch = async () =>
        new Response(null, {
          status: 302,
          headers: { location: "https://evil.example/fake.pem" },
        });
      const redirectRes = await verifySnsWebhookSignature(signedEnvelope, {
        expectedTopicArn: topicArn,
        fetchImpl: redirectFetch,
        nowSeconds: nowSec,
      });
      expect(redirectRes.valid).toBe(false);
      expect(redirectRes.reason).toBe("sns_certificate_load_failed");

      // Oversized (> 64 KiB) response body is rejected during streaming and never cached
      clearSnsCertificateCache();
      const oversizedPayload = `${certPem}\n${"A".repeat(SNS_CERT_MAX_BYTES + 1024)}`;
      const oversizedFetch: typeof fetch = async () =>
        new Response(oversizedPayload, { status: 200 });
      const oversizedRes = await verifySnsWebhookSignature(signedEnvelope, {
        expectedTopicArn: topicArn,
        fetchImpl: oversizedFetch,
        nowSeconds: nowSec,
      });
      expect(oversizedRes.valid).toBe(false);
      expect(oversizedRes.reason).toBe("sns_certificate_load_failed");
      clearSnsCertificateCache();
    });

    it("derives canonical signed event IDs for Tower HMAC webhooks and ignores unauthenticated headers (SEC-07)", async () => {
      const now = 1_764_350_000;
      const body = JSON.stringify({
        type: "bounce.hard",
        occurredAt: "2026-11-28T14:20:00Z",
        data: { recipient: "bounced@example.org" },
      });

      // 1. Without explicit signed eventId, verifyTowerWebhookSignature derives sha256(signedBody)
      const signedNoId = await signWebhookPayload(body, "tower-relay-key", now);
      const verifiedNoId = await verifyTowerWebhookSignature(
        body,
        signedNoId.headerValue,
        "tower-relay-key",
        { nowSeconds: now + 5 },
      );
      const expectedCanonicalId = await deriveCanonicalWebhookEventId(body);
      expect(verifiedNoId.valid).toBe(true);
      expect(verifiedNoId.eventId).toBe(expectedCanonicalId);
      expect(expectedCanonicalId).toMatch(/^sha256:[0-9a-f]{64}$/);

      // 2. Untrusted external fallbackEventId is IGNORED when Tower HMAC verifies a relay webhook
      const feedback = await verifyAndParseProviderFeedback(body, {
        towerWebhook: {
          secrets: "tower-relay-key",
          signatureHeader: signedNoId.headerValue,
          nowSeconds: now + 5,
        },
        fallbackEventId: "spoofed-unauthenticated-header-id",
      });
      expect(feedback.verified).toBe(true);
      expect(feedback.events).toHaveLength(1);
      expect(feedback.events[0]?.providerEventId).toBe(expectedCanonicalId);
      expect(feedback.events[0]?.providerEventId).not.toBe("spoofed-unauthenticated-header-id");

      // 3. Explicit eventId passed to signWebhookPayload is cryptographically bound into the HMAC
      const signedWithId = await signWebhookPayload(body, "tower-relay-key", now, {
        eventId: "evt_signed_991",
      });
      expect(signedWithId.headerValue).toContain("id=evt_signed_991");
      const verifiedWithId = await verifyTowerWebhookSignature(
        body,
        signedWithId.headerValue,
        "tower-relay-key",
        { nowSeconds: now + 5 },
      );
      expect(verifiedWithId.valid).toBe(true);
      expect(verifiedWithId.eventId).toBe("evt_signed_991");

      // Tampering with id= inside the header breaks HMAC verification!
      const tamperedIdHeader = signedWithId.headerValue.replace(
        "id=evt_signed_991",
        "id=evt_forged_999",
      );
      const tamperedRes = await verifyTowerWebhookSignature(
        body,
        tamperedIdHeader,
        "tower-relay-key",
        { nowSeconds: now + 5 },
      );
      expect(tamperedRes.valid).toBe(false);
      expect(tamperedRes.reason).toBe("signature_mismatch");
    });
  });
});
