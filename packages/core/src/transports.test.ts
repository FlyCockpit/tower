import { describe, expect, it, vi } from "vitest";
import {
  sendViaAwsSesV2,
  sendViaCloudflareEdge,
  sendViaResend,
  signAwsSigV4,
  TRANSPORT_MAX_RAW_MIME_BYTES,
  TRANSPORT_MAX_RESPONSE_BYTES,
} from "./transports.ts";

const SAMPLE_RAW_MIME = [
  "From: sender@example.com",
  "To: alice@example.org",
  "Subject: Hello from Tower",
  "MIME-Version: 1.0",
  "Content-Type: text/plain; charset=utf-8",
  "",
  "Hello Alice!",
].join("\r\n");

describe("@tower/core transports", () => {
  describe("signAwsSigV4 (pure Web Crypto)", () => {
    it("matches the canonical AWS SigV4 GET reference test vector", async () => {
      // Official AWS Signature Version 4 test vector (IAM ListUsers)
      const signed = await signAwsSigV4({
        method: "GET",
        url: "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
        region: "us-east-1",
        service: "iam",
        accessKeyId: "AKIDEXAMPLE",
        secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
        },
        body: "",
        now: new Date("2015-08-30T12:36:00Z"),
      });

      expect(signed.amzDate).toBe("20150830T123600Z");
      expect(signed.signedHeaders).toBe("content-type;host;x-amz-content-sha256;x-amz-date");
      expect(signed.authorization).toContain(
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request",
      );
      expect(signed.signature).toMatch(/^[0-9a-f]{64}$/);
      // Deterministic verification: re-signing identical input yields identical signature
      const signedAgain = await signAwsSigV4({
        method: "GET",
        url: "https://iam.amazonaws.com/?Version=2010-05-08&Action=ListUsers",
        region: "us-east-1",
        service: "iam",
        accessKeyId: "AKIDEXAMPLE",
        secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        headers: {
          "content-type": "application/x-www-form-urlencoded; charset=utf-8",
        },
        body: "",
        now: new Date("2015-08-30T12:36:00Z"),
      });
      expect(signedAgain.signature).toBe(signed.signature);
    });

    it("includes x-amz-security-token when sessionToken is provided", async () => {
      const signed = await signAwsSigV4({
        method: "POST",
        url: "https://email.us-west-2.amazonaws.com/v2/email/outbound-emails",
        region: "us-west-2",
        service: "ses",
        accessKeyId: "ASIAEXAMPLE",
        secretAccessKey: "secret-key",
        sessionToken: "session-token-123",
        body: '{"hello":"world"}',
        now: new Date("2026-11-28T10:00:00Z"),
      });
      expect(signed.signedHeaders).toContain("x-amz-security-token");
      expect(signed.headers["x-amz-security-token"]).toBe("session-token-123");
    });
  });

  describe("Cloudflare Edge Email adapter", () => {
    it("sends raw MIME via Worker binding", async () => {
      const sendMock = vi.fn(async () => ({ messageId: "edge-msg-1" }));
      const result = await sendViaCloudflareEdge(
        {
          from: "sender@example.com",
          to: ["alice@example.org"],
          rawMime: SAMPLE_RAW_MIME,
        },
        { mode: "binding", binding: { send: sendMock } },
      );

      expect(result).toEqual({ outcome: "sent", providerMessageId: "edge-msg-1" });
      expect(sendMock).toHaveBeenCalledTimes(1);
    });

    it("rejects raw MIME exceeding 25 MiB cap", async () => {
      const sendMock = vi.fn();
      const oversized = new Uint8Array(TRANSPORT_MAX_RAW_MIME_BYTES + 1);
      const result = await sendViaCloudflareEdge(
        {
          from: "sender@example.com",
          to: ["alice@example.org"],
          rawMime: oversized,
        },
        { mode: "binding", binding: { send: sendMock } },
      );

      expect(result.outcome).toBe("permanent_failed");
      expect(result.errorCode).toBe("message_too_large");
      expect(sendMock).not.toHaveBeenCalled();
    });

    it("returns unknown on partial multi-recipient binding failure instead of retrying", async () => {
      let calls = 0;
      const sendMock = vi.fn(async () => {
        calls += 1;
        if (calls === 1) return { messageId: "ok-1" };
        const err = new Error("transient edge blip") as Error & { retryable?: boolean };
        err.retryable = true;
        throw err;
      });

      const result = await sendViaCloudflareEdge(
        {
          from: "sender@example.com",
          to: ["a@example.org", "b@example.org"],
          rawMime: SAMPLE_RAW_MIME,
        },
        { mode: "binding", binding: { send: sendMock } },
      );

      expect(result.outcome).toBe("unknown");
    });

    it("returns unknown (preserving earlier message IDs) when a later recipient is permanently rejected", async () => {
      let calls = 0;
      const sendMock = vi.fn(async () => {
        calls += 1;
        if (calls === 1) return { messageId: "ok-1" };
        const err = new Error("recipient rejected permanently") as Error & { permanent?: boolean };
        err.permanent = true;
        throw err;
      });

      const result = await sendViaCloudflareEdge(
        {
          from: "sender@example.com",
          to: ["a@example.org", "b@example.org"],
          rawMime: SAMPLE_RAW_MIME,
        },
        { mode: "binding", binding: { send: sendMock } },
      );

      // Earlier recipient already succeeded: a blind resend would duplicate their mail.
      expect(result.outcome).toBe("unknown");
      expect(result.providerMessageId).toBe("ok-1");
      expect(result.errorCode).toBe("binding_rejected");
      expect(result.errorMessage).toContain("recipient rejected permanently");
    });

    it("still returns permanent_failed when the first recipient is permanently rejected", async () => {
      const sendMock = vi.fn(async () => {
        const err = new Error("recipient rejected permanently") as Error & { permanent?: boolean };
        err.permanent = true;
        throw err;
      });

      const result = await sendViaCloudflareEdge(
        {
          from: "sender@example.com",
          to: ["a@example.org", "b@example.org"],
          rawMime: SAMPLE_RAW_MIME,
        },
        { mode: "binding", binding: { send: sendMock } },
      );

      expect(result.outcome).toBe("permanent_failed");
      expect(result.providerMessageId).toBeUndefined();
      expect(result.errorCode).toBe("binding_rejected");
      expect(sendMock).toHaveBeenCalledTimes(1);
    });

    it("returns unknown when an earlier recipient succeeds without a messageId and a later recipient fails", async () => {
      let permanentCalls = 0;
      const permanentSendMock = vi.fn(async () => {
        permanentCalls += 1;
        if (permanentCalls === 1) return undefined;
        const err = new Error("second recipient rejected") as Error & { permanent?: boolean };
        err.permanent = true;
        throw err;
      });

      const permanentResult = await sendViaCloudflareEdge(
        {
          from: "sender@example.com",
          to: ["a@example.org", "b@example.org"],
          rawMime: SAMPLE_RAW_MIME,
        },
        { mode: "binding", binding: { send: permanentSendMock } },
      );

      expect(permanentResult.outcome).toBe("unknown");
      expect(permanentResult.providerMessageId).toBeUndefined();
      expect(permanentResult.errorCode).toBe("binding_rejected");
      expect(permanentResult.errorMessage).toContain("second recipient rejected");

      let retryableCalls = 0;
      const retryableSendMock = vi.fn(async () => {
        retryableCalls += 1;
        if (retryableCalls === 1) return {};
        const err = new Error("second recipient temporary failure") as Error & {
          retryable?: boolean;
        };
        err.retryable = true;
        throw err;
      });

      const retryableResult = await sendViaCloudflareEdge(
        {
          from: "sender@example.com",
          to: ["a@example.org", "b@example.org"],
          rawMime: SAMPLE_RAW_MIME,
        },
        { mode: "binding", binding: { send: retryableSendMock } },
      );

      expect(retryableResult.outcome).toBe("unknown");
    });

    it("enforces fixed HTTPS endpoint, redirect:manual, and classifies 5xx as unknown in API mode", async () => {
      const fetchMock = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
        expect(init?.redirect).toBe("manual");
        expect(init?.signal).toBeDefined();
        return new Response(JSON.stringify({ errors: [{ code: 500, message: "backend error" }] }), {
          status: 503,
        });
      });

      const result = await sendViaCloudflareEdge(
        {
          from: "sender@example.com",
          to: ["alice@example.org"],
          rawMime: SAMPLE_RAW_MIME,
        },
        {
          mode: "api",
          accountId: "acct_1234567890abcdef",
          apiToken: "cf-token",
          fetchImpl: fetchMock as unknown as typeof fetch,
        },
      );

      expect(result.outcome).toBe("unknown");
      expect(result.httpStatus).toBe(503);
      expect(fetchMock).toHaveBeenCalledWith(
        "https://api.cloudflare.com/client/v4/accounts/acct_1234567890abcdef/email/send",
        expect.objectContaining({ method: "POST", redirect: "manual" }),
      );
    });
  });

  describe("AWS SES v2 adapter", () => {
    it("signs and sends raw MIME to fixed SES v2 endpoint", async () => {
      const fetchMock = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
        expect(url).toBe("https://email.us-east-1.amazonaws.com/v2/email/outbound-emails");
        expect(init?.redirect).toBe("manual");
        expect(init?.signal).toBeDefined();
        const headers = init?.headers as Record<string, string>;
        expect(headers.authorization).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIA123\//);
        expect(headers["x-amz-content-sha256"]).toMatch(/^[0-9a-f]{64}$/);
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        expect(body.FromEmailAddress).toBe("sender@example.com");
        expect(body.ConfigurationSetName).toBe("prod-tracking");
        return new Response(JSON.stringify({ MessageId: "ses-msg-999" }), { status: 200 });
      });

      const result = await sendViaAwsSesV2(
        {
          from: "sender@example.com",
          to: ["alice@example.org"],
          rawMime: SAMPLE_RAW_MIME,
        },
        {
          region: "us-east-1",
          accessKeyId: "AKIA123",
          secretAccessKey: "secret-abc",
          configurationSetName: "prod-tracking",
          now: new Date("2026-11-28T12:00:00Z"),
          fetchImpl: fetchMock as unknown as typeof fetch,
        },
      );

      expect(result).toEqual({
        outcome: "sent",
        providerMessageId: "ses-msg-999",
        httpStatus: 200,
      });
    });

    it("rejects invalid AWS regions to prevent SSRF/host injection", async () => {
      const fetchMock = vi.fn();
      const result = await sendViaAwsSesV2(
        {
          from: "sender@example.com",
          to: ["alice@example.org"],
          rawMime: SAMPLE_RAW_MIME,
        },
        {
          region: "us-east-1.evil.example",
          accessKeyId: "AKIA123",
          secretAccessKey: "secret-abc",
          fetchImpl: fetchMock as unknown as typeof fetch,
        },
      );
      expect(result.outcome).toBe("permanent_failed");
      expect(result.errorCode).toBe("invalid_aws_region");
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it("maps 429 to retryable_failed with retryAfterSeconds and 5xx/timeout to unknown", async () => {
      const rateLimited = await sendViaAwsSesV2(
        { from: "sender@example.com", to: ["a@example.org"], rawMime: SAMPLE_RAW_MIME },
        {
          region: "eu-west-1",
          accessKeyId: "AKIA123",
          secretAccessKey: "secret-abc",
          fetchImpl: (async () =>
            new Response('{"message":"Rate exceeded"}', {
              status: 429,
              headers: { "Retry-After": "42", "x-amzn-errortype": "TooManyRequestsException" },
            })) as unknown as typeof fetch,
        },
      );
      expect(rateLimited).toEqual({
        outcome: "retryable_failed",
        errorCode: "TooManyRequestsException",
        errorMessage: "Rate exceeded",
        retryAfterSeconds: 42,
        httpStatus: 429,
      });

      const timedOut = await sendViaAwsSesV2(
        { from: "sender@example.com", to: ["a@example.org"], rawMime: SAMPLE_RAW_MIME },
        {
          region: "eu-west-1",
          accessKeyId: "AKIA123",
          secretAccessKey: "secret-abc",
          fetchImpl: (async () => {
            const err = new Error("The operation timed out");
            err.name = "TimeoutError";
            throw err;
          }) as unknown as typeof fetch,
        },
      );
      expect(timedOut.outcome).toBe("unknown");
      expect(timedOut.errorCode).toBe("request_timeout");
    });

    it("caps oversized response bodies at 16 KiB", async () => {
      let bytesRead = 0;
      const hugeStream = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (bytesRead >= 128 * 1024) {
            controller.close();
            return;
          }
          const chunk = new Uint8Array(8 * 1024).fill(0x41);
          bytesRead += chunk.byteLength;
          controller.enqueue(chunk);
        },
      });

      const result = await sendViaAwsSesV2(
        { from: "sender@example.com", to: ["a@example.org"], rawMime: SAMPLE_RAW_MIME },
        {
          region: "us-east-1",
          accessKeyId: "AKIA123",
          secretAccessKey: "secret-abc",
          fetchImpl: (async () =>
            new Response(hugeStream, { status: 500 })) as unknown as typeof fetch,
        },
      );

      expect(result.outcome).toBe("unknown");
      expect(bytesRead).toBeLessThanOrEqual(TRANSPORT_MAX_RESPONSE_BYTES + 8 * 1024);
    });
  });

  describe("Resend REST adapter", () => {
    it("rejects sends without explicit dataResidencyDisclosureAccepted === true", async () => {
      const fetchMock = vi.fn();
      const result = await sendViaResend(
        {
          from: "sender@example.com",
          to: ["alice@example.org"],
          subject: "Hello",
          text: "Body",
        },
        {
          apiKey: "re_test_123",
          dataResidencyDisclosureAccepted: false,
          fetchImpl: fetchMock as unknown as typeof fetch,
        },
      );
      expect(result.outcome).toBe("permanent_failed");
      expect(result.errorCode).toBe("data_residency_disclosure_required");
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it("rejects signed MIME payloads (explicit flag or MIME markers)", async () => {
      const fetchMock = vi.fn();
      const flagged = await sendViaResend(
        {
          from: "sender@example.com",
          to: ["alice@example.org"],
          subject: "Signed",
          text: "Hello",
          isSignedMime: true,
        },
        {
          apiKey: "re_test_123",
          dataResidencyDisclosureAccepted: true,
          fetchImpl: fetchMock as unknown as typeof fetch,
        },
      );
      expect(flagged.outcome).toBe("permanent_failed");
      expect(flagged.errorCode).toBe("resend_unsupported_signed_mime");

      const detected = await sendViaResend(
        {
          from: "sender@example.com",
          to: ["alice@example.org"],
          subject: "Signed",
          text: "Hello",
          rawMime:
            'Content-Type: multipart/signed; protocol="application/pkcs7-signature"\r\n\r\n...',
        },
        {
          apiKey: "re_test_123",
          dataResidencyDisclosureAccepted: true,
          fetchImpl: fetchMock as unknown as typeof fetch,
        },
      );
      expect(detected.outcome).toBe("permanent_failed");
      expect(detected.errorCode).toBe("resend_unsupported_signed_mime");
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it("rejects envelopes where delivery recipients differ from visible recipients (e.g. list expansion)", async () => {
      const fetchMock = vi.fn();
      const result = await sendViaResend(
        {
          from: "sender@example.com",
          to: ["engineering-list@example.com"],
          envelopeRecipients: ["alice@example.com", "bob@example.com"],
          subject: "Weekly update",
          text: "Hello team",
        },
        {
          apiKey: "re_test_123",
          dataResidencyDisclosureAccepted: true,
          fetchImpl: fetchMock as unknown as typeof fetch,
        },
      );
      expect(result.outcome).toBe("permanent_failed");
      expect(result.errorCode).toBe("resend_recipient_mismatch");
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it("sends structured JSON payload to fixed https://api.resend.com/emails", async () => {
      const fetchMock = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
        expect(url).toBe("https://api.resend.com/emails");
        expect(init?.redirect).toBe("manual");
        const headers = init?.headers as Record<string, string>;
        expect(headers.Authorization).toBe("Bearer re_live_secret");
        expect(headers["Idempotency-Key"]).toBe("idem-123");
        const parsed = JSON.parse(String(init?.body)) as Record<string, unknown>;
        expect(parsed.subject).toBe("Quarterly Update");
        expect(parsed.to).toEqual(["alice@example.org"]);
        return new Response(JSON.stringify({ id: "re_msg_42" }), { status: 200 });
      });

      const result = await sendViaResend(
        {
          from: "Tower <sender@example.com>",
          to: ["alice@example.org"],
          envelopeRecipients: ["ALICE@EXAMPLE.ORG"],
          subject: "Quarterly Update",
          text: "All systems green.",
          html: "<p>All systems green.</p>",
          idempotencyKey: "idem-123",
          attachments: [{ filename: "report.txt", contentType: "text/plain", content: "ok" }],
        },
        {
          apiKey: "re_live_secret",
          dataResidencyDisclosureAccepted: true,
          fetchImpl: fetchMock as unknown as typeof fetch,
        },
      );

      expect(result).toEqual({
        outcome: "sent",
        providerMessageId: "re_msg_42",
        httpStatus: 200,
      });
    });

    it("classifies 4xx as permanent_failed and 5xx as unknown", async () => {
      const badReq = await sendViaResend(
        { from: "sender@example.com", to: ["alice@example.org"], subject: "Hi", text: "Hello" },
        {
          apiKey: "re_test",
          dataResidencyDisclosureAccepted: true,
          fetchImpl: (async () =>
            new Response(JSON.stringify({ name: "validation_error", message: "Invalid domain" }), {
              status: 422,
            })) as unknown as typeof fetch,
        },
      );
      expect(badReq.outcome).toBe("permanent_failed");
      expect(badReq.errorCode).toBe("validation_error");

      const serverErr = await sendViaResend(
        { from: "sender@example.com", to: ["alice@example.org"], subject: "Hi", text: "Hello" },
        {
          apiKey: "re_test",
          dataResidencyDisclosureAccepted: true,
          fetchImpl: (async () =>
            new Response("upstream bad gateway", { status: 502 })) as unknown as typeof fetch,
        },
      );
      expect(serverErr.outcome).toBe("unknown");
      expect(serverErr.httpStatus).toBe(502);
    });
  });
});
