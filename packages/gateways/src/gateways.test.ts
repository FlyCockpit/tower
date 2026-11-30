import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  buildGatewayClientAssertion,
  GATEWAY_ASSERTION_HEADER,
  InMemoryNonceReplayStore,
  isValidClientIp,
  verifyGatewayClientAssertion,
} from "./gateway-auth.ts";
import {
  formatImapMailboxName,
  ImapProtocolError,
  parseImapCommand,
  parseImapMailboxName,
  translateImapToJmap,
} from "./imap-adapter.ts";
import {
  forwardSmtpSubmissionToWorker,
  SMTP_VALIDATION_MAX_BYTES,
  SmtpValidationError,
  TOWER_MAIL_SUBMISSION_PATH,
  validateSmtpSubmission,
} from "./smtp-adapter.ts";

const TEST_SECRET = "super-secret-gateway-hmac-key-32bytes-minimum";

describe("gateway-auth: HMAC-SHA256 signed client-IP assertions", () => {
  it("builds and verifies valid IPv4 and IPv6 client-IP assertions", async () => {
    const nowMs = 1_770_000_000_000;
    const tokenV4 = await buildGatewayClientAssertion({
      secret: TEST_SECRET,
      protocol: "imap",
      gatewayId: "imap-eu-1",
      clientIp: "203.0.113.42",
      accountHint: "alice@example.com",
      nowMs,
    });
    const resV4 = await verifyGatewayClientAssertion(tokenV4, {
      secret: TEST_SECRET,
      expectedProtocol: "imap",
      nowMs: nowMs + 15_000,
    });
    expect(resV4.ok).toBe(true);
    if (resV4.ok) {
      expect(resV4.payload.clientIp).toBe("203.0.113.42");
      expect(resV4.payload.gatewayId).toBe("imap-eu-1");
      expect(resV4.payload.protocol).toBe("imap");
      expect(resV4.payload.accountHint).toBe("alice@example.com");
    }

    const tokenV6 = await buildGatewayClientAssertion({
      secret: TEST_SECRET,
      protocol: "smtp",
      gatewayId: "smtp-us-1",
      clientIp: "2001:db8::cafe:1",
      nowMs,
    });
    const resV6 = await verifyGatewayClientAssertion(tokenV6, {
      secret: TEST_SECRET,
      expectedProtocol: "smtp",
      nowMs: nowMs + 59_000,
    });
    expect(resV6.ok).toBe(true);
    if (resV6.ok) {
      expect(resV6.payload.clientIp).toBe("2001:db8::cafe:1");
    }
  });

  it("rejects tampered payloads, tampered signatures, and wrong secrets", async () => {
    const nowMs = 1_770_000_000_000;
    const token = await buildGatewayClientAssertion({
      secret: TEST_SECRET,
      protocol: "imap",
      gatewayId: "imap-1",
      clientIp: "198.51.100.7",
      nowMs,
    });

    const parts = token.split(".");
    const tamperedPayload = Buffer.from(
      JSON.stringify({
        v: 1,
        protocol: "imap",
        gatewayId: "imap-1",
        clientIp: "127.0.0.1",
        timestamp: Math.floor(nowMs / 1000),
        nonce: "aaaaaaaaaaaaaaaaaaaa",
      }),
    ).toString("base64url");
    const forgedToken = `${parts[0]}.${tamperedPayload}.${parts[2]}`;

    const forgedRes = await verifyGatewayClientAssertion(forgedToken, {
      secret: TEST_SECRET,
      nowMs,
    });
    expect(forgedRes.ok).toBe(false);
    if (!forgedRes.ok) expect(forgedRes.code).toBe("invalid_signature");

    const badSecretRes = await verifyGatewayClientAssertion(token, {
      secret: "different-secret-that-must-fail-verification",
      nowMs,
    });
    expect(badSecretRes.ok).toBe(false);
    if (!badSecretRes.ok) expect(badSecretRes.code).toBe("invalid_signature");
  });

  it("enforces 60s timestamp tolerance (expired and future clock skew)", async () => {
    const nowMs = 1_770_000_000_000;
    const token = await buildGatewayClientAssertion({
      secret: TEST_SECRET,
      protocol: "smtp",
      gatewayId: "smtp-1",
      clientIp: "192.0.2.10",
      nowMs,
    });

    const expired = await verifyGatewayClientAssertion(token, {
      secret: TEST_SECRET,
      nowMs: nowMs + 61_000,
    });
    expect(expired.ok).toBe(false);
    if (!expired.ok) expect(expired.code).toBe("expired");

    const futureSkew = await verifyGatewayClientAssertion(token, {
      secret: TEST_SECRET,
      nowMs: nowMs - 61_000,
    });
    expect(futureSkew.ok).toBe(false);
    if (!futureSkew.ok) expect(futureSkew.code).toBe("clock_skew");
  });

  it("blocks replay nonces and protocol mismatches", async () => {
    const nowMs = 1_770_000_000_000;
    const replayStore = new InMemoryNonceReplayStore();
    const token = await buildGatewayClientAssertion({
      secret: TEST_SECRET,
      protocol: "imap",
      gatewayId: "imap-1",
      clientIp: "198.51.100.20",
      nowMs,
    });

    const wrongProto = await verifyGatewayClientAssertion(token, {
      secret: TEST_SECRET,
      expectedProtocol: "smtp",
      nowMs,
      replayStore,
    });
    expect(wrongProto.ok).toBe(false);
    if (!wrongProto.ok) expect(wrongProto.code).toBe("protocol_mismatch");

    const first = await verifyGatewayClientAssertion(token, {
      secret: TEST_SECRET,
      expectedProtocol: "imap",
      nowMs,
      replayStore,
    });
    expect(first.ok).toBe(true);

    const replay = await verifyGatewayClientAssertion(token, {
      secret: TEST_SECRET,
      expectedProtocol: "imap",
      nowMs: nowMs + 5_000,
      replayStore,
    });
    expect(replay.ok).toBe(false);
    if (!replay.ok) expect(replay.code).toBe("replay_detected");
  });

  it("validates strict IP literals and rejects spoofing/zone-id strings", () => {
    expect(isValidClientIp("203.0.113.1")).toBe(true);
    expect(isValidClientIp("::1")).toBe(true);
    expect(isValidClientIp("fe80::1%eth0")).toBe(false);
    expect(isValidClientIp("203.0.113.1, 10.0.0.1")).toBe(false);
    expect(isValidClientIp("999.0.0.1")).toBe(false);
  });
});

describe("imap-adapter: stateless IMAP4rev1 parser & Shared/ namespace mapper", () => {
  it("maps personal system mailboxes and custom folders cleanly", () => {
    expect(parseImapMailboxName("inbox")).toEqual({
      scope: "personal",
      role: "inbox",
      folderPath: "INBOX",
      imapName: "INBOX",
    });
    expect(parseImapMailboxName("Sent").role).toBe("sent");
    expect(parseImapMailboxName("Drafts").role).toBe("drafts");
    expect(parseImapMailboxName("Archive").role).toBe("archive");
    expect(parseImapMailboxName("Spam").role).toBe("junk");
    expect(parseImapMailboxName("Trash").role).toBe("trash");
    expect(parseImapMailboxName("Projects/2026")).toEqual({
      scope: "personal",
      role: null,
      folderPath: "Projects/2026",
      imapName: "Projects/2026",
    });
  });

  it("maps Shared/<mailbox>/... delegated mailboxes and formats round-trip names", () => {
    const sharedInbox = parseImapMailboxName("Shared/team@acme.com/INBOX");
    expect(sharedInbox).toEqual({
      scope: "shared",
      delegatedMailbox: "team@acme.com",
      role: "inbox",
      folderPath: "INBOX",
      imapName: "Shared/team@acme.com/INBOX",
    });

    const sharedSent = parseImapMailboxName("Shared/Support@Acme.com/Sent");
    expect(sharedSent).toEqual({
      scope: "shared",
      delegatedMailbox: "support@acme.com",
      role: "sent",
      folderPath: "Sent",
      imapName: "Shared/support@acme.com/Sent",
    });

    const sharedCustom = parseImapMailboxName("Shared/ops@acme.com/Escalations/P1");
    expect(sharedCustom.scope).toBe("shared");
    expect(sharedCustom.role).toBeNull();
    expect(sharedCustom.folderPath).toBe("Escalations/P1");

    expect(
      formatImapMailboxName({
        scope: "shared",
        delegatedMailbox: "ops@acme.com",
        role: "junk",
      }),
    ).toBe("Shared/ops@acme.com/Spam");
  });

  it("rejects traversal and malformed Shared/ paths", () => {
    expect(() => parseImapMailboxName("Shared")).toThrow(ImapProtocolError);
    expect(() => parseImapMailboxName("Shared/not-an-email/INBOX")).toThrow(ImapProtocolError);
    expect(() => parseImapMailboxName("Projects/../Secret")).toThrow(ImapProtocolError);
  });

  it("translates IMAP commands into stateless JMAP envelopes including Shared/ routing", () => {
    const ns = translateImapToJmap(parseImapCommand("A001 NAMESPACE"), {
      accountId: "acc-primary",
    });
    expect(ns.kind).toBe("local");
    if (ns.kind === "local") {
      expect(ns.responses[0]).toContain('(("Shared/" "/"))');
    }

    const selectShared = translateImapToJmap(
      parseImapCommand('A002 SELECT "Shared/team@acme.com/Archive"'),
      {
        accountId: "acc-primary",
        sharedAccountIds: { "team@acme.com": "acc-team" },
        mailboxIdByImapName: { "Shared/team@acme.com/Archive": "mbx-team-arch" },
      },
    );
    expect(selectShared.kind).toBe("jmap");
    if (selectShared.kind === "jmap") {
      expect(selectShared.targetAccountId).toBe("acc-team");
      expect(selectShared.resolvedMailbox?.role).toBe("archive");
      expect(selectShared.envelope.methodCalls[0]?.[0]).toBe("Mailbox/query");
      expect(selectShared.envelope.methodCalls[0]?.[1]).toMatchObject({
        accountId: "acc-team",
        filter: { role: "archive" },
      });
    }

    const uidFetch = translateImapToJmap(parseImapCommand("A003 UID FETCH 42 (FLAGS ENVELOPE)"), {
      accountId: "acc-primary",
      selectedMailboxId: "mbx-inbox",
      emailIdsByUid: { "42": "email-abc" },
    });
    expect(uidFetch.kind).toBe("jmap");
    if (uidFetch.kind === "jmap") {
      expect(uidFetch.envelope.methodCalls[0]?.[0]).toBe("Email/get");
      expect(uidFetch.envelope.methodCalls[0]?.[1]).toMatchObject({
        accountId: "acc-primary",
        ids: ["email-abc"],
      });
    }

    const loginParsed = parseImapCommand('A004 LOGIN alice@acme.com "dev-secret"');
    expect(loginParsed.containsSecret).toBe(true);
    expect(() => translateImapToJmap(loginParsed, { accountId: "acc-primary" })).toThrow(
      ImapProtocolError,
    );
  });
});

describe("smtp-adapter: envelope validation, private Bcc derivation & 256 KiB cap", () => {
  const sampleMime = [
    "From: Alice Example <alice@acme.com>",
    "To: Bob <bob@partner.org>",
    "Cc: Carol <carol@partner.org>",
    "Subject: Quarterly update",
    "Message-ID: <msg-1@acme.com>",
    "",
    "Hello team, attached is our update.",
  ].join("\r\n");

  it("validates exact sender match and derives private Bcc from envelope-only RCPT TO", () => {
    const validated = validateSmtpSubmission({
      mailFrom: "<alice@acme.com>",
      rcptTo: ["bob@partner.org", "carol@partner.org", "audit-bcc@acme.com"],
      authorizedSender: "alice@acme.com",
      rawMime: sampleMime,
    });

    expect(validated.from).toBe("alice@acme.com");
    expect(validated.to).toEqual(["bob@partner.org"]);
    expect(validated.cc).toEqual(["carol@partner.org"]);
    expect(validated.bcc).toEqual(["audit-bcc@acme.com"]);
    expect(validated.subject).toBe("Quarterly update");
  });

  it("rejects visible To/Cc recipients missing from RCPT TO envelope", () => {
    expect(() =>
      validateSmtpSubmission({
        mailFrom: "alice@acme.com",
        rcptTo: ["bob@partner.org"], // carol@partner.org in Cc is missing!
        authorizedSender: "alice@acme.com",
        rawMime: sampleMime,
      }),
    ).toThrowError(SmtpValidationError);

    try {
      validateSmtpSubmission({
        mailFrom: "alice@acme.com",
        rcptTo: ["bob@partner.org"],
        authorizedSender: "alice@acme.com",
        rawMime: sampleMime,
      });
    } catch (err) {
      expect(err).toBeInstanceOf(SmtpValidationError);
      expect((err as SmtpValidationError).code).toBe("visible_recipient_missing_from_envelope");
    }
  });

  it("rejects sender mismatches and forbidden Bcc/trace headers", () => {
    try {
      validateSmtpSubmission({
        mailFrom: "spoof@acme.com",
        rcptTo: ["bob@partner.org", "carol@partner.org"],
        authorizedSender: "alice@acme.com",
        rawMime: sampleMime,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as SmtpValidationError).code).toBe("sender_mismatch");
    }

    const mimeWithBccHeader = [
      "From: alice@acme.com",
      "To: bob@partner.org",
      "Bcc: secret@acme.com",
      "Subject: Leak attempt",
      "",
      "Body",
    ].join("\r\n");

    try {
      validateSmtpSubmission({
        mailFrom: "alice@acme.com",
        rcptTo: ["bob@partner.org", "secret@acme.com"],
        authorizedSender: "alice@acme.com",
        rawMime: mimeWithBccHeader,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as SmtpValidationError).code).toBe("forbidden_header");
    }
  });

  it("enforces the exact 256 KiB submission MIME validation budget", () => {
    const headerPrefix = "From: alice@acme.com\r\nTo: bob@partner.org\r\nSubject: Big\r\n\r\n";
    const exactBodyLen = SMTP_VALIDATION_MAX_BYTES - Buffer.byteLength(headerPrefix);

    const exactOk = validateSmtpSubmission({
      mailFrom: "alice@acme.com",
      rcptTo: ["bob@partner.org"],
      authorizedSender: "alice@acme.com",
      rawMime: headerPrefix + "A".repeat(exactBodyLen),
    });
    expect(exactOk.sizeBytes).toBe(SMTP_VALIDATION_MAX_BYTES);

    try {
      validateSmtpSubmission({
        mailFrom: "alice@acme.com",
        rcptTo: ["bob@partner.org"],
        authorizedSender: "alice@acme.com",
        rawMime: headerPrefix + "A".repeat(exactBodyLen + 1),
      });
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(SmtpValidationError);
      expect((err as SmtpValidationError).code).toBe("size_limit_exceeded");
      expect((err as SmtpValidationError).smtpStatusCode).toBe(552);
    }
  });

  it("forwards validated submission to the registered Worker submission route with HMAC-signed client-IP assertion", async () => {
    let capturedUrl = "";
    let capturedHeaders: Record<string, string> = {};
    let capturedBody: Record<string, unknown> = {};

    const result = await forwardSmtpSubmissionToWorker({
      workerBaseUrl: "https://tower.acme.com",
      gatewayId: "smtp-edge-1",
      gatewayHmacSecret: TEST_SECRET,
      clientIp: "198.51.100.88",
      authorizationHeader: "Bearer tx_token_example",
      idempotencyKey: "idem-12345",
      submission: {
        mailFrom: "alice@acme.com",
        rcptTo: ["bob@partner.org", "carol@partner.org", "hidden@acme.com"],
        authorizedSender: "alice@acme.com",
        rawMime: sampleMime,
      },
      fetchImpl: async (url, init) => {
        capturedUrl = String(url);
        capturedHeaders = (init?.headers ?? {}) as Record<string, string>;
        capturedBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return new Response(JSON.stringify({ queued: true, jobId: "job_1" }), {
          status: 202,
          headers: { "content-type": "application/json" },
        });
      },
    });

    expect(result.ok).toBe(true);
    expect(result.status).toBe(202);
    expect(TOWER_MAIL_SUBMISSION_PATH).toBe("/api/v1/mail/messages/send");
    expect(capturedUrl).toBe("https://tower.acme.com/api/v1/mail/messages/send");
    expect(capturedHeaders["idempotency-key"]).toBe("idem-12345");
    expect(capturedBody.bcc).toEqual(["hidden@acme.com"]);

    const verified = await verifyGatewayClientAssertion(
      capturedHeaders[GATEWAY_ASSERTION_HEADER] ?? "",
      { secret: TEST_SECRET, expectedProtocol: "smtp" },
    );
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.payload.clientIp).toBe("198.51.100.88");
    }
  });

  it("requires explicit TOWER_EXPERIMENTAL_GATEWAY=true opt-in and real readiness healthcheck in gateway Dockerfiles (NEW-COST-10)", () => {
    for (const dockerfile of ["../Dockerfile.imap", "../Dockerfile.smtp"]) {
      const content = readFileSync(new URL(dockerfile, import.meta.url), "utf8");
      expect(content).toContain("TOWER_EXPERIMENTAL_GATEWAY=false");
      expect(content).toContain("process.env.TOWER_EXPERIMENTAL_GATEWAY !== 'true'");
      expect(content).toContain("process.exit(1)");
      expect(content).toContain("/healthz");
      expect(content).not.toContain('CMD ["node", "-e", "process.exit(0)"]');
    }
  });
});
