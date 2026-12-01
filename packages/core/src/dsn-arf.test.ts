import { describe, expect, it } from "vitest";
import { parseInboundFeedbackReport } from "./index.ts";

describe("@tower/core DSN (RFC 3464) & ARF (RFC 5965) feedback report parser", () => {
  it("parses a standard RFC 3464 multipart/report DSN with Final-Recipient, Action, Status, Diagnostic-Code, and encapsulated Message-ID", () => {
    const rawDsn = [
      "From: Mail Delivery Subsystem <MAILER-DAEMON@mx.remote.example>",
      "To: sender@tower.example",
      "Subject: Delivery Status Notification (Failure)",
      'Content-Type: multipart/report; report-type=delivery-status; boundary="dsn-boundary-1"',
      "",
      "--dsn-boundary-1",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "Delivery to the following recipient failed permanently: bounced@remote.example",
      "",
      "--dsn-boundary-1",
      "Content-Type: message/delivery-status",
      "",
      "Reporting-MTA: dns; mx.remote.example",
      "Arrival-Date: Mon, 30 Nov 2026 12:00:00 +0000",
      "",
      "Final-Recipient: rfc822; Bounced.User@Remote.Example",
      "Action: failed",
      "Status: 5.1.1",
      "Remote-MTA: dns; mx.remote.example",
      "Diagnostic-Code: smtp; 550 5.1.1 The email account that you tried to reach does not exist",
      "",
      "--dsn-boundary-1",
      "Content-Type: message/rfc822",
      "",
      "From: sender@tower.example",
      "To: Bounced.User@Remote.Example",
      "Message-ID: <msg-original-123@tower.example>",
      "Subject: Hello",
      "",
      "Original body",
      "--dsn-boundary-1--",
      "",
    ].join("\r\n");

    const parsed = parseInboundFeedbackReport(rawDsn);
    expect(parsed).toEqual({
      kind: "dsn",
      recipientEmail: "bounced.user@remote.example",
      reporterEmail: "mailer-daemon@mx.remote.example",
      action: "failed",
      statusCode: "5.1.1",
      diagnostic: "550 5.1.1 The email account that you tried to reach does not exist",
      feedbackType: "",
      originalMessageId: "<msg-original-123@tower.example>",
    });
  });

  it("parses a delayed DSN using Original-Recipient fallback, folded Diagnostic-Code, and text/rfc822-headers", () => {
    const rawDelayedDsn = [
      "From: postmaster@relay.example",
      "To: sender@tower.example",
      "Subject: Delivery Status Notification (Delay)",
      'Content-Type: multipart/report; report-type="delivery-status"; boundary="b2"',
      "",
      "--b2",
      "Content-Type: message/delivery-status",
      "",
      "Reporting-MTA: dns; relay.example",
      "",
      "Original-Recipient: rfc822; <delayed@recipient.example>",
      "Action: DELAYED",
      "Status: 4.4.7 (delivery time expired)",
      "Diagnostic-Code: smtp; 451 4.4.7 Temporary connection timeout",
      " while talking to mx2.recipient.example",
      "",
      "--b2",
      "Content-Type: text/rfc822-headers",
      "",
      "From: sender@tower.example",
      "To: delayed@recipient.example",
      "Message-ID: <delay-456@tower.example>",
      "",
      "--b2--",
    ].join("\r\n");

    const parsed = parseInboundFeedbackReport(rawDelayedDsn);
    expect(parsed).toEqual({
      kind: "dsn",
      recipientEmail: "delayed@recipient.example",
      reporterEmail: "postmaster@relay.example",
      action: "delayed",
      statusCode: "4.4.7",
      diagnostic: "451 4.4.7 Temporary connection timeout while talking to mx2.recipient.example",
      feedbackType: "",
      originalMessageId: "<delay-456@tower.example>",
    });
  });

  it("parses an RFC 5965 ARF multipart/report abuse complaint extracting all ARF metadata", () => {
    const rawArf = [
      "From: ISP Abuse Desk <abusedesk@isp.example>",
      "To: fbl@tower.example",
      "Subject: FW: Special Offer",
      'Content-Type: multipart/report; report-type=feedback-report; boundary="arf-b1"',
      "",
      "--arf-b1",
      "Content-Type: text/plain; charset=US-ASCII",
      "",
      "This is an email abuse report for an email message received from IP 198.51.100.42.",
      "",
      "--arf-b1",
      "Content-Type: message/feedback-report",
      "",
      "Feedback-Type: abuse",
      "User-Agent: IspFblGenerator/2.1",
      "Version: 1",
      "Original-Mail-From: <newsletter@tower.example>",
      "Original-Rcpt-To: <Complainer@ISP.Example>",
      "Source-IP: 198.51.100.42",
      "Reported-Domain: Tower.Example",
      "",
      "--arf-b1",
      "Content-Type: message/rfc822",
      "",
      "From: newsletter@tower.example",
      "To: complainer@isp.example",
      "Message-ID: <campaign-999@tower.example>",
      "Subject: Special Offer",
      "",
      "Click here!",
      "--arf-b1--",
    ].join("\r\n");

    const parsed = parseInboundFeedbackReport(rawArf);
    expect(parsed).toEqual({
      kind: "arf",
      recipientEmail: "complainer@isp.example",
      reporterEmail: "abusedesk@isp.example",
      action: "",
      statusCode: "",
      diagnostic:
        "Source-IP: 198.51.100.42; Reported-Domain: tower.example; Original-Mail-From: newsletter@tower.example",
      feedbackType: "abuse",
      originalMessageId: "<campaign-999@tower.example>",
      originalMailFrom: "newsletter@tower.example",
      sourceIp: "198.51.100.42",
      reportedDomain: "tower.example",
    });
  });

  it("parses ARF opt-out and fraud reports even when wrapped inside multipart/mixed with message/feedback-report", () => {
    const rawArfOptOut = [
      "From: fbl-bot@provider.example",
      "To: complaints@tower.example",
      'Content-Type: multipart/mixed; boundary="mix-1"',
      "",
      "--mix-1",
      "Content-Type: message/feedback-report",
      "",
      "Feedback-Type: opt-out",
      "Original-Rcpt-To: unsubscribe-me@provider.example",
      "Original-Mail-From: digest@tower.example",
      "Source-IP: 203.0.113.10",
      "Reported-Domain: tower.example",
      "",
      "--mix-1--",
    ].join("\r\n");

    const parsed = parseInboundFeedbackReport(rawArfOptOut);
    expect(parsed).not.toBeNull();
    expect(parsed?.kind).toBe("arf");
    expect(parsed?.feedbackType).toBe("opt-out");
    expect(parsed?.recipientEmail).toBe("unsubscribe-me@provider.example");
    expect(parsed?.originalMailFrom).toBe("digest@tower.example");
    expect(parsed?.sourceIp).toBe("203.0.113.10");
    expect(parsed?.reportedDomain).toBe("tower.example");
    expect(parsed?.originalMessageId).toBeNull();
  });

  it("returns null for ordinary non-report emails and empty/malformed inputs", () => {
    const ordinaryEmail = [
      "From: alice@tower.example",
      "To: bob@tower.example",
      "Subject: Weekly sync notes",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "Final-Recipient: rfc822; fake@example.com",
      "Feedback-Type: abuse",
      "Action: failed",
      "Status: 5.1.1",
    ].join("\r\n");

    expect(parseInboundFeedbackReport(ordinaryEmail)).toBeNull();
    expect(parseInboundFeedbackReport("")).toBeNull();
    expect(parseInboundFeedbackReport("   \r\n  ")).toBeNull();

    const ordinaryMultipart = [
      "From: alice@tower.example",
      "To: bob@tower.example",
      'Content-Type: multipart/alternative; boundary="alt1"',
      "",
      "--alt1",
      "Content-Type: text/plain",
      "",
      "Hello world",
      "--alt1",
      "Content-Type: text/html",
      "",
      "<p>Hello world</p>",
      "--alt1--",
    ].join("\r\n");

    expect(parseInboundFeedbackReport(ordinaryMultipart)).toBeNull();
  });
});
