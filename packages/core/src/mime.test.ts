import { describe, expect, it } from "vitest";
import {
  buildReferencesChain,
  composeMimeMessage,
  decodeBase64Strict,
  decodeRfc2047,
  encodeRfc2047,
  extractSnippet,
  MimeError,
  parseAddressList,
  parseMimeMessage,
} from "./index.ts";

const enc = new TextEncoder();
const dec = new TextDecoder();

function toB64(text: string): string {
  const bytes = enc.encode(text);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

describe("@tower/core MIME parser & composer", () => {
  it("decodes and encodes RFC 2047 B and Q encoded-words", () => {
    expect(decodeRfc2047("=?UTF-8?B?SGVsbG8g8J+agCBXb3JsZA==?=")).toBe("Hello 🚀 World");
    expect(decodeRfc2047("=?UTF-8?Q?Caf=C3=A9_Menu?= =?UTF-8?Q?_2026?=")).toBe("Café Menu 2026");

    const encoded = encodeRfc2047("Quarterly Café Report — 🚀");
    expect(encoded).toContain("=?UTF-8?B?");
    expect(decodeRfc2047(encoded)).toBe("Quarterly Café Report — 🚀");
    expect(encodeRfc2047("Plain ASCII Subject")).toBe("Plain ASCII Subject");
  });

  it("parses RFC 5322 address lists with quoted commas and RFC 2047 names", () => {
    const addrs = parseAddressList(
      '"Doe, Jane" <Jane@Example.com>, =?UTF-8?B?SsO8cmdlbg==?= <jurgen@example.org>, raw@tower.local',
    );
    expect(addrs).toEqual([
      { name: "Doe, Jane", address: "jane@example.com" },
      { name: "Jürgen", address: "jurgen@example.org" },
      { name: "", address: "raw@tower.local" },
    ]);
  });

  it("parses multipart/mixed + multipart/alternative + attachments + List-Unsubscribe + opaque message/rfc822", () => {
    const raw = [
      "From: =?UTF-8?B?QWxpY2UgQ2Fmw6k=?= <alice@example.com>",
      "To: Bob <bob@example.com>, carol@example.com",
      "Cc: team@example.com",
      "Reply-To: support@example.com",
      "Subject: =?UTF-8?Q?Re:_Project_Caf=C3=A9?=",
      "Date: Sat, 28 Nov 2026 12:00:00 +0000",
      "Message-ID: <msg-2@example.com>",
      "In-Reply-To: <msg-1@example.com>",
      "References: <root@example.com> <msg-1@example.com>",
      "List-Unsubscribe: <mailto:unsub@example.com>, <https://example.com/unsub/123>",
      'Content-Type: multipart/mixed; boundary="mix-1"',
      "",
      "--mix-1",
      'Content-Type: multipart/alternative; boundary="alt-1"',
      "",
      "--alt-1",
      'Content-Type: text/plain; charset="utf-8"',
      "Content-Transfer-Encoding: quoted-printable",
      "",
      "Hello =C3=A9quipe,=\r\nsee attached.",
      "--alt-1",
      'Content-Type: text/html; charset="utf-8"',
      "Content-Transfer-Encoding: base64",
      "",
      toB64("<p>Hello équipe</p>"),
      "--alt-1--",
      "--mix-1",
      'Content-Type: application/pdf; name="spec.pdf"',
      'Content-Disposition: attachment; filename="spec.pdf"',
      "Content-Transfer-Encoding: base64",
      "",
      toB64("%PDF-1.7 test"),
      "--mix-1",
      "Content-Type: message/rfc822",
      'Content-Disposition: attachment; filename="nested.eml"',
      "",
      "From: inner@example.com\r\nSubject: Inner\r\n\r\nShould stay opaque",
      "--mix-1--",
    ].join("\r\n");

    const parsed = parseMimeMessage(raw);
    expect(parsed.from).toEqual({ name: "Alice Café", address: "alice@example.com" });
    expect(parsed.to).toHaveLength(2);
    expect(parsed.cc).toEqual([{ name: "", address: "team@example.com" }]);
    expect(parsed.replyTo).toEqual([{ name: "", address: "support@example.com" }]);
    expect(parsed.subject).toBe("Re: Project Café");
    expect(parsed.messageId).toBe("<msg-2@example.com>");
    expect(parsed.inReplyTo).toBe("<msg-1@example.com>");
    expect(parsed.references).toEqual(["<root@example.com>", "<msg-1@example.com>"]);
    expect(parsed.listUnsubscribe).toEqual([
      "mailto:unsub@example.com",
      "https://example.com/unsub/123",
    ]);
    expect(parsed.text).toBe("Hello équipe,see attached.");
    expect(parsed.html).toBe("<p>Hello équipe</p>");
    expect(parsed.attachments).toHaveLength(2);
    expect(parsed.attachments[0]?.filename).toBe("spec.pdf");
    expect(dec.decode(parsed.attachments[0]?.content)).toBe("%PDF-1.7 test");
    // Encapsulated message/rfc822 stayed opaque
    expect(parsed.attachments[1]?.contentType).toBe("message/rfc822");
    expect(parsed.attachments[1]?.filename).toBe("nested.eml");
  });

  it("rejects MIME nesting depth > 20", () => {
    let body = "Content-Type: text/plain\r\n\r\nleaf";
    for (let depth = 21; depth >= 1; depth--) {
      const b = `b${depth}`;
      body = `Content-Type: multipart/mixed; boundary="${b}"\r\n\r\n--${b}\r\n${body}\r\n--${b}--`;
    }
    expect(() => parseMimeMessage(body)).toThrowError(MimeError);
    try {
      parseMimeMessage(body);
    } catch (err) {
      expect((err as MimeError).code).toBe("MAX_DEPTH_EXCEEDED");
    }
  });

  it("enforces raw size, cumulative header size, part count, and attachment limits", () => {
    // Raw size limit
    expect(() => parseMimeMessage("Subject: hi\r\n\r\nbody", { maxRawBytes: 5 })).toThrowError(
      /RAW_TOO_LARGE|Raw MIME size/,
    );

    // Cumulative header size limit
    expect(() =>
      parseMimeMessage(`Subject: ${"a".repeat(500)}\r\n\r\nhi`, { maxHeaderBytes: 200 }),
    ).toThrowError(/Cumulative MIME headers/);

    // Part count > 100
    const manyParts = [
      'Content-Type: multipart/mixed; boundary="p"',
      "",
      ...Array.from({ length: 105 }, (_, i) => `--p\r\nContent-Type: text/plain\r\n\r\npart ${i}`),
      "--p--",
    ].join("\r\n");
    expect(() => parseMimeMessage(manyParts)).toThrowError(/MIME part count/);

    // > 10 attachments
    const manyAtts = [
      'Content-Type: multipart/mixed; boundary="a"',
      "",
      ...Array.from(
        { length: 11 },
        (_, i) =>
          `--a\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="f${i}.bin"\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJD`,
      ),
      "--a--",
    ].join("\r\n");
    expect(() => parseMimeMessage(manyAtts)).toThrowError(/Attachment count/);

    // Single attachment & total attachment size limits
    const bigAtt = [
      'Content-Type: multipart/mixed; boundary="s"',
      "",
      "--s",
      "Content-Type: application/octet-stream",
      'Content-Disposition: attachment; filename="big.bin"',
      "Content-Transfer-Encoding: base64",
      "",
      toB64("x".repeat(50)),
      "--s--",
    ].join("\r\n");
    expect(() => parseMimeMessage(bigAtt, { maxAttachmentBytes: 20 })).toThrowError(
      /Attachment "big.bin"/,
    );
    expect(() => parseMimeMessage(bigAtt, { maxTotalAttachmentBytes: 20 })).toThrowError(
      /Total attachment bytes/,
    );
  });

  it("enforces fail-closed strict base64 validation (>25% non-base64 chars rejected)", () => {
    expect(dec.decode(decodeBase64Strict("SGVs\r\nbG8gV29ybGQ="))).toBe("Hello World");
    expect(() => decodeBase64Strict("SGVsbG8=!!!@@@###$$$%%%^^^")).toThrowError(MimeError);
    try {
      decodeBase64Strict("!!!!@@@@####$$$$AAAA");
    } catch (err) {
      expect((err as MimeError).code).toBe("INVALID_BASE64");
    }
  });

  it("composes outbound MIME with zero Bcc leakage, 30-ID References cap, RFC 2047 subject, and round-trips", () => {
    const existingRefs = Array.from({ length: 35 }, (_, i) => `<m${i}@example.com>`);
    const chained = buildReferencesChain("<m35@example.com>", existingRefs);
    expect(chained).toHaveLength(30);
    expect(chained[0]).toBe("<m0@example.com>");
    expect(chained[1]).toBe("<m7@example.com>");
    expect(chained[29]).toBe("<m35@example.com>");

    const composed = composeMimeMessage({
      from: { name: "Alice", address: "alice@tower.test" },
      to: ["bob@tower.test"],
      cc: ["carol@tower.test"],
      bcc: ["secret-bcc@tower.test"],
      subject: "Launch Plan — Café 🚀",
      text: "Plain body with UTF-8: café",
      html: "<p>HTML body with UTF-8: café</p>",
      inReplyTo: "<m35@example.com>",
      references: existingRefs,
      attachments: [
        {
          filename: "report.txt",
          contentType: "text/plain",
          content: enc.encode("quarterly-data"),
        },
      ],
    });

    // Zero Bcc leakage anywhere in raw MIME
    expect(composed.raw.toLowerCase()).not.toContain("bcc:");
    expect(composed.raw).not.toContain("secret-bcc@tower.test");
    // Envelope recipients still include Bcc for SMTP/transport delivery
    expect(composed.envelopeRecipients).toContain("secret-bcc@tower.test");
    expect(composed.references).toHaveLength(30);

    // Round-trip through parser
    const parsed = parseMimeMessage(composed.raw);
    expect(parsed.subject).toBe("Launch Plan — Café 🚀");
    expect(parsed.text).toBe("Plain body with UTF-8: café");
    expect(parsed.html).toBe("<p>HTML body with UTF-8: café</p>");
    expect(parsed.inReplyTo).toBe("<m35@example.com>");
    expect(parsed.references).toHaveLength(30);
    expect(parsed.references[0]).toBe("<m0@example.com>");
    expect(parsed.attachments).toHaveLength(1);
    expect(parsed.attachments[0]?.filename).toBe("report.txt");
    expect(dec.decode(parsed.attachments[0]?.content)).toBe("quarterly-data");

    // Forbidden headers and CRLF header injection blocked via assertSafeHeaderValue
    expect(() =>
      composeMimeMessage({
        from: "alice@tower.test",
        to: ["bob@tower.test"],
        subject: "Hi",
        text: "Body",
        extraHeaders: { Bcc: "leak@evil.com" },
      }),
    ).toThrow();

    expect(() =>
      composeMimeMessage({
        from: "alice@tower.test",
        to: ["bob@tower.test"],
        subject: "Hi",
        text: "Body",
        extraHeaders: { "X-Custom": "ok\r\nBcc: evil@attacker.test" },
      }),
    ).toThrow();

    expect(extractSnippet("> quoted line\nActual reply text here")).toBe("Actual reply text here");
  });
});
