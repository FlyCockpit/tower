import { describe, expect, it } from "vitest";
import {
  buildOutboundMimeWithAttachments,
  buildReferencesChain,
  composeMimeMessage,
  decodeBase64Strict,
  decodeRfc2047,
  encodeRfc2047,
  extractDmarcXmlFromAttachment,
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

  it("builds outbound MIME with attachments, calendar invite alternative, and blocks header injection", () => {
    const ics = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "METHOD:REQUEST",
      "BEGIN:VEVENT",
      "UID:evt-1@tower.test",
      "SUMMARY:Architecture Review",
      "END:VEVENT",
      "END:VCALENDAR",
    ].join("\r\n");

    const raw = buildOutboundMimeWithAttachments({
      from: "Alice <alice@tower.test>",
      to: ["bob@tower.test"],
      cc: ["carol@tower.test"],
      subject: "Invite: Review Café",
      text: "Please join our review.",
      html: "<p>Please join our <b>review</b>.</p>",
      calendarIcs: ics,
      inReplyTo: "<prev-1@tower.test>",
      references: ["<root@tower.test>"],
      messageId: "<invite-2@tower.test>",
      date: "Mon, 30 Nov 2026 12:00:00 GMT",
      attachments: [
        {
          filename: "deck.pdf",
          mimeType: "application/pdf",
          contentBase64: toB64("%PDF-1.7 deck"),
        },
        {
          filename: "logo.png",
          mimeType: "image/png",
          contentBase64: toB64("PNGDATA"),
          contentId: "logo-cid-1",
          isInline: true,
        },
      ],
    });

    expect(raw).toContain("MIME-Version: 1.0");
    expect(raw).toContain("In-Reply-To: <prev-1@tower.test>");
    expect(raw).toContain("References: <root@tower.test> <prev-1@tower.test>");
    expect(raw).toContain("multipart/mixed");
    expect(raw).toContain("multipart/alternative");
    expect(raw).toContain('Content-Type: text/calendar; charset="utf-8"; method=REQUEST');
    expect(raw).toContain("Content-ID: <logo-cid-1>");
    expect(raw).toContain('Content-Disposition: inline; filename="logo.png"');

    const parsed = parseMimeMessage(raw);
    expect(parsed.subject).toBe("Invite: Review Café");
    expect(parsed.text).toBe("Please join our review.");
    expect(parsed.html).toBe("<p>Please join our <b>review</b>.</p>");
    expect(parsed.inReplyTo).toBe("<prev-1@tower.test>");
    expect(parsed.references).toEqual(["<root@tower.test>", "<prev-1@tower.test>"]);
    expect(parsed.attachments.some((a) => a.filename === "deck.pdf")).toBe(true);
    expect(
      parsed.attachments.some((a) => a.filename === "logo.png" && a.disposition === "inline"),
    ).toBe(true);

    // Header injection blocked
    expect(() =>
      buildOutboundMimeWithAttachments({
        from: "alice@tower.test",
        to: ["bob@tower.test"],
        subject: "Bad\r\nBcc: spy@evil.test",
        text: "hi",
      }),
    ).toThrow(/control characters/i);

    expect(() =>
      buildOutboundMimeWithAttachments({
        from: "alice@tower.test",
        to: ["bob@tower.test"],
        subject: "Ok",
        text: "hi",
        attachments: [
          {
            filename: "bad\r\nX-Injected: 1.pdf",
            mimeType: "application/pdf",
            contentBase64: toB64("data"),
          },
        ],
      }),
    ).toThrow(/control characters/i);
  });

  it("extracts DMARC XML from plain .xml, .gz, and .zip (Store & Deflate) and enforces 4 MiB zip-bomb cap", async () => {
    const sampleXml =
      '<?xml version="1.0" encoding="UTF-8"?><feedback><report_metadata><org_name>TestOrg</org_name></report_metadata></feedback>';
    const sampleBytes = enc.encode(sampleXml);

    async function compressStream(
      input: Uint8Array,
      format: "gzip" | "deflate-raw",
    ): Promise<Uint8Array> {
      const cs = new CompressionStream(format);
      const writer = cs.writable.getWriter();
      const reader = cs.readable.getReader();
      const copy = new Uint8Array(new ArrayBuffer(input.byteLength));
      copy.set(input);
      const writePromise = (async () => {
        await writer.write(copy);
        await writer.close();
      })();
      const chunks: Uint8Array[] = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        chunks.push(value);
        total += value.byteLength;
      }
      await writePromise;
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        out.set(c, off);
        off += c.byteLength;
      }
      return out;
    }

    function buildSingleFileZip(
      entryName: string,
      method: 0 | 8,
      compressedData: Uint8Array,
      uncompressedSize: number,
    ): Uint8Array {
      const nameBytes = enc.encode(entryName);
      const header = new Uint8Array(30 + nameBytes.byteLength);
      const view = new DataView(header.buffer);
      view.setUint32(0, 0x04034b50, true); // Local file header signature
      view.setUint16(4, 20, true); // version needed
      view.setUint16(6, 0, true); // flags
      view.setUint16(8, method, true); // compression method
      view.setUint32(18, compressedData.byteLength, true);
      view.setUint32(22, uncompressedSize, true);
      view.setUint16(26, nameBytes.byteLength, true);
      view.setUint16(28, 0, true);
      header.set(nameBytes, 30);

      const out = new Uint8Array(header.byteLength + compressedData.byteLength);
      out.set(header, 0);
      out.set(compressedData, header.byteLength);
      return out;
    }

    // 1. Plain XML
    expect(await extractDmarcXmlFromAttachment("report.xml", "application/xml", sampleBytes)).toBe(
      sampleXml,
    );

    // 2. Gzip (.xml.gz)
    const gzBytes = await compressStream(sampleBytes, "gzip");
    expect(
      await extractDmarcXmlFromAttachment("example.com!report.xml.gz", "application/gzip", gzBytes),
    ).toBe(sampleXml);

    // 3. ZIP Store (method 0)
    const zipStored = buildSingleFileZip("report.xml", 0, sampleBytes, sampleBytes.byteLength);
    expect(await extractDmarcXmlFromAttachment("report.zip", "application/zip", zipStored)).toBe(
      sampleXml,
    );

    // 4. ZIP Deflate (method 8)
    const deflated = await compressStream(sampleBytes, "deflate-raw");
    const zipDeflated = buildSingleFileZip("report.xml", 8, deflated, sampleBytes.byteLength);
    expect(await extractDmarcXmlFromAttachment("report.zip", "application/zip", zipDeflated)).toBe(
      sampleXml,
    );

    // 5. Non-DMARC binary returns null
    expect(
      await extractDmarcXmlFromAttachment("invoice.pdf", "application/pdf", enc.encode("%PDF-1.7")),
    ).toBeNull();

    // 6. 4 MiB zip-bomb cap enforced even if uncompressedSize header lies (set to 100)
    const fiveMiB = new Uint8Array(5 * 1024 * 1024);
    fiveMiB.fill(0x41); // highly compressible
    const bombDeflated = await compressStream(fiveMiB, "deflate-raw");
    const bombZip = buildSingleFileZip("bomb.xml", 8, bombDeflated, 100);
    await expect(
      extractDmarcXmlFromAttachment("bomb.zip", "application/zip", bombZip),
    ).rejects.toThrow(/exceeds/i);

    const bombGzip = await compressStream(fiveMiB, "gzip");
    await expect(
      extractDmarcXmlFromAttachment("bomb.xml.gz", "application/gzip", bombGzip),
    ).rejects.toThrow(/exceeds/i);
  });

  it("flushes final part when closing boundary is missing (EOF after last part body)", () => {
    const rawTwoParts = [
      'Content-Type: multipart/mixed; boundary="b1"',
      "",
      "--b1",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "first part text",
      "--b1",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "second part text",
      // No closing "--b1--" line; EOF right after second part body
    ].join("\r\n");
    const parsedTwo = parseMimeMessage(rawTwoParts);
    expect(parsedTwo.text).toContain("first part text");
    expect(parsedTwo.text).toContain("second part text");

    const rawSingle = [
      'Content-Type: multipart/mixed; boundary="b1"',
      "",
      "--b1",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "only part text",
    ].join("\r\n");
    expect(parseMimeMessage(rawSingle).text).toContain("only part text");

    // Normal closing-delimiter case still works
    const rawClosed = [
      'Content-Type: multipart/mixed; boundary="b1"',
      "",
      "--b1",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "first part text",
      "--b1",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "second part text",
      "--b1--",
    ].join("\r\n");
    const parsedClosed = parseMimeMessage(rawClosed);
    expect(parsedClosed.text).toContain("first part text");
    expect(parsedClosed.text).toContain("second part text");
  });

  it("preserves raw UTF-8 headers when input is a Uint8Array", () => {
    const subject = "Caf\u00e9 \u{1F680} launch";
    const raw = [
      "From: Caf\u00e9 User \u003ccafe@example.com\u003e",
      "To: bob@example.com",
      `Subject: ${subject}`,
      'Content-Type: multipart/mixed; boundary="u1"',
      "",
      "--u1",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "plain body",
      "--u1",
      "Content-Type: application/octet-stream",
      'Content-Disposition: attachment; filename="data.bin"',
      "Content-Transfer-Encoding: base64",
      "",
      toB64("attachment-data"),
      "--u1--",
    ].join("\r\n");
    const parsed = parseMimeMessage(enc.encode(raw));
    expect(parsed.subject).toBe(subject);
    expect(parsed.from?.name).toContain("Caf\u00e9");
    expect(parsed.text).toContain("plain body");
    expect(parsed.attachments).toHaveLength(1);
    expect(dec.decode(parsed.attachments[0]?.content)).toBe("attachment-data");
  });

  it("charges header size identically for string and UTF-8 Uint8Array input", () => {
    const longValue = "\u00e9\u{1F680}".repeat(1000); // 6 UTF-8 bytes per repeat
    const raw = `Subject: ${longValue}\r\nFrom: a@example.com\r\n\r\nbody`;
    const byString = parseMimeMessage(raw, { maxHeaderBytes: 7000 });
    const byBytes = parseMimeMessage(enc.encode(raw), { maxHeaderBytes: 7000 });
    expect(byBytes.subject).toBe(byString.subject);
    expect(byBytes.headerBytes).toBe(byString.headerBytes);
    // Header-size cap still fires on both input paths
    expect(() => parseMimeMessage(raw, { maxHeaderBytes: 1000 })).toThrowError(
      /Cumulative MIME headers/,
    );
    expect(() => parseMimeMessage(enc.encode(raw), { maxHeaderBytes: 1000 })).toThrowError(
      /Cumulative MIME headers/,
    );
  });

  it("charges multipart sub-part headers in wire bytes on Uint8Array input", () => {
    const longValue = "\u00e9".repeat(2000);
    const raw = [
      'Content-Type: multipart/mixed; boundary="hp"',
      "",
      "--hp",
      "Content-Type: text/plain; charset=utf-8",
      `X-Long-Header: ${longValue}`,
      "",
      "part body",
      "--hp--",
    ].join("\r\n");
    // Wire total: UTF-8 byte length of root block + sub-part block (including CRLF).
    const expectedWireBytes =
      enc.encode('Content-Type: multipart/mixed; boundary="hp"').byteLength +
      enc.encode(`Content-Type: text/plain; charset=utf-8\r\nX-Long-Header: ${longValue}`)
        .byteLength;
    const byString = parseMimeMessage(raw, { maxHeaderBytes: 6000 });
    const byBytes = parseMimeMessage(enc.encode(raw), { maxHeaderBytes: 6000 });
    expect(byBytes.text).toContain("part body");
    expect(byBytes.headerBytes).toBe(expectedWireBytes);
    expect(byBytes.headerBytes).toBe(byString.headerBytes);
    expect(() => parseMimeMessage(enc.encode(raw), { maxHeaderBytes: 1000 })).toThrowError(
      /Cumulative MIME headers/,
    );
  });

  it("charges raw latin1 header bytes by wire length on Uint8Array input", () => {
    const subjectValue = "caf\u00e9 ".repeat(1000);
    const raw = `Subject: ${subjectValue}\r\nFrom: a@example.com\r\n\r\nbody`;
    const latin1Bytes = new Uint8Array(raw.length);
    for (let i = 0; i !== raw.length; i++) {
      latin1Bytes[i] = raw.charCodeAt(i) & 0xff;
    }
    const headerWireLength = raw.indexOf("\r\n\r\n");
    const byString = parseMimeMessage(raw, { maxHeaderBytes: 7000 });
    const byLatin1 = parseMimeMessage(latin1Bytes, { maxHeaderBytes: 6000 });
    expect(byLatin1.subject).toBe(byString.subject);
    expect(byLatin1.headerBytes).toBe(headerWireLength);
    expect(byLatin1.headerBytes).toBeLessThan(byString.headerBytes);
    expect(() => parseMimeMessage(latin1Bytes, { maxHeaderBytes: 1000 })).toThrowError(
      /Cumulative MIME headers/,
    );
  });

  it("decodes RFC 2231 filename* (ISO-8859-1, UTF-8, Windows-1252) and name*", () => {
    const cases: { header: string; expected: string }[] = [
      {
        header: "Content-Disposition: attachment; filename*=ISO-8859-1''caf%E9.txt",
        expected: "caf\u00e9.txt",
      },
      {
        header: "Content-Disposition: attachment; filename*=UTF-8''caf%C3%A9-%F0%9F%9A%80.txt",
        expected: "caf\u00e9-\u{1F680}.txt",
      },
      {
        header: "Content-Disposition: attachment; filename*=Windows-1252''caf%E9.txt",
        expected: "caf\u00e9.txt",
      },
    ];
    for (const c of cases) {
      const raw = [
        'Content-Type: multipart/mixed; boundary="r1"',
        "",
        "--r1",
        "Content-Type: text/plain",
        "",
        "see attached",
        "--r1",
        "Content-Type: application/octet-stream",
        c.header,
        "Content-Transfer-Encoding: base64",
        "",
        toB64("data"),
        "--r1--",
      ].join("\r\n");
      const parsed = parseMimeMessage(raw);
      expect(parsed.attachments).toHaveLength(1);
      expect(parsed.attachments[0]?.filename).toBe(c.expected);
      expect(dec.decode(parsed.attachments[0]?.content)).toBe("data");
    }

    const rawNameStar = [
      'Content-Type: multipart/mixed; boundary="r2"',
      "",
      "--r2",
      "Content-Type: text/plain",
      "",
      "see attached",
      "--r2",
      "Content-Type: application/octet-stream; name*=ISO-8859-1''caf%E9.txt",
      "Content-Disposition: attachment",
      "Content-Transfer-Encoding: base64",
      "",
      toB64("data"),
      "--r2--",
    ].join("\r\n");
    expect(parseMimeMessage(rawNameStar).attachments[0]?.filename).toBe("caf\u00e9.txt");
  });

  it("splits byte-input headers at the earliest separator when LF headers precede a body containing CRLFCRLF", () => {
    const bodyText =
      "Caf\u00e9 \u{1F680} first paragraph\r\n\r\nSecond paragraph \u2014 r\u00e9sum\u00e9";
    const rawUtf8 = [
      "From: alice@example.com",
      "Subject: Mixed line endings",
      "Content-Type: text/plain; charset=utf-8",
      "",
      bodyText,
    ].join("\n");
    const parsedUtf8 = parseMimeMessage(enc.encode(rawUtf8));
    expect(parsedUtf8.subject).toBe("Mixed line endings");
    expect(parsedUtf8.text).toBe(bodyText);

    // Also verify non-UTF-8 (ISO-8859-1) body bytes after an LF-delimited header
    const headerPart = enc.encode(
      "From: alice@example.com\nSubject: Latin1 body\nContent-Type: text/plain; charset=iso-8859-1\n\n",
    );
    const bodyPart = Uint8Array.from([
      0x63,
      0x61,
      0x66,
      0xe9, // café in ISO-8859-1
      0x0d,
      0x0a,
      0x0d,
      0x0a, // \r\n\r\n inside body
      0x6f,
      0x6b,
    ]);
    const combined = new Uint8Array(headerPart.byteLength + bodyPart.byteLength);
    combined.set(headerPart, 0);
    combined.set(bodyPart, headerPart.byteLength);
    const parsedLatin1 = parseMimeMessage(combined);
    expect(parsedLatin1.subject).toBe("Latin1 body");
    expect(parsedLatin1.text).toBe("caf\u00e9\r\n\r\nok");
  });

  it("decodes raw UTF-8 headers in multipart subparts on Uint8Array input with Latin-1 fallback", () => {
    const rawUtf8Subpart = [
      "From: sender@example.com",
      "Subject: Subpart UTF-8",
      'Content-Type: multipart/mixed; boundary="sub-utf8"',
      "",
      "--sub-utf8",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "Body text",
      "--sub-utf8",
      'Content-Type: application/pdf; name="r\u00e9sum\u00e9-\u{1F680}.pdf"',
      'Content-Disposition: attachment; filename="r\u00e9sum\u00e9-\u{1F680}.pdf"',
      "Content-Transfer-Encoding: base64",
      "",
      toB64("%PDF-1.7 utf8"),
      "--sub-utf8--",
    ].join("\r\n");

    const parsed = parseMimeMessage(enc.encode(rawUtf8Subpart));
    expect(parsed.attachments).toHaveLength(1);
    expect(parsed.attachments[0]?.filename).toBe("r\u00e9sum\u00e9-\u{1F680}.pdf");
    expect(dec.decode(parsed.attachments[0]?.content)).toBe("%PDF-1.7 utf8");

    // Non-UTF-8 Latin-1 filename bytes in a subpart fall back cleanly to Latin-1
    const latin1Raw = [
      'Content-Type: multipart/mixed; boundary="sub-l1"',
      "",
      "--sub-l1",
      'Content-Type: application/octet-stream; name="caf\u00e9.bin"',
      'Content-Disposition: attachment; filename="caf\u00e9.bin"',
      "Content-Transfer-Encoding: base64",
      "",
      toB64("abc"),
      "--sub-l1--",
    ].join("\r\n");
    const latin1Bytes = new Uint8Array(latin1Raw.length);
    for (let i = 0; i < latin1Raw.length; i++) {
      latin1Bytes[i] = latin1Raw.charCodeAt(i) & 0xff;
    }
    const parsedLatin1 = parseMimeMessage(latin1Bytes);
    expect(parsedLatin1.attachments).toHaveLength(1);
    expect(parsedLatin1.attachments[0]?.filename).toBe("caf\u00e9.bin");
  });

  it("preserves malformed RFC 2231 percent escapes verbatim in filename*", () => {
    const cases: { header: string; expected: string }[] = [
      {
        header: "Content-Disposition: attachment; filename*=UTF-8''report%4G.txt",
        expected: "report%4G.txt",
      },
      {
        header: "Content-Disposition: attachment; filename*=UTF-8''trailing%",
        expected: "trailing%",
      },
      {
        header: "Content-Disposition: attachment; filename*=UTF-8''short%A",
        expected: "short%A",
      },
      {
        header: "Content-Disposition: attachment; filename*=UTF-8''mix%4G-caf%C3%A9-%A",
        expected: "mix%4G-caf\u00e9-%A",
      },
      {
        header: "Content-Disposition: attachment; filename*=UTF-8''double%%41.txt",
        expected: "double%A.txt",
      },
    ];

    for (const c of cases) {
      const raw = [
        'Content-Type: multipart/mixed; boundary="pct"',
        "",
        "--pct",
        "Content-Type: application/octet-stream",
        c.header,
        "Content-Transfer-Encoding: base64",
        "",
        toB64("payload"),
        "--pct--",
      ].join("\r\n");
      const parsed = parseMimeMessage(raw);
      expect(parsed.attachments).toHaveLength(1);
      expect(parsed.attachments[0]?.filename).toBe(c.expected);
    }
  });

  it("preserves CRLF bytes in unencoded multipart subpart bodies and header wire-byte accounting", () => {
    const raw = [
      'Content-Type: multipart/mixed; boundary="crlf-b"',
      "",
      "--crlf-b",
      "Content-Type: text/plain; charset=utf-8",
      "X-Sub-A: one",
      "X-Sub-B: two",
      "",
      "line1\r\nline2\r\n",
      "--crlf-b",
      "Content-Type: application/octet-stream",
      'Content-Disposition: attachment; filename="crlf.bin"',
      "Content-Transfer-Encoding: 8bit",
      "",
      "row1\r\nrow2\r\n\r\nrow3",
      "--crlf-b--",
    ].join("\r\n");

    const parsedBytes = parseMimeMessage(enc.encode(raw));
    const parsedStr = parseMimeMessage(raw);

    // Exact CRLF preserved inside unencoded text and attachment subpart bodies
    // (only the single CRLF preceding the boundary delimiter is removed per RFC 2046)
    expect(parsedBytes.text).toBe("line1\r\nline2\r\n");
    expect(parsedStr.text).toBe("line1\r\nline2\r\n");
    expect(parsedBytes.attachments).toHaveLength(1);
    expect(dec.decode(parsedBytes.attachments[0]?.content)).toBe("row1\r\nrow2\r\n\r\nrow3");
    expect(dec.decode(parsedStr.attachments[0]?.content)).toBe("row1\r\nrow2\r\n\r\nrow3");

    // Cumulative header byte accounting includes CRLF in subpart header blocks
    const expectedHeaderBytes =
      enc.encode('Content-Type: multipart/mixed; boundary="crlf-b"').byteLength +
      enc.encode("Content-Type: text/plain; charset=utf-8\r\nX-Sub-A: one\r\nX-Sub-B: two")
        .byteLength +
      enc.encode(
        'Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="crlf.bin"\r\nContent-Transfer-Encoding: 8bit',
      ).byteLength;
    expect(parsedBytes.headerBytes).toBe(expectedHeaderBytes);
    expect(parsedStr.headerBytes).toBe(expectedHeaderBytes);
  });
});
