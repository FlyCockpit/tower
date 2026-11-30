import { describe, expect, it } from "vitest";
import {
  DLP_BUDGET_TRUNCATED_REASON,
  type DlpPolicy,
  decodeHtmlEntities,
  extractCanonicalHtmlText,
  findIbans,
  findPaymentCards,
  isValidIban,
  isValidLuhn,
  matchesRecipientDomain,
  resolveStrongestVerdict,
  scanOutboundDlp,
} from "./index.ts";

describe("@tower/core Outbound DLP scanner", () => {
  it("validates Luhn payment cards and rejects false positives", () => {
    expect(isValidLuhn("4532 0151 1283 0366")).toBe(true);
    expect(isValidLuhn("3782-822463-10005")).toBe(true);
    // Bad check digit
    expect(isValidLuhn("4532 0151 1283 0367")).toBe(false);
    // Repeated zeros rejected
    expect(isValidLuhn("0000 0000 0000 0000")).toBe(false);
    // Too short / too long rejected
    expect(isValidLuhn("123456789012")).toBe(false);
    expect(isValidLuhn("1234567890123456789012")).toBe(false);

    const found = findPaymentCards(
      "Card 4532-0151-1283-0366 valid, invalid 4532-0151-1283-0367, order 12345678901234567890123.",
    );
    expect(found).toEqual(["4532-0151-1283-0366"]);
  });

  it("validates ISO 13616 IBAN country lengths and mod-97 checksums", () => {
    expect(isValidIban("DE89 3704 0044 0532 0130 00")).toBe(true);
    expect(isValidIban("GB29 NWBK 6016 1331 9268 19")).toBe(true);
    expect(isValidIban("NL91 ABNA 0417 1643 00")).toBe(true);
    // Wrong checksum
    expect(isValidIban("DE89 3704 0044 0532 0130 01")).toBe(false);
    // Wrong country length (DE must be 22)
    expect(isValidIban("DE89 3704 0044 0532 0130")).toBe(false);
    // Unknown country code
    expect(isValidIban("ZZ89 3704 0044 0532 0130 00")).toBe(false);

    expect(
      findIbans("Wire to DE89 3704 0044 0532 0130 00 or bad GB00 NWBK 6016 1331 9268 19"),
    ).toEqual(["DE89 3704 0044 0532 0130 00"]);
  });

  it("matches exact and subdomain recipient domains without suffix confusion", () => {
    expect(matchesRecipientDomain("alice@competitor.com", "competitor.com")).toBe(true);
    expect(matchesRecipientDomain("alice@mail.competitor.com", "competitor.com")).toBe(true);
    expect(matchesRecipientDomain("alice@notcompetitor.com", "competitor.com")).toBe(false);
  });

  it("resolves strongest verdicts, redacts samples <=128 chars, and defaults opaque attachments to block", () => {
    expect(resolveStrongestVerdict(["allow", "warn"])).toBe("warn");
    expect(resolveStrongestVerdict(["warn", "require-approval", "allow"])).toBe("require-approval");
    expect(resolveStrongestVerdict(["require-approval", "block", "warn"])).toBe("block");

    const policies: DlpPolicy[] = [
      {
        id: "pol_fin",
        name: "Finance Guard",
        enabled: true,
        rules: [
          { id: "r_cc", type: "credit_card", action: "block" },
          { id: "r_iban", type: "iban", action: "require-approval" },
          { id: "r_lit", type: "literal", pattern: "PROJECT-ORION-SECRET", action: "warn" },
          {
            id: "r_dom",
            type: "recipient_domain",
            domains: ["competitor.com"],
            action: "require-approval",
          },
          { id: "r_ext", type: "attachment_extension", extensions: [".csv"], action: "warn" },
        ],
      },
    ];

    // Credit card + literal -> strongest verdict is block, sample redacted & <= 128 chars
    const ccResult = scanOutboundDlp(
      {
        subject: "Update on PROJECT-ORION-SECRET",
        text: "Charge card 4532 0151 1283 0366 and wire DE89 3704 0044 0532 0130 00",
        recipients: ["partner@sub.competitor.com"],
        attachments: [
          {
            filename: "ledger.csv",
            mimeType: "text/csv",
            textContent: "amount,note\n100,ok",
          },
        ],
      },
      policies,
    );
    expect(ccResult.verdict).toBe("block");
    expect(ccResult.matches.length).toBeGreaterThanOrEqual(4);
    for (const m of ccResult.matches) {
      expect(m.redactedSample.length).toBeLessThanOrEqual(128);
      expect(m.redactedSample).not.toContain("4532 0151 1283");
      expect(m.redactedSample).not.toContain("370400440532");
    }

    // Opaque PDF attachment triggers default `block` when content rules are active
    const opaqueResult = scanOutboundDlp(
      {
        subject: "Clean subject",
        text: "Clean text",
        recipients: ["ally@trusted.org"],
        attachments: [{ filename: "scan.pdf", mimeType: "application/pdf", sizeBytes: 1024 }],
      },
      policies,
    );
    expect(opaqueResult.verdict).toBe("block");
    expect(opaqueResult.matches[0]?.ruleType).toBe("opaque_attachment");

    // Clean message with no matches -> allow
    const clean = scanOutboundDlp(
      {
        subject: "Lunch",
        text: "See you at noon",
        recipients: ["ally@trusted.org"],
      },
      policies,
    );
    expect(clean.verdict).toBe("allow");
    expect(clean.matches).toHaveLength(0);
    expect(clean.budgetTruncated).toBe(false);
  });

  it("fails closed (never returns allow) when regex step budget is exhausted (SEC-11)", () => {
    const policies: DlpPolicy[] = [
      {
        id: "pol_regex",
        name: "Regex Guard",
        enabled: true,
        rules: [
          {
            id: "r_secret_pat",
            type: "regex",
            pattern: "(a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p)+z",
            action: "warn",
          },
        ],
      },
    ];

    // Exceeds default 50,000-step NFA budget without matching 'z'
    const result = scanOutboundDlp(
      {
        subject: "Regular update",
        text: "a".repeat(20_000),
        recipients: ["ally@trusted.org"],
      },
      policies,
    );

    expect(result.budgetTruncated).toBe(true);
    expect(result.verdict).toBe("require-approval");
    expect(result.verdict).not.toBe("allow");
    expect(result.reason).toBe(DLP_BUDGET_TRUNCATED_REASON);
    expect(
      result.matches.some(
        (m) => m.ruleId === "r_secret_pat" && m.reason === DLP_BUDGET_TRUNCATED_REASON,
      ),
    ).toBe(true);

    // A block-level regex rule that exhausts its step budget preserves "block"
    const blockPolicies: DlpPolicy[] = [
      {
        id: "pol_block_regex",
        name: "Strict Regex Guard",
        enabled: true,
        rules: [
          {
            id: "r_strict",
            type: "regex",
            pattern: "(a|b|c|d|e|f|g|h)+z",
            action: "block",
          },
        ],
      },
    ];
    const blockResult = scanOutboundDlp(
      {
        subject: "Update",
        text: "a".repeat(5_000),
        recipients: ["ally@trusted.org"],
      },
      blockPolicies,
      { maxRegexSteps: 100 },
    );
    expect(blockResult.budgetTruncated).toBe(true);
    expect(blockResult.verdict).toBe("block");
    expect(blockResult.reason).toBe(DLP_BUDGET_TRUNCATED_REASON);
  });

  it("fails closed (never returns allow) when input size exceeds maxScanBytes (SEC-11)", () => {
    const policies: DlpPolicy[] = [
      {
        id: "pol_lit",
        name: "Literal Guard",
        enabled: true,
        rules: [{ id: "r_lit", type: "literal", pattern: "TOP-SECRET", action: "block" }],
      },
    ];

    // Clean prefix + payload exceeding maxScanBytes must hold for manual review, never allow
    const truncated = scanOutboundDlp(
      {
        subject: "Large report",
        text: `${"hello world ".repeat(50)}TOP-SECRET`,
        recipients: ["ally@trusted.org"],
      },
      policies,
      64,
    );

    expect(truncated.budgetTruncated).toBe(true);
    expect(truncated.verdict).toBe("require-approval");
    expect(truncated.verdict).not.toBe("allow");
    expect(truncated.reason).toBe(DLP_BUDGET_TRUNCATED_REASON);
    expect(
      truncated.matches.some(
        (m) => m.ruleType === "budget_limit" && m.reason === DLP_BUDGET_TRUNCATED_REASON,
      ),
    ).toBe(true);
  });

  it("decodes HTML entities, strips zero-width evasion chars, collapses inline tags, and scans href/alt/title attributes (SEC-11)", () => {
    expect(
      decodeHtmlEntities(
        "123&#45;45&#x2d;6789 &amp; &lt;tag&gt; &quot;q&quot; &apos;a&apos; A&nbsp;B &ndash;&mdash; hide&shy;me\u200B\u200C\u200D\uFEFF",
      ),
    ).toBe("123-45-6789 & <tag> \"q\" 'a' A B \u2013\u2014 hideme");

    expect(extractCanonicalHtmlText("<p><span>123</span>-45-6789</p>")).toContain("123-45-6789");

    const policies: DlpPolicy[] = [
      {
        id: "pol_evasion",
        name: "Evasion Guard",
        enabled: true,
        rules: [
          { id: "r_ssn", type: "regex", pattern: "\\d{3}-\\d{2}-\\d{4}", action: "block" },
          { id: "r_iban", type: "iban", action: "block" },
          { id: "r_cc", type: "credit_card", action: "block" },
          { id: "r_secret", type: "literal", pattern: "PROJECT-ORION-SECRET", action: "block" },
        ],
      },
    ];

    // 1. SSN obfuscated with decimal + hex HTML entities
    const entitySsn = scanOutboundDlp(
      {
        subject: "HR form",
        text: "",
        html: "<p>SSN: 123&#45;45&#x2d;6789</p>",
        recipients: ["hr@external.example"],
      },
      policies,
    );
    expect(entitySsn.verdict).toBe("block");
    expect(entitySsn.matches.some((m) => m.ruleId === "r_ssn")).toBe(true);

    // 2. SSN split across inline <span> tags and zero-width characters
    const inlineSpanSsn = scanOutboundDlp(
      {
        subject: "HR form",
        text: "",
        html: "<p><span>123</span>-4&#8203;5&shy;-<b>6789</b></p>",
        recipients: ["hr@external.example"],
      },
      policies,
    );
    expect(inlineSpanSsn.verdict).toBe("block");
    expect(inlineSpanSsn.matches.some((m) => m.ruleId === "r_ssn")).toBe(true);

    // 3. IBAN obfuscated with HTML entities (&nbsp;, &#32;, &#x20;) and inline markup
    const entityIban = scanOutboundDlp(
      {
        subject: "Wire details",
        text: "",
        html: "<div><span>DE</span>&#56;9&nbsp;3704&#32;0044&#x20;0532 0130 00</div>",
        recipients: ["finance@external.example"],
      },
      policies,
    );
    expect(entityIban.verdict).toBe("block");
    expect(entityIban.matches.some((m) => m.ruleId === "r_iban")).toBe(true);

    // 4. Secret hidden in href, credit card in img alt, IBAN in title attribute
    const hiddenAttrs = scanOutboundDlp(
      {
        subject: "Newsletter",
        text: "See link",
        html: '<p><a href="https://leak.example/?code=PROJECT&#45;ORION&#x2d;SECRET" title="DE89 3704 0044 0532 0130 00">Click here</a><img src="cid:logo" alt="4532&#45;0151&#45;1283&#45;0366"></p>',
        recipients: ["partner@external.example"],
      },
      policies,
    );
    expect(hiddenAttrs.verdict).toBe("block");
    expect(hiddenAttrs.matches.some((m) => m.ruleId === "r_secret")).toBe(true);
    expect(hiddenAttrs.matches.some((m) => m.ruleId === "r_iban")).toBe(true);
    expect(hiddenAttrs.matches.some((m) => m.ruleId === "r_cc")).toBe(true);

    // 5. Sensitive payloads hidden in non-href/alt/title surviving attributes (SEC-11)
    const dataNoteSsn = scanOutboundDlp(
      {
        subject: "Status update",
        text: "All good",
        html: '<div data-note="123&#45;45&#8203;-6789">Clean visible text</div>',
        recipients: ["partner@external.example"],
      },
      policies,
    );
    expect(dataNoteSsn.verdict).toBe("block");
    expect(dataNoteSsn.matches.some((m) => m.ruleId === "r_ssn")).toBe(true);

    const ariaAndOtherAttrs = scanOutboundDlp(
      {
        subject: "Design notes",
        text: "Clean text",
        html: '<section aria-label="123-45-6789" cite="https://ex.test/PROJECT-ORION-SECRET"><img data-tower-remote-src="https://cdn.example/img.png?card=4532-0151-1283-0366"><blockquote style="content:\'DE89 3704 0044 0532 0130 00\'">Quote</blockquote></section>',
        recipients: ["partner@external.example"],
      },
      policies,
    );
    expect(ariaAndOtherAttrs.verdict).toBe("block");
    expect(ariaAndOtherAttrs.matches.some((m) => m.ruleId === "r_ssn")).toBe(true);
    expect(ariaAndOtherAttrs.matches.some((m) => m.ruleId === "r_secret")).toBe(true);
    expect(ariaAndOtherAttrs.matches.some((m) => m.ruleId === "r_cc")).toBe(true);
    expect(ariaAndOtherAttrs.matches.some((m) => m.ruleId === "r_iban")).toBe(true);
  });
});
