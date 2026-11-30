import { compileSafeRegex, execSafeRegex } from "./spam-rules.ts";

/**
 * Clean-room Outbound Data Loss Prevention (DLP) scanner.
 * Supports Luhn payment cards, ISO 13616 IBAN country-length + mod-97,
 * literal string rules, bounded linear NFA regex rules, recipient domain
 * exact/subdomain rules, attachment extension/MIME rules, opaque attachment
 * handling (default `block`), strongest-verdict resolution, and redacted
 * match evidence capped at <= 128 characters.
 */

export const DLP_LIMITS = {
  maxScanBytes: 2 * 1024 * 1024,
  maxSampleLength: 128,
} as const;

export const DLP_BUDGET_TRUNCATED_REASON =
  "DLP scan incomplete (step/size budget exhausted) — held for manual review";

export type DlpVerdict = "allow" | "warn" | "require-approval" | "block";

const VERDICT_RANK: Record<DlpVerdict, number> = {
  allow: 0,
  warn: 1,
  "require-approval": 2,
  block: 3,
};

export function resolveStrongestVerdict(verdicts: DlpVerdict[]): DlpVerdict {
  let strongest: DlpVerdict = "allow";
  for (const v of verdicts) {
    if (VERDICT_RANK[v] > VERDICT_RANK[strongest]) {
      strongest = v;
    }
  }
  return strongest;
}

// ============================================================================
// Luhn Payment Card Validation
// ============================================================================

export function isValidLuhn(input: string): boolean {
  const digits = input.replace(/[\s-]+/g, "");
  if (!/^\d{13,19}$/.test(digits)) return false;
  // Reject trivial all-identical digits (e.g., 0000000000000000)
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function redactPaymentCard(raw: string): string {
  const digits = raw.replace(/\D/g, "");
  const last4 = digits.slice(-4);
  return `****-****-****-${last4}`.slice(0, DLP_LIMITS.maxSampleLength);
}

/**
 * Extracts Luhn-validated payment card candidates from text.
 */
export function findPaymentCards(text: string): string[] {
  const results: string[] = [];
  const candidateRe = /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g;
  for (const match of text.matchAll(candidateRe)) {
    const raw = match[0];
    if (!raw) continue;
    // Reject double separators like "1234  5678"
    if (/[ -]{2}/.test(raw)) continue;
    if (isValidLuhn(raw)) {
      results.push(raw);
    }
  }
  return results;
}

// ============================================================================
// IBAN Country-Length + Mod-97 Validation (ISO 13616)
// ============================================================================

export const IBAN_COUNTRY_LENGTHS: Readonly<Record<string, number>> = {
  AD: 24,
  AE: 23,
  AL: 28,
  AT: 20,
  AZ: 28,
  BA: 20,
  BE: 16,
  BG: 22,
  BH: 22,
  BR: 29,
  BY: 28,
  CH: 21,
  CR: 22,
  CY: 28,
  CZ: 24,
  DE: 22,
  DK: 18,
  DO: 28,
  EE: 20,
  EG: 29,
  ES: 24,
  FI: 18,
  FO: 18,
  FR: 27,
  GB: 22,
  GE: 22,
  GI: 23,
  GL: 18,
  GR: 27,
  GT: 28,
  HR: 21,
  HU: 28,
  IE: 22,
  IL: 23,
  IQ: 23,
  IS: 26,
  IT: 27,
  JO: 30,
  KW: 30,
  KZ: 20,
  LB: 28,
  LC: 32,
  LI: 21,
  LT: 20,
  LU: 20,
  LV: 21,
  LY: 25,
  MC: 27,
  MD: 24,
  ME: 22,
  MK: 19,
  MR: 27,
  MT: 31,
  MU: 30,
  NL: 18,
  NO: 15,
  PK: 24,
  PL: 28,
  PS: 29,
  PT: 25,
  QA: 29,
  RO: 24,
  RS: 22,
  SA: 24,
  SC: 31,
  SD: 18,
  SE: 24,
  SI: 19,
  SK: 24,
  SM: 27,
  ST: 25,
  SV: 28,
  TL: 23,
  TN: 24,
  TR: 26,
  UA: 29,
  VA: 22,
  VG: 24,
  XK: 20,
};

export function isValidIban(input: string): boolean {
  const compact = input.replace(/[\s-]+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) return false;
  const country = compact.slice(0, 2);
  const expectedLen = IBAN_COUNTRY_LENGTHS[country];
  if (!expectedLen || compact.length !== expectedLen) return false;

  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55; // A=10 .. Z=35
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

export function redactIban(raw: string): string {
  const compact = raw.replace(/[\s-]+/g, "").toUpperCase();
  const prefix = compact.slice(0, 4);
  const suffix = compact.slice(-4);
  const maskLen = Math.max(4, compact.length - 8);
  return `${prefix}${"*".repeat(maskLen)}${suffix}`.slice(0, DLP_LIMITS.maxSampleLength);
}

export function findIbans(text: string): string[] {
  const results: string[] = [];
  const startRe = /\b([A-Za-z]{2})(\d{2})/g;
  const isAlphaNum = (code: number) =>
    (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122);

  for (const match of text.matchAll(startRe)) {
    const startIdx = match.index;
    const country = (match[1] ?? "").toUpperCase();
    const expectedLen = IBAN_COUNTRY_LENGTHS[country];
    if (startIdx === undefined || !expectedLen) continue;

    let pos = startIdx + 4;
    let collected = 4;
    let validScan = true;
    let prevWasSep = false;

    while (pos < text.length && collected < expectedLen) {
      const code = text.charCodeAt(pos);
      if (isAlphaNum(code)) {
        collected += 1;
        prevWasSep = false;
        pos += 1;
      } else if ((code === 32 || code === 45) && !prevWasSep) {
        prevWasSep = true;
        pos += 1;
      } else {
        validScan = false;
        break;
      }
    }

    if (!validScan || collected !== expectedLen) continue;
    // Ensure match does not end mid-token
    if (pos < text.length && isAlphaNum(text.charCodeAt(pos))) continue;

    const raw = text.slice(startIdx, pos);
    if (isValidIban(raw)) {
      results.push(raw);
    }
  }
  return results;
}

// ============================================================================
// Recipient Domain Matching & Sample Redaction
// ============================================================================

export function matchesRecipientDomain(recipientEmail: string, ruleDomain: string): boolean {
  const trimmedEmail = recipientEmail.trim().toLowerCase();
  const at = trimmedEmail.lastIndexOf("@");
  const domain = at >= 0 ? trimmedEmail.slice(at + 1) : trimmedEmail;
  const target = ruleDomain.trim().toLowerCase().replace(/^\.+/, "");
  if (!domain || !target) return false;
  return domain === target || domain.endsWith(`.${target}`);
}

function redactTextSample(sample: string, keepEdges = 3): string {
  const singleLine = sample.replace(/\s+/g, " ").trim();
  if (singleLine.length <= 2) return "**";
  if (singleLine.length <= keepEdges * 2 + 2) {
    return `${singleLine.slice(0, 1)}${"*".repeat(singleLine.length - 1)}`.slice(
      0,
      DLP_LIMITS.maxSampleLength,
    );
  }
  const head = singleLine.slice(0, keepEdges);
  const tail = singleLine.slice(-keepEdges);
  const masked = `${head}***[redacted]***${tail}`;
  return masked.slice(0, DLP_LIMITS.maxSampleLength);
}

function truncateSample(sample: string): string {
  const clean = sample.replace(/\s+/g, " ").trim();
  if (clean.length <= DLP_LIMITS.maxSampleLength) return clean;
  return `${clean.slice(0, DLP_LIMITS.maxSampleLength - 1)}…`;
}

// ============================================================================
// Policy & Rule Model + Scanner
// ============================================================================

export type DlpRule =
  | { id: string; type: "credit_card"; action: DlpVerdict; description?: string }
  | { id: string; type: "iban"; action: DlpVerdict; description?: string }
  | {
      id: string;
      type: "literal";
      pattern: string;
      caseSensitive?: boolean;
      action: DlpVerdict;
      description?: string;
    }
  | { id: string; type: "regex"; pattern: string; action: DlpVerdict; description?: string }
  | {
      id: string;
      type: "recipient_domain";
      domains: string[];
      action: DlpVerdict;
      description?: string;
    }
  | {
      id: string;
      type: "attachment_extension";
      extensions: string[];
      action: DlpVerdict;
      description?: string;
    }
  | {
      id: string;
      type: "attachment_mime";
      mimeTypes: string[];
      action: DlpVerdict;
      description?: string;
    }
  | {
      id: string;
      type: "opaque_attachment";
      action?: DlpVerdict;
      description?: string;
    };

export type DlpRuleType = DlpRule["type"];

export interface DlpPolicy {
  id: string;
  name: string;
  enabled: boolean;
  /** Verdict applied to non-text/uninspectable attachments when content rules are active (defaults to "block"). */
  opaqueAttachmentAction?: DlpVerdict;
  rules: DlpRule[];
}

export interface DlpAttachmentInput {
  filename: string;
  mimeType: string;
  sizeBytes?: number;
  /** Decoded UTF-8 text if the attachment is `text/*`. */
  textContent?: string;
}

export interface DlpScanInput {
  subject: string;
  text: string;
  html?: string | null;
  recipients: string[];
  attachments?: DlpAttachmentInput[];
}

export interface DlpMatch {
  policyId: string;
  policyName: string;
  ruleId: string;
  ruleType: DlpRuleType | "budget_limit";
  action: DlpVerdict;
  location: "subject" | "body" | "recipient" | "attachment";
  redactedSample: string;
  reason?: string;
}

export interface DlpScanOptions {
  maxScanBytes?: number;
  maxRegexSteps?: number;
}

export interface DlpScanResult {
  verdict: DlpVerdict;
  matches: DlpMatch[];
  budgetTruncated: boolean;
  scannedBytes: number;
  reason?: string;
}

const utf8Encoder = new TextEncoder();

const INVISIBLE_DLP_CHARS_RE = /(?:\u200B|\u200C|\u200D|\uFEFF|\u00AD)/g;

const NAMED_HTML_ENTITIES: Readonly<Record<string, string>> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  ndash: "\u2013",
  mdash: "\u2014",
  shy: "\u00AD",
  hyphen: "-",
  dash: "-",
  num: "#",
  colon: ":",
  sol: "/",
  percnt: "%",
};

const HTML_ENTITY_RE = /&(?:#([0-9]{1,7})|#[xX]([0-9a-fA-F]{1,6})|([a-zA-Z]{2,10}));/g;

const HTML_ANY_ATTR_RE = /(?:[^\s"'=<>`/]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;

const HTML_OPEN_TAG_RE = /<[a-zA-Z](?:[^>"']|"[^"]*"|'[^']*')*>/g;

const HTML_ANY_TAG_RE = /<\/?[a-zA-Z](?:[^>"']|"[^"]*"|'[^']*')*>/g;

const HTML_BLOCK_TAG_RE =
  /<\/?(?:address|article|aside|blockquote|br|dd|div|dl|dt|fieldset|figcaption|figure|footer|form|h[1-6]|header|hr|li|main|nav|noscript|ol|p|pre|section|table|tbody|td|tfoot|th|thead|tr|ul)\b(?:[^>"']|"[^"]*"|'[^']*')*>/gi;

function stripInvisibleChars(input: string): string {
  return input.replace(INVISIBLE_DLP_CHARS_RE, "").replace(/\u00A0/g, " ");
}

/**
 * Deterministic, bounded HTML entity decoder for DLP canonicalization.
 * Decodes named entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, `&nbsp;`,
 * `&ndash;`, `&mdash;`, `&shy;`), decimal numeric entities (`&#45;`), and hex
 * numeric entities (`&#x2d;`), then strips zero-width / soft-hyphen evasion characters.
 */
export function decodeHtmlEntities(input: string): string {
  if (!input) return "";
  const decoded = input.replace(
    HTML_ENTITY_RE,
    (match, decStr?: string, hexStr?: string, namedStr?: string) => {
      if (decStr !== undefined) {
        const cp = Number.parseInt(decStr, 10);
        if (cp > 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) {
          return cp === 0x00a0 ? " " : String.fromCodePoint(cp);
        }
        return match;
      }
      if (hexStr !== undefined) {
        const cp = Number.parseInt(hexStr, 16);
        if (cp > 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) {
          return cp === 0x00a0 ? " " : String.fromCodePoint(cp);
        }
        return match;
      }
      if (namedStr !== undefined) {
        const replacement = NAMED_HTML_ENTITIES[namedStr.toLowerCase()];
        if (replacement !== undefined) return replacement;
      }
      return match;
    },
  );
  return stripInvisibleChars(decoded);
}

/**
 * Extracts canonical visible text and ALL HTML attribute values from every tag
 * so mail-client-rendered text, inline-split tokens, entity-encoded payloads,
 * and sensitive values hidden inside any surviving attribute (`href`, `alt`,
 * `title`, `src`, `data-*`, `aria-label`, `cite`, `datetime`, `name`, `value`,
 * `style`, etc.) are scanned identically by DLP rules.
 */
export function extractCanonicalHtmlText(html: string): string {
  if (!html) return "";

  // 1. Strip script/style blocks and HTML comments before scanning tags/text
  const withoutHiddenBlocks = html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, "");

  // 2. Extract ALL HTML attribute values from every opening tag before stripping tags
  const extractedAttrs: string[] = [];
  HTML_OPEN_TAG_RE.lastIndex = 0;
  for (const tagMatch of withoutHiddenBlocks.matchAll(HTML_OPEN_TAG_RE)) {
    const tag = tagMatch[0];
    if (!tag) continue;
    const tagInner = tag.replace(/^<[a-zA-Z][^\s/>]*/, "").replace(/\/?>$/, "");
    if (!tagInner.includes("=")) continue;
    HTML_ANY_ATTR_RE.lastIndex = 0;
    for (const attrMatch of tagInner.matchAll(HTML_ANY_ATTR_RE)) {
      const rawVal = attrMatch[1] ?? attrMatch[2] ?? attrMatch[3] ?? "";
      const decodedVal = decodeHtmlEntities(rawVal).trim();
      if (decodedVal.length > 0) {
        extractedAttrs.push(decodedVal);
      }
    }
  }

  // 3. Replace block tags with spaces and inline tags with empty string so
  //    inline markup like `<span>123</span>-45-6789` stays contiguous.
  const withoutTags = withoutHiddenBlocks
    .replace(HTML_BLOCK_TAG_RE, " ")
    .replace(HTML_ANY_TAG_RE, "");

  const visibleText = decodeHtmlEntities(withoutTags);
  if (extractedAttrs.length === 0) {
    return visibleText;
  }
  return `${visibleText}\n${extractedAttrs.join("\n")}`;
}

function isInspectableTextAttachment(att: DlpAttachmentInput): boolean {
  const mime = att.mimeType.trim().toLowerCase().split(";")[0]?.trim() ?? "";
  return mime.startsWith("text/") && typeof att.textContent === "string";
}

function hasContentInspectionRule(policy: DlpPolicy): boolean {
  return policy.rules.some(
    (r) =>
      r.type === "credit_card" || r.type === "iban" || r.type === "literal" || r.type === "regex",
  );
}

/**
 * Scans an outbound message against all enabled DLP policies and resolves the
 * strongest verdict (`block > require-approval > warn > allow`).
 * Fails closed (`require-approval` minimum) whenever scan byte budget or regex
 * execution step budget is exhausted.
 */
export function scanOutboundDlp(
  input: DlpScanInput,
  policies: DlpPolicy[],
  maxScanBytesOrOptions: number | DlpScanOptions = DLP_LIMITS.maxScanBytes,
): DlpScanResult {
  const maxScanBytes =
    typeof maxScanBytesOrOptions === "number"
      ? maxScanBytesOrOptions
      : (maxScanBytesOrOptions.maxScanBytes ?? DLP_LIMITS.maxScanBytes);
  const maxRegexSteps =
    typeof maxScanBytesOrOptions === "number" ? undefined : maxScanBytesOrOptions.maxRegexSteps;

  let remainingBytes = maxScanBytes;
  let budgetTruncated = false;
  let sizeBudgetTruncated = false;
  let firstTruncatedLocation: "subject" | "body" | "attachment" = "body";

  const consumeBudget = (raw: string, location: "subject" | "body" | "attachment"): string => {
    const encoded = utf8Encoder.encode(raw);
    if (encoded.byteLength <= remainingBytes) {
      remainingBytes -= encoded.byteLength;
      return raw;
    }
    if (!sizeBudgetTruncated) {
      firstTruncatedLocation = location;
    }
    budgetTruncated = true;
    sizeBudgetTruncated = true;
    const allowed = Math.max(0, remainingBytes);
    remainingBytes = 0;
    return new TextDecoder().decode(encoded.subarray(0, allowed));
  };

  const scannedSubject = stripInvisibleChars(consumeBudget(input.subject, "subject"));
  const scannedText = stripInvisibleChars(consumeBudget(input.text, "body"));
  const strippedHtml = input.html
    ? extractCanonicalHtmlText(consumeBudget(input.html, "body"))
    : "";

  const textAttachments: Array<{ filename: string; content: string }> = [];
  const opaqueAttachments: DlpAttachmentInput[] = [];

  for (const att of input.attachments ?? []) {
    if (isInspectableTextAttachment(att)) {
      textAttachments.push({
        filename: att.filename,
        content: stripInvisibleChars(consumeBudget(att.textContent ?? "", "attachment")),
      });
    } else {
      opaqueAttachments.push(att);
    }
  }

  const textSources: Array<{ location: "subject" | "body" | "attachment"; content: string }> = [
    { location: "subject", content: scannedSubject },
    { location: "body", content: `${scannedText}\n${strippedHtml}`.trim() },
    ...textAttachments.map((a) => ({ location: "attachment" as const, content: a.content })),
  ];

  const matches: DlpMatch[] = [];

  for (const policy of policies) {
    if (!policy.enabled) continue;
    let explicitOpaqueRuleSeen = false;

    for (const rule of policy.rules) {
      switch (rule.type) {
        case "credit_card": {
          for (const src of textSources) {
            for (const card of findPaymentCards(src.content)) {
              matches.push({
                policyId: policy.id,
                policyName: policy.name,
                ruleId: rule.id,
                ruleType: rule.type,
                action: rule.action,
                location: src.location,
                redactedSample: redactPaymentCard(card),
              });
            }
          }
          break;
        }
        case "iban": {
          for (const src of textSources) {
            for (const iban of findIbans(src.content)) {
              matches.push({
                policyId: policy.id,
                policyName: policy.name,
                ruleId: rule.id,
                ruleType: rule.type,
                action: rule.action,
                location: src.location,
                redactedSample: redactIban(iban),
              });
            }
          }
          break;
        }
        case "literal": {
          if (rule.pattern.length === 0) break;
          const needle = rule.caseSensitive ? rule.pattern : rule.pattern.toLowerCase();
          for (const src of textSources) {
            const hay = rule.caseSensitive ? src.content : src.content.toLowerCase();
            if (hay.includes(needle)) {
              matches.push({
                policyId: policy.id,
                policyName: policy.name,
                ruleId: rule.id,
                ruleType: rule.type,
                action: rule.action,
                location: src.location,
                redactedSample: redactTextSample(rule.pattern),
              });
            }
          }
          break;
        }
        case "regex": {
          const compiled = compileSafeRegex(rule.pattern);
          for (const src of textSources) {
            const res =
              maxRegexSteps !== undefined
                ? execSafeRegex(compiled, src.content, maxRegexSteps)
                : execSafeRegex(compiled, src.content);
            if (res.limitExceeded) {
              budgetTruncated = true;
              const failClosedAction = resolveStrongestVerdict([rule.action, "require-approval"]);
              matches.push({
                policyId: policy.id,
                policyName: policy.name,
                ruleId: rule.id,
                ruleType: rule.type,
                action: failClosedAction,
                location: src.location,
                redactedSample: truncateSample(DLP_BUDGET_TRUNCATED_REASON),
                reason: DLP_BUDGET_TRUNCATED_REASON,
              });
            } else if (res.matched) {
              matches.push({
                policyId: policy.id,
                policyName: policy.name,
                ruleId: rule.id,
                ruleType: rule.type,
                action: rule.action,
                location: src.location,
                redactedSample: truncateSample(`regex:${rule.id}`),
              });
            }
          }
          break;
        }
        case "recipient_domain": {
          for (const recipient of input.recipients) {
            for (const dom of rule.domains) {
              if (matchesRecipientDomain(recipient, dom)) {
                matches.push({
                  policyId: policy.id,
                  policyName: policy.name,
                  ruleId: rule.id,
                  ruleType: rule.type,
                  action: rule.action,
                  location: "recipient",
                  redactedSample: truncateSample(`*@${recipient.split("@")[1] ?? dom}`),
                });
              }
            }
          }
          break;
        }
        case "attachment_extension": {
          const normalizedExts = rule.extensions.map((e) =>
            e.startsWith(".") ? e.toLowerCase() : `.${e.toLowerCase()}`,
          );
          for (const att of input.attachments ?? []) {
            const lowerName = att.filename.trim().toLowerCase();
            if (normalizedExts.some((ext) => lowerName.endsWith(ext))) {
              matches.push({
                policyId: policy.id,
                policyName: policy.name,
                ruleId: rule.id,
                ruleType: rule.type,
                action: rule.action,
                location: "attachment",
                redactedSample: truncateSample(att.filename),
              });
            }
          }
          break;
        }
        case "attachment_mime": {
          const normalizedMimes = rule.mimeTypes.map((m) => m.trim().toLowerCase());
          for (const att of input.attachments ?? []) {
            const mime = att.mimeType.trim().toLowerCase().split(";")[0]?.trim() ?? "";
            const hit = normalizedMimes.some((pattern) => {
              if (pattern.endsWith("/*")) {
                return mime.startsWith(pattern.slice(0, -1));
              }
              return mime === pattern;
            });
            if (hit) {
              matches.push({
                policyId: policy.id,
                policyName: policy.name,
                ruleId: rule.id,
                ruleType: rule.type,
                action: rule.action,
                location: "attachment",
                redactedSample: truncateSample(`${att.filename} (${mime})`),
              });
            }
          }
          break;
        }
        case "opaque_attachment": {
          explicitOpaqueRuleSeen = true;
          const action = rule.action ?? policy.opaqueAttachmentAction ?? "block";
          if (action === "allow") break;
          for (const att of opaqueAttachments) {
            matches.push({
              policyId: policy.id,
              policyName: policy.name,
              ruleId: rule.id,
              ruleType: "opaque_attachment",
              action,
              location: "attachment",
              redactedSample: truncateSample(`opaque:${att.filename} (${att.mimeType})`),
            });
          }
          break;
        }
      }
    }

    // Default opaque attachment handling (default "block") when content rules or explicit policy setting apply
    if (
      !explicitOpaqueRuleSeen &&
      opaqueAttachments.length > 0 &&
      (policy.opaqueAttachmentAction !== undefined || hasContentInspectionRule(policy))
    ) {
      const action = policy.opaqueAttachmentAction ?? "block";
      if (action !== "allow") {
        for (const att of opaqueAttachments) {
          matches.push({
            policyId: policy.id,
            policyName: policy.name,
            ruleId: "default-opaque-attachment",
            ruleType: "opaque_attachment",
            action,
            location: "attachment",
            redactedSample: truncateSample(`opaque:${att.filename} (${att.mimeType})`),
          });
        }
      }
    }
  }

  if (sizeBudgetTruncated) {
    matches.push({
      policyId: "system-dlp-budget",
      policyName: "DLP Scan Budget Guard",
      ruleId: "budget-size-limit",
      ruleType: "budget_limit",
      action: "require-approval",
      location: firstTruncatedLocation,
      redactedSample: truncateSample(DLP_BUDGET_TRUNCATED_REASON),
      reason: DLP_BUDGET_TRUNCATED_REASON,
    });
  }

  let verdict = resolveStrongestVerdict(matches.map((m) => m.action));
  if (budgetTruncated) {
    verdict = resolveStrongestVerdict([verdict, "require-approval"]);
  }

  return {
    verdict,
    matches,
    budgetTruncated,
    scannedBytes: maxScanBytes - remainingBytes,
    ...(budgetTruncated ? { reason: DLP_BUDGET_TRUNCATED_REASON } : {}),
  };
}
