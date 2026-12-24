/**
 * Clean-room multi-signal spam scorer, incremental reversible Naive Bayes
 * classifier, safe linear-time Thompson NFA regex matcher, and domain/mailbox
 * automation rule evaluator.
 */

import { parse as parsePublicSuffixDomain } from "tldts";

export interface TrustedAuthResults {
  spf: "pass" | "fail" | "softfail" | "none";
  dkim: "pass" | "fail" | "none";
  dmarc: "pass" | "fail" | "none";
  /** Explicitly `false` when the `Authentication-Results` header lacked trusted provenance. */
  trusted?: boolean;
  /** Extracted RFC 8601 `authserv-id` when provenance verification succeeded. */
  authservId?: string;
  /** Domain from a passing SPF `smtp.mailfrom` propspec, when present and valid. */
  spfDomain?: string;
  /** First passing DKIM signing domain, when present and valid. */
  dkimDomain?: string;
  /** All passing DKIM signing domains, when at least one is present and valid. */
  dkimDomains?: string[];
  /** Domain from a passing DMARC `header.from` propspec, when present and valid. */
  dmarcDomain?: string;
}

export interface ParseAuthResultsOptions {
  /**
   * Explicit provenance flag indicating whether the header came from a trusted
   * inbound edge MTA (e.g. Cloudflare Email Routing) rather than raw untrusted MIME.
   */
  trustedSource?: boolean;
  /**
   * Expected RFC 8601 `authserv-id` (or list of trusted `authserv-id` hostnames,
   * e.g. `"mx.cloudflare.net"`). When specified, the header's leading `authserv-id`
   * must match for verdicts to be trusted.
   */
  trustedAuthservId?: string | readonly string[];
  /**
   * When true, requires an exact hostname match against `trustedAuthservId` rather than
   * allowing arbitrary subdomains.
   */
  exactAuthservMatch?: boolean;
}

export interface ParsedAuthenticationResults extends TrustedAuthResults {
  trusted: boolean;
}

export type SpamVerdict = "inbox" | "suspicious" | "spam";

export interface SpamSignal {
  code: string;
  points: number;
  detail: string;
}

export interface NaiveBayesModel {
  spamDocs: number;
  hamDocs: number;
  totalSpamTokens: number;
  totalHamTokens: number;
  tokens: Record<string, { spam: number; ham: number }>;
}

export interface MailboxReputation {
  /** Signed adjustment from prior sender history (clamped -25..+35). */
  senderScore?: number;
  /** Signed adjustment from prior domain history (clamped -15..+25). */
  domainScore?: number;
  /** Signed adjustment from message fingerprint history (clamped -15..+30). */
  fingerprintScore?: number;
}

export interface SpamScoreInput {
  fromAddress: string;
  replyToAddress?: string | null;
  subject: string;
  text: string;
  html?: string | null;
  attachmentFilenames?: string[];
  auth?: Partial<TrustedAuthResults>;
  isBlockedSender?: boolean;
  reputation?: MailboxReputation;
  bayesModel?: NaiveBayesModel | null;
}

export interface SpamScoreResult {
  score: number;
  verdict: SpamVerdict;
  signals: SpamSignal[];
  bayesProbability: number | null;
  bayesTokens: string[];
}

const DEFAULT_TRUSTED_EDGE_AUTHSERV_IDS = ["mx.cloudflare.net", "cloudflare.net"] as const;

const AUTHSERV_ID_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

function extractAuthservId(headerValue: string): string | null {
  if (/[\r\n\0]/.test(headerValue)) return null;
  const semiIdx = headerValue.indexOf(";");
  const prefix = (semiIdx >= 0 ? headerValue.slice(0, semiIdx) : headerValue).trim();
  if (!prefix) return null;

  // Strip leading RFC 5322 comments `( ... )`
  let cursor = prefix;
  while (cursor.startsWith("(")) {
    const end = cursor.indexOf(")");
    if (end < 0) return null;
    cursor = cursor.slice(end + 1).trim();
  }

  const token = cursor.split(/\s+/)[0]?.toLowerCase() ?? "";
  if (!token || token.includes("=") || !AUTHSERV_ID_RE.test(token)) {
    return null;
  }
  return token;
}

const MAX_RAW_HEADER_SCAN_BYTES = 128 * 1024;
const asciiHeaderDecoder = new TextDecoder("latin1");

/**
 * Extracts ONLY the first/topmost `Authentication-Results:` header field value directly
 * from a raw RFC 5322 MIME header block (unfolding continuation lines).
 * Unlike `Headers.get("authentication-results")`, this never coalesces multiple headers
 * so attacker-supplied headers lower in the MIME stack cannot inject spoofed verdicts.
 */
export function extractTopmostAuthenticationResultsHeader(
  rawMime: Uint8Array | string | null | undefined,
): string | null {
  if (!rawMime) return null;
  const text =
    typeof rawMime === "string"
      ? rawMime.slice(0, MAX_RAW_HEADER_SCAN_BYTES)
      : asciiHeaderDecoder.decode(
          rawMime.byteLength > MAX_RAW_HEADER_SCAN_BYTES
            ? rawMime.subarray(0, MAX_RAW_HEADER_SCAN_BYTES)
            : rawMime,
        );

  // Locate the end of the header block (\r\n\r\n or \n\n)
  const crlfSep = text.indexOf("\r\n\r\n");
  const lfSep = text.indexOf("\n\n");
  let headerEnd = text.length;
  if (crlfSep >= 0 && (lfSep < 0 || crlfSep < lfSep)) {
    headerEnd = crlfSep;
  } else if (lfSep >= 0) {
    headerEnd = lfSep;
  }
  const headerBlock = text.slice(0, headerEnd);
  if (!headerBlock) return null;

  const lines = headerBlock.split(/\r?\n/);
  let capturing = false;
  const capturedParts: string[] = [];

  for (const line of lines) {
    if (line.length === 0) break;
    if (line[0] === " " || line[0] === "\t") {
      if (capturing) {
        const folded = line.trim();
        if (folded) capturedParts.push(folded);
      }
      continue;
    }
    if (capturing) {
      // Reached the next top-level header field; stop after the first/topmost match.
      break;
    }
    const colonIdx = line.indexOf(":");
    if (colonIdx <= 0) continue;
    const fieldName = line.slice(0, colonIdx).trim().toLowerCase();
    if (fieldName === "authentication-results") {
      capturing = true;
      const firstVal = line.slice(colonIdx + 1).trim();
      if (firstVal) capturedParts.push(firstVal);
    }
  }

  if (!capturing) return null;
  const unfolded = capturedParts.join(" ").replace(/\s+/g, " ").trim();
  return unfolded.length > 0 ? unfolded : null;
}

function trimEdgeChars(
  value: string,
  trimLeft: (ch: string) => boolean,
  trimRight: (ch: string) => boolean,
): string {
  let start = 0;
  let end = value.length;
  while (start < end && trimLeft(value.charAt(start))) start += 1;
  while (end > start && trimRight(value.charAt(end - 1))) end -= 1;
  return value.slice(start, end);
}

const isDotChar = (ch: string): boolean => ch === ".";

function matchesTrustedAuthservId(
  actual: string | null,
  expected: string | readonly string[],
  exactOnly = false,
): boolean {
  if (!actual) return false;
  const list = typeof expected === "string" ? [expected] : expected;
  for (const rawTarget of list) {
    const target = trimEdgeChars(rawTarget.trim().toLowerCase(), isDotChar, () => false);
    if (!target) continue;
    if (actual === target || (!exactOnly && actual.endsWith(`.${target}`))) {
      return true;
    }
  }
  return false;
}

/**
 * Strips RFC 5322 comments `( ... )` outside quoted-strings, stops at any coalesced
 * second header (`, <authserv-id>;` produced by `Headers.get()`), and splits the
 * first header field's `resinfo` clauses on unquoted semicolons.
 */
function extractSingleAuthResultsClauses(headerValue: string): string[] {
  const firstSemi = headerValue.indexOf(";");
  if (firstSemi < 0) return [];
  const afterAuthserv = headerValue.slice(firstSemi + 1);

  const clauses: string[] = [];
  let current = "";
  let inQuotes = false;
  let commentDepth = 0;

  for (let i = 0; i < afterAuthserv.length; i++) {
    const ch = afterAuthserv[i] ?? "";
    if (inQuotes) {
      current += ch;
      if (ch === "\\" && i + 1 < afterAuthserv.length) {
        current += afterAuthserv[i + 1] ?? "";
        i += 1;
        continue;
      }
      if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }
    if (commentDepth > 0) {
      if (ch === "\\" && i + 1 < afterAuthserv.length) {
        i += 1;
        continue;
      }
      if (ch === "(") commentDepth += 1;
      else if (ch === ")") commentDepth -= 1;
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
      current += ch;
      continue;
    }
    if (ch === "(") {
      commentDepth = 1;
      current += " ";
      continue;
    }
    if (ch === ",") {
      // Detect Fetch Headers.get() coalescing of a second Authentication-Results header: `, <authserv-id>;`
      const rest = afterAuthserv.slice(i + 1).trimStart();
      const nextSemi = rest.indexOf(";");
      if (nextSemi > 0) {
        const candidateAuthserv = rest.slice(0, nextSemi).trim().split(/\s+/)[0]?.toLowerCase();
        if (
          candidateAuthserv &&
          !candidateAuthserv.includes("=") &&
          AUTHSERV_ID_RE.test(candidateAuthserv)
        ) {
          break;
        }
      }
    }
    if (ch === ";") {
      const trimmed = current.trim();
      if (trimmed) clauses.push(trimmed);
      current = "";
      continue;
    }
    current += ch;
  }

  const trailing = current.trim();
  if (trailing) clauses.push(trailing);
  return clauses;
}

interface AuthClauseToken {
  key: string;
  value: string;
  wasQuoted: boolean;
}

/**
 * Quote-aware RFC 8601 `key=value` / `key="quoted-value"` tokenizer for a single
 * `Authentication-Results` clause. Keeps quoted-string values distinct from unquoted
 * method/verdict keywords and preserves quoted propspec domains.
 */
function tokenizeAuthClause(clause: string): AuthClauseToken[] {
  const tokens: AuthClauseToken[] = [];
  const len = clause.length;
  let i = 0;

  const isWs = (ch: string): boolean => ch === " " || ch === "\t" || ch === "\r" || ch === "\n";

  while (i < len) {
    while (i < len && isWs(clause[i] ?? "")) i += 1;
    if (i >= len) break;

    // Skip stray quoted strings that are not part of a key=value token
    if (clause[i] === '"') {
      i += 1;
      while (i < len) {
        if (clause[i] === "\\" && i + 1 < len) {
          i += 2;
          continue;
        }
        if (clause[i] === '"') {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    const keyStart = i;
    while (i < len && !isWs(clause[i] ?? "") && clause[i] !== "=") {
      i += 1;
    }
    const rawKey = clause.slice(keyStart, i).trim().toLowerCase();

    while (i < len && isWs(clause[i] ?? "")) i += 1;
    if (i >= len || clause[i] !== "=") {
      continue;
    }
    i += 1; // consume '='

    while (i < len && isWs(clause[i] ?? "")) i += 1;
    if (!rawKey) continue;

    if (i < len && clause[i] === '"') {
      i += 1; // consume opening '"'
      let unquoted = "";
      let closed = false;
      while (i < len) {
        const ch = clause[i] ?? "";
        if (ch === "\\" && i + 1 < len) {
          unquoted += clause[i + 1] ?? "";
          i += 2;
          continue;
        }
        if (ch === '"') {
          i += 1;
          closed = true;
          break;
        }
        unquoted += ch;
        i += 1;
      }
      if (closed) {
        tokens.push({ key: rawKey, value: unquoted, wasQuoted: true });
      }
    } else {
      const valStart = i;
      while (i < len && !isWs(clause[i] ?? "")) {
        i += 1;
      }
      tokens.push({
        key: rawKey,
        value: clause.slice(valStart, i),
        wasQuoted: false,
      });
    }
  }

  return tokens;
}

const AUTH_DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const EMAIL_LOCAL_PART_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$/i;

function isValidAuthDomain(domain: string): boolean {
  if (!domain || domain.length > 253) return false;
  const labels = domain.split(".");
  if (labels.length < 2) return false;
  return labels.every((label) => AUTH_DOMAIN_LABEL_RE.test(label));
}

function parseNormalizedAuthDomain(
  value: string | null | undefined,
): { normalized: string; organizationalDomain: string } | null {
  if (!value) return null;
  let normalized = value.trim().toLowerCase();
  if (!normalized || normalized.startsWith(".")) return null;
  // Strip at most ONE trailing DNS root dot; repeated trailing dots remain invalid.
  if (normalized.endsWith(".")) {
    normalized = normalized.slice(0, -1);
  }
  if (!isValidAuthDomain(normalized)) return null;
  const parsed = parsePublicSuffixDomain(normalized, {
    allowPrivateDomains: true,
    detectIp: true,
    mixedInputs: false,
  });
  if (parsed.isIp || !parsed.domain || !parsed.publicSuffix) return null;
  if (parsed.domain === parsed.publicSuffix) return null;
  return { normalized, organizationalDomain: parsed.domain };
}

function normalizeComparableAuthDomain(value: string | null | undefined): string {
  return parseNormalizedAuthDomain(value)?.normalized ?? "";
}

function normalizeAuthDomainValue(rawValue: string, method: string): string | undefined {
  let value = rawValue.trim().toLowerCase();
  if (!value) return undefined;
  if (method === "smtp.mailfrom" || method === "header.i") {
    if (value.startsWith("<") && value.endsWith(">")) {
      value = value.slice(1, -1).trim();
    }
    const atIdx = value.lastIndexOf("@");
    if (atIdx >= 0) {
      const localPart = value.slice(0, atIdx);
      if (/[\s<>]/.test(localPart)) return undefined;
      value = value.slice(atIdx + 1);
    }
  }
  const normalized = normalizeComparableAuthDomain(value);
  return normalized || undefined;
}

/**
 * Validates that `address` is a single well-formed RFC 5321/5322 addr-spec (`local@domain`)
 * with no whitespace, control characters, angle brackets, quotes, or list delimiters.
 */
export function isValidSingleEmailAddress(address: string | null | undefined): boolean {
  if (!address) return false;
  const trimmed = address.trim();
  if (!trimmed || trimmed.length > 254) return false;
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i);
    if (code <= 0x20 || code >= 0x7f) return false;
  }
  if (/[<>,;:"'()\\]/.test(trimmed)) return false;
  const atIdx = trimmed.indexOf("@");
  if (atIdx <= 0 || atIdx !== trimmed.lastIndexOf("@") || atIdx === trimmed.length - 1) {
    return false;
  }
  const localPart = trimmed.slice(0, atIdx);
  const domainPart = trimmed.slice(atIdx + 1).toLowerCase();
  if (
    localPart.length > 64 ||
    localPart.startsWith(".") ||
    localPart.endsWith(".") ||
    localPart.includes("..") ||
    !EMAIL_LOCAL_PART_RE.test(localPart)
  ) {
    return false;
  }
  if (domainPart.startsWith(".") || domainPart.endsWith(".") || !isValidAuthDomain(domainPart)) {
    return false;
  }
  return true;
}

/**
 * Checks whether `authDomain` aligns with `targetDomain` by relaxed organizational-domain
 * equality using the full Public Suffix List (ICANN + private domains, wildcards, and
 * exceptions). Rejects malformed dots (leading, consecutive, multiple trailing), IP
 * literals, single-label TLDs, and bare public suffixes.
 */
export function isAuthDomainAligned(
  authDomain: string | null | undefined,
  targetDomain: string | null | undefined,
): boolean {
  const a = parseNormalizedAuthDomain(authDomain);
  const b = parseNormalizedAuthDomain(targetDomain);
  if (!a || !b) return false;
  return a.organizationalDomain === b.organizationalDomain;
}

export function hasAlignedSpfPass(
  auth: Partial<TrustedAuthResults>,
  targetDomain: string | null | undefined,
): boolean {
  if (!auth || auth.trusted === false) return false;
  return auth.spf === "pass" && isAuthDomainAligned(auth.spfDomain, targetDomain);
}

export function hasAlignedDkimPass(
  auth: Partial<TrustedAuthResults>,
  targetDomain: string | null | undefined,
): boolean {
  if (!auth || auth.trusted === false) return false;
  if (auth.dkim !== "pass") return false;
  const domains = auth.dkimDomains ?? (auth.dkimDomain ? [auth.dkimDomain] : []);
  return domains.some((domain) => isAuthDomainAligned(domain, targetDomain));
}

export function hasAlignedSpfOrDkimPass(
  auth: Partial<TrustedAuthResults>,
  targetDomain: string | null | undefined,
): boolean {
  return hasAlignedSpfPass(auth, targetDomain) || hasAlignedDkimPass(auth, targetDomain);
}

export function hasAlignedDkimOrDmarcPass(
  auth: Partial<TrustedAuthResults>,
  targetDomain: string | null | undefined,
): boolean {
  if (!auth || auth.trusted === false) return false;
  if (hasAlignedDkimPass(auth, targetDomain)) return true;
  if (auth.dmarc !== "pass") return false;
  return auth.dmarcDomain === undefined || isAuthDomainAligned(auth.dmarcDomain, targetDomain);
}

export function hasAlignedAuthPass(
  auth: Partial<TrustedAuthResults>,
  targetDomain: string | null | undefined,
): boolean {
  if (!auth || auth.trusted === false) return false;
  if (hasAlignedSpfOrDkimPass(auth, targetDomain)) return true;
  if (auth.dmarc !== "pass") return false;
  return auth.dmarcDomain !== undefined && isAuthDomainAligned(auth.dmarcDomain, targetDomain);
}

interface ParsedMethodClause {
  method: "spf" | "dkim" | "dmarc";
  verdict: string;
  spfDomain?: string;
  dkimHeaderD?: string;
  dkimHeaderI?: string;
  dmarcDomain?: string;
}

const NON_METHOD_CLAUSE_KEYS = new Set(["reason", "action", "policy"]);

function parseRawAuthVerdicts(headerValue: string): {
  spf: TrustedAuthResults["spf"];
  dkim: TrustedAuthResults["dkim"];
  dmarc: TrustedAuthResults["dmarc"];
  spfDomain?: string;
  dkimDomain?: string;
  dkimDomains?: string[];
  dmarcDomain?: string;
} {
  const result: {
    spf: TrustedAuthResults["spf"];
    dkim: TrustedAuthResults["dkim"];
    dmarc: TrustedAuthResults["dmarc"];
    spfDomain?: string;
    dkimDomain?: string;
    dkimDomains?: string[];
    dmarcDomain?: string;
  } = { spf: "none", dkim: "none", dmarc: "none" };

  const rawClauses = extractSingleAuthResultsClauses(headerValue);
  if (rawClauses.length === 0) return result;

  // Parse each semicolon-delimited RFC 8601 resinfo clause independently (while also tolerating
  // legacy space-delimited method tokens within a single verified header). Propspec domains
  // stay strictly bound to their own method clause so failed clauses never contribute domains.
  const parsedClauses: ParsedMethodClause[] = [];

  for (const rawClause of rawClauses) {
    if (rawClause.toLowerCase() === "none") continue;
    const tokens = tokenizeAuthClause(rawClause);
    let activeClause: ParsedMethodClause | null = null;

    for (const token of tokens) {
      if (token.key.includes(".")) {
        if (!activeClause) continue;
        const domain = normalizeAuthDomainValue(token.value, token.key);
        if (!domain) continue;
        if (
          activeClause.method === "spf" &&
          token.key === "smtp.mailfrom" &&
          activeClause.spfDomain === undefined
        ) {
          activeClause.spfDomain = domain;
        } else if (
          activeClause.method === "dkim" &&
          token.key === "header.d" &&
          activeClause.dkimHeaderD === undefined
        ) {
          activeClause.dkimHeaderD = domain;
        } else if (
          activeClause.method === "dkim" &&
          token.key === "header.i" &&
          activeClause.dkimHeaderI === undefined
        ) {
          activeClause.dkimHeaderI = domain;
        } else if (
          activeClause.method === "dmarc" &&
          token.key === "header.from" &&
          activeClause.dmarcDomain === undefined
        ) {
          activeClause.dmarcDomain = domain;
        }
        continue;
      }

      if (token.wasQuoted || NON_METHOD_CLAUSE_KEYS.has(token.key)) {
        continue;
      }

      const method = token.key.replace(/\/\d+$/, "");
      const verdict = token.value.toLowerCase().replace(/[^a-z0-9_-].*$/, "");
      if (method === "spf" || method === "dkim" || method === "dmarc") {
        activeClause = { method, verdict };
        parsedClauses.push(activeClause);
      } else {
        // Another RFC 8601 method (e.g. arc, iprev, auth); do not attach its propspecs to prior clauses.
        activeClause = null;
      }
    }
  }

  let hasSpfPass = false;
  let hasSpfFail = false;
  let hasSpfSoftfail = false;
  let hasDkimPass = false;
  let hasDkimFail = false;
  const passingDkimDomains: string[] = [];
  let hasDmarcPass = false;
  let hasDmarcFail = false;

  for (const clause of parsedClauses) {
    if (clause.method === "spf") {
      if (clause.verdict === "pass") {
        hasSpfPass = true;
        if (clause.spfDomain && result.spfDomain === undefined) {
          result.spfDomain = clause.spfDomain;
        }
      } else if (clause.verdict === "fail" || clause.verdict === "hardfail") {
        hasSpfFail = true;
      } else if (clause.verdict === "softfail") {
        hasSpfSoftfail = true;
      }
    } else if (clause.method === "dkim") {
      if (clause.verdict === "pass") {
        hasDkimPass = true;
        const dkimDomain = clause.dkimHeaderD ?? clause.dkimHeaderI;
        if (dkimDomain && !passingDkimDomains.includes(dkimDomain)) {
          passingDkimDomains.push(dkimDomain);
        }
      } else if (clause.verdict === "fail" || clause.verdict === "permerror") {
        hasDkimFail = true;
      }
    } else if (clause.method === "dmarc") {
      if (clause.verdict === "pass" || clause.verdict === "bestguesspass") {
        hasDmarcPass = true;
        if (clause.dmarcDomain && result.dmarcDomain === undefined) {
          result.dmarcDomain = clause.dmarcDomain;
        }
      } else if (clause.verdict === "fail") {
        hasDmarcFail = true;
      }
    }
  }

  if (hasSpfPass) {
    result.spf = "pass";
  } else if (hasSpfFail) {
    result.spf = "fail";
  } else if (hasSpfSoftfail) {
    result.spf = "softfail";
  }

  if (hasDkimPass) {
    result.dkim = "pass";
    if (passingDkimDomains.length > 0) {
      result.dkimDomain = passingDkimDomains[0];
      result.dkimDomains = passingDkimDomains;
    }
  } else if (hasDkimFail) {
    result.dkim = "fail";
  }

  if (hasDmarcPass) {
    result.dmarc = "pass";
  } else if (hasDmarcFail) {
    result.dmarc = "fail";
  }

  return result;
}

/**
 * Provenance-guarded RFC 8601 `Authentication-Results` parser (fail-closed by default).
 * Requires an explicit trusted provenance signal (`trustedSource: true` or matching
 * `trustedAuthservId`). Untrusted or mismatched headers always return
 * `{ spf: "none", dkim: "none", dmarc: "none", trusted: false }`.
 */
export function parseAuthenticationResults(
  headerValue: string | null | undefined,
  options: ParseAuthResultsOptions = {},
): ParsedAuthenticationResults {
  const untrusted: ParsedAuthenticationResults = {
    spf: "none",
    dkim: "none",
    dmarc: "none",
    trusted: false,
  };
  if (!headerValue) return untrusted;
  if (options.trustedSource === false) return untrusted;

  const hasExplicitProvenance =
    options.trustedSource === true || options.trustedAuthservId !== undefined;
  if (!hasExplicitProvenance) return untrusted;

  const authservId = extractAuthservId(headerValue);
  if (
    options.trustedAuthservId !== undefined &&
    !matchesTrustedAuthservId(authservId, options.trustedAuthservId, options.exactAuthservMatch)
  ) {
    return untrusted;
  }

  const verdicts = parseRawAuthVerdicts(headerValue);
  return {
    ...verdicts,
    trusted: true,
    ...(authservId ? { authservId } : {}),
  };
}

/**
 * Parses a trusted edge provider's `Authentication-Results` header for SPF/DKIM/DMARC.
 * When `options` is provided, enforces explicit provenance (`trustedSource` / `trustedAuthservId`).
 * When called without `options`, only accepts headers whose `authserv-id` matches
 * trusted edge MTAs (`mx.cloudflare.net` / `*.cloudflare.net`) so spoofed raw MIME headers
 * (e.g. `evil.mx; spf=pass dkim=pass dmarc=pass`) are ignored.
 */
export function parseTrustedAuthResults(
  headerValue: string | null | undefined,
  options?: ParseAuthResultsOptions,
): TrustedAuthResults {
  if (options !== undefined) {
    return parseAuthenticationResults(headerValue, options);
  }
  if (!headerValue) {
    return { spf: "none", dkim: "none", dmarc: "none", trusted: false };
  }
  const authservId = extractAuthservId(headerValue);
  if (!matchesTrustedAuthservId(authservId, DEFAULT_TRUSTED_EDGE_AUTHSERV_IDS)) {
    return { spf: "none", dkim: "none", dmarc: "none", trusted: false };
  }
  return parseRawAuthVerdicts(headerValue);
}

export function isAutomatedOrBulkInbound(
  fromAddress: string,
  headers: Record<string, string[]>,
): boolean {
  const lowerFrom = fromAddress.trim().toLowerCase();
  if (
    !lowerFrom ||
    lowerFrom === String.fromCharCode(60, 62) ||
    lowerFrom.startsWith("no-reply@") ||
    lowerFrom.startsWith("noreply@") ||
    lowerFrom.startsWith("mailer-daemon@") ||
    lowerFrom.startsWith("postmaster@") ||
    lowerFrom.startsWith("bounce") ||
    lowerFrom.includes("autoreply")
  ) {
    return true;
  }
  if (headers["x-loop"]?.length) {
    return true;
  }
  const autoSubmitted = (headers["auto-submitted"]?.[0] ?? "").trim().toLowerCase();
  if (autoSubmitted && autoSubmitted !== "no") {
    return true;
  }
  const precedence = (headers.precedence?.[0] ?? "").trim().toLowerCase();
  if (
    precedence === "bulk" ||
    precedence === "junk" ||
    precedence === "list" ||
    precedence === "auto_reply"
  ) {
    return true;
  }
  if (headers["list-id"]?.length || headers["x-auto-response-suppress"]?.length) {
    return true;
  }
  return false;
}

function extractDomain(email: string | null | undefined): string {
  if (!email) return "";
  const at = email.lastIndexOf("@");
  if (at < 0) return "";
  return email
    .slice(at + 1)
    .trim()
    .toLowerCase()
    .replace(/[>)\s]+$/, "");
}

const RISKY_EXTENSIONS = new Set([
  ".exe",
  ".scr",
  ".bat",
  ".cmd",
  ".com",
  ".pif",
  ".vbs",
  ".vbe",
  ".js",
  ".jse",
  ".wsf",
  ".wsh",
  ".ps1",
  ".msi",
  ".hta",
  ".jar",
  ".iso",
  ".img",
  ".lnk",
  ".docm",
  ".xlsm",
  ".pptm",
  ".cab",
  ".dll",
]);

const PHISHING_PHRASES = [
  "verify your account",
  "confirm your identity",
  "password expires",
  "password will expire",
  "account suspended",
  "account has been suspended",
  "unusual sign-in",
  "urgent action required",
  "immediate action required",
  "wire transfer",
  "gift cards",
  "update your payment",
  "login immediately",
  "reset your password now",
  "your mailbox is full",
];

function extractUrls(text: string): string[] {
  const urls: string[] = [];
  const regex = /\bhttps?:\/\/[^\s<>"')]+/gi;
  for (const match of text.matchAll(regex)) {
    if (match[0]) urls.push(match[0]);
  }
  return urls;
}

function isIpLiteralHost(hostname: string): boolean {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) return true;
  if (hostname.startsWith("[") && hostname.endsWith("]")) return true;
  return false;
}

function hasIdnOrNonAsciiHost(hostname: string): boolean {
  if (hostname.includes("xn--")) return true;
  for (let i = 0; i < hostname.length; i++) {
    if (hostname.charCodeAt(i) > 0x7f) return true;
  }
  return false;
}

function countZeroWidthChars(input: string): number {
  let count = 0;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    if (
      c === 0x200b ||
      c === 0x200c ||
      c === 0x200d ||
      c === 0x2060 ||
      c === 0xfeff ||
      c === 0x00ad
    ) {
      count += 1;
    }
  }
  return count;
}

function uppercaseRatio(input: string): { ratio: number; alphaCount: number } {
  let upper = 0;
  let alpha = 0;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    if (c >= 65 && c <= 90) {
      upper += 1;
      alpha += 1;
    } else if (c >= 97 && c <= 122) {
      alpha += 1;
    }
  }
  return { ratio: alpha === 0 ? 0 : upper / alpha, alphaCount: alpha };
}

function hasMismatchedHtmlAnchor(html: string): boolean {
  const anchorRegex = /<a\b[^>]*\bhref\s*=\s*["'](https?:\/\/[^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  for (const match of html.matchAll(anchorRegex)) {
    const href = match[1] ?? "";
    const innerText = (match[2] ?? "").replace(/<[^>]+>/g, "").trim();
    if (!/^https?:\/\//i.test(innerText)) continue;
    try {
      const hrefHost = new URL(href).hostname.toLowerCase();
      const textHost = new URL(innerText).hostname.toLowerCase();
      if (hrefHost !== textHost && !hrefHost.endsWith(`.${textHost}`)) {
        return true;
      }
    } catch {
      // ignore unparseable display text
    }
  }
  return false;
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

// ============================================================================
// Incremental Reversible Naive Bayes Classifier
// ============================================================================

export function createNaiveBayesModel(): NaiveBayesModel {
  return {
    spamDocs: 0,
    hamDocs: 0,
    totalSpamTokens: 0,
    totalHamTokens: 0,
    tokens: {},
  };
}

/**
 * Deterministic bounded tokenizer (unique tokens per document, max 200) so
 * train and untrain are exact algebraic inverses.
 */
export function tokenizeForBayes(subject: string, text: string, fromDomain?: string): string[] {
  const unique = new Set<string>();
  const addTokens = (source: string, prefix: string) => {
    const matches = source.toLowerCase().match(/[a-z0-9][a-z0-9._-]{2,31}/g);
    if (!matches) return;
    for (const token of matches) {
      if (unique.size >= 200) break;
      unique.add(`${prefix}${token}`);
    }
  };

  if (fromDomain) {
    unique.add(`dom:${fromDomain.toLowerCase()}`);
  }
  addTokens(subject, "subj:");
  addTokens(text.slice(0, 16_384), "");
  return Array.from(unique);
}

function cloneModel(model: NaiveBayesModel): NaiveBayesModel {
  const tokens: Record<string, { spam: number; ham: number }> = {};
  for (const [k, v] of Object.entries(model.tokens)) {
    tokens[k] = { spam: v.spam, ham: v.ham };
  }
  return {
    spamDocs: model.spamDocs,
    hamDocs: model.hamDocs,
    totalSpamTokens: model.totalSpamTokens,
    totalHamTokens: model.totalHamTokens,
    tokens,
  };
}

export function trainNaiveBayes(
  model: NaiveBayesModel,
  tokens: string[],
  label: "spam" | "ham",
): NaiveBayesModel {
  const next = cloneModel(model);
  const deduped = Array.from(new Set(tokens));
  if (label === "spam") {
    next.spamDocs += 1;
    next.totalSpamTokens += deduped.length;
  } else {
    next.hamDocs += 1;
    next.totalHamTokens += deduped.length;
  }
  for (const token of deduped) {
    const entry = next.tokens[token] ?? { spam: 0, ham: 0 };
    if (label === "spam") entry.spam += 1;
    else entry.ham += 1;
    next.tokens[token] = entry;
  }
  return next;
}

/**
 * Exact algebraic reverse of `trainNaiveBayes`, restoring counts and pruning zero entries.
 */
export function untrainNaiveBayes(
  model: NaiveBayesModel,
  tokens: string[],
  label: "spam" | "ham",
): NaiveBayesModel {
  const next = cloneModel(model);
  const deduped = Array.from(new Set(tokens));
  if (label === "spam") {
    next.spamDocs = Math.max(0, next.spamDocs - 1);
  } else {
    next.hamDocs = Math.max(0, next.hamDocs - 1);
  }
  for (const token of deduped) {
    const entry = next.tokens[token];
    if (!entry) continue;
    if (label === "spam") {
      if (entry.spam > 0) {
        entry.spam -= 1;
        next.totalSpamTokens = Math.max(0, next.totalSpamTokens - 1);
      }
    } else if (entry.ham > 0) {
      entry.ham -= 1;
      next.totalHamTokens = Math.max(0, next.totalHamTokens - 1);
    }
    if (entry.spam === 0 && entry.ham === 0) {
      delete next.tokens[token];
    }
  }
  return next;
}

export function reclassifyNaiveBayes(
  model: NaiveBayesModel,
  priorTokens: string[],
  oldLabel: "spam" | "ham",
  newTokens: string[],
  newLabel: "spam" | "ham",
): NaiveBayesModel {
  const reversed = untrainNaiveBayes(model, priorTokens, oldLabel);
  return trainNaiveBayes(reversed, newTokens, newLabel);
}

/**
 * Returns estimated spam probability in [0, 1], or `null` if the model does not yet
 * have at least one spam and one ham document.
 */
export function predictNaiveBayes(model: NaiveBayesModel, tokens: string[]): number | null {
  if (model.spamDocs < 1 || model.hamDocs < 1) return null;
  const vocabSize = Math.max(1, Object.keys(model.tokens).length);
  const totalDocs = model.spamDocs + model.hamDocs;

  let logOdds =
    Math.log((model.spamDocs + 0.5) / (totalDocs + 1)) -
    Math.log((model.hamDocs + 0.5) / (totalDocs + 1));

  const spamDenom = model.totalSpamTokens + vocabSize;
  const hamDenom = model.totalHamTokens + vocabSize;

  for (const token of new Set(tokens)) {
    const entry = model.tokens[token];
    if (!entry) continue;
    const pSpam = (entry.spam + 1) / spamDenom;
    const pHam = (entry.ham + 1) / hamDenom;
    logOdds += Math.log(pSpam / pHam);
  }

  // Clamp log-odds to avoid exp overflow
  const clamped = clamp(logOdds, -20, 20);
  return 1 / (1 + Math.exp(-clamped));
}

// ============================================================================
// Multi-Signal Spam Scorer
// ============================================================================

export function scoreSpam(input: SpamScoreInput): SpamScoreResult {
  const fromDomain = extractDomain(input.fromAddress);
  const bayesTokens = tokenizeForBayes(input.subject, input.text, fromDomain);

  if (input.isBlockedSender) {
    return {
      score: 100,
      verdict: "spam",
      signals: [{ code: "blocked_sender", points: 100, detail: "Sender is on personal blocklist" }],
      bayesProbability: null,
      bayesTokens,
    };
  }

  const signals: SpamSignal[] = [];
  let rawScore = 0;

  const add = (code: string, points: number, detail: string) => {
    if (points === 0) return;
    rawScore += points;
    signals.push({ code, points, detail });
  };

  // 1. Auth signals (SPF / DKIM / DMARC) — ignore verdicts explicitly marked untrusted (NEW-SEC-02)
  const authTrusted = input.auth?.trusted !== false;
  const spf = authTrusted ? (input.auth?.spf ?? "none") : "none";
  const dkim = authTrusted ? (input.auth?.dkim ?? "none") : "none";
  const dmarc = authTrusted ? (input.auth?.dmarc ?? "none") : "none";

  if (spf === "fail") add("spf_fail", 15, "SPF authentication failed");
  else if (spf === "softfail") add("spf_softfail", 8, "SPF softfail");
  else if (spf === "pass" && input.auth && hasAlignedSpfPass(input.auth, fromDomain)) {
    add("spf_pass", -6, "SPF passed");
  }

  if (dkim === "fail") add("dkim_fail", 15, "DKIM signature failed");
  else if (dkim === "pass" && input.auth && hasAlignedDkimPass(input.auth, fromDomain)) {
    add("dkim_pass", -8, "DKIM passed");
  }

  if (dmarc === "fail") add("dmarc_fail", 25, "DMARC policy alignment failed");
  else if (
    dmarc === "pass" &&
    (input.auth?.dmarcDomain === undefined ||
      isAuthDomainAligned(input.auth.dmarcDomain, fromDomain))
  ) {
    add("dmarc_pass", -10, "DMARC aligned");
  }

  // 2. URL analysis
  const combinedBody = `${input.text}\n${input.html ?? ""}`;
  const urls = extractUrls(combinedBody);
  const uniqueUrls = new Set(urls);
  let hasIpUrl = false;
  let hasIdnUrl = false;

  for (const rawUrl of uniqueUrls) {
    try {
      const parsed = new URL(rawUrl);
      const host = parsed.hostname.toLowerCase();
      if (isIpLiteralHost(host)) hasIpUrl = true;
      if (hasIdnOrNonAsciiHost(host)) hasIdnUrl = true;
    } catch {
      // ignore malformed URL
    }
  }

  if (hasIpUrl) add("ip_literal_url", 20, "Message contains IP-literal URL");
  if (hasIdnUrl) add("idn_url", 18, "Message contains punycode/IDN URL");
  if (input.html && hasMismatchedHtmlAnchor(input.html)) {
    add("mismatched_anchor_url", 25, "HTML link destination differs from visible URL text");
  }
  if (uniqueUrls.size >= 8 || urls.length >= 15) {
    add("excessive_urls", 12, `Excessive URLs detected (${urls.length})`);
  }

  // 3. Thin HTML
  if (input.html && input.html.length > 0) {
    const visibleText = input.html
      .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
      .replace(/<[^>]+>/g, " ")
      .replace(/\s+/g, " ")
      .trim();
    const hasImgOrLink = /<(img|a)\b/i.test(input.html);
    if (hasImgOrLink && visibleText.length < 40 && input.text.trim().length < 40) {
      add("thin_html", 12, "Thin HTML body with minimal visible text");
    }
  }

  // 4. Zero-width / obfuscation characters
  const zwCount = countZeroWidthChars(`${input.subject} ${input.text}`);
  if (zwCount >= 3) {
    add("zero_width_chars", 15, `Detected ${zwCount} invisible zero-width characters`);
  }

  // 5. Excessive uppercase (shouting)
  const subjUpper = uppercaseRatio(input.subject);
  if (subjUpper.alphaCount >= 12 && subjUpper.ratio >= 0.65) {
    add("shouting_subject", 10, "Subject has excessive uppercase characters");
  }
  const bodyUpper = uppercaseRatio(input.text.slice(0, 4000));
  if (bodyUpper.alphaCount >= 30 && bodyUpper.ratio >= 0.65) {
    add("shouting_body", 8, "Body has excessive uppercase characters");
  }

  // 6. Reply-To domain mismatch
  const replyDomain = extractDomain(input.replyToAddress);
  if (replyDomain && fromDomain && replyDomain !== fromDomain) {
    add(
      "reply_to_mismatch",
      15,
      `Reply-To domain (${replyDomain}) differs from From (${fromDomain})`,
    );
  }

  // 7. Credential phishing heuristics
  const lowerContent = `${input.subject}\n${input.text}`.toLowerCase();
  const matchedPhrases = PHISHING_PHRASES.filter((phrase) => lowerContent.includes(phrase));
  if (matchedPhrases.length > 0) {
    const pts = Math.min(28, matchedPhrases.length * 14);
    add(
      "phishing_heuristics",
      pts,
      `Phishing indicators matched: ${matchedPhrases.slice(0, 3).join(", ")}`,
    );
  }

  // 8. Risky attachment extensions
  const riskyFound: string[] = [];
  for (const filename of input.attachmentFilenames ?? []) {
    const lowerName = filename.trim().toLowerCase();
    const dot = lowerName.lastIndexOf(".");
    if (dot >= 0) {
      const ext = lowerName.slice(dot);
      if (RISKY_EXTENSIONS.has(ext)) {
        riskyFound.push(ext);
      }
    }
  }
  if (riskyFound.length > 0) {
    add(
      "risky_attachment",
      30,
      `Risky attachment extension(s): ${Array.from(new Set(riskyFound)).join(", ")}`,
    );
  }

  // 9. Per-mailbox reputation
  if (input.reputation) {
    if (typeof input.reputation.senderScore === "number" && input.reputation.senderScore !== 0) {
      add(
        "reputation_sender",
        clamp(Math.round(input.reputation.senderScore), -25, 35),
        "Per-mailbox sender reputation adjustment",
      );
    }
    if (typeof input.reputation.domainScore === "number" && input.reputation.domainScore !== 0) {
      add(
        "reputation_domain",
        clamp(Math.round(input.reputation.domainScore), -15, 25),
        "Per-mailbox domain reputation adjustment",
      );
    }
    if (
      typeof input.reputation.fingerprintScore === "number" &&
      input.reputation.fingerprintScore !== 0
    ) {
      add(
        "reputation_fingerprint",
        clamp(Math.round(input.reputation.fingerprintScore), -15, 30),
        "Per-mailbox fingerprint reputation adjustment",
      );
    }
  }

  // 10. Per-mailbox incremental Naive Bayes
  let bayesProbability: number | null = null;
  if (input.bayesModel) {
    bayesProbability = predictNaiveBayes(input.bayesModel, bayesTokens);
    if (bayesProbability !== null) {
      if (bayesProbability >= 0.7) {
        const pts = Math.round((bayesProbability - 0.5) * 50);
        add(
          "naive_bayes_spam",
          pts,
          `Naive Bayes spam probability ${(bayesProbability * 100).toFixed(1)}%`,
        );
      } else if (bayesProbability <= 0.3) {
        const pts = -Math.round((0.5 - bayesProbability) * 30);
        add(
          "naive_bayes_ham",
          pts,
          `Naive Bayes ham probability ${((1 - bayesProbability) * 100).toFixed(1)}%`,
        );
      }
    }
  }

  const score = clamp(Math.round(rawScore), 0, 100);
  const verdict: SpamVerdict = score >= 70 ? "spam" : score >= 40 ? "suspicious" : "inbox";

  return {
    score,
    verdict,
    signals,
    bayesProbability,
    bayesTokens,
  };
}

// ============================================================================
// Safe Linear-Time Thompson NFA Regex Engine (Zero ReDoS)
// ============================================================================

export const SAFE_REGEX_LIMITS = {
  maxPatternLength: 200,
  maxSteps: 50_000,
  maxQuantifierBound: 50,
  maxNfaStates: 1024,
} as const;

export class UnsafeRegexError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnsafeRegexError";
  }
}

type CharMatcher = (ch: string) => boolean;

type AstNode =
  | { type: "empty" }
  | { type: "char"; match: CharMatcher }
  | { type: "anchor"; kind: "start" | "end" }
  | { type: "concat"; items: AstNode[] }
  | { type: "alt"; branches: AstNode[] }
  | { type: "repeat"; node: AstNode; min: number; max: number | null };

interface NfaState {
  epsilon: number[];
  anchor?: "start" | "end";
  match?: CharMatcher;
  out?: number;
  accept?: boolean;
}

export interface CompiledSafeRegex {
  pattern: string;
  startState: number;
  states: NfaState[];
  anchoredStart: boolean;
}

export interface SafeRegexMatchResult {
  matched: boolean;
  steps: number;
  limitExceeded: boolean;
}

function nodeContainsQuantifier(node: AstNode): boolean {
  switch (node.type) {
    case "repeat":
      return true;
    case "concat":
      return node.items.some(nodeContainsQuantifier);
    case "alt":
      return node.branches.some(nodeContainsQuantifier);
    default:
      return false;
  }
}

function makeShorthandMatcher(code: string): CharMatcher {
  switch (code) {
    case "d":
      return (ch) => ch >= "0" && ch <= "9";
    case "D":
      return (ch) => !(ch >= "0" && ch <= "9");
    case "w":
      return (ch) => (ch >= "a" && ch <= "z") || (ch >= "0" && ch <= "9") || ch === "_";
    case "W":
      return (ch) => !((ch >= "a" && ch <= "z") || (ch >= "0" && ch <= "9") || ch === "_");
    case "s":
      return (ch) => ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f";
    case "S":
      return (ch) => !(ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f");
    default: {
      const lower = code.toLowerCase();
      return (ch) => ch === lower;
    }
  }
}

function parseSafeRegexAst(pattern: string): AstNode {
  if (pattern.length > SAFE_REGEX_LIMITS.maxPatternLength) {
    throw new UnsafeRegexError(
      `Regex pattern length (${pattern.length}) exceeds maximum of ${SAFE_REGEX_LIMITS.maxPatternLength} characters`,
    );
  }

  let pos = 0;

  function peek(): string {
    return pattern.charAt(pos);
  }

  function parseAlternation(): AstNode {
    const branches: AstNode[] = [parseConcat()];
    while (pos < pattern.length && peek() === "|") {
      pos += 1;
      branches.push(parseConcat());
    }
    return branches.length === 1 ? (branches[0] ?? { type: "empty" }) : { type: "alt", branches };
  }

  function parseConcat(): AstNode {
    const items: AstNode[] = [];
    while (pos < pattern.length && peek() !== ")" && peek() !== "|") {
      items.push(parseQuantified());
    }
    if (items.length === 0) return { type: "empty" };
    if (items.length === 1) return items[0] ?? { type: "empty" };
    return { type: "concat", items };
  }

  function parseQuantifierSpec(): { min: number; max: number | null } | null {
    const ch = peek();
    if (ch === "*") {
      pos += 1;
      if (peek() === "?") pos += 1; // non-greedy modifier (irrelevant for boolean match)
      return { min: 0, max: null };
    }
    if (ch === "+") {
      pos += 1;
      if (peek() === "?") pos += 1;
      return { min: 1, max: null };
    }
    if (ch === "?") {
      pos += 1;
      if (peek() === "?") pos += 1;
      return { min: 0, max: 1 };
    }
    if (ch === "{") {
      const rest = pattern.slice(pos);
      const match = /^\{(\d+)(?:,(\d*))?\}/.exec(rest);
      if (!match) {
        throw new UnsafeRegexError(`Invalid brace quantifier at position ${pos}`);
      }
      const min = Number.parseInt(match[1] ?? "0", 10);
      const hasComma = rest.slice(0, match[0].length).includes(",");
      const max = !hasComma
        ? min
        : match[2] && match[2].length > 0
          ? Number.parseInt(match[2], 10)
          : null;
      if (min > SAFE_REGEX_LIMITS.maxQuantifierBound) {
        throw new UnsafeRegexError(
          `Quantifier minimum {${min}} exceeds limit of ${SAFE_REGEX_LIMITS.maxQuantifierBound}`,
        );
      }
      if (max !== null && (max < min || max > SAFE_REGEX_LIMITS.maxQuantifierBound)) {
        throw new UnsafeRegexError(
          `Quantifier range {${min},${max}} is invalid or exceeds limit of ${SAFE_REGEX_LIMITS.maxQuantifierBound}`,
        );
      }
      pos += match[0].length;
      if (peek() === "?") pos += 1;
      return { min, max };
    }
    return null;
  }

  function parseQuantified(): AstNode {
    const atom = parseAtom();
    const spec = parseQuantifierSpec();
    if (!spec) return atom;

    // Reject chained/possessive quantifiers like a++, a*+, a{1,2}+
    if (
      pos < pattern.length &&
      (peek() === "*" || peek() === "+" || peek() === "?" || peek() === "{")
    ) {
      throw new UnsafeRegexError(`Nested/chained quantifier rejected at position ${pos}`);
    }

    // Reject quantifiers applied to anchors or empty atoms
    if (atom.type === "anchor" || atom.type === "empty") {
      throw new UnsafeRegexError("Quantifier cannot be applied to an anchor or empty expression");
    }

    // Reject nested quantifiers such as (a+)+, (a*)*, ([a-z]+){2,}, (a|b+)+
    if (nodeContainsQuantifier(atom)) {
      throw new UnsafeRegexError("Nested quantifiers are disallowed to prevent ReDoS");
    }

    return { type: "repeat", node: atom, min: spec.min, max: spec.max };
  }

  function parseCharClass(): AstNode {
    pos += 1; // skip '['
    let negated = false;
    if (peek() === "^") {
      negated = true;
      pos += 1;
    }

    const matchers: CharMatcher[] = [];
    const readClassAtom = (): { char?: string; matcher?: CharMatcher } => {
      if (pos >= pattern.length) {
        throw new UnsafeRegexError("Unterminated character class");
      }
      const c = pattern.charAt(pos);
      if (c === "\\") {
        pos += 1;
        if (pos >= pattern.length) {
          throw new UnsafeRegexError("Trailing backslash inside character class");
        }
        const esc = pattern.charAt(pos);
        pos += 1;
        if ("dDwWsS".includes(esc)) {
          return { matcher: makeShorthandMatcher(esc) };
        }
        if (esc >= "1" && esc <= "9") {
          throw new UnsafeRegexError("Backreferences are disallowed");
        }
        return { char: esc.toLowerCase() };
      }
      pos += 1;
      return { char: c.toLowerCase() };
    };

    while (pos < pattern.length && peek() !== "]") {
      const first = readClassAtom();
      if (first.matcher) {
        matchers.push(first.matcher);
        continue;
      }
      const startChar = first.char ?? "";
      if (peek() === "-" && pos + 1 < pattern.length && pattern.charAt(pos + 1) !== "]") {
        pos += 1; // skip '-'
        const end = readClassAtom();
        if (!end.char) {
          throw new UnsafeRegexError("Invalid range endpoint in character class");
        }
        const lo = startChar.charCodeAt(0);
        const hi = end.char.charCodeAt(0);
        if (hi < lo) {
          throw new UnsafeRegexError(`Reversed range in character class: ${startChar}-${end.char}`);
        }
        matchers.push((ch) => {
          const code = ch.charCodeAt(0);
          return code >= lo && code <= hi;
        });
      } else {
        matchers.push((ch) => ch === startChar);
      }
    }

    if (peek() !== "]") {
      throw new UnsafeRegexError("Unterminated character class");
    }
    pos += 1; // skip ']'

    return {
      type: "char",
      match: (ch) => {
        const hit = matchers.some((m) => m(ch));
        return negated ? !hit : hit;
      },
    };
  }

  function parseAtom(): AstNode {
    const ch = peek();
    if (ch === "(") {
      pos += 1;
      if (peek() === "?") {
        const next1 = pattern.charAt(pos + 1);
        const next2 = pattern.charAt(pos + 2);
        if (next1 === ":") {
          pos += 2; // non-capturing group (?:...)
        } else if (
          next1 === "=" ||
          next1 === "!" ||
          (next1 === "<" && (next2 === "=" || next2 === "!"))
        ) {
          throw new UnsafeRegexError("Lookaround assertions are disallowed");
        } else {
          throw new UnsafeRegexError(`Unsupported group modifier "(?${next1}"`);
        }
      }
      const inner = parseAlternation();
      if (peek() !== ")") {
        throw new UnsafeRegexError("Unclosed group parenthesis");
      }
      pos += 1;
      return inner;
    }

    if (ch === "[") {
      return parseCharClass();
    }

    if (ch === "^") {
      pos += 1;
      return { type: "anchor", kind: "start" };
    }

    if (ch === "$") {
      pos += 1;
      return { type: "anchor", kind: "end" };
    }

    if (ch === ".") {
      pos += 1;
      return { type: "char", match: (c) => c !== "\n" };
    }

    if (ch === "*" || ch === "+" || ch === "?" || ch === "{") {
      throw new UnsafeRegexError(`Unexpected quantifier "${ch}" at position ${pos}`);
    }

    if (ch === "\\") {
      pos += 1;
      if (pos >= pattern.length) {
        throw new UnsafeRegexError("Trailing backslash in regex pattern");
      }
      const esc = pattern.charAt(pos);
      pos += 1;
      if ((esc >= "1" && esc <= "9") || esc === "k") {
        throw new UnsafeRegexError("Backreferences are disallowed");
      }
      if (esc === "b" || esc === "B") {
        throw new UnsafeRegexError("Word-boundary assertions are not supported in linear NFA mode");
      }
      if ("dDwWsS".includes(esc)) {
        return { type: "char", match: makeShorthandMatcher(esc) };
      }
      const lit = esc.toLowerCase();
      return { type: "char", match: (c) => c === lit };
    }

    pos += 1;
    const lit = ch.toLowerCase();
    return { type: "char", match: (c) => c === lit };
  }

  const ast = parseAlternation();
  if (pos !== pattern.length) {
    throw new UnsafeRegexError(`Unexpected character "${pattern.charAt(pos)}" at position ${pos}`);
  }
  return ast;
}

/**
 * Compiles a pattern into a case-insensitive linear-time Thompson NFA.
 * Rejects patterns >200 chars, lookarounds, backreferences, and nested quantifiers.
 */
export function compileSafeRegex(pattern: string): CompiledSafeRegex {
  const ast = parseSafeRegexAst(pattern);
  const states: NfaState[] = [];

  function addState(state: NfaState): number {
    if (states.length >= SAFE_REGEX_LIMITS.maxNfaStates) {
      throw new UnsafeRegexError("Regex compiles to too many NFA states");
    }
    const id = states.length;
    states.push(state);
    return id;
  }

  function build(node: AstNode): { start: number; end: number } {
    switch (node.type) {
      case "empty": {
        const s = addState({ epsilon: [] });
        return { start: s, end: s };
      }
      case "char": {
        const end = addState({ epsilon: [] });
        const start = addState({ epsilon: [], match: node.match, out: end });
        return { start, end };
      }
      case "anchor": {
        const end = addState({ epsilon: [] });
        const start = addState({ epsilon: [], anchor: node.kind, out: end });
        return { start, end };
      }
      case "concat": {
        if (node.items.length === 0) {
          const s = addState({ epsilon: [] });
          return { start: s, end: s };
        }
        const first = build(node.items[0] ?? { type: "empty" });
        let prevEnd = first.end;
        for (let i = 1; i < node.items.length; i++) {
          const next = build(node.items[i] ?? { type: "empty" });
          states[prevEnd]?.epsilon.push(next.start);
          prevEnd = next.end;
        }
        return { start: first.start, end: prevEnd };
      }
      case "alt": {
        const start = addState({ epsilon: [] });
        const end = addState({ epsilon: [] });
        for (const branch of node.branches) {
          const frag = build(branch);
          states[start]?.epsilon.push(frag.start);
          states[frag.end]?.epsilon.push(end);
        }
        return { start, end };
      }
      case "repeat": {
        const parts: Array<{ start: number; end: number }> = [];
        for (let i = 0; i < node.min; i++) {
          parts.push(build(node.node));
        }
        if (node.max === null) {
          // Zero or more trailing loop
          const loopStart = addState({ epsilon: [] });
          const loopEnd = addState({ epsilon: [] });
          const body = build(node.node);
          states[loopStart]?.epsilon.push(body.start, loopEnd);
          states[body.end]?.epsilon.push(body.start, loopEnd);
          parts.push({ start: loopStart, end: loopEnd });
        } else {
          const optionalCount = node.max - node.min;
          for (let i = 0; i < optionalCount; i++) {
            const optStart = addState({ epsilon: [] });
            const optEnd = addState({ epsilon: [] });
            const body = build(node.node);
            states[optStart]?.epsilon.push(body.start, optEnd);
            states[body.end]?.epsilon.push(optEnd);
            parts.push({ start: optStart, end: optEnd });
          }
        }
        if (parts.length === 0) {
          const s = addState({ epsilon: [] });
          return { start: s, end: s };
        }
        const first = parts[0] as { start: number; end: number };
        let prevEnd = first.end;
        for (let i = 1; i < parts.length; i++) {
          const next = parts[i] as { start: number; end: number };
          states[prevEnd]?.epsilon.push(next.start);
          prevEnd = next.end;
        }
        return { start: first.start, end: prevEnd };
      }
    }
  }

  const frag = build(ast);
  const acceptState = states[frag.end];
  if (acceptState) {
    acceptState.accept = true;
  }

  return {
    pattern,
    startState: frag.start,
    states,
    anchoredStart: ast.type === "anchor" && ast.kind === "start",
  };
}

/**
 * Executes a compiled safe NFA regex in guaranteed linear time with a hard
 * 50,000-step execution cap.
 */
export function execSafeRegex(
  compiled: CompiledSafeRegex,
  input: string,
  maxSteps: number = SAFE_REGEX_LIMITS.maxSteps,
): SafeRegexMatchResult {
  const lower = input.toLowerCase();
  const len = lower.length;
  let steps = 0;
  let limitExceeded = false;

  const addClosure = (initialStates: Iterable<number>, pos: number): Set<number> => {
    const visited = new Set<number>();
    const stack: number[] = [];
    for (const s of initialStates) {
      if (!visited.has(s)) {
        visited.add(s);
        stack.push(s);
      }
    }
    while (stack.length > 0) {
      steps += 1;
      if (steps > maxSteps) {
        limitExceeded = true;
        return visited;
      }
      const id = stack.pop();
      if (id === undefined) break;
      const st = compiled.states[id];
      if (!st) continue;

      if (st.anchor === "start" && pos === 0 && st.out !== undefined && !visited.has(st.out)) {
        visited.add(st.out);
        stack.push(st.out);
      } else if (
        st.anchor === "end" &&
        pos === len &&
        st.out !== undefined &&
        !visited.has(st.out)
      ) {
        visited.add(st.out);
        stack.push(st.out);
      }

      for (const eps of st.epsilon) {
        if (!visited.has(eps)) {
          visited.add(eps);
          stack.push(eps);
        }
      }
    }
    return visited;
  };

  // Single-pass Thompson NFA simulation (injecting startState at every position for unanchored search)
  let active = addClosure([compiled.startState], 0);
  if (limitExceeded) return { matched: false, steps, limitExceeded: true };

  for (const id of active) {
    if (compiled.states[id]?.accept) {
      return { matched: true, steps, limitExceeded: false };
    }
  }

  for (let i = 0; i < len; i++) {
    const ch = lower.charAt(i);
    const nextSeeds = new Set<number>();
    for (const id of active) {
      steps += 1;
      if (steps > maxSteps) {
        return { matched: false, steps, limitExceeded: true };
      }
      const st = compiled.states[id];
      if (st?.match && st.out !== undefined && st.match(ch)) {
        nextSeeds.add(st.out);
      }
    }
    // Allow new unanchored match starting at i + 1
    nextSeeds.add(compiled.startState);

    active = addClosure(nextSeeds, i + 1);
    if (limitExceeded) return { matched: false, steps, limitExceeded: true };

    for (const id of active) {
      if (compiled.states[id]?.accept) {
        return { matched: true, steps, limitExceeded: false };
      }
    }
  }

  return { matched: false, steps, limitExceeded: false };
}

export function testSafeRegex(pattern: string | CompiledSafeRegex, input: string): boolean {
  const compiled = typeof pattern === "string" ? compileSafeRegex(pattern) : pattern;
  const result = execSafeRegex(compiled, input);
  return result.matched && !result.limitExceeded;
}

// ============================================================================
// Domain & Mailbox Automation Rules Evaluator
// ============================================================================

export type RuleOperator = "contains" | "exact" | "starts_with" | "ends_with" | "*" | "regex";

function escapeRegexLiteral(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Evaluates a single case-insensitive rule condition against a candidate value.
 */
export function matchesRuleCondition(
  operator: RuleOperator,
  pattern: string,
  candidate: string,
): boolean {
  const hay = candidate.toLowerCase();
  const needle = pattern.toLowerCase();

  switch (operator) {
    case "contains":
      return needle.length > 0 && hay.includes(needle);
    case "exact":
      return hay === needle;
    case "starts_with":
      return hay.startsWith(needle);
    case "ends_with":
      return hay.endsWith(needle);
    case "*": {
      if (needle === "*" || needle === "") return true;
      // Convert wildcard `*` glob safely into anchored linear NFA regex
      const globRegex = `^${needle.split("*").map(escapeRegexLiteral).join(".*")}$`;
      return testSafeRegex(globRegex, hay);
    }
    case "regex":
      return testSafeRegex(pattern, candidate);
  }
}

export interface DomainRule {
  id: string;
  enabled: boolean;
  priority: number;
  field: "sender" | "recipient";
  operator: RuleOperator;
  pattern: string;
  action: "reject" | "forward" | "store";
  rejectReason?: string;
  forwardTarget?: string;
  keepCopy?: boolean;
  storeMailboxId?: string;
}

export interface DomainRuleEvaluationInput {
  sender: string;
  recipient: string;
}

export interface DomainRuleMatch {
  rule: DomainRule;
  sanitizedRejectReason?: string;
}

function sanitizeRejectReason(reason: string | undefined): string {
  const cleaned = (reason ?? "Message rejected by domain policy")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/[^\x20-\x7e]/g, "")
    .trim();
  return cleaned.slice(0, 200) || "Message rejected by domain policy";
}

export function evaluateDomainRules(
  rules: DomainRule[],
  input: DomainRuleEvaluationInput,
): DomainRuleMatch | null {
  const sorted = [...rules]
    .filter((r) => r.enabled)
    .sort((a, b) => b.priority - a.priority || a.id.localeCompare(b.id));

  for (const rule of sorted) {
    const candidate = rule.field === "sender" ? input.sender : input.recipient;
    if (matchesRuleCondition(rule.operator, rule.pattern, candidate)) {
      return {
        rule,
        ...(rule.action === "reject"
          ? { sanitizedRejectReason: sanitizeRejectReason(rule.rejectReason) }
          : {}),
      };
    }
  }
  return null;
}

export interface MailboxRule {
  id: string;
  enabled: boolean;
  priority: number;
  field: "email" | "sender" | "recipient" | "title" | "content";
  operator: RuleOperator;
  pattern: string;
  action: "folder" | "spam" | "trash";
  folderId?: string;
}

export interface MailboxRuleEvaluationInput {
  sender: string;
  recipients: string[];
  subject: string;
  content: string;
}

export function evaluateMailboxRules(
  rules: MailboxRule[],
  input: MailboxRuleEvaluationInput,
): MailboxRule | null {
  const sorted = [...rules]
    .filter((r) => r.enabled)
    .sort((a, b) => b.priority - a.priority || a.id.localeCompare(b.id));

  for (const rule of sorted) {
    let matched = false;
    switch (rule.field) {
      case "sender":
        matched = matchesRuleCondition(rule.operator, rule.pattern, input.sender);
        break;
      case "recipient":
        matched = input.recipients.some((r) =>
          matchesRuleCondition(rule.operator, rule.pattern, r),
        );
        break;
      case "email":
        matched =
          matchesRuleCondition(rule.operator, rule.pattern, input.sender) ||
          input.recipients.some((r) => matchesRuleCondition(rule.operator, rule.pattern, r));
        break;
      case "title":
        matched = matchesRuleCondition(rule.operator, rule.pattern, input.subject);
        break;
      case "content":
        matched = matchesRuleCondition(rule.operator, rule.pattern, input.content);
        break;
    }
    if (matched) return rule;
  }
  return null;
}
