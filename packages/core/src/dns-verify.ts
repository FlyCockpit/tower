import type {
  DnsCheckState,
  DnsRecordStatusView,
  DomainDnsStatusView,
  DomainStatus,
} from "@tower/contracts";

const CLOUDFLARE_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";
const GOOGLE_DOH_ENDPOINT = "https://dns.google/resolve";
const DEFAULT_DKIM_SELECTOR = "tower";
const CLOUDFLARE_EMAIL_DKIM_SELECTORS = ["cf2024-1", "cf2025-1", "cf2026-1"] as const;
const DEFAULT_TIMEOUT_MS = 5_000;
const MAX_TIMEOUT_MS = 30_000;

const DNS_TYPE_NUMBERS: Record<"MX" | "TXT", number> = {
  MX: 15,
  TXT: 16,
};

export interface VerifyDomainDnsOptions {
  dkimSelector?: string;
  expectedMxHost?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  domainId?: string;
  status?: DomainStatus;
  inboundEnabled?: boolean;
  outboundEnabled?: boolean;
}

interface DohAnswerRecord {
  name?: string;
  type?: number;
  TTL?: number;
  data?: string;
}

interface DohJsonResponse {
  Status?: number;
  Answer?: DohAnswerRecord[];
}

type DohQueryOutcome = { ok: true; values: string[] } | { ok: false };

function normalizeDomain(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.+$/, "");
}

function normalizeHostname(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.+$/, "");
}

/**
 * Unquotes RFC 1035 TXT record data returned by Cloudflare DoH DNS-JSON.
 * Handles both single quoted strings (`"v=spf1 ~all"`) and concatenated multi-chunk
 * strings (`"v=DKIM1; k=rsa; " "p=ABC..."`) with escaped quotes/backslashes.
 */
function parseDohTxtData(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('"')) {
    return trimmed;
  }

  let result = "";
  let i = 0;
  let parsedAnyQuoted = false;

  while (i < trimmed.length) {
    while (i < trimmed.length && /\s/.test(trimmed.charAt(i))) {
      i += 1;
    }
    if (i >= trimmed.length) break;

    if (trimmed.charAt(i) !== '"') {
      return parsedAnyQuoted ? result : trimmed;
    }

    parsedAnyQuoted = true;
    i += 1; // skip opening quote
    while (i < trimmed.length) {
      const ch = trimmed.charAt(i);
      if (ch === "\\" && i + 1 < trimmed.length) {
        result += trimmed.charAt(i + 1);
        i += 2;
        continue;
      }
      if (ch === '"') {
        i += 1;
        break;
      }
      result += ch;
      i += 1;
    }
  }

  return result;
}

/**
 * Extracts the exchange hostname from a DoH MX `data` value (e.g. `"10 mx1.example.com."`).
 */
function extractMxExchangeHost(raw: string): string {
  const parts = raw.trim().split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return normalizeHostname(parts[parts.length - 1] ?? "");
  }
  return normalizeHostname(parts[0] ?? "");
}

async function queryDohEndpoint(
  endpoint: string,
  name: string,
  recordType: "MX" | "TXT",
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<DohQueryOutcome> {
  const url = `${endpoint}?name=${encodeURIComponent(name)}&type=${recordType}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(url, {
      method: "GET",
      headers: {
        Accept: "application/dns-json",
      },
      // Cloudflare Workers rejects `redirect: "error"` with a TypeError; use `"manual"`
      // and treat any non-2xx (including 3xx redirects) as failed.
      redirect: "manual",
      signal: controller.signal,
    });

    if (response.redirected || (response.status >= 300 && response.status < 400) || !response.ok) {
      return { ok: false };
    }

    const body = (await response.json()) as DohJsonResponse | null;
    if (!body || typeof body !== "object") {
      return { ok: false };
    }

    // RCODE 0 (NOERROR) and 3 (NXDOMAIN) are authoritative answers; other RCODEs (e.g. 2 SERVFAIL) are transient errors.
    if (typeof body.Status === "number" && body.Status !== 0 && body.Status !== 3) {
      return { ok: false };
    }

    const expectedTypeNum = DNS_TYPE_NUMBERS[recordType];
    const answers = Array.isArray(body.Answer) ? body.Answer : [];
    const values: string[] = [];

    for (const answer of answers) {
      if (!answer || typeof answer.data !== "string") continue;
      if (answer.type !== undefined && answer.type !== expectedTypeNum) continue;
      const cleaned = recordType === "TXT" ? parseDohTxtData(answer.data) : answer.data.trim();
      if (cleaned.length > 0) {
        values.push(cleaned);
      }
    }

    return { ok: true, values };
  } catch {
    return { ok: false };
  } finally {
    clearTimeout(timer);
  }
}

async function queryCloudflareDoh(
  name: string,
  recordType: "MX" | "TXT",
  fetchImpl: typeof fetch,
  timeoutMs: number,
  allowFallback: boolean,
): Promise<DohQueryOutcome> {
  const primary = await queryDohEndpoint(
    CLOUDFLARE_DOH_ENDPOINT,
    name,
    recordType,
    fetchImpl,
    timeoutMs,
  );
  if (primary.ok || !allowFallback) {
    return primary;
  }
  // Cloudflare Workers can fail on same-network cloudflare-dns.com fetches (Error 1000 / 403);
  // fall back to Google Public DoH when running with the live runtime fetch.
  return queryDohEndpoint(GOOGLE_DOH_ENDPOINT, name, recordType, fetchImpl, timeoutMs);
}

function evaluateMxRecord(
  domain: string,
  outcome: DohQueryOutcome,
  expectedMxHost?: string,
): DnsRecordStatusView {
  const normalizedExpectedHost = expectedMxHost ? normalizeHostname(expectedMxHost) : undefined;
  const expectedValue = normalizedExpectedHost
    ? `10 ${normalizedExpectedHost}`
    : "Cloudflare Email Routing MX (*.mx.cloudflare.net)";

  if (!outcome.ok) {
    return {
      type: "MX",
      name: domain,
      expectedValue,
      observedValues: [],
      state: "pending",
    };
  }

  if (outcome.values.length === 0) {
    return {
      type: "MX",
      name: domain,
      expectedValue,
      observedValues: [],
      state: "missing",
    };
  }

  const hosts = outcome.values.map(extractMxExchangeHost).filter((h) => h.length > 0);
  let state: DnsCheckState;
  if (normalizedExpectedHost) {
    state = hosts.includes(normalizedExpectedHost) ? "verified" : "mismatch";
  } else {
    state = hosts.length > 0 ? "verified" : "mismatch";
  }

  return {
    type: "MX",
    name: domain,
    expectedValue,
    observedValues: outcome.values,
    state,
  };
}

function evaluateTxtRecord(
  name: string,
  expectedValue: string,
  outcome: DohQueryOutcome,
  matcher: (values: string[]) => boolean,
): DnsRecordStatusView {
  if (!outcome.ok) {
    return {
      type: "TXT",
      name,
      expectedValue,
      observedValues: [],
      state: "pending",
    };
  }

  if (outcome.values.length === 0) {
    return {
      type: "TXT",
      name,
      expectedValue,
      observedValues: [],
      state: "missing",
    };
  }

  return {
    type: "TXT",
    name,
    expectedValue,
    observedValues: outcome.values,
    state: matcher(outcome.values) ? "verified" : "mismatch",
  };
}

/**
 * Verifies MX, SPF, DKIM, and DMARC DNS records for a domain via Cloudflare DNS-over-HTTPS.
 * Handles network, timeout, and malformed response errors gracefully (`pending`, never throws).
 */
export async function verifyDomainDns(
  domain: string,
  options: VerifyDomainDnsOptions = {},
): Promise<DomainDnsStatusView> {
  const normalizedDomain = normalizeDomain(domain);
  const selector = (options.dkimSelector ?? DEFAULT_DKIM_SELECTOR).trim() || DEFAULT_DKIM_SELECTOR;
  const fetchImpl = options.fetchImpl ?? fetch;
  const allowDohFallback = options.fetchImpl === undefined;
  const rawTimeout = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const timeoutMs =
    Number.isFinite(rawTimeout) && rawTimeout > 0
      ? Math.min(Math.floor(rawTimeout), MAX_TIMEOUT_MS)
      : DEFAULT_TIMEOUT_MS;

  const dkimHost = `${selector}._domainkey.${normalizedDomain}`;
  const dmarcHost = `_dmarc.${normalizedDomain}`;

  const [mxOutcome, spfOutcome, dkimOutcome, dmarcOutcome] = await Promise.all([
    queryCloudflareDoh(normalizedDomain, "MX", fetchImpl, timeoutMs, allowDohFallback),
    queryCloudflareDoh(normalizedDomain, "TXT", fetchImpl, timeoutMs, allowDohFallback),
    queryCloudflareDoh(dkimHost, "TXT", fetchImpl, timeoutMs, allowDohFallback),
    queryCloudflareDoh(dmarcHost, "TXT", fetchImpl, timeoutMs, allowDohFallback),
  ]);

  const mxRecord = evaluateMxRecord(normalizedDomain, mxOutcome, options.expectedMxHost);
  const spfRecord = evaluateTxtRecord(
    normalizedDomain,
    "v=spf1 include:_spf.mx.cloudflare.net ~all",
    spfOutcome,
    (values) => {
      const spfEntries = values.filter((v) => /^v=spf1(?:\s|$)/i.test(v.trim()));
      return spfEntries.length === 1;
    },
  );
  let dkimRecord = evaluateTxtRecord(
    dkimHost,
    "v=DKIM1; k=rsa; p=<public-key>",
    dkimOutcome,
    (values) => values.some((v) => /^v=DKIM1(?:\s*;|\s|$)/i.test(v.trim())),
  );
  if (dkimRecord.state === "missing" && selector === DEFAULT_DKIM_SELECTOR) {
    for (const cfSelector of CLOUDFLARE_EMAIL_DKIM_SELECTORS) {
      const cfDkimHost = `${cfSelector}._domainkey.${normalizedDomain}`;
      const cfOutcome = await queryCloudflareDoh(
        cfDkimHost,
        "TXT",
        fetchImpl,
        timeoutMs,
        allowDohFallback,
      );
      const candidate = evaluateTxtRecord(
        cfDkimHost,
        "v=DKIM1; k=rsa; p=<public-key>",
        cfOutcome,
        (values) => values.some((v) => /^v=DKIM1(?:\s*;|\s|$)/i.test(v.trim())),
      );
      if (candidate.state === "verified") {
        dkimRecord = candidate;
        break;
      }
    }
  }
  const dmarcRecord = evaluateTxtRecord(
    dmarcHost,
    `v=DMARC1; p=quarantine; rua=mailto:dmarc@${normalizedDomain}`,
    dmarcOutcome,
    (values) => values.some((v) => /^v=DMARC1(?:\s*;|\s|$)/i.test(v.trim())),
  );

  const records: DnsRecordStatusView[] = [mxRecord, spfRecord, dkimRecord, dmarcRecord];
  const allVerified =
    mxRecord.state === "verified" &&
    spfRecord.state === "verified" &&
    dkimRecord.state === "verified" &&
    dmarcRecord.state === "verified";

  return {
    domainId: options.domainId ?? "",
    domain: normalizedDomain,
    status: options.status ?? (allVerified ? "active" : "pending"),
    inboundEnabled: options.inboundEnabled ?? mxRecord.state === "verified",
    outboundEnabled:
      options.outboundEnabled ??
      (spfRecord.state === "verified" &&
        dkimRecord.state === "verified" &&
        dmarcRecord.state === "verified"),
    mx: mxRecord.state,
    spf: spfRecord.state,
    dkim: dkimRecord.state,
    dmarc: dmarcRecord.state,
    records,
    lastCheckedAt: new Date().toISOString(),
  };
}
