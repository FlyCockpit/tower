/**
 * Clean-room Cloudflare Zone / DNS / Email Routing provisioner.
 * Uses pure standard `fetch` (zero Node-only runtime dependencies).
 */

import { sha256Hex } from "./crypto.ts";

const CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4";
const CLOUDFLARE_SPF_INCLUDE = "include:_spf.mx.cloudflare.net";
const DEFAULT_SPF_RECORD = `v=spf1 ${CLOUDFLARE_SPF_INCLUDE} ~all`;
const DEFAULT_TIMEOUT_MS = 10_000;
const MAX_TIMEOUT_MS = 30_000;
const DNS_RECORDS_PER_PAGE = 100;
const MAX_DNS_PAGES = 20;

export interface CloudflareDnsRecord {
  id?: string;
  type: string;
  name: string;
  content: string;
  ttl?: number;
  priority?: number;
  proxied?: boolean;
}

export interface CloudflarePreMutationSnapshot {
  zoneId: string;
  priorRecords: CloudflareDnsRecord[];
  conflicts: CloudflareDnsRecord[];
  conflictHash?: string;
}

export interface ProvisionCloudflareDomainDnsOptions {
  domain: string;
  apiToken: string;
  accountId: string;
  zoneId?: string;
  dkimSelector?: string;
  dkimPublicKey?: string;
  acknowledgeConflict?: boolean;
  conflictHash?: string;
  enableInboundRouting?: boolean;
  /** When `enableInboundRouting` is true, routes Email Routing catch-all mail to this Cloudflare Worker name. */
  catchAllWorkerName?: string;
  onBeforeMutate?: (snapshot: CloudflarePreMutationSnapshot) => Promise<void> | void;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

export type ProvisionCloudflareDomainDnsStatus = "provisioned" | "partial" | "conflict";

export interface ProvisionCloudflareDomainDnsResult {
  status: ProvisionCloudflareDomainDnsStatus;
  zoneId: string | null;
  priorRecords: CloudflareDnsRecord[];
  createdRecords: CloudflareDnsRecord[];
  conflicts: CloudflareDnsRecord[];
  conflictHash?: string;
  catchAllWorkerConfigured?: boolean;
  errors: string[];
  message?: string;
}

interface CloudflareApiErrorItem {
  code?: number;
  message?: string;
}

interface CloudflareResultInfo {
  page?: number;
  per_page?: number;
  total_pages?: number;
  count?: number;
  total_count?: number;
}

interface CloudflareApiEnvelope<T> {
  success?: boolean;
  result?: T;
  result_info?: CloudflareResultInfo;
  errors?: CloudflareApiErrorItem[];
}

interface CloudflareZoneSummary {
  id?: string;
  name?: string;
  account?: { id?: string };
}

function normalizeDomain(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.+$/, "");
}

function unquoteTxtContent(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function isCloudflareMxTarget(content: string): boolean {
  const host = normalizeDomain(content);
  return host === "mx.cloudflare.net" || host.endsWith(".mx.cloudflare.net");
}

/**
 * Computes a deterministic SHA-256 hex digest over the sorted conflicting MX records
 * so `acknowledgeConflict: true` is cryptographically bound to the exact MX set reviewed.
 */
export async function computeCloudflareMxConflictHash(
  records: readonly CloudflareDnsRecord[],
): Promise<string> {
  const canonical = records
    .map((rec) => ({
      id: rec.id ?? "",
      name: normalizeDomain(rec.name),
      content: normalizeDomain(rec.content),
      priority: rec.priority ?? 0,
    }))
    .sort(
      (a, b) =>
        a.priority - b.priority ||
        a.content.localeCompare(b.content) ||
        a.name.localeCompare(b.name) ||
        a.id.localeCompare(b.id),
    );
  return sha256Hex(JSON.stringify(canonical));
}

function mergeSpfInclude(existingSpf: string): string {
  const cleaned = unquoteTxtContent(existingSpf).trim();
  if (cleaned.toLowerCase().includes(CLOUDFLARE_SPF_INCLUDE)) {
    return cleaned;
  }
  const allMatch = /(\s+[~?-]?all)\s*$/i.exec(cleaned);
  if (allMatch && allMatch.index !== undefined) {
    const prefix = cleaned.slice(0, allMatch.index).trimEnd();
    return `${prefix} ${CLOUDFLARE_SPF_INCLUDE}${allMatch[1]}`;
  }
  return `${cleaned} ${CLOUDFLARE_SPF_INCLUDE} ~all`;
}

function extractApiErrorMessage(
  status: number,
  body: CloudflareApiEnvelope<unknown> | null,
  context: string,
): string {
  const apiMsg = body?.errors
    ?.map((e) => e.message?.trim())
    .filter((m): m is string => Boolean(m))
    .join("; ");
  if (apiMsg) {
    return `${context}: ${apiMsg}`;
  }
  return `${context}: HTTP ${status}`;
}

async function cfRequest<T>(
  fetchImpl: typeof fetch,
  apiToken: string,
  method: "GET" | "POST" | "PUT" | "DELETE",
  path: string,
  timeoutMs: number,
  body?: unknown,
): Promise<
  { ok: true; result: T; resultInfo?: CloudflareResultInfo } | { ok: false; error: string }
> {
  const url = `${CLOUDFLARE_API_BASE}${path}`;
  try {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${apiToken}`,
      Accept: "application/json",
    };
    const init: RequestInit = {
      method,
      headers,
      // Cloudflare Workers rejects `redirect: "error"` with a TypeError; use `"manual"`
      // and reject any 3xx redirect below via `!response.ok`.
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }

    const response = await fetchImpl(url, init);
    let parsed: CloudflareApiEnvelope<T> | null = null;
    try {
      parsed = (await response.json()) as CloudflareApiEnvelope<T> | null;
    } catch {
      parsed = null;
    }

    if (!response.ok || parsed?.success === false) {
      return {
        ok: false,
        error: extractApiErrorMessage(response.status, parsed, `${method} ${path}`),
      };
    }

    return {
      ok: true,
      result: parsed?.result as T,
      ...(parsed?.result_info ? { resultInfo: parsed.result_info } : {}),
    };
  } catch (err) {
    const reason = err instanceof Error ? err.message : "Network error";
    return { ok: false, error: `${method} ${path}: ${reason}` };
  }
}

function toDnsRecord(raw: Partial<CloudflareDnsRecord>): CloudflareDnsRecord {
  return {
    ...(raw.id ? { id: raw.id } : {}),
    type: (raw.type ?? "").toUpperCase(),
    name: normalizeDomain(raw.name ?? ""),
    content: raw.content ?? "",
    ...(raw.ttl !== undefined ? { ttl: raw.ttl } : {}),
    ...(raw.priority !== undefined ? { priority: raw.priority } : {}),
    ...(raw.proxied !== undefined ? { proxied: raw.proxied } : {}),
  };
}

/**
 * Inspects a Cloudflare zone's existing MX and TXT records, verifies zone ownership,
 * blocks non-Cloudflare MX collisions unless `acknowledgeConflict: true` and matching
 * `conflictHash` are passed, snapshots `priorRecords` via `onBeforeMutate` BEFORE any
 * mutation, ensures SPF, DMARC, and optional DKIM TXT records, and optionally enables
 * Cloudflare Email Routing before removing conflicting MX records.
 */
export async function provisionCloudflareDomainDns(
  options: ProvisionCloudflareDomainDnsOptions,
): Promise<ProvisionCloudflareDomainDnsResult> {
  const normalizedDomain = normalizeDomain(options.domain);
  const apiToken = options.apiToken.trim();
  const accountId = options.accountId.trim();
  const fetchImpl = options.fetchImpl ?? fetch;
  const rawTimeout = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const timeoutMs =
    Number.isFinite(rawTimeout) && rawTimeout > 0
      ? Math.min(Math.floor(rawTimeout), MAX_TIMEOUT_MS)
      : DEFAULT_TIMEOUT_MS;

  if (!normalizedDomain) {
    return {
      status: "partial",
      zoneId: null,
      priorRecords: [],
      createdRecords: [],
      conflicts: [],
      errors: ["Domain must not be empty"],
    };
  }

  if (!apiToken) {
    return {
      status: "partial",
      zoneId: null,
      priorRecords: [],
      createdRecords: [],
      conflicts: [],
      errors: ["Cloudflare API token must not be empty"],
    };
  }

  // 1. Resolve and strictly verify Zone ID ownership (domain name + accountId) via Cloudflare Zones API.
  let zoneId = options.zoneId?.trim() || "";
  if (zoneId) {
    const zoneVerify = await cfRequest<CloudflareZoneSummary>(
      fetchImpl,
      apiToken,
      "GET",
      `/zones/${encodeURIComponent(zoneId)}`,
      timeoutMs,
    );
    if (!zoneVerify.ok) {
      return {
        status: "partial",
        zoneId: null,
        priorRecords: [],
        createdRecords: [],
        conflicts: [],
        errors: [zoneVerify.error],
      };
    }

    const zone = zoneVerify.result;
    const verifiedName = normalizeDomain(zone?.name ?? "");
    if (!verifiedName || verifiedName !== normalizedDomain) {
      return {
        status: "partial",
        zoneId: null,
        priorRecords: [],
        createdRecords: [],
        conflicts: [],
        errors: [
          `Cloudflare zone "${zoneId}" belongs to domain "${zone?.name ?? ""}", expected "${normalizedDomain}"`,
        ],
      };
    }
    if (accountId && zone?.account?.id !== accountId) {
      return {
        status: "partial",
        zoneId: null,
        priorRecords: [],
        createdRecords: [],
        conflicts: [],
        errors: [`Cloudflare zone "${zoneId}" does not belong to account "${accountId}"`],
      };
    }
  } else {
    const zoneLookup = await cfRequest<CloudflareZoneSummary[]>(
      fetchImpl,
      apiToken,
      "GET",
      `/zones?name=${encodeURIComponent(normalizedDomain)}`,
      timeoutMs,
    );
    if (!zoneLookup.ok) {
      return {
        status: "partial",
        zoneId: null,
        priorRecords: [],
        createdRecords: [],
        conflicts: [],
        errors: [zoneLookup.error],
      };
    }

    const zones = Array.isArray(zoneLookup.result) ? zoneLookup.result : [];
    const domainZones = zones.filter(
      (z) =>
        typeof z.id === "string" &&
        z.id.length > 0 &&
        normalizeDomain(z.name ?? "") === normalizedDomain,
    );
    // NEVER fall back to another account when accountId is provided.
    const matchedZone = accountId
      ? domainZones.find((z) => z.account?.id === accountId)
      : domainZones[0];

    if (!matchedZone?.id) {
      return {
        status: "partial",
        zoneId: null,
        priorRecords: [],
        createdRecords: [],
        conflicts: [],
        errors: [
          accountId
            ? `Cloudflare zone not found for domain "${normalizedDomain}" in account "${accountId}"`
            : `Cloudflare zone not found for domain "${normalizedDomain}"`,
        ],
      };
    }
    zoneId = matchedZone.id;
  }

  // 2. Paginate across all DNS records in the zone (up to MAX_DNS_PAGES pages) so MX/SPF/DKIM/DMARC are never missed.
  const allRecords: CloudflareDnsRecord[] = [];
  let truncatedPagination = false;
  for (let page = 1; page <= MAX_DNS_PAGES; page += 1) {
    const querySuffix =
      page === 1
        ? `per_page=${DNS_RECORDS_PER_PAGE}`
        : `per_page=${DNS_RECORDS_PER_PAGE}&page=${page}`;
    const listRes = await cfRequest<CloudflareDnsRecord[]>(
      fetchImpl,
      apiToken,
      "GET",
      `/zones/${encodeURIComponent(zoneId)}/dns_records?${querySuffix}`,
      timeoutMs,
    );
    if (!listRes.ok) {
      return {
        status: "partial",
        zoneId,
        priorRecords: [],
        createdRecords: [],
        conflicts: [],
        errors: [listRes.error],
      };
    }

    const pageItems = Array.isArray(listRes.result) ? listRes.result : [];
    for (const rawRec of pageItems) {
      allRecords.push(toDnsRecord(rawRec));
    }

    const totalPages = listRes.resultInfo?.total_pages;
    if (typeof totalPages === "number" && Number.isFinite(totalPages) && totalPages >= 1) {
      if (page >= totalPages) break;
      if (page === MAX_DNS_PAGES && totalPages > MAX_DNS_PAGES) {
        truncatedPagination = true;
      }
    } else if (pageItems.length < DNS_RECORDS_PER_PAGE) {
      break;
    } else if (page === MAX_DNS_PAGES) {
      truncatedPagination = true;
    }
  }

  if (truncatedPagination) {
    return {
      status: "partial",
      zoneId,
      priorRecords: [],
      createdRecords: [],
      conflicts: [],
      errors: [`Cloudflare DNS record listing exceeded pagination cap (${MAX_DNS_PAGES} pages)`],
    };
  }

  const dmarcName = `_dmarc.${normalizedDomain}`;
  const selector = options.dkimSelector?.trim() || "tower";
  const dkimName = `${selector}._domainkey.${normalizedDomain}`;

  const priorRecords = allRecords.filter((rec) => {
    if (rec.type === "MX" && rec.name === normalizedDomain) return true;
    if (
      rec.type === "TXT" &&
      (rec.name === normalizedDomain || rec.name === dmarcName || rec.name === dkimName)
    ) {
      return true;
    }
    return false;
  });

  // 3. Detect pre-existing non-Cloudflare MX conflicts and bind acknowledgement to exact conflictHash.
  const existingMx = priorRecords.filter(
    (rec) =>
      rec.type === "MX" && rec.name === normalizedDomain && !isCloudflareMxTarget(rec.content),
  );
  const conflictHash =
    existingMx.length > 0 ? await computeCloudflareMxConflictHash(existingMx) : undefined;

  if (existingMx.length > 0) {
    const providedHash = options.conflictHash?.trim();
    if (options.acknowledgeConflict !== true) {
      return {
        status: "conflict",
        zoneId,
        conflicts: existingMx,
        conflictHash,
        priorRecords,
        createdRecords: [],
        errors: [],
        message:
          "Existing MX records detected; pass acknowledgeConflict: true and matching conflictHash to replace",
      };
    }
    if (!providedHash || providedHash !== conflictHash) {
      return {
        status: "conflict",
        zoneId,
        conflicts: existingMx,
        conflictHash,
        priorRecords,
        createdRecords: [],
        errors: [],
        message: providedHash
          ? "Existing MX records changed since conflict check; re-acknowledge with current conflictHash"
          : "Existing MX records detected; pass conflictHash matching current MX records with acknowledgeConflict: true",
      };
    }
  }

  // 4. Persist pre-mutation snapshot BEFORE mutating any Cloudflare DNS records.
  if (options.onBeforeMutate) {
    try {
      await options.onBeforeMutate({
        zoneId,
        priorRecords,
        conflicts: existingMx,
        ...(conflictHash ? { conflictHash } : {}),
      });
    } catch (err) {
      const reason = err instanceof Error ? err.message : "Pre-mutation snapshot failed";
      return {
        status: "partial",
        zoneId,
        priorRecords,
        createdRecords: [],
        conflicts: [],
        ...(conflictHash ? { conflictHash } : {}),
        errors: [`Pre-mutation snapshot failed: ${reason}`],
      };
    }
  }

  const createdRecords: CloudflareDnsRecord[] = [];
  const errors: string[] = [];

  // 5. Ensure SPF TXT record on apex/target domain.
  const existingSpf = priorRecords.find(
    (rec) =>
      rec.type === "TXT" &&
      rec.name === normalizedDomain &&
      /^v=spf1(?:\s|$)/i.test(unquoteTxtContent(rec.content)),
  );

  if (!existingSpf) {
    const createSpfRes = await cfRequest<CloudflareDnsRecord>(
      fetchImpl,
      apiToken,
      "POST",
      `/zones/${encodeURIComponent(zoneId)}/dns_records`,
      timeoutMs,
      {
        type: "TXT",
        name: normalizedDomain,
        content: DEFAULT_SPF_RECORD,
        ttl: 1,
      },
    );
    if (createSpfRes.ok) {
      createdRecords.push(
        toDnsRecord(
          createSpfRes.result ?? {
            type: "TXT",
            name: normalizedDomain,
            content: DEFAULT_SPF_RECORD,
            ttl: 1,
          },
        ),
      );
    } else {
      errors.push(createSpfRes.error);
    }
  } else if (
    !unquoteTxtContent(existingSpf.content).toLowerCase().includes(CLOUDFLARE_SPF_INCLUDE)
  ) {
    const mergedContent = mergeSpfInclude(existingSpf.content);
    if (existingSpf.id) {
      const updateSpfRes = await cfRequest<CloudflareDnsRecord>(
        fetchImpl,
        apiToken,
        "PUT",
        `/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(existingSpf.id)}`,
        timeoutMs,
        {
          type: "TXT",
          name: normalizedDomain,
          content: mergedContent,
          ttl: existingSpf.ttl ?? 1,
        },
      );
      if (updateSpfRes.ok) {
        createdRecords.push(
          toDnsRecord(
            updateSpfRes.result ?? {
              id: existingSpf.id,
              type: "TXT",
              name: normalizedDomain,
              content: mergedContent,
              ttl: existingSpf.ttl ?? 1,
            },
          ),
        );
      } else {
        errors.push(updateSpfRes.error);
      }
    }
  }

  // 6. Ensure DMARC TXT record at `_dmarc.<domain>`.
  const existingDmarc = priorRecords.find(
    (rec) =>
      rec.type === "TXT" &&
      rec.name === dmarcName &&
      /^v=DMARC1(?:\s*;|\s|$)/i.test(unquoteTxtContent(rec.content)),
  );

  if (!existingDmarc) {
    const dmarcContent = `v=DMARC1; p=quarantine; rua=mailto:dmarc@${normalizedDomain}`;
    const createDmarcRes = await cfRequest<CloudflareDnsRecord>(
      fetchImpl,
      apiToken,
      "POST",
      `/zones/${encodeURIComponent(zoneId)}/dns_records`,
      timeoutMs,
      {
        type: "TXT",
        name: dmarcName,
        content: dmarcContent,
        ttl: 1,
      },
    );
    if (createDmarcRes.ok) {
      createdRecords.push(
        toDnsRecord(
          createDmarcRes.result ?? {
            type: "TXT",
            name: dmarcName,
            content: dmarcContent,
            ttl: 1,
          },
        ),
      );
    } else {
      errors.push(createDmarcRes.error);
    }
  }

  // 7. Upsert DKIM TXT record at `<selector>._domainkey.<domain>` via Cloudflare DNS API when dkimPublicKey is provided.
  const rawDkimKey = options.dkimPublicKey?.trim() || "";
  if (rawDkimKey) {
    const dkimContent = /^v=DKIM1(?:\s*;|\s|$)/i.test(rawDkimKey)
      ? rawDkimKey
      : `v=DKIM1; k=rsa; p=${rawDkimKey}`;
    const existingDkim = priorRecords.find((rec) => rec.type === "TXT" && rec.name === dkimName);

    if (!existingDkim) {
      const createDkimRes = await cfRequest<CloudflareDnsRecord>(
        fetchImpl,
        apiToken,
        "POST",
        `/zones/${encodeURIComponent(zoneId)}/dns_records`,
        timeoutMs,
        {
          type: "TXT",
          name: dkimName,
          content: dkimContent,
          ttl: 1,
        },
      );
      if (createDkimRes.ok) {
        createdRecords.push(
          toDnsRecord(
            createDkimRes.result ?? {
              type: "TXT",
              name: dkimName,
              content: dkimContent,
              ttl: 1,
            },
          ),
        );
      } else {
        errors.push(createDkimRes.error);
      }
    } else if (unquoteTxtContent(existingDkim.content).trim() !== dkimContent) {
      if (existingDkim.id) {
        const updateDkimRes = await cfRequest<CloudflareDnsRecord>(
          fetchImpl,
          apiToken,
          "PUT",
          `/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(existingDkim.id)}`,
          timeoutMs,
          {
            type: "TXT",
            name: dkimName,
            content: dkimContent,
            ttl: existingDkim.ttl ?? 1,
          },
        );
        if (updateDkimRes.ok) {
          createdRecords.push(
            toDnsRecord(
              updateDkimRes.result ?? {
                id: existingDkim.id,
                type: "TXT",
                name: dkimName,
                content: dkimContent,
                ttl: existingDkim.ttl ?? 1,
              },
            ),
          );
        } else {
          errors.push(updateDkimRes.error);
        }
      }
    }
  }

  // 8. Enable Cloudflare Email Routing FIRST, only delete old conflicting MX records AFTER enabling succeeds,
  //    and optionally configure the Email Routing catch-all rule to forward inbound mail to the Tower Worker.
  let catchAllWorkerConfigured = false;
  if (options.enableInboundRouting) {
    const enableRes = await cfRequest<unknown>(
      fetchImpl,
      apiToken,
      "POST",
      `/zones/${encodeURIComponent(zoneId)}/email/routing/enable`,
      timeoutMs,
      {},
    );
    if (!enableRes.ok) {
      errors.push(enableRes.error);
    } else {
      if (existingMx.length > 0 && options.acknowledgeConflict === true) {
        for (const conflictRec of existingMx) {
          if (!conflictRec.id) continue;
          const delRes = await cfRequest<unknown>(
            fetchImpl,
            apiToken,
            "DELETE",
            `/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(conflictRec.id)}`,
            timeoutMs,
          );
          if (!delRes.ok) {
            errors.push(delRes.error);
          }
        }
      }

      const workerName = options.catchAllWorkerName?.trim();
      if (workerName) {
        const catchAllRes = await cfRequest<unknown>(
          fetchImpl,
          apiToken,
          "PUT",
          `/zones/${encodeURIComponent(zoneId)}/email/routing/rules/catch_all`,
          timeoutMs,
          {
            actions: [{ type: "worker", value: [workerName] }],
            enabled: true,
            matchers: [{ type: "all" }],
            name: "Route inbound email to Cockpit Tower Worker",
          },
        );
        if (catchAllRes.ok) {
          catchAllWorkerConfigured = true;
        } else {
          errors.push(catchAllRes.error);
        }
      }
    }
  }

  return {
    status: errors.length === 0 ? "provisioned" : "partial",
    zoneId,
    priorRecords,
    createdRecords,
    conflicts: [],
    ...(conflictHash ? { conflictHash } : {}),
    ...(options.catchAllWorkerName?.trim() ? { catchAllWorkerConfigured } : {}),
    errors,
  };
}
