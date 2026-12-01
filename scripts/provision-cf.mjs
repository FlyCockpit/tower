#!/usr/bin/env node
/**
 * Idempotent, Fail-Loud Cloudflare Infrastructure Provisioner for FlyCockpit/tower.
 *
 * Reads default D1 database, R2 buckets, and Queue + DLQ names directly from
 * `apps/web/wrangler.jsonc` (unless overridden via `--prefix` or `TOWER_RESOURCE_PREFIX`)
 * so provisioning, migration, and deploy always target the exact same resource names.
 *
 * Uses resource-specific already-exists detection (never blanket error code 10006, which
 * R2 uses for "bucket does not exist"):
 *   - D1:     "already exists" / code 7502
 *   - R2:     "already exists" / code 10004 / code 10007
 *   - Queues: "already exists" / code 11009
 *
 * After D1 provisioning, resolves the real D1 UUID via `wrangler d1 list --json`, prints
 * `CF_D1_DATABASE_ID=<uuid>`, and with `--write-wrangler` updates `apps/web/wrangler.jsonc`.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const WRANGLER_CONFIG_PATH = fileURLToPath(new URL("../apps/web/wrangler.jsonc", import.meta.url));
const DRY_RUN = process.argv.includes("--dry-run");
const WRITE_WRANGLER = process.argv.includes("--write-wrangler");
const MAIL_ONLY = process.argv.includes("--mail-only");
const PLACEHOLDER_D1_UUID = "00000000-0000-0000-0000-000000000000";
const CF_API_BASE = "https://api.cloudflare.com/client/v4";
const CF_SPF_INCLUDE = "include:_spf.mx.cloudflare.net";

const ALREADY_EXISTS_PATTERNS = {
  d1: /\balready exists\b|\bcode[:\s"]*7502\b|\[code:\s*7502\]/i,
  r2: /\balready exists\b|\bcode[:\s"]*10004\b|\[code:\s*10004\]|\bcode[:\s"]*10007\b|\[code:\s*10007\]/i,
  queues: /\balready exists\b|\bcode[:\s"]*11009\b|\[code:\s*11009\]/i,
};

function parseCliFlag(argv, name) {
  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === name) {
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        throw new Error(`Missing value after ${name}`);
      }
      return next.trim();
    }
    if (arg.startsWith(`${name}=`)) {
      const val = arg.slice(name.length + 1).trim();
      if (!val) {
        throw new Error(`Empty value for ${name}=`);
      }
      return val;
    }
  }
  return null;
}

function parseCliPrefix(argv) {
  const cli = parseCliFlag(argv, "--prefix");
  if (cli) return cli;
  const envPrefix = process.env.TOWER_RESOURCE_PREFIX?.trim();
  return envPrefix && envPrefix.length > 0 ? envPrefix : null;
}

/**
 * Strips single-line `//` and block comments + trailing commas from JSONC
 * while preserving string literals (including URLs like `https://...`).
 */
function parseJsonc(rawText) {
  let out = "";
  let inString = false;
  let escaping = false;
  let i = 0;

  while (i < rawText.length) {
    const ch = rawText[i];
    const next = rawText[i + 1];

    if (inString) {
      out += ch;
      if (escaping) {
        escaping = false;
      } else if (ch === "\\") {
        escaping = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === "/" && next === "/") {
      i += 2;
      while (i < rawText.length && rawText[i] !== "\n") {
        i += 1;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      i += 2;
      while (i < rawText.length && !(rawText[i] === "*" && rawText[i + 1] === "/")) {
        i += 1;
      }
      i += 2;
      continue;
    }

    out += ch;
    i += 1;
  }

  const withoutTrailingCommas = out.replace(/,\s*([}\]])/g, "$1");
  return JSON.parse(withoutTrailingCommas);
}

function loadResourcesFromWranglerConfig() {
  const raw = readFileSync(WRANGLER_CONFIG_PATH, "utf8");
  const config = parseJsonc(raw);

  const d1Names = Array.isArray(config.d1_databases)
    ? config.d1_databases
        .map((db) => (typeof db?.database_name === "string" ? db.database_name.trim() : ""))
        .filter(Boolean)
    : [];

  const r2Names = Array.isArray(config.r2_buckets)
    ? config.r2_buckets
        .map((bucket) => (typeof bucket?.bucket_name === "string" ? bucket.bucket_name.trim() : ""))
        .filter(Boolean)
    : [];

  const producers = Array.isArray(config.queues?.producers) ? config.queues.producers : [];
  const consumers = Array.isArray(config.queues?.consumers) ? config.queues.consumers : [];
  const consumerByQueue = new Map();
  for (const consumer of consumers) {
    if (typeof consumer?.queue === "string" && consumer.queue.trim()) {
      consumerByQueue.set(consumer.queue.trim(), consumer);
    }
  }

  const queueBindings = [];
  const seenQueues = new Set();

  for (const producer of producers) {
    const queueName = typeof producer?.queue === "string" ? producer.queue.trim() : "";
    const binding = typeof producer?.binding === "string" ? producer.binding.trim() : "";
    if (!queueName) continue;
    const consumer = consumerByQueue.get(queueName);
    const deadLetterQueue =
      typeof consumer?.dead_letter_queue === "string" && consumer.dead_letter_queue.trim()
        ? consumer.dead_letter_queue.trim()
        : `${queueName}-dlq`;
    const maxRetries =
      typeof consumer?.max_retries === "number" && Number.isFinite(consumer.max_retries)
        ? consumer.max_retries
        : 5;
    queueBindings.push({ binding, queue: queueName, deadLetterQueue, maxRetries });
    seenQueues.add(queueName);
    seenQueues.add(deadLetterQueue);
  }

  for (const consumer of consumers) {
    const queueName = typeof consumer?.queue === "string" ? consumer.queue.trim() : "";
    if (queueName) seenQueues.add(queueName);
    const dlq =
      typeof consumer?.dead_letter_queue === "string" ? consumer.dead_letter_queue.trim() : "";
    if (dlq) seenQueues.add(dlq);
  }

  if (d1Names.length === 0) {
    throw new Error(`No d1_databases.database_name entries found in ${WRANGLER_CONFIG_PATH}`);
  }

  return {
    source: WRANGLER_CONFIG_PATH,
    workerName:
      typeof config.name === "string" && config.name.trim()
        ? config.name.trim()
        : "flycockpit-tower",
    d1: Array.from(new Set(d1Names)),
    r2: Array.from(new Set(r2Names)),
    queueBindings,
    queues: Array.from(seenQueues),
  };
}

function buildPrefixedResources(prefix) {
  const queueBindings = [
    {
      binding: "OUTBOUND_MAIL_QUEUE",
      queue: `${prefix}-outbound-mail`,
      deadLetterQueue: `${prefix}-outbound-mail-dlq`,
      maxRetries: 5,
    },
    {
      binding: "WEB_PUSH_QUEUE",
      queue: `${prefix}-web-push`,
      deadLetterQueue: `${prefix}-web-push-dlq`,
      maxRetries: 5,
    },
    {
      binding: "WEBHOOK_QUEUE",
      queue: `${prefix}-webhooks`,
      deadLetterQueue: `${prefix}-webhooks-dlq`,
      maxRetries: 5,
    },
  ];
  return {
    source: `prefix:${prefix}`,
    workerName: `${prefix}-tower`,
    d1: [`${prefix}-db`],
    r2: [`${prefix}-mail`, `${prefix}-archive`, `${prefix}-backups`],
    queueBindings,
    queues: queueBindings.flatMap((q) => [q.queue, q.deadLetterQueue]),
  };
}

function runWrangler(args, kind) {
  if (DRY_RUN) {
    console.log(`[dry-run] pnpm --filter web exec wrangler ${args.join(" ")}`);
    return { status: "dry-run" };
  }

  try {
    const stdout = execFileSync("pnpm", ["--filter", "web", "exec", "wrangler", ...args], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (stdout?.trim()) {
      process.stdout.write(stdout);
    }
    return { status: "created" };
  } catch (err) {
    const stdoutText =
      typeof err?.stdout === "string"
        ? err.stdout
        : Buffer.isBuffer(err?.stdout)
          ? err.stdout.toString("utf8")
          : "";
    const stderrText =
      typeof err?.stderr === "string"
        ? err.stderr
        : Buffer.isBuffer(err?.stderr)
          ? err.stderr.toString("utf8")
          : "";
    const messageText = err instanceof Error ? err.message : String(err);
    const combinedOutput = `${stdoutText}\n${stderrText}\n${messageText}`;

    const alreadyExistsPattern = ALREADY_EXISTS_PATTERNS[kind];
    if (alreadyExistsPattern?.test(combinedOutput)) {
      console.log(`[skip] Resource already exists (${kind}): wrangler ${args.join(" ")}`);
      return { status: "exists" };
    }

    if (stdoutText.trim()) {
      process.stderr.write(stdoutText);
    }
    if (stderrText.trim()) {
      process.stderr.write(stderrText);
    }
    const exitCode = typeof err?.status === "number" ? err.status : 1;
    throw new Error(
      `Wrangler provisioning failed for "wrangler ${args.join(" ")}" (exit ${exitCode})`,
    );
  }
}

function parseJsonArrayFromWranglerOutput(stdout) {
  const trimmed = stdout.trim();
  try {
    const direct = JSON.parse(trimmed);
    if (Array.isArray(direct)) return direct;
  } catch {
    // Strip any non-JSON preamble emitted by Wrangler before the JSON array
  }
  const start = trimmed.indexOf("[");
  const end = trimmed.lastIndexOf("]");
  if (start >= 0 && end > start) {
    const parsed = JSON.parse(trimmed.slice(start, end + 1));
    if (Array.isArray(parsed)) return parsed;
  }
  throw new Error('Unexpected non-JSON output from "wrangler d1 list --json"');
}

function resolveD1Uuids(dbNames) {
  if (DRY_RUN) {
    console.log("[dry-run] pnpm --filter web exec wrangler d1 list --json");
    if (WRITE_WRANGLER) {
      console.log(
        `[dry-run] Would update database_id in ${WRANGLER_CONFIG_PATH} for: ${dbNames.join(", ")}`,
      );
    }
    return [];
  }

  const stdout = execFileSync(
    "pnpm",
    ["--filter", "web", "exec", "wrangler", "d1", "list", "--json"],
    {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  const list = parseJsonArrayFromWranglerOutput(stdout);

  const resolved = [];
  for (const dbName of dbNames) {
    const match = list.find(
      (entry) =>
        entry &&
        typeof entry === "object" &&
        typeof entry.name === "string" &&
        entry.name.trim() === dbName,
    );
    const uuid = typeof match?.uuid === "string" ? match.uuid.trim() : "";
    if (!uuid || uuid === PLACEHOLDER_D1_UUID) {
      throw new Error(
        `Unable to resolve Cloudflare D1 UUID for database "${dbName}" from "wrangler d1 list --json"`,
      );
    }
    resolved.push({ dbName, uuid });
  }
  return resolved;
}

function updateWranglerD1DatabaseId(wranglerPath, dbName, uuid) {
  const raw = readFileSync(wranglerPath, "utf8");
  const escapedDbName = dbName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const forwardPattern = new RegExp(
    `("database_name"\\s*:\\s*"${escapedDbName}"[^}]*?"database_id"\\s*:\\s*")([^"]*)(")`,
  );
  const reversePattern = new RegExp(
    `("database_id"\\s*:\\s*")([^"]*)("[^}]*?"database_name"\\s*:\\s*"${escapedDbName}")`,
  );

  let updated = raw;
  if (forwardPattern.test(raw)) {
    updated = raw.replace(forwardPattern, `$1${uuid}$3`);
  } else if (reversePattern.test(raw)) {
    updated = raw.replace(reversePattern, `$1${uuid}$3`);
  } else if (raw.includes(`"${PLACEHOLDER_D1_UUID}"`)) {
    updated = raw.replace(`"${PLACEHOLDER_D1_UUID}"`, `"${uuid}"`);
  } else {
    throw new Error(
      `Could not locate database_id entry for database_name="${dbName}" in ${wranglerPath}`,
    );
  }

  if (updated !== raw) {
    writeFileSync(wranglerPath, updated, "utf8");
    console.log(`[updated] Set database_id="${uuid}" for "${dbName}" in ${wranglerPath}`);
  } else {
    console.log(`[ok] database_id for "${dbName}" is already up to date in ${wranglerPath}`);
  }
}

async function cfApi(token, method, path, body) {
  const res = await fetch(`${CF_API_BASE}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data?.success) {
    const errText = Array.isArray(data?.errors)
      ? data.errors.map((e) => e.message || String(e.code || "error")).join("; ")
      : `HTTP ${res.status}`;
    throw new Error(`Cloudflare API ${method} ${path} failed: ${errText}`);
  }
  return data;
}

function isCloudflareMxContent(content) {
  const host = String(content || "")
    .trim()
    .toLowerCase()
    .replace(/\.+$/, "");
  return host === "mx.cloudflare.net" || host.endsWith(".mx.cloudflare.net");
}

function unquoteTxt(raw) {
  const trimmed = String(raw || "").trim();
  return trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2
    ? trimmed.slice(1, -1)
    : trimmed;
}

function computeMxConflictHash(records) {
  const canonical = records
    .map(
      (r) => `${r.id ?? ""}|${r.name.toLowerCase()}|${r.priority ?? ""}|${r.content.toLowerCase()}`,
    )
    .sort()
    .join("\n");
  return createHash("sha256").update(canonical).digest("hex");
}

async function provisionPrimaryMailDomain({
  domain,
  zoneIdOverride,
  workerName,
  ackConflictHash,
  dryRun,
}) {
  const normalizedDomain = domain.trim().toLowerCase().replace(/\.+$/, "");
  console.log(
    `\nProvisioning primary mail domain DNS & Cloudflare Email Routing for "${normalizedDomain}" (worker="${workerName}", dryRun=${dryRun})...`,
  );

  if (dryRun) {
    console.log(
      `[dry-run] Would resolve Cloudflare zone for "${normalizedDomain}", verify no conflicting non-Cloudflare MX records, upsert SPF ("v=spf1 ${CF_SPF_INCLUDE} ~all") & DMARC ("v=DMARC1; p=quarantine; rua=mailto:dmarc@${normalizedDomain}"), enable Email Routing, and set catch-all rule -> Worker "${workerName}".`,
    );
    return;
  }

  const apiToken = (process.env.CLOUDFLARE_API_TOKEN ?? "").trim();
  const accountId = (process.env.CLOUDFLARE_ACCOUNT_ID ?? "").trim();
  if (!apiToken || !accountId) {
    throw new Error(
      "CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID environment variables are required for --mail-domain provisioning.",
    );
  }

  // 1. Resolve & verify zone ownership
  let zone = null;
  if (zoneIdOverride) {
    const zRes = await cfApi(apiToken, "GET", `/zones/${encodeURIComponent(zoneIdOverride)}`);
    zone = zRes.result;
  } else {
    const q = new URLSearchParams({ name: normalizedDomain, "account.id": accountId });
    const zRes = await cfApi(apiToken, "GET", `/zones?${q.toString()}`);
    zone = Array.isArray(zRes.result)
      ? zRes.result.find((z) => String(z.name || "").toLowerCase() === normalizedDomain)
      : null;
  }
  if (!zone?.id) {
    throw new Error(`Cloudflare zone "${normalizedDomain}" was not found in account ${accountId}.`);
  }
  if (String(zone.name || "").toLowerCase() !== normalizedDomain) {
    throw new Error(`Zone ${zone.id} belongs to "${zone.name}", not "${normalizedDomain}".`);
  }
  if (zone.account?.id && zone.account.id !== accountId) {
    throw new Error(`Zone ${zone.id} belongs to account ${zone.account.id}, not ${accountId}.`);
  }

  // 2. Fetch existing DNS records (paginated)
  const records = [];
  for (let page = 1; page <= 20; page += 1) {
    const res = await cfApi(
      apiToken,
      "GET",
      `/zones/${encodeURIComponent(zone.id)}/dns_records?per_page=100&page=${page}`,
    );
    if (Array.isArray(res.result)) records.push(...res.result);
    const totalPages = Number(res.result_info?.total_pages ?? 1);
    if (page >= totalPages) break;
  }

  // 3. Check for conflicting pre-existing non-Cloudflare MX records
  const conflictingMx = records.filter(
    (r) =>
      String(r.type || "").toUpperCase() === "MX" &&
      String(r.name || "").toLowerCase() === normalizedDomain &&
      !isCloudflareMxContent(r.content),
  );
  if (conflictingMx.length > 0) {
    const expectedHash = computeMxConflictHash(conflictingMx);
    if (!ackConflictHash || ackConflictHash !== expectedHash) {
      console.error(
        `\n[conflict] Refusing to overwrite ${conflictingMx.length} existing non-Cloudflare MX record(s) on ${normalizedDomain}:`,
      );
      for (const rec of conflictingMx) {
        console.error(`  - MX ${rec.priority ?? ""} ${rec.content} (id=${rec.id})`);
      }
      console.error(
        `\nTo confirm replacing these MX records with Cloudflare Email Routing, re-run with:\n  --acknowledge-mx-conflict ${expectedHash}\n`,
      );
      process.exit(2);
    }
  }

  // 4. Upsert SPF TXT record (merging include:_spf.mx.cloudflare.net if SPF already exists)
  const spfRecords = records.filter(
    (r) =>
      String(r.type || "").toUpperCase() === "TXT" &&
      String(r.name || "").toLowerCase() === normalizedDomain &&
      /^v=spf1(?:\s|$)/i.test(unquoteTxt(r.content)),
  );
  if (spfRecords.length === 0) {
    await cfApi(apiToken, "POST", `/zones/${encodeURIComponent(zone.id)}/dns_records`, {
      type: "TXT",
      name: normalizedDomain,
      content: `v=spf1 ${CF_SPF_INCLUDE} ~all`,
      ttl: 1,
    });
    console.log(`[created] TXT ${normalizedDomain} -> v=spf1 ${CF_SPF_INCLUDE} ~all`);
  } else if (spfRecords.length === 1) {
    const current = unquoteTxt(spfRecords[0].content);
    if (!current.toLowerCase().includes(CF_SPF_INCLUDE)) {
      const merged = /\s[-~?+]all$/i.test(current)
        ? current.replace(/\s([-~?+]all)$/i, ` ${CF_SPF_INCLUDE} $1`)
        : `${current} ${CF_SPF_INCLUDE} ~all`;
      await cfApi(
        apiToken,
        "PUT",
        `/zones/${encodeURIComponent(zone.id)}/dns_records/${encodeURIComponent(spfRecords[0].id)}`,
        { type: "TXT", name: normalizedDomain, content: merged, ttl: spfRecords[0].ttl ?? 1 },
      );
      console.log(`[updated] TXT ${normalizedDomain} -> ${merged}`);
    } else {
      console.log(`[ok] SPF TXT on ${normalizedDomain} already includes ${CF_SPF_INCLUDE}`);
    }
  } else {
    console.warn(
      `[warn] Multiple SPF TXT records found on ${normalizedDomain}; skipping SPF mutation to avoid breaking RFC 7208.`,
    );
  }

  // 5. Upsert DMARC TXT record if missing
  const dmarcName = `_dmarc.${normalizedDomain}`;
  const hasDmarc = records.some(
    (r) =>
      String(r.type || "").toUpperCase() === "TXT" &&
      String(r.name || "").toLowerCase() === dmarcName &&
      /^v=dmarc1(?:\s*;|\s|$)/i.test(unquoteTxt(r.content)),
  );
  if (!hasDmarc) {
    const dmarcContent = `v=DMARC1; p=quarantine; rua=mailto:dmarc@${normalizedDomain}`;
    await cfApi(apiToken, "POST", `/zones/${encodeURIComponent(zone.id)}/dns_records`, {
      type: "TXT",
      name: dmarcName,
      content: dmarcContent,
      ttl: 1,
    });
    console.log(`[created] TXT ${dmarcName} -> ${dmarcContent}`);
  } else {
    console.log(`[ok] DMARC TXT on ${dmarcName} already exists`);
  }

  // 6. Enable Cloudflare Email Routing FIRST, then remove acknowledged conflicting MX, then wire catch-all -> Worker
  await cfApi(apiToken, "POST", `/zones/${encodeURIComponent(zone.id)}/email/routing/enable`, {});
  console.log(`[ok] Cloudflare Email Routing enabled on ${normalizedDomain}`);

  for (const conflictRec of conflictingMx) {
    if (!conflictRec.id) continue;
    await cfApi(
      apiToken,
      "DELETE",
      `/zones/${encodeURIComponent(zone.id)}/dns_records/${encodeURIComponent(conflictRec.id)}`,
    );
    console.log(`[deleted] Conflicting MX ${conflictRec.content} (id=${conflictRec.id})`);
  }

  await cfApi(
    apiToken,
    "PUT",
    `/zones/${encodeURIComponent(zone.id)}/email/routing/rules/catch_all`,
    {
      actions: [{ type: "worker", value: [workerName] }],
      enabled: true,
      matchers: [{ type: "all" }],
      name: "Route inbound email to Cockpit Tower Worker",
    },
  );
  console.log(
    `[ok] Email Routing catch-all configured: *@${normalizedDomain} -> Worker "${workerName}"`,
  );
}

function extractRealtimeAppsList(json) {
  if (Array.isArray(json?.data)) return json.data;
  if (Array.isArray(json?.result)) return json.result;
  if (Array.isArray(json?.data?.apps)) return json.data.apps;
  if (Array.isArray(json?.result?.apps)) return json.result.apps;
  if (Array.isArray(json?.apps)) return json.apps;
  return [];
}

function extractRealtimeAppObject(json) {
  const candidates = [
    json?.data?.app,
    json?.result?.app,
    json?.app,
    json?.data,
    json?.result,
    json,
  ];
  for (const candidate of candidates) {
    if (
      candidate &&
      typeof candidate === "object" &&
      !Array.isArray(candidate) &&
      typeof candidate.id === "string" &&
      candidate.id.trim()
    ) {
      return candidate;
    }
  }
  return null;
}

function readRuntimeEnv(name) {
  const value = process.env[name];
  return typeof value === "string" ? value.trim() : "";
}

function writeGitHubOutput(key, value) {
  const outputPath = readRuntimeEnv("GITHUB_OUTPUT");
  if (!outputPath || !value) return;
  if (/[\r\n]/.test(value)) {
    throw new Error(`Refusing to write multiline value to GITHUB_OUTPUT for key "${key}"`);
  }
  appendFileSync(outputPath, `${key}=${value}\n`, "utf8");
}

function maskRealtimeId(id) {
  return id.length > 8 ? `${id.slice(0, 8)}...` : id;
}

async function ensureRealtimeKitApp(accountId, apiToken, appName, options = {}) {
  const normalizedAppName = (appName ?? "").trim() || "Cockpit Tower";
  const workerName = (options.workerName ?? "").trim();
  const dryRun = Boolean(options.dryRun);

  if (dryRun) {
    console.log(
      `[dry-run] Would ensure Cloudflare RealtimeKit app "${normalizedAppName}" via Cloudflare API v4`,
    );
    return null;
  }

  const trimmedAccountId = (accountId ?? "").trim();
  const trimmedToken = (apiToken ?? "").trim();
  if (!trimmedAccountId || !trimmedToken) {
    console.warn(
      "[warn] Skipping Cloudflare RealtimeKit app auto-provisioning: CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN are not set.",
    );
    return null;
  }

  const endpoint = `${CF_API_BASE}/accounts/${encodeURIComponent(trimmedAccountId)}/realtime/kit/apps`;
  const headers = {
    Authorization: `Bearer ${trimmedToken}`,
    "Content-Type": "application/json",
  };

  let listRes;
  try {
    listRes = await fetch(endpoint, { method: "GET", headers });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    console.warn(
      `[warn] Skipping Cloudflare RealtimeKit app auto-provisioning due to network error: ${detail}`,
    );
    return null;
  }

  if (listRes.status === 401 || listRes.status === 403) {
    console.warn(
      `[warn] Cloudflare RealtimeKit app auto-provisioning skipped (HTTP ${listRes.status}). Add "Account -> Realtime Admin: Edit" (or "Realtime: Edit") permission to CLOUDFLARE_API_TOKEN to enable automatic video meeting setup.`,
    );
    return null;
  }

  const listJson = await listRes.json().catch(() => null);
  if (!listRes.ok) {
    const errText = Array.isArray(listJson?.errors)
      ? listJson.errors.map((e) => e.message || String(e.code || "error")).join("; ")
      : `HTTP ${listRes.status}`;
    throw new Error(`Cloudflare RealtimeKit app lookup failed: ${errText}`);
  }

  const apps = extractRealtimeAppsList(listJson);
  const desiredLower = normalizedAppName.toLowerCase();
  const workerLower = workerName.toLowerCase();
  const envAppId = readRuntimeEnv("CF_REALTIME_APP_ID");

  const matched =
    apps.find(
      (app) =>
        app &&
        typeof app === "object" &&
        typeof app.name === "string" &&
        app.name.trim().toLowerCase() === desiredLower,
    ) ||
    (workerLower
      ? apps.find(
          (app) =>
            app &&
            typeof app === "object" &&
            typeof app.name === "string" &&
            app.name.trim().toLowerCase() === workerLower,
        )
      : null) ||
    (envAppId
      ? apps.find(
          (app) =>
            app &&
            typeof app === "object" &&
            typeof app.id === "string" &&
            app.id.trim() === envAppId,
        )
      : null);

  if (matched && typeof matched.id === "string" && matched.id.trim()) {
    const appId = matched.id.trim();
    const resolvedName =
      typeof matched.name === "string" && matched.name.trim()
        ? matched.name.trim()
        : normalizedAppName;
    writeGitHubOutput("realtime_app_id", appId);
    console.log(
      `[ok] Cloudflare RealtimeKit app ready: "${resolvedName}" (id=${maskRealtimeId(appId)})`,
    );
    return { id: appId, name: resolvedName, status: "exists" };
  }

  let createRes;
  try {
    createRes = await fetch(endpoint, {
      method: "POST",
      headers,
      body: JSON.stringify({ name: normalizedAppName }),
    });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    console.warn(
      `[warn] Skipping Cloudflare RealtimeKit app creation due to network error: ${detail}`,
    );
    return null;
  }

  if (createRes.status === 401 || createRes.status === 403) {
    console.warn(
      `[warn] Cloudflare RealtimeKit app creation skipped (HTTP ${createRes.status}). Add "Account -> Realtime Admin: Edit" (or "Realtime: Edit") permission to CLOUDFLARE_API_TOKEN to enable automatic video meeting setup.`,
    );
    return null;
  }

  const createJson = await createRes.json().catch(() => null);
  if (!createRes.ok) {
    const errText = Array.isArray(createJson?.errors)
      ? createJson.errors.map((e) => e.message || String(e.code || "error")).join("; ")
      : `HTTP ${createRes.status}`;
    throw new Error(`Cloudflare RealtimeKit app creation failed: ${errText}`);
  }

  const createdApp = extractRealtimeAppObject(createJson);
  const createdId = typeof createdApp?.id === "string" ? createdApp.id.trim() : "";
  if (!createdId) {
    throw new Error("Cloudflare RealtimeKit app creation response did not include an app id");
  }

  const createdName =
    typeof createdApp?.name === "string" && createdApp.name.trim()
      ? createdApp.name.trim()
      : normalizedAppName;
  writeGitHubOutput("realtime_app_id", createdId);
  console.log(
    `[created] Cloudflare RealtimeKit app created: "${createdName}" (id=${maskRealtimeId(createdId)})`,
  );
  return { id: createdId, name: createdName, status: "created" };
}

const OVERRIDE_PREFIX = parseCliPrefix(process.argv);
const MAIL_DOMAIN = parseCliFlag(process.argv, "--mail-domain");
const MAIL_ZONE_ID = parseCliFlag(process.argv, "--mail-zone-id");
const ACK_MX_CONFLICT = parseCliFlag(process.argv, "--acknowledge-mx-conflict");
const RESOURCES = OVERRIDE_PREFIX
  ? buildPrefixedResources(OVERRIDE_PREFIX)
  : loadResourcesFromWranglerConfig();
const WORKER_NAME = parseCliFlag(process.argv, "--worker-name") || RESOURCES.workerName;

if (!MAIL_ONLY) {
  console.log(
    `Provisioning Cloudflare resources (source="${RESOURCES.source}", dryRun=${DRY_RUN}, writeWrangler=${WRITE_WRANGLER})...`,
  );

  for (const dbName of RESOURCES.d1) {
    runWrangler(["d1", "create", dbName], "d1");
  }

  const resolvedD1Databases = resolveD1Uuids(RESOURCES.d1);
  if (resolvedD1Databases.length > 0) {
    console.log("\nResolved Cloudflare D1 database UUID(s):");
    for (const [idx, entry] of resolvedD1Databases.entries()) {
      if (idx === 0) {
        console.log(`CF_D1_DATABASE_ID=${entry.uuid}`);
      } else {
        console.log(`# ${entry.dbName}: ${entry.uuid}`);
      }
      if (WRITE_WRANGLER) {
        updateWranglerD1DatabaseId(WRANGLER_CONFIG_PATH, entry.dbName, entry.uuid);
      }
    }
  }

  for (const bucket of RESOURCES.r2) {
    runWrangler(["r2", "bucket", "create", bucket], "r2");
  }
  for (const queue of RESOURCES.queues) {
    runWrangler(["queues", "create", queue], "queues");
  }

  const wranglerQueuesBlock = {
    queues: {
      producers: RESOURCES.queueBindings.map(({ binding, queue }) => ({ binding, queue })),
      consumers: RESOURCES.queueBindings.map(({ queue, deadLetterQueue, maxRetries }) => ({
        queue,
        dead_letter_queue: deadLetterQueue,
        max_retries: maxRetries,
      })),
    },
  };

  console.log("\nCloudflare Queue bindings (synced with apps/web/wrangler.jsonc):");
  console.log(JSON.stringify(wranglerQueuesBlock, null, 2));

  const realtimeAppName = readRuntimeEnv("TOWER_APP_NAME") || "Cockpit Tower";
  await ensureRealtimeKitApp(
    process.env.CLOUDFLARE_ACCOUNT_ID ?? "",
    process.env.CLOUDFLARE_API_TOKEN ?? "",
    realtimeAppName,
    {
      workerName: WORKER_NAME,
      dryRun: DRY_RUN,
    },
  );
}

if (MAIL_DOMAIN) {
  await provisionPrimaryMailDomain({
    domain: MAIL_DOMAIN,
    zoneIdOverride: MAIL_ZONE_ID,
    workerName: WORKER_NAME,
    ackConflictHash: ACK_MX_CONFLICT,
    dryRun: DRY_RUN,
  });
} else if (MAIL_ONLY) {
  throw new Error("--mail-only requires --mail-domain <domain>");
}

console.log("\nProvisioning pass complete.");
