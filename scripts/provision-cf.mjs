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
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const WRANGLER_CONFIG_PATH = fileURLToPath(new URL("../apps/web/wrangler.jsonc", import.meta.url));
const DRY_RUN = process.argv.includes("--dry-run");
const WRITE_WRANGLER = process.argv.includes("--write-wrangler");
const PLACEHOLDER_D1_UUID = "00000000-0000-0000-0000-000000000000";

const ALREADY_EXISTS_PATTERNS = {
  d1: /\balready exists\b|\bcode[:\s"]*7502\b|\[code:\s*7502\]/i,
  r2: /\balready exists\b|\bcode[:\s"]*10004\b|\[code:\s*10004\]|\bcode[:\s"]*10007\b|\[code:\s*10007\]/i,
  queues: /\balready exists\b|\bcode[:\s"]*11009\b|\[code:\s*11009\]/i,
};

function parseCliPrefix(argv) {
  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--prefix") {
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        throw new Error("Missing value after --prefix");
      }
      return next.trim();
    }
    if (arg.startsWith("--prefix=")) {
      const val = arg.slice("--prefix=".length).trim();
      if (!val) {
        throw new Error("Empty value for --prefix=");
      }
      return val;
    }
  }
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

const OVERRIDE_PREFIX = parseCliPrefix(process.argv);
const RESOURCES = OVERRIDE_PREFIX
  ? buildPrefixedResources(OVERRIDE_PREFIX)
  : loadResourcesFromWranglerConfig();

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
console.log("\nProvisioning pass complete.");
