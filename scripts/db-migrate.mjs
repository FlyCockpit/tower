#!/usr/bin/env node
/**
 * Two-Track Namespaced D1 Migration Runner for FlyCockpit/tower.
 *
 * Applies `packages/db/migrations/core/*.sql` in lexical order followed by
 * `custom/migrations/*.sql` in lexical order, tracking SHA-256 checksums in
 * `_tower_migrations` and failing closed on any checksum mismatch.
 *
 * Usage:
 *   node scripts/db-migrate.mjs [--local | --remote] [--dry-run] [--db TOWER_DB] [--config apps/web/wrangler.jsonc]
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";

const ROOT = resolve(import.meta.dirname, "..");
const CORE_DIR = join(ROOT, "packages", "db", "migrations", "core");
const CUSTOM_DIR = join(ROOT, "custom", "migrations");

const LEDGER_DDL = [
  "CREATE TABLE IF NOT EXISTS _tower_migrations (",
  "  id TEXT PRIMARY KEY,",
  "  track TEXT NOT NULL CHECK (track IN ('core', 'custom')),",
  "  filename TEXT NOT NULL,",
  "  checksum TEXT NOT NULL,",
  "  applied_at INTEGER NOT NULL",
  ");",
].join("\n");

function compareAscii(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function sha256Hex(content) {
  return createHash("sha256").update(Buffer.from(content, "utf8")).digest("hex");
}

function sqlStringLiteral(value) {
  return `'${String(value).replaceAll("'", "''")}'`;
}

function printUsage() {
  console.log(`Usage: node scripts/db-migrate.mjs [options]

Options:
  --local            Target local Wrangler D1 database (default)
  --remote           Target remote Cloudflare D1 database
  --dry-run          Verify checksums and print pending migrations without applying
  --db <name>        D1 binding or database name (default: TOWER_DB)
  --config <path>    Path to Wrangler config (default: apps/web/wrangler.jsonc)
  -h, --help         Show this help message`);
}

function parseArgs(argv) {
  let target = null;
  let dryRun = false;
  let dbName = "TOWER_DB";
  let configPath = "apps/web/wrangler.jsonc";

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      printUsage();
      process.exit(0);
    } else if (arg === "--local") {
      if (target === "remote") {
        throw new Error("Cannot combine --local and --remote.");
      }
      target = "local";
    } else if (arg === "--remote") {
      if (target === "local") {
        throw new Error("Cannot combine --local and --remote.");
      }
      target = "remote";
    } else if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg === "--db") {
      const next = argv[++i];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --db.");
      }
      dbName = next;
    } else if (arg === "--config") {
      const next = argv[++i];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --config.");
      }
      configPath = next;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  return {
    target: target ?? "local",
    dryRun,
    dbName,
    configPath: resolve(ROOT, configPath),
  };
}

function loadTrackFiles(dir, track) {
  if (!existsSync(dir)) return [];
  const files = readdirSync(dir)
    .filter((name) => name.endsWith(".sql"))
    .sort(compareAscii);

  return files.map((filename) => {
    if (!/^[A-Za-z0-9._-]+\.sql$/.test(filename)) {
      throw new Error(`Invalid migration filename in ${track} track: ${filename}`);
    }
    const fullPath = join(dir, filename);
    const sql = readFileSync(fullPath, "utf8");
    const checksum = sha256Hex(sql);
    return {
      id: `${track}:${filename}`,
      track,
      filename,
      fullPath,
      relativePath: relative(ROOT, fullPath),
      sql,
      checksum,
    };
  });
}

function parseWranglerJsonOutput(stdout) {
  const trimmed = stdout.trim();
  if (!trimmed) return [];
  try {
    return JSON.parse(trimmed);
  } catch {
    const start = trimmed.indexOf("[");
    const end = trimmed.lastIndexOf("]");
    if (start >= 0 && end > start) {
      return JSON.parse(trimmed.slice(start, end + 1));
    }
    throw new Error(`Failed to parse wrangler JSON output:\n${trimmed}`);
  }
}

function runWranglerD1Command(options, sql) {
  const args = [
    "--filter",
    "web",
    "exec",
    "wrangler",
    "d1",
    "execute",
    options.dbName,
    options.target === "remote" ? "--remote" : "--local",
    "--config",
    options.configPath,
    "--yes",
    "--json",
    "--command",
    sql,
  ];
  const stdout = execFileSync("pnpm", args, {
    cwd: ROOT,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  return parseWranglerJsonOutput(stdout);
}

function runWranglerD1File(options, filePath) {
  const args = [
    "--filter",
    "web",
    "exec",
    "wrangler",
    "d1",
    "execute",
    options.dbName,
    options.target === "remote" ? "--remote" : "--local",
    "--config",
    options.configPath,
    "--yes",
    "--file",
    filePath,
  ];
  execFileSync("pnpm", args, {
    cwd: ROOT,
    stdio: "inherit",
  });
}

function extractStderrMessage(err) {
  if (err && typeof err === "object") {
    const stderr = "stderr" in err && err.stderr ? String(err.stderr) : "";
    const stdout = "stdout" in err && err.stdout ? String(err.stdout) : "";
    const msg = "message" in err && err.message ? String(err.message) : "";
    return `${stderr}\n${stdout}\n${msg}`;
  }
  return String(err);
}

function readAppliedLedger(options) {
  const query =
    "SELECT id, track, filename, checksum, applied_at FROM _tower_migrations ORDER BY id ASC;";

  if (!options.dryRun) {
    runWranglerD1Command(options, LEDGER_DDL);
  }

  let parsed;
  try {
    parsed = runWranglerD1Command(options, query);
  } catch (err) {
    const details = extractStderrMessage(err);
    if (options.dryRun && /no such table:\s*_tower_migrations/i.test(details)) {
      return new Map();
    }
    throw new Error(`Failed to query _tower_migrations ledger:\n${details}`);
  }

  const rows = Array.isArray(parsed) && parsed[0]?.results ? parsed[0].results : [];
  const applied = new Map();
  for (const row of rows) {
    applied.set(String(row.id), {
      id: String(row.id),
      track: String(row.track),
      filename: String(row.filename),
      checksum: String(row.checksum),
      appliedAt: Number(row.applied_at),
    });
  }
  return applied;
}

function main() {
  const options = parseArgs(process.argv.slice(2));
  if (!existsSync(options.configPath)) {
    throw new Error(`Wrangler config not found: ${options.configPath}`);
  }

  const coreMigrations = loadTrackFiles(CORE_DIR, "core");
  const customMigrations = loadTrackFiles(CUSTOM_DIR, "custom");
  const allMigrations = [...coreMigrations, ...customMigrations];

  if (coreMigrations.length === 0) {
    throw new Error(`No core migrations found in ${CORE_DIR}`);
  }

  console.log(
    `[db-migrate] target=${options.target} db=${options.dbName} dryRun=${options.dryRun} (core=${coreMigrations.length}, custom=${customMigrations.length})`,
  );

  const appliedMap = readAppliedLedger(options);

  const pending = [];
  let verifiedCount = 0;

  for (const migration of allMigrations) {
    const existing = appliedMap.get(migration.id);
    if (existing) {
      if (existing.checksum !== migration.checksum) {
        throw new Error(
          `Migration checksum mismatch for ${migration.id}: already applied migration was edited (stored=${existing.checksum}, current=${migration.checksum})`,
        );
      }
      verifiedCount++;
      continue;
    }
    pending.push(migration);
  }

  if (options.dryRun) {
    console.log(
      `[db-migrate] dry-run: ${verifiedCount} applied migration(s) verified, ${pending.length} pending.`,
    );
    for (const migration of pending) {
      console.log(
        `  - [pending] ${migration.id} (${migration.relativePath}, sha256=${migration.checksum.slice(0, 12)})`,
      );
    }
    return;
  }

  if (pending.length === 0) {
    console.log(
      `[db-migrate] Database is up to date (${verifiedCount} migration(s) verified, 0 pending).`,
    );
    return;
  }

  for (const migration of pending) {
    console.log(`[db-migrate] Applying ${migration.id} (${migration.relativePath})...`);
    runWranglerD1File(options, migration.fullPath);

    const appliedAt = Date.now();
    const recordSql = `INSERT INTO _tower_migrations (id, track, filename, checksum, applied_at) VALUES (${sqlStringLiteral(migration.id)}, ${sqlStringLiteral(migration.track)}, ${sqlStringLiteral(migration.filename)}, ${sqlStringLiteral(migration.checksum)}, ${appliedAt});`;
    runWranglerD1Command(options, recordSql);
    console.log(
      `[db-migrate] Applied ${migration.id} (sha256=${migration.checksum.slice(0, 12)}).`,
    );
  }

  console.log(
    `[db-migrate] Complete: applied=${pending.length}, verified=${verifiedCount}, total=${allMigrations.length}.`,
  );
}

try {
  main();
} catch (error) {
  console.error(`[db-migrate] ERROR: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
}
