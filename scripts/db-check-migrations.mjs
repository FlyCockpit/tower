#!/usr/bin/env node
/**
 * Template-Grade CI Migration Safety Gate for FlyCockpit/tower.
 *
 * Zero external dependencies — uses Node 26 built-in `node:sqlite` (`DatabaseSync`).
 *
 * Checks:
 *  1. Core (and custom) migration files exist, follow `NNNN_*.sql` strict ordering, and are non-empty.
 *  2. `packages/db/migrations/core/0001_init.sql` matches `INITIAL_SCHEMA_SQL` in `packages/db/src/schema-sql.ts` byte-for-byte.
 *  3. Strict Two-Track Namespace Separation (`core` vs `custom_*`, with explicit `custom_metadata_json` escape hatch).
 *  4. Destructive DDL Guard (`DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, `DELETE FROM` require `-- allow-destructive: <reason>`).
 *  5. Live Client-Fork Upgrade Simulation in in-memory `node:sqlite`, plus real `core` + `custom` application verification.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { MIGRATIONS_LEDGER_TABLE_SQL, splitSqlStatements } from "../packages/db/src/migrations.ts";
import { CORE_MIGRATIONS, INITIAL_SCHEMA_SQL } from "../packages/db/src/schema-sql.ts";

const ROOT = resolve(import.meta.dirname, "..");
const LEGACY_MIGRATIONS_DIR = join(ROOT, "packages", "db", "migrations");
const CORE_DIR = join(ROOT, "packages", "db", "migrations", "core");
const CUSTOM_DIR = join(ROOT, "custom", "migrations");

const FILENAME_RE = /^(\d{4})_[a-z0-9][a-z0-9_]*\.sql$/;
const ALLOWED_CORE_CUSTOM_COLUMNS = new Set(["custom_metadata_json"]);

const errors = [];

function compareAscii(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function sha256Hex(sql) {
  return createHash("sha256").update(Buffer.from(sql, "utf8")).digest("hex");
}

function stripIdentifierQuotes(ident) {
  const trimmed = ident.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("`") && trimmed.endsWith("`")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

/**
 * Replaces comments and string literals with spaces while preserving line breaks
 * so line numbers remain 100% accurate for destructive-DDL diagnostics.
 */
function maskCommentsAndStringsPreservingLines(sql) {
  let out = "";
  const len = sql.length;
  let i = 0;

  while (i < len) {
    const ch = sql[i];
    const next = i + 1 < len ? sql[i + 1] : "";

    if (ch === "-" && next === "-") {
      out += "  ";
      i += 2;
      while (i < len && sql[i] !== "\n") {
        out += " ";
        i++;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      out += "  ";
      i += 2;
      while (i < len) {
        if (sql[i] === "*" && i + 1 < len && sql[i + 1] === "/") {
          out += "  ";
          i += 2;
          break;
        }
        out += sql[i] === "\n" ? "\n" : " ";
        i++;
      }
      continue;
    }

    if (ch === "'") {
      out += " ";
      i++;
      while (i < len) {
        const c = sql[i];
        out += c === "\n" ? "\n" : " ";
        i++;
        if (c === "'") {
          if (i < len && sql[i] === "'") {
            out += " ";
            i++;
          } else {
            break;
          }
        }
      }
      continue;
    }

    out += ch;
    i++;
  }

  return out;
}

function loadTrackMigrations(dir, track) {
  if (!existsSync(dir)) return [];
  const names = readdirSync(dir)
    .filter((name) => name.endsWith(".sql"))
    .sort(compareAscii);

  return names.map((filename) => {
    const fullPath = join(dir, filename);
    const sql = readFileSync(fullPath, "utf8");
    return {
      id: `${track}:${filename}`,
      track,
      filename,
      fullPath,
      relativePath: relative(ROOT, fullPath),
      sql,
    };
  });
}

function validateTrackOrdering(entries, track, requireNonEmptyDir) {
  if (requireNonEmptyDir && entries.length === 0) {
    errors.push(`[Check 1] No ${track} migration files found.`);
    return;
  }

  let prevPrefix = 0;
  for (const entry of entries) {
    const match = FILENAME_RE.exec(entry.filename);
    if (!match) {
      errors.push(
        `[Check 1] Invalid migration filename "${entry.relativePath}": expected NNNN_snake_case.sql (e.g. 0001_init.sql).`,
      );
      continue;
    }

    const num = Number(match[1]);
    if (num <= prevPrefix) {
      errors.push(
        `[Check 1] Migration prefix out of order or duplicated in "${entry.relativePath}": prefix ${match[1]} must be strictly greater than ${String(prevPrefix).padStart(4, "0")}.`,
      );
    }
    prevPrefix = num;

    const stmts = splitSqlStatements(entry.sql);
    if (stmts.length === 0) {
      errors.push(`[Check 1] Migration file "${entry.relativePath}" contains no SQL statements.`);
    }
  }
}

function validateCoreNamespaceStatements(entry, outErrors) {
  const stmts = splitSqlStatements(entry.sql);
  for (const stmt of stmts) {
    const createTable =
      /^CREATE\s+(?:(?:TEMP|TEMPORARY)\s+)?(?:VIRTUAL\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+)/i.exec(
        stmt,
      );
    if (createTable) {
      const name = stripIdentifierQuotes(createTable[1]).toLowerCase();
      if (name.startsWith("custom_")) {
        outErrors.push(
          `[Check 3] Core migration "${entry.relativePath}" must not create custom_* table "${name}".`,
        );
      }
      continue;
    }

    const createIndex = /^CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+)/i.exec(
      stmt,
    );
    if (createIndex) {
      const name = stripIdentifierQuotes(createIndex[1]).toLowerCase();
      if (name.startsWith("custom_") || name.startsWith("idx_custom_")) {
        outErrors.push(
          `[Check 3] Core migration "${entry.relativePath}" must not create custom_* index "${name}".`,
        );
      }
      continue;
    }

    const createTrigger =
      /^CREATE\s+(?:(?:TEMP|TEMPORARY)\s+)?TRIGGER\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+)/i.exec(
        stmt,
      );
    if (createTrigger) {
      const name = stripIdentifierQuotes(createTrigger[1]).toLowerCase();
      if (name.startsWith("custom_") || name.startsWith("trg_custom_")) {
        outErrors.push(
          `[Check 3] Core migration "${entry.relativePath}" must not create custom_* trigger "${name}".`,
        );
      }
      continue;
    }

    const alterAddCol = /^ALTER\s+TABLE\s+([^\s]+)\s+ADD\s+(?:COLUMN\s+)?([^\s]+)/i.exec(stmt);
    if (alterAddCol) {
      const colName = stripIdentifierQuotes(alterAddCol[2]).toLowerCase();
      if (colName.startsWith("custom_") && !ALLOWED_CORE_CUSTOM_COLUMNS.has(colName)) {
        outErrors.push(
          `[Check 3] Core migration "${entry.relativePath}" must not add custom_* column "${colName}" (only "custom_metadata_json" is permitted on core).`,
        );
      }
    }
  }
}

function validateCustomNamespaceStatements(entry, outErrors) {
  const stmts = splitSqlStatements(entry.sql);
  for (const stmt of stmts) {
    if (/^PRAGMA\b/i.test(stmt)) {
      continue;
    }

    const createTable =
      /^CREATE\s+(?:(?:TEMP|TEMPORARY)\s+)?(?:VIRTUAL\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+)/i.exec(
        stmt,
      );
    if (createTable) {
      const tableName = stripIdentifierQuotes(createTable[1]).toLowerCase();
      if (!tableName.startsWith("custom_")) {
        outErrors.push(
          `[Check 3] Custom migration "${entry.relativePath}" may only create custom_* tables; found "${tableName}".`,
        );
      }
      continue;
    }

    const createIndex = /^CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+)/i.exec(
      stmt,
    );
    if (createIndex) {
      const indexName = stripIdentifierQuotes(createIndex[1]).toLowerCase();
      if (!indexName.startsWith("custom_") && !indexName.startsWith("idx_custom_")) {
        outErrors.push(
          `[Check 3] Custom migration "${entry.relativePath}" may only create custom_* or idx_custom_* indexes; found "${indexName}".`,
        );
      }
      continue;
    }

    const createTrigger =
      /^CREATE\s+(?:(?:TEMP|TEMPORARY)\s+)?TRIGGER\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+)/i.exec(
        stmt,
      );
    if (createTrigger) {
      const triggerName = stripIdentifierQuotes(createTrigger[1]).toLowerCase();
      if (!triggerName.startsWith("custom_") && !triggerName.startsWith("trg_custom_")) {
        outErrors.push(
          `[Check 3] Custom migration "${entry.relativePath}" may only create custom_* or trg_custom_* triggers; found "${triggerName}".`,
        );
      }
      continue;
    }

    const alterTable = /^ALTER\s+TABLE\s+([^\s]+)\s+([\s\S]+)$/i.exec(stmt);
    if (alterTable) {
      const tableName = stripIdentifierQuotes(alterTable[1]).toLowerCase();
      const alterRest = alterTable[2].trim();

      if (tableName === "_tower_migrations") {
        outErrors.push(
          `[Check 3] Custom migration "${entry.relativePath}" must never alter _tower_migrations.`,
        );
        continue;
      }

      const addCol = /^ADD\s+(?:COLUMN\s+)?([^\s]+)/i.exec(alterRest);
      if (addCol) {
        const colName = stripIdentifierQuotes(addCol[1]).toLowerCase();
        if (!tableName.startsWith("custom_") && !colName.startsWith("custom_")) {
          outErrors.push(
            `[Check 3] Custom migration "${entry.relativePath}" may only ADD COLUMN custom_* on core table "${tableName}"; found column "${colName}".`,
          );
        }
        continue;
      }

      if (!tableName.startsWith("custom_")) {
        outErrors.push(
          `[Check 3] Custom migration "${entry.relativePath}" must not alter/drop/rename core table "${tableName}" (only ALTER TABLE ... ADD COLUMN custom_* is permitted).`,
        );
      }
      continue;
    }

    const dropObj = /^DROP\s+(TABLE|INDEX|TRIGGER)\s+(?:IF\s+EXISTS\s+)?([^\s;]+)/i.exec(stmt);
    if (dropObj) {
      const kind = dropObj[1].toUpperCase();
      const target = stripIdentifierQuotes(dropObj[2]).toLowerCase();
      const allowedPrefix =
        kind === "TABLE"
          ? target.startsWith("custom_")
          : kind === "INDEX"
            ? target.startsWith("custom_") || target.startsWith("idx_custom_")
            : target.startsWith("custom_") || target.startsWith("trg_custom_");
      if (!allowedPrefix) {
        outErrors.push(
          `[Check 3] Custom migration "${entry.relativePath}" must not DROP core ${kind} "${target}".`,
        );
      }
      continue;
    }

    const dml =
      /^(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|UPDATE(?:\s+OR\s+\w+)?|DELETE\s+FROM)\s+([^\s(]+)/i.exec(
        stmt,
      );
    if (dml) {
      const target = stripIdentifierQuotes(dml[1]).toLowerCase();
      if (!target.startsWith("custom_")) {
        outErrors.push(
          `[Check 3] Custom migration "${entry.relativePath}" must not mutate core table "${target}".`,
        );
      }
      continue;
    }

    outErrors.push(
      `[Check 3] Custom migration "${entry.relativePath}" contains unsupported statement outside custom_* namespace: ${stmt.slice(0, 80)}`,
    );
  }
}

function validateDestructiveDdl(entry, outErrors) {
  const rawLines = entry.sql.split("\n");
  const masked = maskCommentsAndStringsPreservingLines(entry.sql);
  const maskedLines = masked.split("\n");

  const patterns = [
    { label: "DROP TABLE", re: /\bDROP\s+TABLE\b/i },
    { label: "DROP COLUMN", re: /\bDROP\s+COLUMN\b/i },
    { label: "TRUNCATE", re: /\bTRUNCATE\b/i },
    { label: "DELETE FROM", re: /\bDELETE\s+FROM\b/i },
  ];

  for (let idx = 0; idx < maskedLines.length; idx++) {
    const line = maskedLines[idx];
    for (const pattern of patterns) {
      if (!pattern.re.test(line)) continue;

      // Check current line and immediately preceding contiguous comment/blank lines
      let allowed = false;
      if (/--\s*allow-destructive:\s*\S+/i.test(rawLines[idx] ?? "")) {
        allowed = true;
      } else {
        for (let prev = idx - 1; prev >= 0; prev--) {
          const prevTrimmed = (rawLines[prev] ?? "").trim();
          if (prevTrimmed === "") continue;
          if (prevTrimmed.startsWith("--")) {
            if (/^--\s*allow-destructive:\s*\S+/i.test(prevTrimmed)) {
              allowed = true;
              break;
            }
            continue;
          }
          break;
        }
      }

      if (!allowed) {
        outErrors.push(
          `[Check 4] Destructive SQL "${pattern.label}" in ${entry.relativePath}:${idx + 1} is blocked. Prefix with "-- allow-destructive: <reason>" if intentional.`,
        );
      }
    }
  }
}

function applyMigrationsInSqlite(sqlite, entries) {
  sqlite.exec("PRAGMA foreign_keys = ON;");
  sqlite.exec(MIGRATIONS_LEDGER_TABLE_SQL);

  const existingRows = sqlite
    .prepare("SELECT id, track, filename, checksum, applied_at FROM _tower_migrations")
    .all();
  const existingById = new Map(existingRows.map((row) => [String(row.id), row]));

  const ordered = [
    ...entries
      .filter((e) => e.track === "core")
      .sort((a, b) => compareAscii(a.filename, b.filename)),
    ...entries
      .filter((e) => e.track === "custom")
      .sort((a, b) => compareAscii(a.filename, b.filename)),
  ];

  const applied = [];
  const skipped = [];

  for (const entry of ordered) {
    const id = `${entry.track}:${entry.filename}`;
    const checksum = sha256Hex(entry.sql);
    const existing = existingById.get(id);

    if (existing) {
      if (String(existing.checksum) !== checksum) {
        throw new Error(
          `Migration checksum mismatch for ${id}: already applied migration was edited (stored=${existing.checksum}, current=${checksum})`,
        );
      }
      skipped.push(id);
      continue;
    }

    const stmts = splitSqlStatements(entry.sql);
    for (const stmt of stmts) {
      sqlite.exec(stmt);
    }

    const appliedAt = Date.now();
    sqlite
      .prepare(
        "INSERT INTO _tower_migrations (id, track, filename, checksum, applied_at) VALUES (?, ?, ?, ?, ?)",
      )
      .run(id, entry.track, entry.filename, checksum, appliedAt);

    applied.push(id);
    existingById.set(id, {
      id,
      track: entry.track,
      filename: entry.filename,
      checksum,
      applied_at: appliedAt,
    });
  }

  return { applied, skipped };
}

function inspectSqliteSchema(sqlite) {
  const objects = sqlite
    .prepare(
      "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    )
    .all();

  const tables = new Map();
  const indexes = [];
  const triggers = [];

  for (const obj of objects) {
    const type = String(obj.type);
    const name = String(obj.name);
    if (type === "table") {
      // Skip FTS5 internal shadow tables
      if (/^mail_fts_[ab]_(data|idx|content|docsize|config)$/.test(name)) continue;
      const cols = sqlite
        .prepare(`PRAGMA table_info("${name.replaceAll('"', '""')}")`)
        .all()
        .map((c) => String(c.name));
      tables.set(name, cols);
    } else if (type === "index") {
      indexes.push(name);
    } else if (type === "trigger") {
      triggers.push(name);
    }
  }

  return { tables, indexes, triggers };
}

function main() {
  // Check 1: Directory hygiene, filename ordering, non-empty SQL
  if (existsSync(LEGACY_MIGRATIONS_DIR)) {
    const straySql = readdirSync(LEGACY_MIGRATIONS_DIR).filter((name) => name.endsWith(".sql"));
    for (const stray of straySql) {
      errors.push(
        `[Check 1] Stray migration file in legacy directory packages/db/migrations/${stray}. Move core migrations to packages/db/migrations/core/.`,
      );
    }
  }

  const coreEntries = loadTrackMigrations(CORE_DIR, "core");
  const customEntries = loadTrackMigrations(CUSTOM_DIR, "custom");

  validateTrackOrdering(coreEntries, "core", true);
  validateTrackOrdering(customEntries, "custom", false);

  // Check 2: Byte-for-byte sync between packages/db/migrations/core/*.sql and CORE_MIGRATIONS in schema-sql.ts
  const initEntry = coreEntries.find((e) => e.filename === "0001_init.sql");
  if (!initEntry) {
    errors.push(
      "[Check 2] Missing required baseline migration packages/db/migrations/core/0001_init.sql.",
    );
  } else {
    const diskBuf = Buffer.from(initEntry.sql, "utf8");
    const embeddedBuf = Buffer.from(INITIAL_SCHEMA_SQL, "utf8");
    if (Buffer.compare(diskBuf, embeddedBuf) !== 0) {
      errors.push(
        `[Check 2] Byte-for-byte mismatch between packages/db/migrations/core/0001_init.sql (${diskBuf.length} bytes) and INITIAL_SCHEMA_SQL in packages/db/src/schema-sql.ts (${embeddedBuf.length} bytes).`,
      );
    }
  }
  const embeddedByFile = new Map(CORE_MIGRATIONS.map((m) => [m.filename, m.sql]));
  for (const entry of coreEntries) {
    const embedded = embeddedByFile.get(entry.filename);
    if (embedded === undefined) {
      errors.push(
        `[Check 2] Core migration "${entry.relativePath}" is missing from CORE_MIGRATIONS in packages/db/src/schema-sql.ts.`,
      );
      continue;
    }
    if (Buffer.compare(Buffer.from(entry.sql, "utf8"), Buffer.from(embedded, "utf8")) !== 0) {
      errors.push(
        `[Check 2] Byte-for-byte mismatch between ${entry.relativePath} and CORE_MIGRATIONS in packages/db/src/schema-sql.ts.`,
      );
    }
  }

  // Check 3 & Check 4: Static namespace separation & destructive DDL guard
  for (const entry of coreEntries) {
    validateCoreNamespaceStatements(entry, errors);
    validateDestructiveDdl(entry, errors);
  }
  for (const entry of customEntries) {
    validateCustomNamespaceStatements(entry, errors);
    validateDestructiveDdl(entry, errors);
  }

  // Check 5: Live Client-Fork Upgrade Simulation in in-memory node:sqlite
  if (coreEntries.length > 0) {
    const simDb = new DatabaseSync(":memory:");
    try {
      // Step A: Apply all core migrations and verify live schema namespaces + idempotency
      const stepA = applyMigrationsInSqlite(simDb, coreEntries);
      if (stepA.applied.length !== coreEntries.length) {
        errors.push(
          `[Check 5A] Expected ${coreEntries.length} core migrations applied, got ${stepA.applied.length}.`,
        );
      }

      const coreSchema = inspectSqliteSchema(simDb);
      for (const [tableName, cols] of coreSchema.tables.entries()) {
        if (tableName.toLowerCase().startsWith("custom_")) {
          errors.push(`[Check 3/5A] Core schema created forbidden custom_* table "${tableName}".`);
        }
        for (const col of cols) {
          const lowerCol = col.toLowerCase();
          if (lowerCol.startsWith("custom_") && !ALLOWED_CORE_CUSTOM_COLUMNS.has(lowerCol)) {
            errors.push(
              `[Check 3/5A] Core table "${tableName}" defines forbidden custom_* column "${col}".`,
            );
          }
        }
      }

      const idempotentA = applyMigrationsInSqlite(simDb, coreEntries);
      if (idempotentA.applied.length !== 0 || idempotentA.skipped.length !== coreEntries.length) {
        errors.push("[Check 5A] Core migrations are not idempotent on re-run.");
      }

      // Step B: Apply simulated client custom migration
      const simCustom = {
        id: "custom:0001_client_crm.sql",
        track: "custom",
        filename: "0001_client_crm.sql",
        relativePath: "custom/migrations/0001_client_crm.sql (simulated)",
        sql: [
          "ALTER TABLE users ADD COLUMN custom_crm_id TEXT;",
          "CREATE TABLE custom_client_notes (",
          "  id TEXT PRIMARY KEY,",
          "  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,",
          "  note TEXT NOT NULL",
          ");",
        ].join("\n"),
      };
      validateCustomNamespaceStatements(simCustom, errors);
      validateDestructiveDdl(simCustom, errors);

      const stepB = applyMigrationsInSqlite(simDb, [...coreEntries, simCustom]);
      if (stepB.applied.length !== 1 || stepB.applied[0] !== "custom:0001_client_crm.sql") {
        errors.push(
          `[Check 5B] Expected only custom:0001_client_crm.sql to apply, got: ${JSON.stringify(stepB.applied)}`,
        );
      }

      // Step C: Insert fixture user + custom client note
      const now = "2026-11-28T22:00:00.000Z";
      simDb
        .prepare(
          "INSERT INTO users (id, email, display_name, custom_metadata_json, custom_crm_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .run(
          "usr_sim_1",
          "sim@client.example",
          "Simulated Client User",
          '{"crm":"salesforce"}',
          "crm_9001",
          now,
          now,
        );
      simDb
        .prepare("INSERT INTO custom_client_notes (id, user_id, note) VALUES (?, ?, ?)")
        .run("note_sim_1", "usr_sim_1", "Client data must survive upstream core upgrades");

      // Step D: Apply simulated future upstream core migration
      const simUpstream = {
        id: "core:9999_simulated_upstream.sql",
        track: "core",
        filename: "9999_simulated_upstream.sql",
        relativePath: "packages/db/migrations/core/9999_simulated_upstream.sql (simulated)",
        sql: "ALTER TABLE users ADD COLUMN upstream_sim_flag INTEGER NOT NULL DEFAULT 0;",
      };
      validateCoreNamespaceStatements(simUpstream, errors);
      validateDestructiveDdl(simUpstream, errors);

      const stepD = applyMigrationsInSqlite(simDb, [...coreEntries, simUpstream, simCustom]);
      if (stepD.applied.length !== 1 || stepD.applied[0] !== "core:9999_simulated_upstream.sql") {
        errors.push(
          `[Check 5D] Expected only core:9999_simulated_upstream.sql to apply, got: ${JSON.stringify(stepD.applied)}`,
        );
      }

      // Step E: Verify fixture user, custom_crm_id, custom_metadata_json, upstream_sim_flag, and custom_client_notes survived
      const userRow = simDb
        .prepare(
          "SELECT id, email, custom_metadata_json, custom_crm_id, upstream_sim_flag FROM users WHERE id = ?",
        )
        .get("usr_sim_1");
      if (
        userRow?.custom_crm_id !== "crm_9001" ||
        userRow?.custom_metadata_json !== '{"crm":"salesforce"}' ||
        Number(userRow?.upstream_sim_flag) !== 0
      ) {
        errors.push(
          `[Check 5E] Fixture user row did not survive simulated upgrade cleanly: ${JSON.stringify(userRow)}`,
        );
      }

      const noteRow = simDb
        .prepare("SELECT id, user_id, note FROM custom_client_notes WHERE id = ?")
        .get("note_sim_1");
      if (
        noteRow?.user_id !== "usr_sim_1" ||
        noteRow?.note !== "Client data must survive upstream core upgrades"
      ) {
        errors.push(
          `[Check 5E] Fixture custom_client_notes row did not survive simulated upgrade cleanly: ${JSON.stringify(noteRow)}`,
        );
      }
    } catch (err) {
      errors.push(
        `[Check 5] Client-fork upgrade simulation failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      simDb.close();
    }

    // Step F: Apply real core + real custom migrations on a clean database and verify live schema diff
    const realDb = new DatabaseSync(":memory:");
    try {
      applyMigrationsInSqlite(realDb, coreEntries);
      const beforeCustom = inspectSqliteSchema(realDb);

      if (customEntries.length > 0) {
        applyMigrationsInSqlite(realDb, [...coreEntries, ...customEntries]);
        const afterCustom = inspectSqliteSchema(realDb);

        for (const [tableName, cols] of afterCustom.tables.entries()) {
          if (!beforeCustom.tables.has(tableName)) {
            if (!tableName.toLowerCase().startsWith("custom_")) {
              errors.push(
                `[Check 5F] Real custom migrations created non-custom table "${tableName}".`,
              );
            }
          } else {
            const beforeCols = new Set(beforeCustom.tables.get(tableName));
            for (const col of cols) {
              if (!beforeCols.has(col) && !col.toLowerCase().startsWith("custom_")) {
                errors.push(
                  `[Check 5F] Real custom migrations added non-custom column "${col}" to core table "${tableName}".`,
                );
              }
            }
          }
        }
      }
    } catch (err) {
      errors.push(
        `[Check 5F] Applying real core + custom migrations failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      realDb.close();
    }
  }

  if (errors.length > 0) {
    console.error(
      `D1 migration safety checks FAILED (${errors.length} issue${errors.length === 1 ? "" : "s"}):\n${errors.map((e) => `  - ${e}`).join("\n")}`,
    );
    process.exit(1);
  }

  console.log(
    `All D1 two-track migration safety checks passed (core=${coreEntries.length}, custom=${customEntries.length}, byte-sync=OK, namespace=OK, destructive-guard=OK, client-fork-upgrade-sim=OK).`,
  );
}

main();
