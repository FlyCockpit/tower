import { sha256Hex } from "./utils.ts";

export type MigrationTrack = "core" | "custom";

export interface MigrationEntry {
  track: MigrationTrack;
  filename: string;
  sql: string;
}

export interface AppliedMigrationRecord {
  id: string;
  track: MigrationTrack;
  filename: string;
  checksum: string;
  appliedAt: number;
}

export interface MigrationApplyResult {
  applied: AppliedMigrationRecord[];
  skipped: AppliedMigrationRecord[];
  total: number;
}

export class MigrationChecksumMismatchError extends Error {
  readonly migrationId: string;
  readonly expectedChecksum: string;
  readonly actualChecksum: string;

  constructor(migrationId: string, expectedChecksum: string, actualChecksum: string) {
    super(
      `Migration checksum mismatch for ${migrationId}: already applied migration was edited (stored=${expectedChecksum}, current=${actualChecksum})`,
    );
    this.name = "MigrationChecksumMismatchError";
    this.migrationId = migrationId;
    this.expectedChecksum = expectedChecksum;
    this.actualChecksum = actualChecksum;
  }
}

export const MIGRATIONS_LEDGER_TABLE_SQL = `CREATE TABLE IF NOT EXISTS _tower_migrations (
  id TEXT PRIMARY KEY,
  track TEXT NOT NULL CHECK (track IN ('core', 'custom')),
  filename TEXT NOT NULL,
  checksum TEXT NOT NULL,
  applied_at INTEGER NOT NULL
)`;

function isWordStart(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 95 // _
  );
}

function isWordChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return isWordStart(ch) || (code >= 48 && code <= 57); // 0-9
}

function compareAscii(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Deterministically orders migrations: all `core` entries lexically by filename,
 * followed by all `custom` entries lexically by filename.
 * Rejects duplicate `(track, filename)` keys.
 */
export function sortMigrationEntries(entries: readonly MigrationEntry[]): MigrationEntry[] {
  const seen = new Set<string>();
  const core: MigrationEntry[] = [];
  const custom: MigrationEntry[] = [];

  for (const entry of entries) {
    const id = `${entry.track}:${entry.filename}`;
    if (seen.has(id)) {
      throw new Error(`Duplicate migration entry detected: ${id}`);
    }
    seen.add(id);
    if (entry.track === "core") {
      core.push(entry);
    } else if (entry.track === "custom") {
      custom.push(entry);
    } else {
      throw new Error(`Unsupported migration track: ${String(entry.track)}`);
    }
  }

  core.sort((a, b) => compareAscii(a.filename, b.filename));
  custom.sort((a, b) => compareAscii(a.filename, b.filename));

  return [...core, ...custom];
}

/**
 * Splits a SQLite SQL script into executable statements.
 *
 * Correctly preserves:
 * - `CREATE [TEMP|TEMPORARY] TRIGGER ... BEGIN ... END;` blocks (including nested `CASE ... END` expressions)
 * - Single-quoted string literals (`'...'` with `''` escapes)
 * - Quoted identifiers (`"..."`, `` `...` ``, `[...]`)
 *
 * Strips `--` line comments and `/* ... *\/` block comments outside literals/identifiers
 * so each returned statement begins cleanly with its SQL token and comment-only sections are skipped.
 */
export function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let buf = "";
  let leadingKeywords: string[] = [];
  let isTrigger = false;
  let inTriggerBody = false;
  let triggerBodyClosed = false;
  let caseDepth = 0;

  const resetStatement = () => {
    buf = "";
    leadingKeywords = [];
    isTrigger = false;
    inTriggerBody = false;
    triggerBodyClosed = false;
    caseDepth = 0;
  };

  const len = sql.length;
  let i = 0;

  while (i < len) {
    const ch = sql[i] ?? "";
    const next = i + 1 < len ? (sql[i + 1] ?? "") : "";

    // Single-line comment: -- ... \n
    if (ch === "-" && next === "-") {
      i += 2;
      while (i < len && sql[i] !== "\n") {
        i++;
      }
      if (i < len && sql[i] === "\n") {
        buf += "\n";
        i++;
      }
      continue;
    }

    // Block comment: /* ... */
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < len) {
        if (sql[i] === "*" && i + 1 < len && sql[i + 1] === "/") {
          i += 2;
          break;
        }
        i++;
      }
      buf += " ";
      continue;
    }

    // Single-quoted string literal
    if (ch === "'") {
      buf += ch;
      i++;
      while (i < len) {
        const c = sql[i] ?? "";
        buf += c;
        i++;
        if (c === "'") {
          if (i < len && sql[i] === "'") {
            buf += "'";
            i++;
          } else {
            break;
          }
        }
      }
      continue;
    }

    // Double-quoted identifier
    if (ch === '"') {
      buf += ch;
      i++;
      while (i < len) {
        const c = sql[i] ?? "";
        buf += c;
        i++;
        if (c === '"') {
          if (i < len && sql[i] === '"') {
            buf += '"';
            i++;
          } else {
            break;
          }
        }
      }
      continue;
    }

    // Backtick-quoted identifier
    if (ch === "`") {
      buf += ch;
      i++;
      while (i < len) {
        const c = sql[i] ?? "";
        buf += c;
        i++;
        if (c === "`") {
          if (i < len && sql[i] === "`") {
            buf += "`";
            i++;
          } else {
            break;
          }
        }
      }
      continue;
    }

    // Bracket-quoted identifier: [...]
    if (ch === "[") {
      buf += ch;
      i++;
      while (i < len) {
        const c = sql[i] ?? "";
        buf += c;
        i++;
        if (c === "]") {
          break;
        }
      }
      continue;
    }

    // Identifier / SQL keyword
    if (isWordStart(ch)) {
      const start = i;
      i++;
      while (i < len && isWordChar(sql[i] ?? "")) {
        i++;
      }
      const word = sql.slice(start, i);
      const upper = word.toUpperCase();
      buf += word;

      if (leadingKeywords.length < 3) {
        leadingKeywords.push(upper);
        if (
          leadingKeywords[0] === "CREATE" &&
          (leadingKeywords[1] === "TRIGGER" ||
            ((leadingKeywords[1] === "TEMP" || leadingKeywords[1] === "TEMPORARY") &&
              leadingKeywords[2] === "TRIGGER"))
        ) {
          isTrigger = true;
        }
      }

      if (isTrigger) {
        if (!inTriggerBody && !triggerBodyClosed && upper === "BEGIN") {
          inTriggerBody = true;
        } else if (inTriggerBody) {
          if (upper === "CASE") {
            caseDepth++;
          } else if (upper === "END") {
            if (caseDepth > 0) {
              caseDepth--;
            } else {
              inTriggerBody = false;
              triggerBodyClosed = true;
            }
          }
        }
      }
      continue;
    }

    // Statement terminator
    if (ch === ";" && !inTriggerBody) {
      const trimmed = buf.trim();
      if (trimmed.length > 0) {
        statements.push(trimmed);
      }
      resetStatement();
      i++;
      continue;
    }

    buf += ch;
    i++;
  }

  const trailing = buf.trim();
  if (trailing.length > 0) {
    statements.push(trailing);
  }

  return statements;
}

/**
 * Computes lowercase hex SHA-256 checksum using Web Crypto (`crypto.subtle.digest`).
 * Works identically in Cloudflare Workers (`workerd`) and Node.js 26+.
 */
export async function computeMigrationChecksum(sql: string): Promise<string> {
  return sha256Hex(sql);
}

interface RawLedgerRow {
  id: string;
  track: string;
  filename: string;
  checksum: string;
  applied_at: number;
}

/**
 * Applies Two-Track Namespaced D1 Migrations (`core` then `custom`) with
 * idempotency and fail-closed SHA-256 tamper detection via `_tower_migrations`.
 */
export async function applyTwoTrackMigrations(
  db: D1Database,
  entries: readonly MigrationEntry[],
): Promise<MigrationApplyResult> {
  await db.prepare(MIGRATIONS_LEDGER_TABLE_SQL).run();

  const sorted = sortMigrationEntries(entries);

  const existingResult = await db
    .prepare(
      "SELECT id, track, filename, checksum, applied_at FROM _tower_migrations ORDER BY id ASC",
    )
    .all<RawLedgerRow>();

  const existingById = new Map<string, AppliedMigrationRecord>();
  for (const row of existingResult.results) {
    existingById.set(row.id, {
      id: row.id,
      track: row.track as MigrationTrack,
      filename: row.filename,
      checksum: row.checksum,
      appliedAt: Number(row.applied_at),
    });
  }

  const applied: AppliedMigrationRecord[] = [];
  const skipped: AppliedMigrationRecord[] = [];

  for (const entry of sorted) {
    const id = `${entry.track}:${entry.filename}`;
    const checksum = await computeMigrationChecksum(entry.sql);
    const existing = existingById.get(id);

    if (existing) {
      if (existing.checksum !== checksum) {
        throw new MigrationChecksumMismatchError(id, existing.checksum, checksum);
      }
      skipped.push(existing);
      continue;
    }

    const statements = splitSqlStatements(entry.sql);
    for (const stmt of statements) {
      await db.prepare(stmt).run();
    }

    const appliedAt = Date.now();
    await db
      .prepare(
        "INSERT INTO _tower_migrations (id, track, filename, checksum, applied_at) VALUES (?, ?, ?, ?, ?)",
      )
      .bind(id, entry.track, entry.filename, checksum, appliedAt)
      .run();

    const record: AppliedMigrationRecord = {
      id,
      track: entry.track,
      filename: entry.filename,
      checksum,
      appliedAt,
    };
    applied.push(record);
    existingById.set(id, record);
  }

  return {
    applied,
    skipped,
    total: sorted.length,
  };
}
