import type { DatabaseSync, SQLInputValue, StatementSync } from "node:sqlite";
import { CORE_MIGRATIONS } from "./schema-sql.ts";

interface NodeSqliteModule {
  DatabaseSync: new (location: string) => DatabaseSync;
}

function loadNodeSqlite(): NodeSqliteModule {
  const proc = globalThis.process as
    | (typeof globalThis.process & { getBuiltinModule?: (id: string) => unknown })
    | undefined;
  const mod = proc?.getBuiltinModule?.("node:sqlite") as NodeSqliteModule | undefined;
  if (!mod || typeof mod.DatabaseSync !== "function") {
    throw new Error(
      "LocalD1Database requires Node.js >= 22.5 with built-in node:sqlite (DatabaseSync).",
    );
  }
  return mod;
}

function normalizeParam(value: unknown): SQLInputValue {
  if (value === undefined || value === null) return null;
  if (typeof value === "boolean") return value ? 1 : 0;
  if (typeof value === "number" || typeof value === "string" || typeof value === "bigint") {
    return value;
  }
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  return JSON.stringify(value);
}

function toPlainRow<T>(row: Record<string, unknown>): T {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(row)) {
    out[k] = typeof v === "bigint" ? Number(v) : v;
  }
  return out as T;
}

function buildD1Meta(
  changes: number,
  lastRowId: number,
  duration: number,
  rowsRead: number,
): D1Meta & Record<string, unknown> {
  return {
    duration,
    size_after: 0,
    rows_read: rowsRead,
    rows_written: changes,
    last_row_id: lastRowId,
    changed_db: changes > 0,
    changes,
  };
}

class LocalD1PreparedStatement implements D1PreparedStatement {
  readonly #db: DatabaseSync;
  readonly #sql: string;
  readonly #params: SQLInputValue[];

  constructor(db: DatabaseSync, sql: string, params: SQLInputValue[] = []) {
    this.#db = db;
    this.#sql = sql;
    this.#params = params;
  }

  bind(...values: unknown[]): D1PreparedStatement {
    return new LocalD1PreparedStatement(
      this.#db,
      this.#sql,
      values.map((v) => normalizeParam(v)),
    );
  }

  #prepare(): StatementSync {
    return this.#db.prepare(this.#sql);
  }

  #executeRunSync<T = Record<string, unknown>>(): D1Result<T> {
    const start = performance.now();
    const stmt = this.#prepare();
    const trimmed = this.#sql.trimStart().toUpperCase();
    const returnsRows =
      trimmed.startsWith("SELECT") ||
      trimmed.startsWith("WITH") ||
      trimmed.startsWith("PRAGMA") ||
      /\bRETURNING\b/i.test(this.#sql);

    if (returnsRows) {
      const rawRows = stmt.all(...this.#params) as Record<string, unknown>[];
      const results = rawRows.map((r) => toPlainRow<T>(r));
      const duration = performance.now() - start;
      return {
        results,
        success: true,
        meta: buildD1Meta(0, 0, duration, results.length),
      };
    }

    const info = stmt.run(...this.#params);
    const duration = performance.now() - start;
    const changes = Number(info.changes);
    const lastRowId = Number(info.lastInsertRowid);
    return {
      results: [],
      success: true,
      meta: buildD1Meta(changes, lastRowId, duration, 0),
    };
  }

  /** Internal synchronous runner used by LocalD1Database.batch(). */
  executeSync<T = Record<string, unknown>>(): D1Result<T> {
    return this.#executeRunSync<T>();
  }

  async first<T = unknown>(colName: string): Promise<T | null>;
  async first<T = Record<string, unknown>>(): Promise<T | null>;
  async first<T = unknown>(colName?: string): Promise<T | null> {
    const stmt = this.#prepare();
    const row = stmt.get(...this.#params) as Record<string, unknown> | undefined;
    if (!row) return null;
    const plain = toPlainRow<Record<string, unknown>>(row);
    if (colName !== undefined) {
      if (!(colName in plain)) {
        throw new Error(`Column "${colName}" not found in query result.`);
      }
      return (plain[colName] ?? null) as T | null;
    }
    return plain as T;
  }

  async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    return this.#executeRunSync<T>();
  }

  async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    const start = performance.now();
    const stmt = this.#prepare();
    const rawRows = stmt.all(...this.#params) as Record<string, unknown>[];
    const results = rawRows.map((r) => toPlainRow<T>(r));
    const duration = performance.now() - start;
    return {
      results,
      success: true,
      meta: buildD1Meta(0, 0, duration, results.length),
    };
  }

  async raw<T = unknown[]>(options: { columnNames: true }): Promise<[string[], ...T[]]>;
  async raw<T = unknown[]>(options?: { columnNames?: false }): Promise<T[]>;
  async raw<T = unknown[]>(options?: { columnNames?: boolean }): Promise<T[] | [string[], ...T[]]> {
    const stmt = this.#prepare();
    const rawRows = stmt.all(...this.#params) as Record<string, unknown>[];
    const columns = stmt.columns().map((c) => c.name);
    const rows = rawRows.map((row) => {
      const plain = toPlainRow<Record<string, unknown>>(row);
      return columns.map((col) => plain[col]) as unknown as T;
    });
    if (options?.columnNames) {
      return [columns, ...rows];
    }
    return rows;
  }
}

/**
 * Cloudflare D1Database-compatible wrapper backed by Node.js built-in `node:sqlite` (`DatabaseSync`).
 * Supports real SQLite, FTS5 virtual tables, foreign keys, triggers, and transactional `batch()`.
 */
export class LocalD1Database implements D1Database {
  readonly #sqlite: DatabaseSync;

  constructor(sqlite: DatabaseSync) {
    this.#sqlite = sqlite;
    this.#sqlite.exec("PRAGMA foreign_keys = ON;");
  }

  get rawSqlite(): DatabaseSync {
    return this.#sqlite;
  }

  prepare(query: string): D1PreparedStatement {
    return new LocalD1PreparedStatement(this.#sqlite, query);
  }

  async batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
    const results: D1Result<T>[] = [];
    this.#sqlite.exec("BEGIN");
    try {
      for (const stmt of statements) {
        if (stmt instanceof LocalD1PreparedStatement) {
          results.push(stmt.executeSync<T>());
        } else {
          results.push(await stmt.all<T>());
        }
      }
      this.#sqlite.exec("COMMIT");
      return results;
    } catch (error) {
      try {
        this.#sqlite.exec("ROLLBACK");
      } catch {
        // Ignore rollback failure if transaction was already aborted by a trigger
      }
      throw error;
    }
  }

  async exec(query: string): Promise<D1ExecResult> {
    const start = performance.now();
    this.#sqlite.exec(query);
    const duration = performance.now() - start;
    const count = query
      .split(";")
      .map((s) => s.trim())
      .filter((s) => s.length > 0).length;
    return { count, duration };
  }

  withSession(_constraintOrBookmark?: D1SessionBookmark | D1SessionConstraint): D1DatabaseSession {
    const db = this;
    return {
      prepare(query: string): D1PreparedStatement {
        return db.prepare(query);
      },
      batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
        return db.batch<T>(statements);
      },
      getBookmark(): D1SessionBookmark | null {
        return null;
      },
    };
  }

  async dump(): Promise<ArrayBuffer> {
    throw new Error("LocalD1Database.dump() is not implemented for local SQLite.");
  }

  close(): void {
    this.#sqlite.close();
  }
}

export interface CreateLocalD1Options {
  /** File path or `:memory:` (default `:memory:`). */
  location?: string;
  /** Whether to run `INITIAL_MIGRATION_SQL` immediately (default `false`). */
  migrate?: boolean;
}

/**
 * Synchronously create a `LocalD1Database` backed by Node's built-in `node:sqlite`.
 */
export function createLocalD1Database(options: CreateLocalD1Options = {}): LocalD1Database {
  const { DatabaseSync: SqliteDatabaseSync } = loadNodeSqlite();
  const sqlite = new SqliteDatabaseSync(options.location ?? ":memory:");
  const d1 = new LocalD1Database(sqlite);
  if (options.migrate) {
    for (const migration of CORE_MIGRATIONS) {
      sqlite.exec(migration.sql);
    }
  }
  return d1;
}
