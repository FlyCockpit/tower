import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  applyTwoTrackMigrations,
  computeMigrationChecksum,
  createLocalD1Database,
  INITIAL_SCHEMA_SQL,
  type LocalD1Database,
  MigrationChecksumMismatchError,
  type MigrationEntry,
  sortMigrationEntries,
  splitSqlStatements,
} from "./index.ts";

describe("@tower/db — Two-Track Namespaced D1 Migrations", () => {
  let db: LocalD1Database;

  beforeEach(() => {
    db = createLocalD1Database();
  });

  afterEach(() => {
    db.close();
  });

  it("splits SQL statements while preserving trigger BEGIN...END blocks, nested CASE...END, string literals, and comments", () => {
    const sql = `
      -- Leading comment with fake semicolon;
      CREATE TABLE sample (
        id TEXT PRIMARY KEY,
        note TEXT NOT NULL DEFAULT 'semi; -- not comment /* still string */ ''quoted'' BEGIN END'
      );

      /* Multi-line
         block comment with ; and CREATE TRIGGER
      */
      CREATE TRIGGER IF NOT EXISTS trg_sample_guard
      BEFORE UPDATE ON sample
      BEGIN
        SELECT CASE WHEN NEW.note = '' THEN RAISE(ABORT, 'empty; note') ELSE 1 END;
        SELECT RAISE(ABORT, 'sample is immutable');
      END;

      INSERT/*inline comment*/INTO sample (id, note) VALUES ('row_1', 'ok;done');
      -- Trailing comment only
    `;

    const stmts = splitSqlStatements(sql);
    expect(stmts).toHaveLength(3);
    expect(stmts[0]).toMatch(/^CREATE TABLE sample/);
    expect(stmts[0]).toContain("'semi; -- not comment /* still string */ ''quoted'' BEGIN END'");
    expect(stmts[1]).toMatch(/^CREATE TRIGGER IF NOT EXISTS trg_sample_guard/);
    expect(stmts[1]).toContain("SELECT CASE WHEN NEW.note = ''");
    expect(stmts[1]).toContain("SELECT RAISE(ABORT, 'sample is immutable');");
    expect(stmts[1]).toMatch(/END$/);
    expect(stmts[2]).toBe("INSERT INTO sample (id, note) VALUES ('row_1', 'ok;done')");
  });

  it("computes deterministic Web Crypto SHA-256 hex checksums", async () => {
    const a = await computeMigrationChecksum("CREATE TABLE t (id TEXT PRIMARY KEY);");
    const b = await computeMigrationChecksum("CREATE TABLE t (id TEXT PRIMARY KEY);");
    const c = await computeMigrationChecksum("CREATE TABLE t (id TEXT PRIMARY KEY); ");
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    expect(a).toBe(b);
    expect(a).not.toBe(c);
  });

  it("sorts all core migrations lexically before custom migrations and rejects duplicates", () => {
    const sorted = sortMigrationEntries([
      { track: "custom", filename: "0002_second.sql", sql: "" },
      { track: "core", filename: "0002_second.sql", sql: "" },
      { track: "custom", filename: "0001_first.sql", sql: "" },
      { track: "core", filename: "0001_first.sql", sql: "" },
    ]);

    expect(sorted.map((e) => `${e.track}:${e.filename}`)).toEqual([
      "core:0001_first.sql",
      "core:0002_second.sql",
      "custom:0001_first.sql",
      "custom:0002_second.sql",
    ]);

    expect(() =>
      sortMigrationEntries([
        { track: "core", filename: "0001_init.sql", sql: "SELECT 1;" },
        { track: "core", filename: "0001_init.sql", sql: "SELECT 1;" },
      ]),
    ).toThrow(/Duplicate migration entry/);
  });

  it("applies two-track migrations in order, is idempotent on re-run, and records ledger metadata", async () => {
    const entries: MigrationEntry[] = [
      {
        track: "custom",
        filename: "0001_custom_tags.sql",
        sql: `
          CREATE TABLE custom_tags (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            label TEXT NOT NULL
          );
        `,
      },
      {
        track: "core",
        filename: "0001_init.sql",
        sql: INITIAL_SCHEMA_SQL,
      },
    ];

    const first = await applyTwoTrackMigrations(db, entries);
    expect(first.total).toBe(2);
    expect(first.applied.map((r) => r.id)).toEqual([
      "core:0001_init.sql",
      "custom:0001_custom_tags.sql",
    ]);
    expect(first.skipped).toEqual([]);

    // Second run must be completely idempotent
    const second = await applyTwoTrackMigrations(db, entries);
    expect(second.total).toBe(2);
    expect(second.applied).toEqual([]);
    expect(second.skipped.map((r) => r.id)).toEqual([
      "core:0001_init.sql",
      "custom:0001_custom_tags.sql",
    ]);

    const ledgerRows = await db
      .prepare(
        "SELECT id, track, filename, checksum, applied_at FROM _tower_migrations ORDER BY id",
      )
      .all<{ id: string; track: string; filename: string; checksum: string; applied_at: number }>();

    expect(ledgerRows.results).toHaveLength(2);
    expect(ledgerRows.results[0]?.id).toBe("core:0001_init.sql");
    expect(ledgerRows.results[0]?.checksum).toBe(
      await computeMigrationChecksum(INITIAL_SCHEMA_SQL),
    );
    expect(ledgerRows.results[1]?.id).toBe("custom:0001_custom_tags.sql");
    expect(ledgerRows.results[1]?.applied_at).toBeGreaterThan(0);
  });

  it("fails closed on checksum tamper for an already-applied migration and blocks pending migrations", async () => {
    const coreInit: MigrationEntry = {
      track: "core",
      filename: "0001_init.sql",
      sql: INITIAL_SCHEMA_SQL,
    };
    const customV1: MigrationEntry = {
      track: "custom",
      filename: "0001_crm.sql",
      sql: "ALTER TABLE users ADD COLUMN custom_crm_id TEXT;",
    };

    await applyTwoTrackMigrations(db, [coreInit, customV1]);

    // Tamper with custom:0001_crm.sql and add a pending custom:0002_notes.sql
    const tamperedCustomV1: MigrationEntry = {
      track: "custom",
      filename: "0001_crm.sql",
      sql: "ALTER TABLE users ADD COLUMN custom_crm_id TEXT NOT NULL DEFAULT '';",
    };
    const pendingCustomV2: MigrationEntry = {
      track: "custom",
      filename: "0002_notes.sql",
      sql: "CREATE TABLE custom_notes (id TEXT PRIMARY KEY, body TEXT NOT NULL);",
    };

    await expect(
      applyTwoTrackMigrations(db, [coreInit, tamperedCustomV1, pendingCustomV2]),
    ).rejects.toThrow(MigrationChecksumMismatchError);

    await expect(
      applyTwoTrackMigrations(db, [coreInit, tamperedCustomV1, pendingCustomV2]),
    ).rejects.toThrow(
      /Migration checksum mismatch for custom:0001_crm\.sql: already applied migration was edited/,
    );

    // Ensure pending migration did NOT execute after fail-closed abort
    const notesTable = await db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'custom_notes'")
      .first<{ name: string }>();
    expect(notesTable).toBeNull();
  });

  it("preserves client custom tables, custom columns, and existing rows across upstream core upgrades", async () => {
    const coreInit: MigrationEntry = {
      track: "core",
      filename: "0001_init.sql",
      sql: INITIAL_SCHEMA_SQL,
    };
    const customCrm: MigrationEntry = {
      track: "custom",
      filename: "0001_client_crm.sql",
      sql: `
        ALTER TABLE users ADD COLUMN custom_crm_id TEXT;
        CREATE TABLE custom_client_notes (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          note TEXT NOT NULL
        );
      `,
    };

    // 1. Client deploys core + custom migrations
    await applyTwoTrackMigrations(db, [coreInit, customCrm]);

    // 2. Client writes real data touching core, custom_metadata_json, custom column, and custom table
    const now = "2026-11-28T22:00:00.000Z";
    await db
      .prepare(
        `INSERT INTO users (id, email, display_name, custom_metadata_json, custom_crm_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        "usr_client_1",
        "ops@client.example",
        "Client Ops",
        '{"tier":"enterprise","region":"us-east"}',
        "crm_acct_9901",
        now,
        now,
      )
      .run();

    await db
      .prepare("INSERT INTO custom_client_notes (id, user_id, note) VALUES (?, ?, ?)")
      .bind("note_1", "usr_client_1", "VIP account — keep zero downtime")
      .run();

    // 3. Upstream releases a new core migration; client merges upstream/main and runs migrate
    const futureUpstreamCore: MigrationEntry = {
      track: "core",
      filename: "9999_simulated_upstream.sql",
      sql: "ALTER TABLE users ADD COLUMN upstream_sim_flag INTEGER NOT NULL DEFAULT 0;",
    };

    const upgradeResult = await applyTwoTrackMigrations(db, [
      coreInit,
      futureUpstreamCore,
      customCrm,
    ]);

    expect(upgradeResult.applied.map((r) => r.id)).toEqual(["core:9999_simulated_upstream.sql"]);
    expect(upgradeResult.skipped.map((r) => r.id)).toEqual([
      "core:0001_init.sql",
      "custom:0001_client_crm.sql",
    ]);

    // 4. Verify user row, custom_crm_id, custom_metadata_json, upstream_sim_flag, and custom_client_notes survived intact
    const userRow = await db
      .prepare(
        "SELECT id, email, custom_metadata_json, custom_crm_id, upstream_sim_flag FROM users WHERE id = ?",
      )
      .bind("usr_client_1")
      .first<{
        id: string;
        email: string;
        custom_metadata_json: string;
        custom_crm_id: string;
        upstream_sim_flag: number;
      }>();

    expect(userRow).toEqual({
      id: "usr_client_1",
      email: "ops@client.example",
      custom_metadata_json: '{"tier":"enterprise","region":"us-east"}',
      custom_crm_id: "crm_acct_9901",
      upstream_sim_flag: 0,
    });

    const noteRow = await db
      .prepare("SELECT id, user_id, note FROM custom_client_notes WHERE id = ?")
      .bind("note_1")
      .first<{ id: string; user_id: string; note: string }>();

    expect(noteRow).toEqual({
      id: "note_1",
      user_id: "usr_client_1",
      note: "VIP account — keep zero downtime",
    });
  });
});
