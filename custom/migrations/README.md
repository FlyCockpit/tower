# Client Custom D1 Migrations (`custom/migrations/`)

FlyCockpit/tower uses **Two-Track Namespaced D1 Migrations** so client forks can extend the database schema while merging upstream releases (`git merge upstream/main`) with **zero migration filename or schema collisions**.

## Two-Track Migration Contract

| Track    | Directory                      | Owner                     | Tracking Key in `_tower_migrations` |
| -------- | ------------------------------ | ------------------------- | ----------------------------------- |
| `core`   | `packages/db/migrations/core/` | Upstream FlyCockpit/tower | `core:<filename>`                   |
| `custom` | `custom/migrations/`           | Client deployment / fork  | `custom:<filename>`                 |

### Execution Order & Ledger

1. Every migration runner (`applyTwoTrackMigrations`, `scripts/db-migrate.mjs`, and CI checks) loads all `core/*.sql` files in lexical filename order (`0001_...`, `0002_...`), followed by all `custom/*.sql` files in lexical filename order.
2. Each applied migration is recorded in `_tower_migrations(id, track, filename, checksum, applied_at)` with `id = "<track>:<filename>"` and its SHA-256 hex digest.
3. **Never edit an already-applied migration.** Re-running migrations checks every applied file's SHA-256 digest against `_tower_migrations` and **fails closed** on any checksum mismatch. Always create a new numbered file (`0002_...sql`) instead.

## Namespace Rules (Enforced by CI)

To guarantee conflict-free upstream upgrades, `pnpm db:check-migrations` enforces strict namespace separation:

1. **Upstream (`core/*.sql`)** never creates any table, index, trigger, or column starting with `custom_` — except the documented `custom_metadata_json` escape hatch column on core entities.
2. **Client (`custom/*.sql`)** may ONLY:
   - Create tables named `custom_*` (e.g., `CREATE TABLE IF NOT EXISTS custom_client_notes (...)`)
   - Create indexes named `custom_*` or `idx_custom_*`
   - Create triggers named `custom_*` or `trg_custom_*`
   - Add columns named `custom_*` to existing tables (`ALTER TABLE users ADD COLUMN custom_crm_id TEXT;`)
3. **Client (`custom/*.sql`)** must NEVER drop, rename, or alter core tables or core columns, and must never modify `_tower_migrations`.
4. **Destructive DDL Guard**: Any `DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, or `DELETE FROM` statement in either track fails CI unless immediately preceded by an explicit justification comment:

   ```sql
   -- allow-destructive: retiring legacy custom_old_cache after backfill
   DROP TABLE IF EXISTS custom_old_cache;
   ```

## Zero-Migration Escape Hatch: `custom_metadata_json`

Before writing a new custom migration, check whether your client-specific attributes fit in the built-in structured JSON extension column `custom_metadata_json TEXT NOT NULL DEFAULT '{}'` already present on:

- `users`
- `mailboxes`
- `agent_identities`
- `personal_contacts`

Use `custom_metadata_json` for lightweight client metadata (CRM IDs, cost centers, regional tags, feature flags) that does not require foreign keys or SQLite indexes. Create a `custom/migrations/NNNN_*.sql` file when you need relational tables, foreign-key cascades, unique constraints, or indexed columns.

## File Naming Convention

Name custom migrations with a zero-padded 4-digit prefix and lowercase `snake_case` description:

```text
custom/migrations/0001_client_crm.sql
custom/migrations/0002_billing_links.sql
```

Example `custom/migrations/0001_client_crm.sql`:

```sql
ALTER TABLE users ADD COLUMN custom_crm_id TEXT;

CREATE TABLE IF NOT EXISTS custom_client_notes (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  note TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_custom_client_notes_user
  ON custom_client_notes(user_id, created_at DESC);
```

## How `git merge upstream/main` Stays Collision-Free

Because upstream only adds files under `packages/db/migrations/core/` and never uses `custom_*` identifiers, while clients only add files under `custom/migrations/` using `custom_*` identifiers:

1. `git merge upstream/main` adds new `packages/db/migrations/core/000N_*.sql` files without touching `custom/migrations/`.
2. Running `pnpm db:check-migrations` verifies namespace rules, destructive DDL guards, and simulates applying the merged `core` + `custom` migrations together against an in-memory SQLite database.
3. Running `pnpm db:migrate` (local) or `pnpm db:migrate:remote` (production D1) applies only the newly merged `core` migrations (and any new `custom` migrations) while preserving all existing client tables, `custom_*` columns, and rows.

## Commands

```bash
# Run all CI migration safety gates (naming, sync, namespace, destructive guard, upgrade simulation)
pnpm db:check-migrations

# Preview pending local D1 migrations without executing
node scripts/db-migrate.mjs --local --dry-run

# Apply pending two-track migrations to local D1
pnpm db:migrate

# Preview pending remote Cloudflare D1 migrations without executing
node scripts/db-migrate.mjs --remote --dry-run

# Apply pending two-track migrations to remote Cloudflare D1
pnpm db:migrate:remote
```
