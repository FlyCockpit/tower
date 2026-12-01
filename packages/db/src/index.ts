export {
  type CreateLocalD1Options,
  createLocalD1Database,
  LocalD1Database,
} from "./d1-local.ts";
export {
  type ExportableMailMessage,
  type ExportEmlOptions,
  type ExportEmlResult,
  type ExportMboxrdOptions,
  type ExportMboxrdResult,
  escapeMboxrdBody,
  exportMessageAsEml,
  exportMessagesAsMboxrd,
  MAIL_EXPORT_LIMITS,
  type MailExportLimitCode,
  MailExportLimitError,
  MBOX_IMPORT_LIMITS,
  type MboxImportErrorRecord,
  type MboxImportLimitCode,
  MboxImportLimitError,
  type ParsedMboxMessage,
  type ParseMboxrdOptions,
  type ParseMboxrdResult,
  parseMboxrd,
  unescapeMboxrdBody,
} from "./mbox-eml.ts";
export {
  type AppliedMigrationRecord,
  applyTwoTrackMigrations,
  computeMigrationChecksum,
  MIGRATIONS_LEDGER_TABLE_SQL,
  type MigrationApplyResult,
  MigrationChecksumMismatchError,
  type MigrationEntry,
  type MigrationTrack,
  sortMigrationEntries,
  splitSqlStatements,
} from "./migrations.ts";
export {
  buildObjectAad,
  createTowerObjectStores,
  EncryptedObjectError,
  EncryptedObjectIntegrityError,
  type EncryptedObjectKind,
  EncryptedObjectNotFoundError,
  EncryptedObjectStore,
  type EncryptedObjectStoreOptions,
  type GetEncryptedObjectResult,
  generateStorageDek,
  MemoryR2Bucket,
  type PutEncryptedObjectOptions,
  type PutEncryptedObjectResult,
  type StorageNamespace,
  type TowerObjectStorageSet,
  WormDeleteForbiddenError,
  WormOverwriteForbiddenError,
} from "./r2-storage.ts";
export * from "./repositories/auth-repo.ts";
export * from "./repositories/calendar-meeting-repo.ts";
export * from "./repositories/chat-agent-repo.ts";
export * from "./repositories/idp-ops-repo.ts";
export * from "./repositories/mail-repo.ts";
export { type DemoWorkspaceSeedResult, seedDemoWorkspace } from "./repositories/seed.ts";
export {
  applyInitialMigration,
  CORE_MIGRATIONS,
  INITIAL_MIGRATION_SQL,
  INITIAL_SCHEMA_SQL,
  WORKSPACE_SUITE_MIGRATION_SQL,
} from "./schema-sql.ts";
export { createId, normalizeCollisionKey, nowIso, sha256Hex } from "./utils.ts";

export const TOWER_MIGRATIONS = [
  {
    id: "core:0001_init.sql",
    track: "core",
    filename: "0001_init.sql",
    description:
      "Initial clean-room D1 schema (two-track migration ledger, auth/MFA, OIDC/SAML IdP + SCIM, API keys, mail+FTS5+spam, team chat, agent identities, calendar/contacts/meetings, deliverability/push/compliance, immutable audit chain)",
  },
  {
    id: "core:0002_workspace_suite.sql",
    track: "core",
    filename: "0002_workspace_suite.sql",
    description:
      "Additive workspace suite schema (drafts, staged attachments, OOO log, send rates, password reset, step-up, upstream SSO state, branding/settings, calendar/address-book sharing, WORM journal, KEK rotation, eDiscovery, GDPR/DSAR, SIEM, anomaly alerts, backups, DLQ, FTS rebuild, JMAP state)",
  },
] as const;

export interface TowerEnvBindings {
  TOWER_DB?: D1Database;
  MAIL_BUCKET?: R2Bucket;
  ARCHIVE_BUCKET?: R2Bucket;
  BACKUP_BUCKET?: R2Bucket;
  VAPID_PUBLIC_KEY?: string;
  VAPID_PRIVATE_KEY?: string;
  VAPID_SUBJECT?: string;
  TOWER_KEK_PRIMARY?: string;
  TOWER_AUTH_SECRET?: string;
  TOWER_APP_NAME?: string;
  TOWER_PRIMARY_DOMAIN?: string;
  TOWER_MAIL_DOMAIN?: string;
  CF_ACCOUNT_ID?: string;
  CF_REALTIME_APP_ID?: string;
  CF_REALTIME_API_TOKEN?: string;
  IMAP_GATEWAY_HOST?: string;
  SMTP_GATEWAY_HOST?: string;
}
