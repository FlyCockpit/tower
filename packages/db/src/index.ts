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
export {
  type AccountInviteRecord,
  type ActivatePendingTotpResult,
  type ApiKeyRecord,
  AuthRepository,
  DEFAULT_TELEMETRY_TOUCH_INTERVAL_MS,
  type EmailOtpChallengeRecord,
  type LoginTicketRecord,
  type PasskeyChallengeRecord,
  type PasskeyRecord,
  type SamlPendingRequestRecord,
  type SessionRecord,
  type TotpRecord,
  type TouchOptions,
  type UserRecord,
  type VerifyEmailOtpOptions,
} from "./repositories/auth-repo.ts";
export {
  type AddressBookRecord,
  type CalendarEventAttendee,
  type CalendarEventRecord,
  CalendarMeetingRepository,
  type CalendarRecord,
  type CalendarRsvpRecord,
  type ContactCardRecord,
  type MeetingParticipantRecord,
  type MeetingRoomRecord,
  type MeetingRoomWithParticipants,
} from "./repositories/calendar-meeting-repo.ts";
export {
  type AgentChannelMembershipRecord,
  type AgentCredentialRecord,
  type AgentIdentityRecord,
  type AgentIdentityWithChannels,
  ChatAgentRepository,
  type ChatChannelAgentSummary,
  type ChatChannelRecord,
  type ChatChannelWithAgents,
  type ChatMessageRecord,
  type ChatMessageWithMeta,
} from "./repositories/chat-agent-repo.ts";
export {
  type AuditLogRecord,
  type AuditVerificationCheckpointRecord,
  type CreateIdpTokenInput,
  type DecideDlpReviewAndUpdateLinkedInput,
  type DecideDlpReviewAtomicResult,
  type DlpPolicyRecord,
  type DlpReviewRecord,
  DlpSelfApprovalError,
  type IdpApplicationRecord,
  type IdpAuthCodeRecord,
  type IdpConsentRecord,
  IdpOpsRepository,
  type IdpTokenRecord,
  type LegalHoldRecord,
  type MailSoftBounceRecord,
  type OutboundTransportRecord,
  PushEndpointOwnershipError,
  type PushSubscriptionRecord,
  type RecordFeedbackAndUpsertSuppressionInput,
  type RecordFeedbackAndUpsertSuppressionResult,
  type RecordFeedbackSoftBounceAndMaybeSuppressInput,
  type RecordFeedbackSoftBounceAndMaybeSuppressResult,
  type RetentionPolicyRecord,
  type SuppressionRecord,
  type WebhookSubscriptionRecord,
} from "./repositories/idp-ops-repo.ts";
export {
  type CreateHeldDlpSendAtomicInput,
  type CreateHeldDlpSendAtomicResult,
  type CreateQueuedSendAtomicInput,
  type CreateQueuedSendAtomicResult,
  type DomainRecord,
  IdempotencyConflictError,
  type MailAttachmentRecord,
  type MailboxAliasRecord,
  type MailboxDelegationRecord,
  type MailboxRecord,
  type MailFolderRecord,
  type MailLabelRecord,
  type MailMessageRecord,
  type MailMessageStatus,
  MailRepository,
  type MailRuleRecord,
  type MailSendJobRecord,
  type MailTemplateRecord,
  type MailThreadStub,
  type PersonalContactRecord,
  type UpdateOutboundOutcomeAtomicInput,
} from "./repositories/mail-repo.ts";
export { type DemoWorkspaceSeedResult, seedDemoWorkspace } from "./repositories/seed.ts";
export {
  applyInitialMigration,
  INITIAL_MIGRATION_SQL,
  INITIAL_SCHEMA_SQL,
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
  CF_REALTIME_APP_ID?: string;
  CF_REALTIME_API_TOKEN?: string;
  IMAP_GATEWAY_HOST?: string;
  SMTP_GATEWAY_HOST?: string;
}
