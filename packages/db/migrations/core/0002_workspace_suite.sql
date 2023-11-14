-- FlyCockpit/tower additive core migration 0002 (core/0002_workspace_suite.sql)
-- Adds drafts, outbound attachment staging, OOO cooldown, send rate tracking,
-- password reset, step-up challenges, upstream SSO states, workspace branding & settings,
-- calendar/address-book sharing, WORM journaling, local KEK rotation, eDiscovery,
-- GDPR/DSAR + deletion ledger, SIEM streaming, anomaly alerts, backup runs/schedules,
-- DLQ console, FTS5 A/B rebuild jobs, unknown send resolutions, DMARC quarantine, and JMAP state counters.

PRAGMA foreign_keys = ON;

-- ============================================================================
-- 1. Mail Drafts, Uploaded Attachments, Spam Reasons, Snooze Index & OOO Log
-- ============================================================================

ALTER TABLE mail_messages ADD COLUMN spam_reasons_json TEXT NOT NULL DEFAULT '[]';
CREATE INDEX IF NOT EXISTS idx_mail_messages_snoozed
  ON mail_messages(status, snoozed_until)
  WHERE snoozed_until IS NOT NULL;

CREATE TABLE IF NOT EXISTS mail_drafts (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  from_address TEXT NOT NULL DEFAULT '',
  to_json TEXT NOT NULL DEFAULT '[]',
  cc_json TEXT NOT NULL DEFAULT '[]',
  bcc_json TEXT NOT NULL DEFAULT '[]',
  subject TEXT NOT NULL DEFAULT '',
  text_body TEXT NOT NULL DEFAULT '',
  html_body TEXT,
  body_r2_key TEXT,
  in_reply_to TEXT,
  references_json TEXT NOT NULL DEFAULT '[]',
  attachment_ids_json TEXT NOT NULL DEFAULT '[]',
  scheduled_at TEXT,
  version INTEGER NOT NULL DEFAULT 1,
  locked INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mail_drafts_mailbox ON mail_drafts(mailbox_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS mail_uploaded_attachments (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  uploaded_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  draft_id TEXT REFERENCES mail_drafts(id) ON DELETE SET NULL,
  message_id TEXT REFERENCES mail_messages(id) ON DELETE SET NULL,
  filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  content_id TEXT,
  is_inline INTEGER NOT NULL DEFAULT 0,
  r2_key TEXT NOT NULL UNIQUE,
  sha256 TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mail_uploaded_attachments_mailbox ON mail_uploaded_attachments(mailbox_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ooo_reply_log (
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  sender_email TEXT NOT NULL,
  replied_at TEXT NOT NULL,
  PRIMARY KEY (mailbox_id, sender_email)
);
CREATE INDEX IF NOT EXISTS idx_ooo_reply_log_replied ON ooo_reply_log(replied_at);

CREATE TABLE IF NOT EXISTS mail_send_rate_events (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  recipient_count INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mail_send_rate_user ON mail_send_rate_events(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_mail_send_rate_mailbox ON mail_send_rate_events(mailbox_id, created_at DESC);

CREATE TABLE IF NOT EXISTS jmap_state_counters (
  mailbox_id TEXT PRIMARY KEY REFERENCES mailboxes(id) ON DELETE CASCADE,
  email_state INTEGER NOT NULL DEFAULT 1,
  mailbox_state INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mail_unknown_send_resolutions (
  id TEXT PRIMARY KEY,
  send_job_id TEXT NOT NULL REFERENCES mail_send_jobs(id) ON DELETE CASCADE,
  resolution TEXT NOT NULL CHECK (resolution IN ('sent', 'failed')),
  evidence_note TEXT NOT NULL,
  resolved_by_user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_unknown_send_resolutions_job ON mail_unknown_send_resolutions(send_job_id);

-- ============================================================================
-- 2. Auth Recovery, Step-Up Proofs, Upstream SSO State & Workspace Settings
-- ============================================================================

CREATE TABLE IF NOT EXISTS password_reset_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  issuing_auth_generation INTEGER NOT NULL DEFAULT 1,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_expires ON password_reset_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_agent_credentials_prev_hash ON agent_credentials(previous_secret_hash);
CREATE INDEX IF NOT EXISTS idx_api_keys_prev_hash ON api_keys(previous_secret_hash);
ALTER TABLE account_invites ADD COLUMN mfa_required INTEGER NOT NULL DEFAULT 1;
CREATE TABLE IF NOT EXISTS r2_cleanup_outbox (
  id TEXT PRIMARY KEY,
  bucket TEXT NOT NULL CHECK (bucket IN ('mail', 'backup')),
  r2_key TEXT NOT NULL UNIQUE,
  reason TEXT NOT NULL DEFAULT 'retention',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS step_up_challenges (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  action TEXT NOT NULL,
  verified_method TEXT,
  verified_at TEXT,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_step_up_challenges_user ON step_up_challenges(user_id, expires_at);

CREATE TABLE IF NOT EXISTS upstream_sso_states (
  id TEXT PRIMARY KEY,
  provider_id TEXT NOT NULL REFERENCES upstream_sso_providers(id) ON DELETE CASCADE,
  protocol TEXT NOT NULL CHECK (protocol IN ('oidc', 'saml2')),
  state_hash TEXT NOT NULL UNIQUE,
  nonce TEXT NOT NULL DEFAULT '',
  code_verifier TEXT NOT NULL DEFAULT '',
  redirect_after TEXT NOT NULL DEFAULT '/',
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_upstream_sso_states_expires ON upstream_sso_states(expires_at);

CREATE TABLE IF NOT EXISTS workspace_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  app_name TEXT NOT NULL DEFAULT 'Cockpit Tower',
  logo_r2_key TEXT,
  logo_mime_type TEXT,
  primary_domain TEXT NOT NULL DEFAULT '',
  worm_journaling_enabled INTEGER NOT NULL DEFAULT 0,
  sending_limit_per_minute INTEGER NOT NULL DEFAULT 10,
  sending_limit_per_hour INTEGER NOT NULL DEFAULT 500,
  sending_limit_per_day INTEGER NOT NULL DEFAULT 2000,
  default_storage_quota_bytes INTEGER NOT NULL DEFAULT 10737418240,
  gdpr_dsar_enabled INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
INSERT OR IGNORE INTO workspace_settings (id, updated_at)
VALUES (1, '1970-01-01T00:00:00.000Z');

-- ============================================================================
-- 3. Calendar & Address Book Sharing + Event Controls
-- ============================================================================

ALTER TABLE calendar_events ADD COLUMN hide_guest_list INTEGER NOT NULL DEFAULT 0;
ALTER TABLE calendar_events ADD COLUMN exdates_json TEXT NOT NULL DEFAULT '[]';

CREATE TABLE IF NOT EXISTS calendar_grants (
  id TEXT PRIMARY KEY,
  calendar_id TEXT NOT NULL REFERENCES calendars(id) ON DELETE CASCADE,
  grantee_type TEXT NOT NULL DEFAULT 'user' CHECK (grantee_type IN ('user', 'group')),
  grantee_id TEXT NOT NULL,
  permission TEXT NOT NULL CHECK (permission IN ('freebusy', 'read', 'write')),
  granted_by_user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  UNIQUE(calendar_id, grantee_type, grantee_id)
);
CREATE INDEX IF NOT EXISTS idx_calendar_grants_grantee ON calendar_grants(grantee_type, grantee_id);

CREATE TABLE IF NOT EXISTS address_book_grants (
  id TEXT PRIMARY KEY,
  address_book_id TEXT NOT NULL REFERENCES address_books(id) ON DELETE CASCADE,
  grantee_type TEXT NOT NULL DEFAULT 'user' CHECK (grantee_type IN ('user', 'group')),
  grantee_id TEXT NOT NULL,
  permission TEXT NOT NULL CHECK (permission IN ('read', 'write')),
  granted_by_user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  UNIQUE(address_book_id, grantee_type, grantee_id)
);
CREATE INDEX IF NOT EXISTS idx_address_book_grants_grantee ON address_book_grants(grantee_type, grantee_id);

-- ============================================================================
-- 4. WORM Journaling, Local KEK Rotation, eDiscovery & GDPR/DSAR
-- ============================================================================

CREATE TABLE IF NOT EXISTS worm_journal_entries (
  id TEXT PRIMARY KEY,
  direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound')),
  mailbox_id TEXT NOT NULL,
  message_id TEXT NOT NULL,
  r2_key TEXT NOT NULL UNIQUE,
  content_sha256 TEXT NOT NULL,
  prev_manifest_hash TEXT NOT NULL,
  manifest_hash TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_worm_journal_created ON worm_journal_entries(created_at DESC);

CREATE TABLE IF NOT EXISTS kek_versions (
  version_id TEXT PRIMARY KEY,
  status TEXT NOT NULL CHECK (status IN ('active', 'decrypt_only', 'retired')),
  algorithm TEXT NOT NULL DEFAULT 'AES-256-GCM',
  activated_at TEXT NOT NULL,
  retired_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kek_rotation_jobs (
  id TEXT PRIMARY KEY,
  from_version TEXT NOT NULL,
  to_version TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
  total_mailboxes INTEGER NOT NULL DEFAULT 0,
  rotated_mailboxes INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  started_by_user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE TABLE IF NOT EXISTS ediscovery_cases (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'sealed', 'closed')),
  custodian_mailbox_ids_json TEXT NOT NULL DEFAULT '[]',
  investigator_user_ids_json TEXT NOT NULL DEFAULT '[]',
  created_by_user_id TEXT NOT NULL REFERENCES users(id),
  sealed_at TEXT,
  closed_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ediscovery_snapshots (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES ediscovery_cases(id) ON DELETE CASCADE,
  query_text TEXT NOT NULL DEFAULT '',
  legal_hold_id TEXT REFERENCES legal_holds(id) ON DELETE SET NULL,
  message_count INTEGER NOT NULL DEFAULT 0,
  message_ids_json TEXT NOT NULL DEFAULT '[]',
  created_by_user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ediscovery_snapshots_case ON ediscovery_snapshots(case_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ediscovery_exports (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES ediscovery_cases(id) ON DELETE CASCADE,
  snapshot_id TEXT NOT NULL REFERENCES ediscovery_snapshots(id) ON DELETE CASCADE,
  format TEXT NOT NULL DEFAULT 'ndjson' CHECK (format IN ('ndjson', 'mbox', 'eml')),
  omit_content INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'ready' CHECK (status IN ('pending', 'ready', 'expired', 'destroyed')),
  r2_key TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  message_count INTEGER NOT NULL DEFAULT 0,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT NOT NULL,
  created_by_user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ediscovery_exports_case ON ediscovery_exports(case_id, created_at DESC);

CREATE TABLE IF NOT EXISTS dsar_requests (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('access', 'erasure')),
  subject_email TEXT NOT NULL,
  subject_user_id TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed', 'failed')),
  exemptions_json TEXT NOT NULL DEFAULT '[]',
  export_r2_key TEXT,
  manifest_sha256 TEXT,
  requested_by_user_id TEXT NOT NULL REFERENCES users(id),
  completed_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dsar_requests_created ON dsar_requests(created_at DESC);

CREATE TABLE IF NOT EXISTS deletion_ledger_entries (
  id TEXT PRIMARY KEY,
  dsar_request_id TEXT NOT NULL REFERENCES dsar_requests(id) ON DELETE CASCADE,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  address_hmac TEXT NOT NULL,
  reason TEXT NOT NULL,
  signature_hex TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deletion_ledger_created ON deletion_ledger_entries(created_at DESC);

CREATE TABLE IF NOT EXISTS erased_address_reservations (
  address_hmac TEXT PRIMARY KEY,
  dsar_request_id TEXT NOT NULL REFERENCES dsar_requests(id) ON DELETE CASCADE,
  released_at TEXT,
  released_by_user_id TEXT REFERENCES users(id),
  created_at TEXT NOT NULL
);

-- ============================================================================
-- 5. SIEM Streaming, Anomaly Alerts, Backups, DLQ, DMARC Quarantine & FTS Rebuild
-- ============================================================================

CREATE TABLE IF NOT EXISTS siem_destinations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  url TEXT NOT NULL,
  secret_envelope_json TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  last_seq_delivered INTEGER NOT NULL DEFAULT 0,
  last_delivered_at TEXT,
  failure_count INTEGER NOT NULL DEFAULT 0,
  created_by_user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS siem_deliveries (
  id TEXT PRIMARY KEY,
  destination_id TEXT NOT NULL REFERENCES siem_destinations(id) ON DELETE CASCADE,
  from_seq INTEGER NOT NULL,
  to_seq INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'failed', 'dead_letter')),
  http_status INTEGER,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  created_at TEXT NOT NULL,
  delivered_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_siem_deliveries_dest ON siem_deliveries(destination_id, created_at DESC);

CREATE TABLE IF NOT EXISTS security_anomaly_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  metric TEXT NOT NULL CHECK (metric IN ('failed_logins_ip', 'failed_logins_global', 'send_volume_spike', 'off_hours_api_key', 'bulk_export')),
  threshold INTEGER NOT NULL,
  window_minutes INTEGER NOT NULL DEFAULT 15,
  severity TEXT NOT NULL DEFAULT 'high' CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  enabled INTEGER NOT NULL DEFAULT 1,
  notify_webhook_id TEXT REFERENCES webhook_subscriptions(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_alerts (
  id TEXT PRIMARY KEY,
  rule_id TEXT REFERENCES security_anomaly_rules(id) ON DELETE SET NULL,
  severity TEXT NOT NULL DEFAULT 'high' CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  title TEXT NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
  acknowledged_by_user_id TEXT REFERENCES users(id),
  resolved_by_user_id TEXT REFERENCES users(id),
  resolved_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_security_alerts_status ON security_alerts(status, created_at DESC);

CREATE TABLE IF NOT EXISTS backup_runs (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT 'manual' CHECK (kind IN ('manual', 'scheduled')),
  status TEXT NOT NULL DEFAULT 'completed' CHECK (status IN ('running', 'completed', 'verified', 'failed')),
  r2_prefix TEXT NOT NULL,
  manifest_key TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL DEFAULT '',
  chunk_count INTEGER NOT NULL DEFAULT 0,
  row_count INTEGER NOT NULL DEFAULT 0,
  total_bytes INTEGER NOT NULL DEFAULT 0,
  verified_at TEXT,
  created_by_user_id TEXT,
  created_at TEXT NOT NULL,
  completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_backup_runs_created ON backup_runs(created_at DESC);

CREATE TABLE IF NOT EXISTS backup_schedules (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enabled INTEGER NOT NULL DEFAULT 0,
  cadence TEXT NOT NULL DEFAULT 'daily' CHECK (cadence IN ('daily', 'weekly', 'monthly')),
  hour_utc INTEGER NOT NULL DEFAULT 3,
  retention_count INTEGER NOT NULL DEFAULT 14,
  last_run_at TEXT,
  updated_at TEXT NOT NULL
);
INSERT OR IGNORE INTO backup_schedules (id, enabled, cadence, hour_utc, retention_count, updated_at)
VALUES (1, 0, 'daily', 3, 14, '1970-01-01T00:00:00.000Z');

CREATE TABLE IF NOT EXISTS dead_letter_jobs (
  id TEXT PRIMARY KEY,
  queue_name TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  error_message TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'redriven', 'cancelled')),
  resolved_by_user_id TEXT REFERENCES users(id),
  resolved_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dead_letter_jobs_status ON dead_letter_jobs(status, created_at DESC);

CREATE TABLE IF NOT EXISTS fts_rebuild_jobs (
  id TEXT PRIMARY KEY,
  target_slot TEXT NOT NULL CHECK (target_slot IN ('a', 'b')),
  status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
  processed_count INTEGER NOT NULL DEFAULT 0,
  total_count INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  started_by_user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  completed_at TEXT
);

CREATE TABLE IF NOT EXISTS dmarc_quarantine (
  id TEXT PRIMARY KEY,
  domain_hostname TEXT NOT NULL DEFAULT '',
  raw_r2_key TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'quarantined' CHECK (status IN ('quarantined', 'rejected', 'accepted')),
  reviewed_by_user_id TEXT REFERENCES users(id),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dmarc_quarantine_status ON dmarc_quarantine(status, created_at DESC);


-- ============================================================================
-- 6. Full Feature Parity Additions (UIDs, Forwarding, Transactional, DSN/ARF,
--    Ed25519 Checkpoints, Backup Download Tickets, CF DNS Snapshots, Revisions)
-- ============================================================================

ALTER TABLE users ADD COLUMN is_bootstrap_admin INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN mfa_required INTEGER NOT NULL DEFAULT 0;
ALTER TABLE idp_consents ADD COLUMN collection_grants_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE idp_auth_codes ADD COLUMN collection_grants_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE idp_tokens ADD COLUMN collection_grants_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE agent_credentials ADD COLUMN collection_grants_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE idp_applications ADD COLUMN client_type TEXT NOT NULL DEFAULT 'confidential';
ALTER TABLE calendar_rsvps ADD COLUMN expires_at TEXT;
ALTER TABLE mail_messages ADD COLUMN imap_uid INTEGER;
ALTER TABLE mail_messages ADD COLUMN bayes_trained_class TEXT;
ALTER TABLE mailboxes ADD COLUMN deleted_at TEXT;
ALTER TABLE mail_send_jobs ADD COLUMN transactional_account_id TEXT;
ALTER TABLE suppression_list ADD COLUMN scope_type TEXT NOT NULL DEFAULT 'org';
ALTER TABLE suppression_list ADD COLUMN scope_id TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_mail_messages_imap_uid ON mail_messages(mailbox_id, imap_uid);

CREATE TABLE IF NOT EXISTS mailbox_uid_counters (
  mailbox_id TEXT PRIMARY KEY REFERENCES mailboxes(id) ON DELETE CASCADE,
  uid_validity INTEGER NOT NULL,
  next_uid INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mailbox_forwarding (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT NOT NULL UNIQUE REFERENCES mailboxes(id) ON DELETE CASCADE,
  forward_to_email TEXT NOT NULL,
  keep_copy INTEGER NOT NULL DEFAULT 1,
  verified INTEGER NOT NULL DEFAULT 0,
  verification_token_hash TEXT,
  expires_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS transactional_credentials (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES transactional_accounts(id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('http', 'smtp')),
  prefix TEXT NOT NULL,
  secret_hash TEXT NOT NULL UNIQUE,
  allow_send_logs INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT,
  revoked_at TEXT,
  last_used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_transactional_creds_account ON transactional_credentials(account_id);

CREATE TABLE IF NOT EXISTS transactional_send_logs (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES transactional_accounts(id) ON DELETE CASCADE,
  credential_id TEXT REFERENCES transactional_credentials(id) ON DELETE SET NULL,
  from_address TEXT NOT NULL,
  to_count INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'queued',
  transport_kind TEXT NOT NULL DEFAULT 'edge_email',
  error_message TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_transactional_send_logs_account ON transactional_send_logs(account_id, created_at DESC);

CREATE TABLE IF NOT EXISTS inbound_feedback_quarantine (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('dsn', 'arf')),
  domain_hostname TEXT NOT NULL DEFAULT '',
  recipient_email TEXT NOT NULL DEFAULT '',
  reporter_email TEXT NOT NULL DEFAULT '',
  raw_r2_key TEXT NOT NULL DEFAULT '',
  summary_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'quarantined' CHECK (status IN ('quarantined', 'applied', 'rejected')),
  reviewed_by_user_id TEXT REFERENCES users(id),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inbound_feedback_quarantine_status ON inbound_feedback_quarantine(status, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_ed25519_checkpoints (
  id TEXT PRIMARY KEY,
  last_seq INTEGER NOT NULL,
  chain_hash TEXT NOT NULL,
  public_key_b64 TEXT NOT NULL,
  signature_b64 TEXT NOT NULL,
  r2_key TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ed25519_checkpoints_created ON audit_ed25519_checkpoints(created_at DESC);

CREATE TABLE IF NOT EXISTS backup_download_tickets (
  id TEXT PRIMARY KEY,
  backup_id TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_backup_download_tickets_expires ON backup_download_tickets(expires_at);

CREATE TABLE IF NOT EXISTS cloudflare_dns_snapshots (
  id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  zone_id TEXT NOT NULL DEFAULT '',
  prior_records_json TEXT NOT NULL DEFAULT '[]',
  conflict_acknowledged INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending',
  last_error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cf_dns_snapshots_domain ON cloudflare_dns_snapshots(domain_id, created_at DESC);

CREATE TABLE IF NOT EXISTS calendar_event_revisions (
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL,
  calendar_id TEXT NOT NULL REFERENCES calendars(id) ON DELETE CASCADE,
  uid TEXT NOT NULL,
  raw_ics TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_calendar_event_revisions_cal ON calendar_event_revisions(calendar_id, created_at DESC);

CREATE TABLE IF NOT EXISTS contact_card_revisions (
  id TEXT PRIMARY KEY,
  card_id TEXT NOT NULL,
  address_book_id TEXT NOT NULL REFERENCES address_books(id) ON DELETE CASCADE,
  uid TEXT NOT NULL,
  raw_vcard TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_contact_card_revisions_book ON contact_card_revisions(address_book_id, created_at DESC);

INSERT OR IGNORE INTO security_anomaly_rules (id, name, metric, threshold, window_minutes, severity, enabled, created_at, updated_at)
VALUES
  ('anom_default_ip_spray', 'Default Per-IP Password Spray', 'failed_logins_ip', 50, 10, 'high', 1, '1970-01-01T00:00:00.000Z', '1970-01-01T00:00:00.000Z'),
  ('anom_default_global_spray', 'Default Global Password Spray', 'failed_logins_global', 200, 10, 'critical', 1, '1970-01-01T00:00:00.000Z', '1970-01-01T00:00:00.000Z');
