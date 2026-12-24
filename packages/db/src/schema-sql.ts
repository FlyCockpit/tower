import { applyTwoTrackMigrations, type MigrationEntry } from "./migrations.ts";

/**
 * Clean-room D1 SQLite schema for FlyCockpit/tower.
 * Kept byte-for-byte identical to `packages/db/migrations/core/0001_init.sql`.
 */
export const INITIAL_SCHEMA_SQL = `-- FlyCockpit/tower initial D1 SQLite schema (core/0001_init.sql)
-- Clean-room MIT schema supporting Auth/MFA, OIDC/SAML IdP + Upstream SSO + SCIM 2.0,
-- Connections & Credentials, Core Mail + Dual-Slot FTS5 + Spam/Bayes,
-- Team Messaging & First-Class Agent Identities, Calendar/Contacts/Meetings,
-- Deliverability/Push/Webhooks, Enterprise Compliance, and Immutable Hash-Chained Audit Log.

PRAGMA foreign_keys = ON;

-- ============================================================================
-- 0. Two-Track Migration Ledger
-- ============================================================================

CREATE TABLE IF NOT EXISTS _tower_migrations (
  id TEXT PRIMARY KEY,
  track TEXT NOT NULL CHECK (track IN ('core', 'custom')),
  filename TEXT NOT NULL,
  checksum TEXT NOT NULL,
  applied_at INTEGER NOT NULL
);

-- ============================================================================
-- 1. Auth & MFA
-- ============================================================================

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  password_hash TEXT,
  avatar_url TEXT,
  recovery_email TEXT,
  recovery_email_verified INTEGER NOT NULL DEFAULT 0,
  role TEXT NOT NULL DEFAULT 'user',
  disabled INTEGER NOT NULL DEFAULT 0,
  idp_managed INTEGER NOT NULL DEFAULT 0,
  auth_generation INTEGER NOT NULL DEFAULT 1,
  directory_opt_in INTEGER NOT NULL DEFAULT 0,
  directory_fields_json TEXT NOT NULL DEFAULT '{}',
  custom_metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  auth_generation INTEGER NOT NULL,
  mfa_methods_json TEXT NOT NULL DEFAULT '[]',
  user_agent TEXT NOT NULL DEFAULT '',
  ip_address TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, revoked_at, expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at, id);

CREATE TABLE IF NOT EXISTS user_passkeys (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id TEXT NOT NULL UNIQUE,
  public_key_cose TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  transports_json TEXT NOT NULL DEFAULT '[]',
  label TEXT NOT NULL,
  last_used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_passkeys_user ON user_passkeys(user_id);

CREATE TABLE IF NOT EXISTS user_totp (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  secret_envelope_json TEXT NOT NULL,
  pending_secret_envelope_json TEXT,
  pending_recovery_codes_json TEXT,
  enabled INTEGER NOT NULL DEFAULT 0,
  last_used_step INTEGER NOT NULL DEFAULT 0,
  recovery_codes_json TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS email_otp_challenges (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_email TEXT NOT NULL,
  purpose TEXT NOT NULL DEFAULT 'mfa',
  login_ticket_id TEXT,
  code_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_email_otp_user ON email_otp_challenges(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_email_otp_challenges_expires ON email_otp_challenges(expires_at, id);

CREATE TABLE IF NOT EXISTS login_tickets (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  auth_generation INTEGER NOT NULL,
  available_methods_json TEXT NOT NULL DEFAULT '[]',
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_tickets_expires ON login_tickets(expires_at);

CREATE TABLE IF NOT EXISTS passkey_challenges (
  id TEXT PRIMARY KEY,
  mode TEXT NOT NULL CHECK (mode IN ('register', 'authenticate')),
  user_id TEXT,
  challenge TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  origin TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_passkey_challenges_expires ON passkey_challenges(expires_at);

CREATE TABLE IF NOT EXISTS account_invites (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'user',
  token_hash TEXT NOT NULL UNIQUE,
  invited_by_user_id TEXT NOT NULL REFERENCES users(id),
  expires_at TEXT NOT NULL,
  accepted_at TEXT,
  accepted_user_id TEXT REFERENCES users(id),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_account_invites_email ON account_invites(email);

CREATE TABLE IF NOT EXISTS ip_allowlists (
  id TEXT PRIMARY KEY,
  scope_type TEXT NOT NULL,
  scope_id TEXT NOT NULL DEFAULT '',
  cidr TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_by_user_id TEXT REFERENCES users(id),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ip_allowlists_scope ON ip_allowlists(scope_type, scope_id);

-- ============================================================================
-- 2. OIDC / SAML IdP, Upstream SSO & SCIM 2.0
-- ============================================================================

CREATE TABLE IF NOT EXISTS idp_applications (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  protocol TEXT NOT NULL,
  launch_url TEXT NOT NULL DEFAULT '',
  client_id TEXT UNIQUE,
  client_secret_envelope_json TEXT,
  redirect_uris_json TEXT NOT NULL DEFAULT '[]',
  allowed_grants_json TEXT NOT NULL DEFAULT '["authorization_code","refresh_token"]',
  allowed_scopes_json TEXT NOT NULL DEFAULT '["openid","profile","email"]',
  claim_mappings_json TEXT NOT NULL DEFAULT '{}',
  consent_mode TEXT NOT NULL DEFAULT 'implicit',
  token_ttl_seconds INTEGER NOT NULL DEFAULT 3600,
  saml_acs_url TEXT,
  saml_entity_id TEXT,
  saml_name_id_format TEXT NOT NULL DEFAULT 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
  saml_slo_url TEXT,
  saml_attribute_map_json TEXT NOT NULL DEFAULT '{}',
  mfa_policy TEXT NOT NULL DEFAULT 'mfa-required',
  assigned_groups_json TEXT NOT NULL DEFAULT '[]',
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idp_auth_codes (
  id TEXT PRIMARY KEY,
  app_id TEXT NOT NULL REFERENCES idp_applications(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL UNIQUE,
  redirect_uri TEXT NOT NULL,
  scopes_json TEXT NOT NULL DEFAULT '[]',
  audience TEXT NOT NULL DEFAULT '',
  mailbox_allowlist_json TEXT NOT NULL DEFAULT '[]',
  consent_id TEXT,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL DEFAULT 'S256',
  nonce TEXT,
  auth_time INTEGER NOT NULL,
  amr_json TEXT NOT NULL DEFAULT '[]',
  acr TEXT NOT NULL DEFAULT 'urn:tower:acr:basic',
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_idp_auth_codes_app ON idp_auth_codes(app_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_idp_auth_codes_expires ON idp_auth_codes(expires_at);

CREATE TABLE IF NOT EXISTS idp_tokens (
  id TEXT PRIMARY KEY,
  app_id TEXT NOT NULL REFERENCES idp_applications(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  session_id TEXT REFERENCES sessions(id) ON DELETE SET NULL,
  token_type TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  family_id TEXT NOT NULL,
  audience TEXT NOT NULL,
  scopes_json TEXT NOT NULL DEFAULT '[]',
  mailbox_allowlist_json TEXT NOT NULL DEFAULT '[]',
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  rotated_to_id TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_idp_tokens_family ON idp_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_idp_tokens_user ON idp_tokens(user_id, token_type);
CREATE INDEX IF NOT EXISTS idx_idp_tokens_session ON idp_tokens(session_id);

CREATE TABLE IF NOT EXISTS idp_consents (
  id TEXT PRIMARY KEY,
  app_id TEXT NOT NULL REFERENCES idp_applications(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scopes_json TEXT NOT NULL DEFAULT '[]',
  audience TEXT NOT NULL DEFAULT '',
  mailbox_allowlist_json TEXT NOT NULL DEFAULT '[]',
  granted_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_idp_consents_app_user ON idp_consents(app_id, user_id);

CREATE TABLE IF NOT EXISTS idp_signing_keys (
  id TEXT PRIMARY KEY,
  kid TEXT NOT NULL UNIQUE,
  use TEXT NOT NULL DEFAULT 'sig',
  algorithm TEXT NOT NULL DEFAULT 'ES256',
  public_jwk_json TEXT NOT NULL,
  private_key_envelope_json TEXT NOT NULL,
  x509_cert_pem TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  not_before TEXT NOT NULL,
  expires_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS saml_pending_requests (
  id TEXT PRIMARY KEY,
  sp_entity_id TEXT NOT NULL,
  acs_url TEXT NOT NULL,
  request_id TEXT NOT NULL DEFAULT '',
  relay_state TEXT NOT NULL DEFAULT '',
  force_authn INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_saml_pending_requests_expires
  ON saml_pending_requests(expires_at);

CREATE TABLE IF NOT EXISTS upstream_sso_providers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  protocol TEXT NOT NULL,
  issuer_url TEXT NOT NULL,
  client_id TEXT,
  client_secret_envelope_json TEXT,
  jwks_uri TEXT,
  saml_metadata_xml TEXT,
  saml_certs_json TEXT NOT NULL DEFAULT '[]',
  enabled INTEGER NOT NULL DEFAULT 1,
  auto_provision INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS upstream_sso_bindings (
  id TEXT PRIMARY KEY,
  provider_id TEXT NOT NULL REFERENCES upstream_sso_providers(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  external_subject TEXT NOT NULL,
  external_email TEXT NOT NULL DEFAULT '',
  linked_at TEXT NOT NULL,
  last_login_at TEXT,
  UNIQUE(provider_id, external_subject)
);

CREATE TABLE IF NOT EXISTS scim_tokens (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  created_by_user_id TEXT NOT NULL REFERENCES users(id),
  expires_at TEXT,
  revoked_at TEXT,
  last_used_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scim_groups (
  id TEXT PRIMARY KEY,
  external_id TEXT UNIQUE,
  display_name TEXT NOT NULL UNIQUE,
  etag TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scim_group_members (
  group_id TEXT NOT NULL REFERENCES scim_groups(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  added_at TEXT NOT NULL,
  PRIMARY KEY (group_id, user_id)
);

CREATE TABLE IF NOT EXISTS scim_group_mappings (
  id TEXT PRIMARY KEY,
  scim_group_id TEXT NOT NULL REFERENCES scim_groups(id) ON DELETE CASCADE,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  permission TEXT NOT NULL DEFAULT 'read',
  created_at TEXT NOT NULL,
  UNIQUE(scim_group_id, target_type, target_id, permission)
);

-- ============================================================================
-- 3. Connections & Credentials
-- ============================================================================

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL DEFAULT 'agent_api_key',
  name TEXT NOT NULL,
  prefix TEXT NOT NULL,
  secret_hash TEXT NOT NULL UNIQUE,
  previous_secret_hash TEXT,
  overlap_expires_at TEXT,
  scopes_json TEXT NOT NULL DEFAULT '[]',
  mailbox_allowlist_json TEXT NOT NULL DEFAULT '[]',
  collection_grants_json TEXT NOT NULL DEFAULT '{}',
  ip_allowlist_json TEXT NOT NULL DEFAULT '[]',
  expires_at TEXT,
  revoked_at TEXT,
  last_used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id, kind);

-- ============================================================================
-- 4. Core Mail, Search (Dual-Slot FTS5), Spam/Bayes & Contacts
-- ============================================================================

CREATE TABLE IF NOT EXISTS domains (
  id TEXT PRIMARY KEY,
  hostname TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'pending',
  inbound_enabled INTEGER NOT NULL DEFAULT 0,
  outbound_enabled INTEGER NOT NULL DEFAULT 0,
  default_transport_id TEXT,
  default_quota_bytes INTEGER NOT NULL DEFAULT 10737418240,
  pool_quota_bytes INTEGER,
  dkim_selector TEXT NOT NULL DEFAULT 'tower',
  dns_audit_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domain_rules (
  id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  priority INTEGER NOT NULL DEFAULT 100,
  match_field TEXT NOT NULL,
  match_operator TEXT NOT NULL,
  match_value TEXT NOT NULL,
  action TEXT NOT NULL,
  action_target TEXT,
  keep_copy INTEGER NOT NULL DEFAULT 0,
  reject_reason TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  hit_count INTEGER NOT NULL DEFAULT 0,
  last_matched_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_domain_rules_priority ON domain_rules(domain_id, priority DESC);

CREATE TABLE IF NOT EXISTS mailboxes (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(id),
  domain_id TEXT NOT NULL REFERENCES domains(id),
  local_part TEXT NOT NULL,
  collision_key TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  avatar_r2_key TEXT,
  kind TEXT NOT NULL DEFAULT 'personal',
  mirror_all_domains INTEGER NOT NULL DEFAULT 0,
  wrapped_dek_json TEXT NOT NULL,
  signature_html TEXT NOT NULL DEFAULT '',
  signature_text TEXT NOT NULL DEFAULT '',
  ooo_enabled INTEGER NOT NULL DEFAULT 0,
  ooo_subject TEXT NOT NULL DEFAULT '',
  ooo_body TEXT NOT NULL DEFAULT '',
  mailbox_preferences_json TEXT NOT NULL DEFAULT '{}',
  disabled INTEGER NOT NULL DEFAULT 0,
  storage_quota_bytes INTEGER NOT NULL DEFAULT 10737418240,
  storage_used_bytes INTEGER NOT NULL DEFAULT 0,
  custom_metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mailboxes_owner ON mailboxes(owner_user_id);

CREATE TABLE IF NOT EXISTS mailbox_aliases (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  domain_id TEXT NOT NULL REFERENCES domains(id),
  local_part TEXT NOT NULL,
  collision_key TEXT NOT NULL UNIQUE,
  is_mirror INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mailbox_aliases_mailbox ON mailbox_aliases(mailbox_id);

CREATE TABLE IF NOT EXISTS mailbox_grants (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  grantee_type TEXT NOT NULL DEFAULT 'user',
  grantee_id TEXT NOT NULL,
  permission TEXT NOT NULL,
  granted_by_user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  UNIQUE(mailbox_id, grantee_type, grantee_id, permission)
);
CREATE INDEX IF NOT EXISTS idx_mailbox_grants_grantee ON mailbox_grants(grantee_type, grantee_id);

CREATE TABLE IF NOT EXISTS mail_folders (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  color TEXT NOT NULL DEFAULT '#4f46e5',
  sort_order INTEGER NOT NULL DEFAULT 0,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  UNIQUE(mailbox_id, name)
);

CREATE TABLE IF NOT EXISTS mail_labels (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  color TEXT NOT NULL DEFAULT '#4f46e5',
  created_at TEXT NOT NULL,
  UNIQUE(mailbox_id, name)
);

CREATE TABLE IF NOT EXISTS mail_messages (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  thread_id TEXT NOT NULL,
  rfc_message_id TEXT,
  in_reply_to TEXT,
  references_json TEXT NOT NULL DEFAULT '[]',
  direction TEXT NOT NULL,
  status TEXT NOT NULL,
  prior_status TEXT,
  folder_id TEXT REFERENCES mail_folders(id) ON DELETE SET NULL,
  from_name TEXT NOT NULL,
  from_address TEXT NOT NULL,
  to_json TEXT NOT NULL,
  cc_json TEXT NOT NULL DEFAULT '[]',
  bcc_json TEXT NOT NULL DEFAULT '[]',
  reply_to TEXT,
  subject TEXT NOT NULL,
  snippet TEXT NOT NULL,
  text_body TEXT NOT NULL DEFAULT '',
  html_body TEXT,
  has_remote_images INTEGER NOT NULL DEFAULT 0,
  body_r2_key TEXT,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  read INTEGER NOT NULL DEFAULT 0,
  starred INTEGER NOT NULL DEFAULT 0,
  draft INTEGER NOT NULL DEFAULT 0,
  answered INTEGER NOT NULL DEFAULT 0,
  forwarded INTEGER NOT NULL DEFAULT 0,
  spam_score INTEGER NOT NULL DEFAULT 0,
  spam_verdict TEXT NOT NULL DEFAULT 'inbox',
  auth_spf TEXT NOT NULL DEFAULT 'none',
  auth_dkim TEXT NOT NULL DEFAULT 'none',
  auth_dmarc TEXT NOT NULL DEFAULT 'none',
  list_unsubscribe TEXT,
  snoozed_until TEXT,
  scheduled_at TEXT,
  received_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_mail_messages_mailbox_received ON mail_messages(mailbox_id, received_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_mail_messages_mailbox_status ON mail_messages(mailbox_id, status, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_mail_messages_thread ON mail_messages(mailbox_id, thread_id);
CREATE INDEX IF NOT EXISTS idx_mail_messages_folder ON mail_messages(mailbox_id, folder_id);
CREATE INDEX IF NOT EXISTS idx_mail_messages_mailbox_folder ON mail_messages(mailbox_id, folder_id, status, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_mail_messages_mailbox_rfc_id ON mail_messages(mailbox_id, rfc_message_id);

CREATE TABLE IF NOT EXISTS mail_message_labels (
  message_id TEXT NOT NULL REFERENCES mail_messages(id) ON DELETE CASCADE,
  label_id TEXT NOT NULL REFERENCES mail_labels(id) ON DELETE CASCADE,
  added_at TEXT NOT NULL,
  PRIMARY KEY (message_id, label_id)
);
CREATE INDEX IF NOT EXISTS idx_mail_message_labels_label ON mail_message_labels(label_id);

CREATE TABLE IF NOT EXISTS mail_attachments (
  id TEXT PRIMARY KEY,
  message_id TEXT NOT NULL REFERENCES mail_messages(id) ON DELETE CASCADE,
  filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  content_id TEXT,
  is_inline INTEGER NOT NULL DEFAULT 0,
  r2_key TEXT NOT NULL,
  sha256 TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mail_attachments_message ON mail_attachments(message_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_mail_attachments_r2_key ON mail_attachments(r2_key);

CREATE TABLE IF NOT EXISTS mail_rules (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  priority INTEGER NOT NULL DEFAULT 100,
  match_field TEXT NOT NULL,
  match_operator TEXT NOT NULL,
  match_value TEXT NOT NULL,
  action TEXT NOT NULL,
  action_target TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  hit_count INTEGER NOT NULL DEFAULT 0,
  last_matched_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mail_rules_mailbox ON mail_rules(mailbox_id, priority DESC);

CREATE TABLE IF NOT EXISTS mail_templates (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  subject TEXT NOT NULL DEFAULT '',
  text_body TEXT NOT NULL DEFAULT '',
  html_body TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(mailbox_id, name)
);

CREATE TABLE IF NOT EXISTS mail_send_jobs (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  message_id TEXT REFERENCES mail_messages(id) ON DELETE SET NULL,
  idempotency_key TEXT,
  status TEXT NOT NULL DEFAULT 'queued',
  transport_id TEXT,
  scheduled_at TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  next_attempt_at TEXT,
  last_error TEXT,
  provider_message_id TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mail_send_jobs_status_due
  ON mail_send_jobs(status, next_attempt_at, scheduled_at);
CREATE INDEX IF NOT EXISTS idx_mail_send_jobs_status_updated
  ON mail_send_jobs(status, updated_at);

CREATE TABLE IF NOT EXISTS mail_idempotency_keys (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  idempotency_key TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  message_id TEXT NOT NULL REFERENCES mail_messages(id) ON DELETE CASCADE,
  send_job_id TEXT NOT NULL REFERENCES mail_send_jobs(id) ON DELETE CASCADE,
  response_json TEXT NOT NULL DEFAULT '{}',
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(mailbox_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_mail_idempotency_expires ON mail_idempotency_keys(expires_at);

-- Dual-slot FTS5 tables for zero-downtime rebuilds
CREATE VIRTUAL TABLE IF NOT EXISTS mail_fts_a USING fts5(
  message_id UNINDEXED,
  mailbox_id UNINDEXED,
  subject,
  sender,
  recipients,
  body_text
);

CREATE VIRTUAL TABLE IF NOT EXISTS mail_fts_b USING fts5(
  message_id UNINDEXED,
  mailbox_id UNINDEXED,
  subject,
  sender,
  recipients,
  body_text
);

CREATE TABLE IF NOT EXISTS mail_fts_meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  active_slot TEXT NOT NULL DEFAULT 'a',
  rebuilding_slot TEXT,
  last_rebuilt_at TEXT,
  updated_at TEXT NOT NULL
);
INSERT OR IGNORE INTO mail_fts_meta (id, active_slot, updated_at)
VALUES (1, 'a', '1970-01-01T00:00:00.000Z');

CREATE TABLE IF NOT EXISTS mail_fts_map (
  message_id TEXT PRIMARY KEY REFERENCES mail_messages(id) ON DELETE CASCADE,
  slot TEXT NOT NULL CHECK (slot IN ('a', 'b')),
  fts_rowid INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_mail_fts_map_slot_rowid ON mail_fts_map(slot, fts_rowid);

CREATE TABLE IF NOT EXISTS spam_reputation (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  key_hash TEXT NOT NULL,
  ham_count INTEGER NOT NULL DEFAULT 0,
  spam_count INTEGER NOT NULL DEFAULT 0,
  score_adjustment INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  UNIQUE(mailbox_id, kind, key_hash)
);

CREATE TABLE IF NOT EXISTS spam_bayes_tokens (
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
  token TEXT NOT NULL,
  ham_count INTEGER NOT NULL DEFAULT 0,
  spam_count INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (mailbox_id, token)
);

CREATE TABLE IF NOT EXISTS personal_contacts (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'collected',
  blocked INTEGER NOT NULL DEFAULT 0,
  avatar_url TEXT,
  notes TEXT NOT NULL DEFAULT '',
  last_contacted_at TEXT,
  custom_metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(owner_user_id, email)
);
CREATE INDEX IF NOT EXISTS idx_personal_contacts_owner ON personal_contacts(owner_user_id, blocked);

CREATE TABLE IF NOT EXISTS distribution_lists (
  id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL REFERENCES domains(id),
  local_part TEXT NOT NULL,
  collision_key TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(id),
  visibility TEXT NOT NULL DEFAULT 'members',
  send_policy TEXT NOT NULL DEFAULT 'organization',
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS distribution_list_members (
  list_id TEXT NOT NULL REFERENCES distribution_lists(id) ON DELETE CASCADE,
  member_type TEXT NOT NULL,
  member_value TEXT NOT NULL,
  can_send INTEGER NOT NULL DEFAULT 1,
  added_at TEXT NOT NULL,
  PRIMARY KEY (list_id, member_type, member_value)
);

-- ============================================================================
-- 5. Team Messaging & First-Class Agent Identities
-- ============================================================================

CREATE TABLE IF NOT EXISTS chat_channels (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'public',
  topic TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  posting_policy TEXT NOT NULL DEFAULT 'all',
  archived INTEGER NOT NULL DEFAULT 0,
  active_huddle_id TEXT,
  created_by TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chat_channel_members (
  channel_id TEXT NOT NULL REFERENCES chat_channels(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'member',
  muted INTEGER NOT NULL DEFAULT 0,
  last_read_at TEXT,
  joined_at TEXT NOT NULL,
  PRIMARY KEY (channel_id, user_id)
);

CREATE TABLE IF NOT EXISTS chat_messages (
  id TEXT PRIMARY KEY,
  channel_id TEXT NOT NULL REFERENCES chat_channels(id) ON DELETE CASCADE,
  thread_root_id TEXT,
  author_id TEXT NOT NULL,
  author_name TEXT NOT NULL DEFAULT '',
  author_handle TEXT NOT NULL DEFAULT '',
  author_type TEXT NOT NULL DEFAULT 'human',
  body TEXT NOT NULL,
  attachments_json TEXT NOT NULL DEFAULT '[]',
  pinned INTEGER NOT NULL DEFAULT 0,
  also_send_to_channel INTEGER NOT NULL DEFAULT 0,
  edited_at TEXT,
  deleted_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chat_messages_channel ON chat_messages(channel_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_chat_messages_thread ON chat_messages(channel_id, thread_root_id, created_at ASC);

CREATE TABLE IF NOT EXISTS chat_reactions (
  id TEXT PRIMARY KEY,
  message_id TEXT NOT NULL REFERENCES chat_messages(id) ON DELETE CASCADE,
  actor_id TEXT NOT NULL,
  actor_type TEXT NOT NULL DEFAULT 'human',
  emoji TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(message_id, actor_id, emoji)
);
CREATE INDEX IF NOT EXISTS idx_chat_reactions_message ON chat_reactions(message_id);

CREATE TABLE IF NOT EXISTS agent_identities (
  id TEXT PRIMARY KEY,
  handle TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  avatar_url TEXT,
  sponsor_user_id TEXT NOT NULL REFERENCES users(id),
  mailbox_id TEXT REFERENCES mailboxes(id) ON DELETE SET NULL,
  paused INTEGER NOT NULL DEFAULT 0,
  max_consecutive_turns INTEGER NOT NULL DEFAULT 5,
  require_approval_external_mail INTEGER NOT NULL DEFAULT 1,
  webhook_url TEXT,
  webhook_secret_envelope_json TEXT,
  transport_mode TEXT NOT NULL DEFAULT 'mcp+stream',
  last_active_at TEXT,
  custom_metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_credentials (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE CASCADE,
  kind TEXT NOT NULL DEFAULT 'api_key',
  name TEXT NOT NULL,
  prefix TEXT NOT NULL,
  secret_hash TEXT NOT NULL UNIQUE,
  previous_secret_hash TEXT,
  overlap_expires_at TEXT,
  scopes_json TEXT NOT NULL DEFAULT '[]',
  expires_at TEXT,
  revoked_at TEXT,
  last_used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_credentials_agent ON agent_credentials(agent_id);

CREATE TABLE IF NOT EXISTS agent_channel_memberships (
  agent_id TEXT NOT NULL REFERENCES agent_identities(id) ON DELETE CASCADE,
  channel_id TEXT NOT NULL REFERENCES chat_channels(id) ON DELETE CASCADE,
  visibility TEXT NOT NULL DEFAULT 'mention-only',
  can_post INTEGER NOT NULL DEFAULT 1,
  can_upload_files INTEGER NOT NULL DEFAULT 0,
  can_react INTEGER NOT NULL DEFAULT 1,
  added_by_user_id TEXT NOT NULL REFERENCES users(id),
  added_at TEXT NOT NULL,
  PRIMARY KEY (agent_id, channel_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_memberships_channel ON agent_channel_memberships(channel_id);

-- ============================================================================
-- 6. Calendar, Address Books & Cloudflare Realtime Video Meetings
-- ============================================================================

CREATE TABLE IF NOT EXISTS calendars (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT REFERENCES mailboxes(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  color TEXT NOT NULL DEFAULT '#4f46e5',
  timezone TEXT NOT NULL DEFAULT 'UTC',
  default_privacy TEXT NOT NULL DEFAULT 'default',
  ctag TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_calendars_owner ON calendars(owner_user_id);

CREATE TABLE IF NOT EXISTS calendar_events (
  id TEXT PRIMARY KEY,
  calendar_id TEXT NOT NULL REFERENCES calendars(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(id),
  uid TEXT NOT NULL,
  title TEXT NOT NULL,
  starts_at TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  all_day INTEGER NOT NULL DEFAULT 0,
  timezone TEXT NOT NULL DEFAULT 'UTC',
  rrule TEXT,
  location TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  privacy TEXT NOT NULL DEFAULT 'default',
  attendees_json TEXT NOT NULL DEFAULT '[]',
  meeting_id TEXT,
  etag TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(calendar_id, uid)
);
CREATE INDEX IF NOT EXISTS idx_calendar_events_range ON calendar_events(calendar_id, starts_at, ends_at);

CREATE TABLE IF NOT EXISTS calendar_rsvps (
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL REFERENCES calendar_events(id) ON DELETE CASCADE,
  attendee_email TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  rsvp_token_hash TEXT,
  comment TEXT NOT NULL DEFAULT '',
  verified_via_dkim INTEGER NOT NULL DEFAULT 0,
  responded_at TEXT,
  updated_at TEXT NOT NULL,
  UNIQUE(event_id, attendee_email)
);

CREATE TABLE IF NOT EXISTS address_books (
  id TEXT PRIMARY KEY,
  mailbox_id TEXT REFERENCES mailboxes(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  ctag TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_address_books_owner ON address_books(owner_user_id);

CREATE TABLE IF NOT EXISTS contact_cards (
  id TEXT PRIMARY KEY,
  address_book_id TEXT NOT NULL REFERENCES address_books(id) ON DELETE CASCADE,
  uid TEXT NOT NULL,
  full_name TEXT NOT NULL,
  email TEXT NOT NULL DEFAULT '',
  phone TEXT NOT NULL DEFAULT '',
  organization TEXT NOT NULL DEFAULT '',
  raw_vcard TEXT NOT NULL,
  etag TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(address_book_id, uid)
);
CREATE INDEX IF NOT EXISTS idx_contact_cards_book_name ON contact_cards(address_book_id, full_name);

CREATE TABLE IF NOT EXISTS meeting_rooms (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  host_user_id TEXT NOT NULL REFERENCES users(id),
  channel_id TEXT REFERENCES chat_channels(id) ON DELETE SET NULL,
  calendar_event_id TEXT REFERENCES calendar_events(id) ON DELETE SET NULL,
  provider TEXT NOT NULL DEFAULT 'cloudflare-realtimekit',
  provider_meeting_id TEXT,
  provider_claim_expires_at TEXT,
  status TEXT NOT NULL DEFAULT 'idle',
  waiting_room_enabled INTEGER NOT NULL DEFAULT 1,
  allow_guests INTEGER NOT NULL DEFAULT 1,
  passcode_hash TEXT,
  recording_enabled INTEGER NOT NULL DEFAULT 0,
  locked INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  ended_at TEXT
);

CREATE TABLE IF NOT EXISTS meeting_participants (
  id TEXT PRIMARY KEY,
  meeting_id TEXT NOT NULL REFERENCES meeting_rooms(id) ON DELETE CASCADE,
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'participant',
  admission_state TEXT NOT NULL DEFAULT 'admitted',
  guest_token_hash TEXT,
  audio_muted INTEGER NOT NULL DEFAULT 0,
  video_muted INTEGER NOT NULL DEFAULT 0,
  screen_sharing INTEGER NOT NULL DEFAULT 0,
  joined_at TEXT NOT NULL,
  left_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_meeting_participants_room ON meeting_participants(meeting_id, left_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_meeting_participants_guest_token ON meeting_participants(meeting_id, guest_token_hash) WHERE guest_token_hash IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_meeting_participants_active_user
  ON meeting_participants(meeting_id, user_id)
  WHERE user_id IS NOT NULL AND left_at IS NULL;

-- ============================================================================
-- 7. Deliverability, Push & Enterprise Compliance
-- ============================================================================

CREATE TABLE IF NOT EXISTS outbound_transports (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL DEFAULT 'edge_email',
  config_json TEXT NOT NULL DEFAULT '{}',
  secret_ref TEXT,
  secret_envelope_json TEXT,
  is_default INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  data_residency_accepted INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS transactional_accounts (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  owner_user_id TEXT NOT NULL REFERENCES users(id),
  approved_from_json TEXT NOT NULL DEFAULT '[]',
  transport_id TEXT REFERENCES outbound_transports(id) ON DELETE SET NULL,
  rate_limit_per_minute INTEGER NOT NULL DEFAULT 60,
  daily_quota INTEGER NOT NULL DEFAULT 10000,
  sent_today INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS suppression_list (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  reason TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'manual',
  details_json TEXT NOT NULL DEFAULT '{}',
  expires_at TEXT,
  released_at TEXT,
  released_by_user_id TEXT REFERENCES users(id),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_suppression_active ON suppression_list(email, released_at);

CREATE TABLE IF NOT EXISTS provider_feedback_events (
  provider TEXT NOT NULL,
  event_id TEXT NOT NULL,
  received_at TEXT NOT NULL,
  PRIMARY KEY (provider, event_id)
);

CREATE TABLE IF NOT EXISTS mail_soft_bounces (
  id TEXT PRIMARY KEY,
  recipient_email TEXT NOT NULL,
  provider TEXT NOT NULL,
  recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mail_soft_bounces_recipient_time ON mail_soft_bounces(recipient_email, recorded_at DESC);

CREATE TABLE IF NOT EXISTS dmarc_reports (
  id TEXT PRIMARY KEY,
  domain_hostname TEXT NOT NULL,
  org_name TEXT NOT NULL,
  report_id TEXT NOT NULL,
  date_range_begin TEXT NOT NULL,
  date_range_end TEXT NOT NULL,
  total_messages INTEGER NOT NULL DEFAULT 0,
  passed_spf INTEGER NOT NULL DEFAULT 0,
  passed_dkim INTEGER NOT NULL DEFAULT 0,
  raw_r2_key TEXT,
  summary_json TEXT NOT NULL DEFAULT '{}',
  received_at TEXT NOT NULL,
  UNIQUE(org_name, report_id)
);

CREATE TABLE IF NOT EXISTS webhook_subscriptions (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  url TEXT NOT NULL,
  events_json TEXT NOT NULL DEFAULT '[]',
  secret_envelope_json TEXT NOT NULL,
  previous_secret_envelope_json TEXT,
  overlap_expires_at TEXT,
  include_body INTEGER NOT NULL DEFAULT 0,
  mailbox_id TEXT REFERENCES mailboxes(id) ON DELETE SET NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  failure_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id TEXT PRIMARY KEY,
  subscription_id TEXT NOT NULL REFERENCES webhook_subscriptions(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  http_status INTEGER,
  last_error TEXT,
  next_attempt_at TEXT,
  delivered_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_status ON webhook_deliveries(status, next_attempt_at);

-- PWA Push Subscriptions (20-device per-user LRU cap & cross-user endpoint ownership guard)
CREATE TABLE IF NOT EXISTS push_subscriptions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  endpoint TEXT NOT NULL UNIQUE,
  p256dh TEXT NOT NULL,
  auth TEXT NOT NULL,
  user_agent TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_push_subscriptions_user ON push_subscriptions(user_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS dlp_policies (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  scope_type TEXT NOT NULL DEFAULT 'org',
  scope_id TEXT NOT NULL DEFAULT '',
  rules_json TEXT NOT NULL DEFAULT '[]',
  verdict TEXT NOT NULL DEFAULT 'warn',
  enabled INTEGER NOT NULL DEFAULT 1,
  priority INTEGER NOT NULL DEFAULT 100,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dlp_reviews (
  id TEXT PRIMARY KEY,
  policy_id TEXT REFERENCES dlp_policies(id) ON DELETE SET NULL,
  send_job_id TEXT REFERENCES mail_send_jobs(id) ON DELETE SET NULL,
  mailbox_id TEXT REFERENCES mailboxes(id) ON DELETE SET NULL,
  submitted_by_user_id TEXT NOT NULL REFERENCES users(id),
  status TEXT NOT NULL DEFAULT 'pending',
  matched_rules_json TEXT NOT NULL DEFAULT '[]',
  redacted_evidence_json TEXT NOT NULL DEFAULT '{}',
  reviewer_user_id TEXT REFERENCES users(id),
  reviewer_note TEXT,
  content_hash TEXT NOT NULL,
  reviewed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dlp_reviews_status ON dlp_reviews(status, created_at DESC);

CREATE TABLE IF NOT EXISTS retention_policies (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  scope_type TEXT NOT NULL DEFAULT 'org',
  scope_id TEXT NOT NULL DEFAULT '',
  target_kind TEXT NOT NULL DEFAULT 'general',
  retain_days INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS legal_holds (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  scope_type TEXT NOT NULL DEFAULT 'mailbox',
  scope_id TEXT NOT NULL DEFAULT '',
  query_text TEXT,
  reason TEXT NOT NULL DEFAULT '',
  created_by_user_id TEXT NOT NULL REFERENCES users(id),
  status TEXT NOT NULL DEFAULT 'active',
  released_by_user_id TEXT REFERENCES users(id),
  release_disposition TEXT,
  released_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_legal_holds_status ON legal_holds(status);

-- Append-only Hash-Chained Audit Log (DB-trigger enforced immutability)
CREATE TABLE IF NOT EXISTS audit_log (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_pseudonym TEXT NOT NULL,
  agent_id TEXT,
  sponsor_user_id TEXT,
  credential_id TEXT,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  outcome TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  prev_hash TEXT NOT NULL,
  chain_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_log_prev_hash_unique ON audit_log(prev_hash);

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TABLE IF NOT EXISTS audit_verification_checkpoints (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  last_verified_seq INTEGER NOT NULL DEFAULT 0,
  last_verified_hash TEXT NOT NULL DEFAULT '',
  chain_valid INTEGER NOT NULL DEFAULT 1,
  entry_count INTEGER NOT NULL DEFAULT 0,
  verified_at TEXT NOT NULL
);
`;

/**
 * Additive core migration 0002 for drafts, compliance, WORM, eDiscovery, DSAR, SIEM, alerts, and sync.
 * Kept byte-for-byte identical to `packages/db/migrations/core/0002_workspace_suite.sql`.
 */
export const WORKSPACE_SUITE_MIGRATION_SQL = `-- FlyCockpit/tower additive core migration 0002 (core/0002_workspace_suite.sql)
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
`;

/**
 * Additive core migration 0003 for CalDAV/CardDAV raw ICS/href preservation and RFC 6578 sync tombstones.
 * Kept byte-for-byte identical to `packages/db/migrations/core/0003_dav_sync_and_raw_ics.sql`.
 */
export const DAV_SYNC_AND_RAW_ICS_MIGRATION_SQL = `-- FlyCockpit/tower additive core migration 0003 (core/0003_dav_sync_and_raw_ics.sql)
-- Adds raw_ics and dav_href columns for lossless CalDAV/CardDAV round-tripping,
-- calendar descriptions for CalDAV PROPPATCH, and monotonic RFC 6578 sync-collection
-- counters and deletion tombstones.

PRAGMA foreign_keys = ON;

ALTER TABLE calendars ADD COLUMN description TEXT NOT NULL DEFAULT '';
ALTER TABLE calendar_events ADD COLUMN raw_ics TEXT;
ALTER TABLE calendar_events ADD COLUMN dav_href TEXT;
ALTER TABLE contact_cards ADD COLUMN dav_href TEXT;

CREATE TABLE IF NOT EXISTS dav_sync_counters (
  collection_type TEXT NOT NULL CHECK (collection_type IN ('calendar', 'addressbook')),
  collection_id TEXT NOT NULL,
  sync_seq INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (collection_type, collection_id)
);

CREATE TABLE IF NOT EXISTS dav_sync_tombstones (
  id TEXT PRIMARY KEY,
  collection_type TEXT NOT NULL CHECK (collection_type IN ('calendar', 'addressbook')),
  collection_id TEXT NOT NULL,
  resource_uid TEXT NOT NULL,
  resource_href TEXT NOT NULL,
  sync_seq INTEGER NOT NULL,
  deleted_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dav_sync_tombstones_coll_seq
  ON dav_sync_tombstones (collection_type, collection_id, sync_seq);

CREATE UNIQUE INDEX IF NOT EXISTS idx_calendar_events_cal_href
  ON calendar_events (calendar_id, dav_href)
  WHERE dav_href IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_contact_cards_book_href
  ON contact_cards (address_book_id, dav_href)
  WHERE dav_href IS NOT NULL;
`;

/**
 * Additive core migration 0004 for meeting recordings, encrypted Whisper transcripts,
 * idle meeting activity/schedule tracking, and CalDAV VTODO tasks.
 * Kept byte-for-byte identical to `packages/db/migrations/core/0004_recordings_transcripts_vtodo.sql`.
 */
export const RECORDINGS_TRANSCRIPTS_VTODO_MIGRATION_SQL = `-- FlyCockpit/tower additive core migration 0004 (core/0004_recordings_transcripts_vtodo.sql)
-- Adds opt-in meeting transcription, idle meeting activity/schedule tracking,
-- encrypted meeting recordings & Whisper transcripts, and CalDAV VTODO tasks.

PRAGMA foreign_keys = ON;

ALTER TABLE meeting_rooms ADD COLUMN transcription_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE meeting_rooms ADD COLUMN last_activity_at TEXT;
ALTER TABLE meeting_rooms ADD COLUMN scheduled_end_at TEXT;

CREATE TABLE IF NOT EXISTS meeting_recordings (
  id TEXT PRIMARY KEY,
  meeting_id TEXT NOT NULL REFERENCES meeting_rooms(id) ON DELETE CASCADE,
  provider_recording_id TEXT,
  status TEXT NOT NULL DEFAULT 'recording' CHECK (status IN ('recording', 'processing', 'ready', 'failed')),
  r2_object_key TEXT,
  dek_wrapped TEXT,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  duration_seconds INTEGER NOT NULL DEFAULT 0,
  mime_type TEXT NOT NULL DEFAULT 'video/mp4',
  transcript_status TEXT NOT NULL DEFAULT 'disabled' CHECK (transcript_status IN ('disabled', 'pending', 'processing', 'ready', 'failed')),
  transcript_text_encrypted TEXT,
  transcript_dek_wrapped TEXT,
  transcript_summary_encrypted TEXT,
  transcript_language TEXT,
  transcript_error TEXT,
  created_by_user_id TEXT,
  started_at TEXT NOT NULL,
  ended_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_meeting_recordings_meeting
  ON meeting_recordings (meeting_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_meeting_recordings_provider
  ON meeting_recordings (provider_recording_id)
  WHERE provider_recording_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS calendar_tasks (
  id TEXT PRIMARY KEY,
  calendar_id TEXT NOT NULL REFERENCES calendars(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL,
  uid TEXT NOT NULL,
  dav_href TEXT,
  summary TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'NEEDS-ACTION' CHECK (status IN ('NEEDS-ACTION', 'IN-PROCESS', 'COMPLETED', 'CANCELLED')),
  priority INTEGER NOT NULL DEFAULT 0,
  due_at TEXT,
  completed_at TEXT,
  percent_complete INTEGER NOT NULL DEFAULT 0,
  timezone TEXT NOT NULL DEFAULT 'UTC',
  rrule TEXT,
  raw_ics TEXT,
  etag TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (calendar_id, uid)
);

CREATE INDEX IF NOT EXISTS idx_calendar_tasks_cal
  ON calendar_tasks (calendar_id, updated_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_calendar_tasks_cal_href
  ON calendar_tasks (calendar_id, dav_href)
  WHERE dav_href IS NOT NULL;
`;

/**
 * Additive core migration 0005 for first-class workspace groups/teams on scim_groups
 * and explicit OIDC/SAML access_policy on idp_applications.
 * Kept byte-for-byte identical to `packages/db/migrations/core/0005_groups_teams_and_app_access.sql`.
 */
export const GROUPS_TEAMS_AND_APP_ACCESS_MIGRATION_SQL = `-- FlyCockpit/tower additive core migration 0005 (core/0005_groups_teams_and_app_access.sql)
-- Adds first-class workspace groups/teams metadata and distribution-list / chat-channel links
-- on scim_groups, and explicit OIDC/SAML access_policy on idp_applications.

PRAGMA foreign_keys = ON;

ALTER TABLE scim_groups ADD COLUMN description TEXT NOT NULL DEFAULT '';
ALTER TABLE scim_groups ADD COLUMN linked_distribution_list_id TEXT REFERENCES distribution_lists(id) ON DELETE SET NULL;
ALTER TABLE scim_groups ADD COLUMN linked_chat_channel_id TEXT REFERENCES chat_channels(id) ON DELETE SET NULL;
ALTER TABLE idp_applications ADD COLUMN access_policy TEXT NOT NULL DEFAULT 'all_users' CHECK (access_policy IN ('all_users', 'restricted'));
`;

/**
 * Additive core migration 0006 for chat media/file attachments and Mail Drop expiring file shares.
 * Kept byte-for-byte identical to `packages/db/migrations/core/0006_chat_media_and_file_shares.sql`.
 */
export const CHAT_MEDIA_AND_FILE_SHARES_MIGRATION_SQL = `-- FlyCockpit/tower additive core migration 0006 (core/0006_chat_media_and_file_shares.sql)
-- Adds chat media/file attachments (chat_attachments) and Mail Drop expiring file shares (file_shares).

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS chat_attachments (
  id TEXT PRIMARY KEY,
  channel_id TEXT NOT NULL REFERENCES chat_channels(id) ON DELETE CASCADE,
  message_id TEXT REFERENCES chat_messages(id) ON DELETE SET NULL,
  uploaded_by_id TEXT NOT NULL,
  uploaded_by_type TEXT NOT NULL DEFAULT 'human' CHECK (uploaded_by_type IN ('human', 'agent')),
  r2_key TEXT NOT NULL UNIQUE,
  filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'file' CHECK (kind IN ('image', 'video', 'audio', 'file')),
  size_bytes INTEGER NOT NULL,
  width INTEGER,
  height INTEGER,
  sha256 TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_chat_attachments_channel ON chat_attachments(channel_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_chat_attachments_message ON chat_attachments(message_id);
CREATE INDEX IF NOT EXISTS idx_chat_attachments_staged ON chat_attachments(message_id, created_at);

CREATE TABLE IF NOT EXISTS file_shares (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  mailbox_id TEXT REFERENCES mailboxes(id) ON DELETE SET NULL,
  r2_key TEXT NOT NULL UNIQUE,
  filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  sha256 TEXT NOT NULL DEFAULT '',
  passcode_hash TEXT,
  expires_at TEXT,
  revoked_at TEXT,
  r2_deleted_at TEXT,
  download_count INTEGER NOT NULL DEFAULT 0,
  last_downloaded_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_file_shares_user ON file_shares(created_by_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_file_shares_expires ON file_shares(expires_at, r2_deleted_at);
`;

export const RETENTION_INDEXES_AND_DRAFT_BODIES_MIGRATION_SQL = `-- FlyCockpit/tower Core Migration 0007
-- Retention pruning timestamp indexes and draft body R2 offload column.

CREATE INDEX IF NOT EXISTS idx_provider_feedback_events_received
  ON provider_feedback_events(received_at);

CREATE INDEX IF NOT EXISTS idx_mail_soft_bounces_recorded
  ON mail_soft_bounces(recorded_at);

ALTER TABLE mail_drafts ADD COLUMN body_r2_key TEXT;
`;

/** Backward-compatible alias for `INITIAL_SCHEMA_SQL`. */
export const INITIAL_MIGRATION_SQL = INITIAL_SCHEMA_SQL;

export const CORE_MIGRATIONS: readonly MigrationEntry[] = [
  {
    track: "core",
    filename: "0001_init.sql",
    sql: INITIAL_SCHEMA_SQL,
  },
  {
    track: "core",
    filename: "0002_workspace_suite.sql",
    sql: WORKSPACE_SUITE_MIGRATION_SQL,
  },
  {
    track: "core",
    filename: "0003_dav_sync_and_raw_ics.sql",
    sql: DAV_SYNC_AND_RAW_ICS_MIGRATION_SQL,
  },
  {
    track: "core",
    filename: "0004_recordings_transcripts_vtodo.sql",
    sql: RECORDINGS_TRANSCRIPTS_VTODO_MIGRATION_SQL,
  },
  {
    track: "core",
    filename: "0005_groups_teams_and_app_access.sql",
    sql: GROUPS_TEAMS_AND_APP_ACCESS_MIGRATION_SQL,
  },
  {
    track: "core",
    filename: "0006_chat_media_and_file_shares.sql",
    sql: CHAT_MEDIA_AND_FILE_SHARES_MIGRATION_SQL,
  },
  {
    track: "core",
    filename: "0007_retention_indexes_and_draft_bodies.sql",
    sql: RETENTION_INDEXES_AND_DRAFT_BODIES_MIGRATION_SQL,
  },
];

export async function applyInitialMigration(db: D1Database): Promise<void> {
  await applyTwoTrackMigrations(db, CORE_MIGRATIONS);
}
