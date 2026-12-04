-- FlyCockpit/tower additive core migration 0006 (core/0006_chat_media_and_file_shares.sql)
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
