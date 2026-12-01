-- FlyCockpit/tower additive core migration 0004 (core/0004_recordings_transcripts_vtodo.sql)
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
