-- FlyCockpit/tower additive core migration 0003 (core/0003_dav_sync_and_raw_ics.sql)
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
