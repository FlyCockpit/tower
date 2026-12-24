-- FlyCockpit/tower Core Migration 0007
-- Retention pruning timestamp indexes and draft body R2 offload column.

CREATE INDEX IF NOT EXISTS idx_provider_feedback_events_received
  ON provider_feedback_events(received_at);

CREATE INDEX IF NOT EXISTS idx_mail_soft_bounces_recorded
  ON mail_soft_bounces(recorded_at);

ALTER TABLE mail_drafts ADD COLUMN body_r2_key TEXT;
