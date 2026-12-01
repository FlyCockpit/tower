-- FlyCockpit/tower additive core migration 0005 (core/0005_groups_teams_and_app_access.sql)
-- Adds first-class workspace groups/teams metadata and distribution-list / chat-channel links
-- on scim_groups, and explicit OIDC/SAML access_policy on idp_applications.

PRAGMA foreign_keys = ON;

ALTER TABLE scim_groups ADD COLUMN description TEXT NOT NULL DEFAULT '';
ALTER TABLE scim_groups ADD COLUMN linked_distribution_list_id TEXT REFERENCES distribution_lists(id) ON DELETE SET NULL;
ALTER TABLE scim_groups ADD COLUMN linked_chat_channel_id TEXT REFERENCES chat_channels(id) ON DELETE SET NULL;
ALTER TABLE idp_applications ADD COLUMN access_policy TEXT NOT NULL DEFAULT 'all_users' CHECK (access_policy IN ('all_users', 'restricted'));
