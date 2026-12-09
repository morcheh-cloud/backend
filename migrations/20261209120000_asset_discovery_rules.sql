-- +goose Up
-- Discovery rules: findings matching one are ignored or listed as assets by
-- themselves, the first enabled match wins.
CREATE TABLE asset_discovery_rules (
    id             uuid PRIMARY KEY DEFAULT uuidv7(),
    workspace_id   uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    position       integer NOT NULL DEFAULT 0,
    name           text NOT NULL DEFAULT '',
    enabled        boolean NOT NULL DEFAULT true,
    action         text NOT NULL CHECK (action IN ('ignore', 'list')),
    kinds          text[] NOT NULL DEFAULT '{}',
    sources        text[] NOT NULL DEFAULT '{}',
    server_ids     uuid[] NOT NULL DEFAULT '{}',
    pattern        text NOT NULL DEFAULT '',
    exposure       text NOT NULL DEFAULT '' CHECK (exposure IN ('', 'local', 'private', 'public')),
    owner_user_id  uuid REFERENCES users (id) ON DELETE SET NULL,
    owner_group_id uuid REFERENCES user_groups (id) ON DELETE SET NULL,
    environment    text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX asset_discovery_rules_ws_idx ON asset_discovery_rules (workspace_id, position);

-- also_keys: keys of the same thing seen by other sources, merged into this
-- row. changes: what discovery saw change, newest first (≤ 20).
ALTER TABLE asset_discoveries
    ADD COLUMN also_keys       text[] NOT NULL DEFAULT '{}',
    ADD COLUMN changes         jsonb NOT NULL DEFAULT '[]',
    ADD COLUMN changed_at      timestamptz,
    ADD COLUMN changes_seen_at timestamptz,
    ADD COLUMN rule_id         uuid REFERENCES asset_discovery_rules (id) ON DELETE SET NULL,
    ADD COLUMN handled_by      text NOT NULL DEFAULT '',
    ADD COLUMN handled_at      timestamptz;

-- sources: per source {enabled, hours} (hours 0 = the workspace's
-- discover_hours). source_state: per source, how its last read went.
ALTER TABLE asset_settings
    ADD COLUMN sources      jsonb NOT NULL DEFAULT '{}',
    ADD COLUMN source_state jsonb NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE asset_settings DROP COLUMN source_state, DROP COLUMN sources;
ALTER TABLE asset_discoveries
    DROP COLUMN handled_at, DROP COLUMN handled_by, DROP COLUMN rule_id, DROP COLUMN changes_seen_at,
    DROP COLUMN changed_at, DROP COLUMN changes, DROP COLUMN also_keys;
DROP TABLE asset_discovery_rules;
