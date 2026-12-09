-- +goose Up
-- Network discovery (source "network" of asset discovery): ranges scanned
-- from a server inside them, SNMP logins, and routers/controllers read over
-- their API. Secrets are sealed with the secrets box.
CREATE TABLE network_scans (
    id           uuid PRIMARY KEY DEFAULT uuidv7(),
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    name         text NOT NULL DEFAULT '',
    enabled      boolean NOT NULL DEFAULT true,
    server_id    uuid NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    cidrs        text[] NOT NULL DEFAULT '{}',
    intensity    text NOT NULL DEFAULT 'gentle' CHECK (intensity IN ('gentle', 'normal')),
    fingerprint  boolean NOT NULL DEFAULT true,
    broadcast    boolean NOT NULL DEFAULT true,
    snmp         boolean NOT NULL DEFAULT true,
    last_run_at  timestamptz,
    last_ok      boolean NOT NULL DEFAULT false,
    last_problem text NOT NULL DEFAULT '',
    last_found   integer NOT NULL DEFAULT 0,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX network_scans_ws_idx ON network_scans (workspace_id);

CREATE TABLE snmp_credentials (
    id             uuid PRIMARY KEY DEFAULT uuidv7(),
    workspace_id   uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    name           text NOT NULL,
    version        text NOT NULL DEFAULT 'v2c' CHECK (version IN ('v2c', 'v3')),
    community_enc  bytea,
    username       text NOT NULL DEFAULT '',
    auth_proto     text NOT NULL DEFAULT '',
    auth_pass_enc  bytea,
    priv_proto     text NOT NULL DEFAULT '',
    priv_pass_enc  bytea,
    position       integer NOT NULL DEFAULT 0,
    last_used_at   timestamptz,
    last_answered  integer NOT NULL DEFAULT 0,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX snmp_credentials_ws_idx ON snmp_credentials (workspace_id);

CREATE TABLE network_controllers (
    id             uuid PRIMARY KEY DEFAULT uuidv7(),
    workspace_id   uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    name           text NOT NULL,
    kind           text NOT NULL CHECK (kind IN ('mikrotik', 'unifi')),
    url            text NOT NULL,
    username       text NOT NULL DEFAULT '',
    password_enc   bytea,
    site           text NOT NULL DEFAULT '',
    via_server_id  uuid REFERENCES servers (id) ON DELETE SET NULL,
    allow_internal boolean NOT NULL DEFAULT false,
    verify_tls     boolean NOT NULL DEFAULT false,
    enabled        boolean NOT NULL DEFAULT true,
    last_run_at    timestamptz,
    last_ok        boolean NOT NULL DEFAULT false,
    last_problem   text NOT NULL DEFAULT '',
    last_summary   text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX network_controllers_ws_idx ON network_controllers (workspace_id);

ALTER TABLE asset_discovery_rules ADD COLUMN device_types text[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE asset_discovery_rules DROP COLUMN device_types;
DROP TABLE network_controllers;
DROP TABLE snmp_credentials;
DROP TABLE network_scans;
