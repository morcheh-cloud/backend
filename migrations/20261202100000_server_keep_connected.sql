-- +goose Up
-- Morche keeps one SSH connection open to every server that has this on, and
-- its status comes from that connection (keepalives) instead of a fresh login
-- on every check. Off = the connection closes after a few idle minutes.
ALTER TABLE servers ADD COLUMN keep_connected boolean NOT NULL DEFAULT true;

-- +goose Down
ALTER TABLE servers DROP COLUMN keep_connected;
