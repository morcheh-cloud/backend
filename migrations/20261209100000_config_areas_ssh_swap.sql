-- +goose Up

-- Quick setup writes sshd's drop-in and a swap file through the same config
-- path (snapshot, check, history, Go back) as the other areas.
ALTER TABLE server_config_changes DROP CONSTRAINT server_config_changes_area_check;
ALTER TABLE server_config_changes ADD CONSTRAINT server_config_changes_area_check
    CHECK (area IN ('hosts', 'dns', 'clock', 'network', 'repos', 'ssh', 'swap'));

-- +goose Down
DELETE FROM server_config_changes WHERE area IN ('ssh', 'swap');
ALTER TABLE server_config_changes DROP CONSTRAINT server_config_changes_area_check;
ALTER TABLE server_config_changes ADD CONSTRAINT server_config_changes_area_check
    CHECK (area IN ('hosts', 'dns', 'clock', 'network', 'repos'));
