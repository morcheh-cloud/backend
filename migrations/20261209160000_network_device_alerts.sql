-- +goose Up
-- Telling about devices that show up on the network for the first time.
-- device_alerts: off, unknown (only ones Morche can't identify) or all.
-- devices_baselined: the first network read is taken as what's normal and
-- never tells.
ALTER TABLE asset_settings
    ADD COLUMN device_alerts text NOT NULL DEFAULT 'all' CHECK (device_alerts IN ('off', 'unknown', 'all')),
    ADD COLUMN device_alert_channel_ids uuid[] NOT NULL DEFAULT '{}',
    ADD COLUMN devices_baselined boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE asset_settings DROP COLUMN devices_baselined, DROP COLUMN device_alert_channel_ids, DROP COLUMN device_alerts;
