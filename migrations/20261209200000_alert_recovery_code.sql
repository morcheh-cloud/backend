-- +goose Up

-- Tell the sign-in alert channels when someone uses a recovery code: it means
-- the phone is lost, or someone else has the codes.
ALTER TABLE app_settings ADD COLUMN alert_recovery_code boolean NOT NULL DEFAULT true;

-- +goose Down

ALTER TABLE app_settings DROP COLUMN alert_recovery_code;
