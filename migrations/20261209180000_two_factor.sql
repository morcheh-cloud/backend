-- +goose Up

-- Two-step sign-in with an authenticator app (TOTP, RFC 6238). The secret is
-- sealed with SECRETS_KEY. totp_pending holds a secret being set up until the
-- first code proves the app has it; totp_last_step stops a code being used
-- twice.
ALTER TABLE users
    ADD COLUMN totp_secret      bytea,
    ADD COLUMN totp_pending     bytea,
    ADD COLUMN totp_enabled_at  timestamptz,
    ADD COLUMN totp_last_step   bigint NOT NULL DEFAULT 0;

-- One-time codes for when the phone is lost. Only their SHA-256 is kept.
CREATE TABLE user_recovery_codes (
    id         uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash  bytea NOT NULL,
    used_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX user_recovery_codes_user_idx ON user_recovery_codes (user_id);

-- Admins can make everyone (or every admin) turn it on.
ALTER TABLE app_settings
    ADD COLUMN require_two_factor text NOT NULL DEFAULT 'off'
        CHECK (require_two_factor IN ('off', 'admins', 'everyone'));

-- +goose Down

ALTER TABLE app_settings DROP COLUMN require_two_factor;
DROP TABLE user_recovery_codes;
ALTER TABLE users
    DROP COLUMN totp_secret,
    DROP COLUMN totp_pending,
    DROP COLUMN totp_enabled_at,
    DROP COLUMN totp_last_step;
