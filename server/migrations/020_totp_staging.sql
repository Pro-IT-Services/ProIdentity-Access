-- TOTP enrolment is staged: /auth/totp/setup writes the new secret here and
-- only /auth/totp/confirm, with a code from it, moves it into totp_secret.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS totp_pending_secret VARCHAR(64) NULL DEFAULT NULL AFTER totp_enabled;
