-- Account setup, for servers that require 2FA.
--
-- must_change_password: the password was set by an admin (new account or a
-- reset), so the person must choose their own at the next sign-in.
-- setup_complete: the person went through setup. Accounts that exist when this
-- runs count as set up; only accounts made later are asked to.
-- totp_method: where the person's authenticator lives: 'local' (a secret kept
-- here) or 'proidentity' (linked in the ProIdentity app, checked by its API).
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS must_change_password TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS setup_complete TINYINT(1) NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS totp_method VARCHAR(16) NOT NULL DEFAULT 'local';

ALTER TABLE users ALTER COLUMN setup_complete SET DEFAULT 0;
