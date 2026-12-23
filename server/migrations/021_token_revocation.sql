-- token_version is carried in every login token. Bumping it invalidates all of
-- a user's tokens at once (password or 2FA changed, "sign out everywhere").
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS token_version INT NOT NULL DEFAULT 0;

-- Single tokens ended by /auth/logout, kept until they would have expired anyway.
CREATE TABLE IF NOT EXISTS revoked_tokens (
    token_hash CHAR(64) PRIMARY KEY,
    expires_at DATETIME NOT NULL,
    INDEX idx_revoked_tokens_expires (expires_at)
);
