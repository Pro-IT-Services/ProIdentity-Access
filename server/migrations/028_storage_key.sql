-- The secrets in the database are encrypted with a key outside it (see
-- docs/storage-key.md). An encrypted value is longer than the readable one, so
-- these columns get more room. The server encrypts what is there right after the
-- migrations; the other columns that hold secrets are TEXT or LONGBLOB already.
--
-- No collation is named: a changed column then keeps the one of its table.
ALTER TABLE users
    MODIFY COLUMN totp_secret         VARCHAR(255) NULL DEFAULT NULL,
    MODIFY COLUMN totp_pending_secret VARCHAR(255) NULL DEFAULT NULL;

-- The encrypted key of the profiles that a person stored. Older versions overwrite
-- users.config_key when they can't use what is in it, so it can't stay there; it
-- is empty while the database is encrypted. This isn't a new column of users,
-- because older versions read all of those and fail on one they don't know.
CREATE TABLE IF NOT EXISTS user_config_keys (
    user_id       CHAR(36)     PRIMARY KEY,
    encrypted_key VARCHAR(255) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Rows that are there already without the check of the storage key were left behind
-- when a backup from before this migration was restored into the same database. They
-- belong to the replaced data, and would make that backup look like an encrypted
-- database. With the check they are the only copy of these keys: it is written
-- before the first key gets here and deleted after the last one is gone.
DELETE FROM user_config_keys
WHERE NOT EXISTS (SELECT 1 FROM settings WHERE `key` = 'storage_key_check');
