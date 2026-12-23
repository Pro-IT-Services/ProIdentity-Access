-- Alerts to admins through ProIdentity Cloud company notifications.

-- Which people are monitored. A user with any of these on is monitored, and
-- only monitored users cause alerts about a person. All off by default.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS notify_login TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS notify_connect TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS notify_disconnect TINYINT(1) NOT NULL DEFAULT 0;

-- Who is told: one list for the whole server, of full admins.
--
-- Every table names its character set, as the core tables do. Without it a table
-- takes the database's default collation, which on an older database differs
-- from the one users.id has, and joining them then fails.
CREATE TABLE IF NOT EXISTS notification_recipients (
    user_id CHAR(36) PRIMARY KEY,
    created_at DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Alerts waiting to be sent, and what became of the recent ones. Times are UTC.
CREATE TABLE IF NOT EXISTS notification_outbox (
    id CHAR(36) PRIMARY KEY,
    event VARCHAR(64) NOT NULL,
    group_key VARCHAR(191) NOT NULL,
    category VARCHAR(40) NOT NULL,
    urgent TINYINT(1) NOT NULL DEFAULT 0,
    title VARCHAR(200) NOT NULL,
    body TEXT NOT NULL,
    extra_count INT NOT NULL DEFAULT 0,
    forced TINYINT(1) NOT NULL DEFAULT 0,
    recipients TEXT DEFAULT NULL,
    state VARCHAR(16) NOT NULL DEFAULT 'pending',
    attempts INT NOT NULL DEFAULT 0,
    next_attempt_at DATETIME NOT NULL,
    last_error VARCHAR(255) DEFAULT NULL,
    remote_id VARCHAR(64) DEFAULT NULL,
    created_at DATETIME NOT NULL,
    sent_at DATETIME DEFAULT NULL,
    INDEX idx_outbox_due (state, next_attempt_at),
    INDEX idx_outbox_group (group_key, created_at),
    INDEX idx_outbox_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Addresses each full admin has signed in from, to notice a new one.
CREATE TABLE IF NOT EXISTS user_signin_ips (
    user_id CHAR(36) NOT NULL,
    ip VARCHAR(45) NOT NULL,
    first_seen DATETIME NOT NULL,
    PRIMARY KEY (user_id, ip)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
