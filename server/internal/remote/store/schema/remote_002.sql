-- Up to which line of remote_events a full admin has seen the alerts in the panel. Everybody has a line of their own.
CREATE TABLE IF NOT EXISTS remote_alerts_seen (
  person CHAR(36) NOT NULL PRIMARY KEY,
  line   BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
