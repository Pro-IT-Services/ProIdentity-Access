-- The log of remote management. No foreign key to users: a line stays when the person is deleted.
CREATE TABLE IF NOT EXISTS remote_events (
  id           BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  at           BIGINT NOT NULL,
  kind         VARCHAR(48) NOT NULL,
  person       CHAR(36) NULL,
  person_name  VARCHAR(255) NOT NULL DEFAULT '',
  subject      VARCHAR(80) NOT NULL DEFAULT '',
  subject_name VARCHAR(255) NOT NULL DEFAULT '',
  address      VARCHAR(45) NOT NULL DEFAULT '',
  result       VARCHAR(32) NOT NULL DEFAULT '',
  detail       JSON NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
