-- On a database made before MariaDB 11.5 and upgraded since, 022 created its
-- tables with the new default collation. They then can't be joined with users,
-- and alerts were never sent. Give them the collation users.id has, whatever
-- that is; where it is the same already, nothing happens.

SET @fix = (SELECT CONCAT('ALTER TABLE notification_recipients CONVERT TO CHARACTER SET utf8mb4 COLLATE ', u.COLLATION_NAME)
    FROM information_schema.COLUMNS u
    JOIN information_schema.COLUMNS t ON t.TABLE_SCHEMA = u.TABLE_SCHEMA AND t.TABLE_NAME = 'notification_recipients' AND t.COLUMN_NAME = 'user_id'
    WHERE u.TABLE_SCHEMA = DATABASE() AND u.TABLE_NAME = 'users' AND u.COLUMN_NAME = 'id'
      AND u.CHARACTER_SET_NAME = 'utf8mb4' AND t.COLLATION_NAME <> u.COLLATION_NAME);
SET @fix = COALESCE(@fix, 'DO 0');
PREPARE fix FROM @fix;
EXECUTE fix;
DEALLOCATE PREPARE fix;

SET @fix = (SELECT CONCAT('ALTER TABLE notification_outbox CONVERT TO CHARACTER SET utf8mb4 COLLATE ', u.COLLATION_NAME)
    FROM information_schema.COLUMNS u
    JOIN information_schema.COLUMNS t ON t.TABLE_SCHEMA = u.TABLE_SCHEMA AND t.TABLE_NAME = 'notification_outbox' AND t.COLUMN_NAME = 'id'
    WHERE u.TABLE_SCHEMA = DATABASE() AND u.TABLE_NAME = 'users' AND u.COLUMN_NAME = 'id'
      AND u.CHARACTER_SET_NAME = 'utf8mb4' AND t.COLLATION_NAME <> u.COLLATION_NAME);
SET @fix = COALESCE(@fix, 'DO 0');
PREPARE fix FROM @fix;
EXECUTE fix;
DEALLOCATE PREPARE fix;

SET @fix = (SELECT CONCAT('ALTER TABLE user_signin_ips CONVERT TO CHARACTER SET utf8mb4 COLLATE ', u.COLLATION_NAME)
    FROM information_schema.COLUMNS u
    JOIN information_schema.COLUMNS t ON t.TABLE_SCHEMA = u.TABLE_SCHEMA AND t.TABLE_NAME = 'user_signin_ips' AND t.COLUMN_NAME = 'user_id'
    WHERE u.TABLE_SCHEMA = DATABASE() AND u.TABLE_NAME = 'users' AND u.COLUMN_NAME = 'id'
      AND u.CHARACTER_SET_NAME = 'utf8mb4' AND t.COLLATION_NAME <> u.COLLATION_NAME);
SET @fix = COALESCE(@fix, 'DO 0');
PREPARE fix FROM @fix;
EXECUTE fix;
DEALLOCATE PREPARE fix;
