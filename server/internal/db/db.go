package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	_ "github.com/go-sql-driver/mysql"
	"github.com/jmoiron/sqlx"
)

func Open(dsn string) (*sqlx.DB, error) {
	return open(dsn, false)
}

func OpenForMigration(dsn string) (*sqlx.DB, error) {
	return open(dsn, true)
}

func open(dsn string, multiStatements bool) (*sqlx.DB, error) {
	db, err := sqlx.Connect("mysql", dsnWithParams(dsn, multiStatements))
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)
	return db, nil
}

func dsnWithParams(dsn string, multiStatements bool) string {
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return fmt.Sprintf("%s%sparseTime=true&charset=utf8mb4&multiStatements=%t", dsn, sep, multiStatements)
}

// MigrateDir applies all .sql files in dir in sorted order, skipping already-applied ones.
// Tracks applied migrations in schema_migrations table.
func MigrateDir(db *sqlx.DB, dir string) error {
	// One connection for all of it: useUsersCollation sets a session variable.
	ctx := context.Background()
	conn, err := db.Connx(ctx)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer conn.Close()

	// Ensure tracking table exists
	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		filename VARCHAR(255) PRIMARY KEY,
		applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	if err := useUsersCollation(ctx, conn); err != nil {
		return fmt.Errorf("match the collation of users: %w", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read migrations dir: %w", err)
	}

	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	for _, name := range files {
		var count int
		conn.GetContext(ctx, &count, "SELECT COUNT(*) FROM schema_migrations WHERE filename=?", name)
		if count > 0 {
			continue // already applied
		}

		script, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}

		if _, err := conn.ExecContext(ctx, string(script)); err != nil {
			return fmt.Errorf("apply %s: %w", name, err)
		}

		conn.ExecContext(ctx, "INSERT INTO schema_migrations (filename) VALUES (?)", name)
		fmt.Printf("applied migration: %s\n", name)
	}
	return nil
}

// newTableCollation reads what a new utf8mb4 table gets on this connection.
const newTableCollation = "SELECT COLLATION(CONVERT('' USING utf8mb4))"

var utf8mb4Collation = regexp.MustCompile(`^utf8mb4_[0-9a-z_]+$`)

// useUsersCollation makes the tables that migrations create on this connection
// use the collation users.id has. MariaDB 11.5 changed the default for utf8mb4,
// so on a database made before that, new tables would differ from the old ones:
// foreign keys to those are refused and joins with them fail. The collation is
// read, not fixed in the migrations, because a new install has the new default.
func useUsersCollation(ctx context.Context, conn *sqlx.Conn) error {
	var collation string
	err := conn.GetContext(ctx, &collation, `SELECT COLLATION_NAME FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='users' AND COLUMN_NAME='id'`)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // new install: every table gets the same default
	}
	if err != nil {
		return err
	}
	if !utf8mb4Collation.MatchString(collation) {
		return nil
	}
	// Change something only where it is needed: an error here stops the server.
	var current string
	if err := conn.GetContext(ctx, &current, newTableCollation); err != nil {
		return err
	}
	if current != collation {
		// Older versions don't have the variable, nor the changed default.
		var variable struct {
			Name  string `db:"Variable_name"`
			Value string `db:"Value"`
		}
		err = conn.GetContext(ctx, &variable, "SHOW VARIABLES LIKE 'character_set_collations'")
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, "SET SESSION character_set_collations='utf8mb4="+collation+"'"); err != nil {
			return err
		}
	}

	// Where 024 already failed for this reason, its first table was left behind
	// (empty) with the other collation, and the rest of 024 refers to it.
	var leftover int
	if err := conn.GetContext(ctx, &leftover, `SELECT COUNT(*) FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dashboards' AND COLUMN_NAME='id' AND COLLATION_NAME<>?
		AND NOT EXISTS (SELECT 1 FROM schema_migrations WHERE filename='024_dashboards.sql')`, collation); err != nil {
		return err
	}
	if leftover > 0 {
		_, err = conn.ExecContext(ctx, "ALTER TABLE dashboards CONVERT TO CHARACTER SET utf8mb4 COLLATE "+collation)
	}
	return err
}
