// Package retention deletes old rows so tables that grow with use don't grow forever.
package retention

import (
	"context"
	"log"
	"strconv"
	"time"

	"github.com/jmoiron/sqlx"
)

const (
	interval = time.Hour
	// Deleted in small batches so a big backlog doesn't lock a table for long.
	batchSize = 5000
)

// rule is one table's retention. A setting of 0 keeps rows forever.
type rule struct {
	setting     string
	defaultDays int
	query       string // takes the cutoff time and the batch size
}

// Audit logs and connection history are records people may have to keep, so they
// stay until an admin sets a limit. Traffic and blocked attempts too for now: the
// hourly summaries that would keep reports complete after deleting them aren't
// built, so an upgrade must not start deleting them unasked.
var rules = []rule{
	{"retention_traffic_days", 0, "DELETE FROM traffic_flows WHERE ts < ? LIMIT ?"},
	{"retention_denials_days", 0, "DELETE FROM denied_attempts WHERE last_ts < ? LIMIT ?"},
	{"retention_unclaimed_device_days", 30, "DELETE FROM installations WHERE user_id IS NULL AND COALESCE(last_seen, created_at) < ? LIMIT ?"},
	{"retention_audit_days", 0, "DELETE FROM audit_logs WHERE ts < ? LIMIT ?"},
	{"retention_connection_events_days", 0, "DELETE FROM vpn_connection_events WHERE created_at < ? LIMIT ?"},
}

// Start runs the cleanup now and then hourly until ctx ends.
func Start(ctx context.Context, db *sqlx.DB, setting func(string) string) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			Run(ctx, db, setting, time.Now())
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// Run does one cleanup pass.
func Run(ctx context.Context, db *sqlx.DB, setting func(string) string, now time.Time) {
	for _, r := range rules {
		days := r.defaultDays
		if v, err := strconv.Atoi(setting(r.setting)); err == nil && v >= 0 {
			days = v
		}
		if days == 0 {
			continue
		}
		deleteAll(ctx, db, r.query, now.AddDate(0, 0, -days), r.setting)
	}
	// Revoked tokens have done their job once they would have expired anyway.
	deleteAll(ctx, db, "DELETE FROM revoked_tokens WHERE expires_at < ? LIMIT ?", now.UTC(), "revoked_tokens")
}

func deleteAll(ctx context.Context, db *sqlx.DB, query string, cutoff time.Time, what string) {
	var total int64
	for ctx.Err() == nil {
		res, err := db.ExecContext(ctx, query, cutoff, batchSize)
		if err != nil {
			log.Printf("warn: retention %s: %v", what, err)
			return
		}
		n, _ := res.RowsAffected()
		total += n
		if n < batchSize {
			break
		}
	}
	if total > 0 {
		log.Printf("retention: %s removed %d rows", what, total)
	}
}
