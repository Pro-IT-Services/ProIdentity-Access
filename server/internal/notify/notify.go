// Package notify tells selected admins about sign-ins, connections and security
// events through ProIdentity Cloud company notifications.
//
// Recording an event only writes a row; a worker sends it. Signing in and
// connecting never wait for ProIdentity, and never fail because of it.
package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"proidentity/internal/pushauth"
	"proidentity/internal/textsafe"
)

const (
	// Repeats of one kind of event about one subject are gathered into one
	// message per window.
	groupWindow = 10 * time.Minute
	// More new messages of one sort than this in an hour are dropped, with one
	// notice. Activity and security are counted apart, so that busy sign-ins and
	// connections never push security alerts out.
	hourlyCap = 200
	// The API forgets an idempotency key after a day: retrying longer could
	// send a message twice.
	maxAge = 23 * time.Hour
	// How long finished rows are kept.
	keepFor = 30 * 24 * time.Hour
	// Wait after a refusal that needs an admin (key, plan, quota).
	pauseFor = 15 * time.Minute
)

// Sender is the part of the ProIdentity client used here.
type Sender interface {
	SendNotification(ctx context.Context, n pushauth.Notification) (*pushauth.NotificationResult, error)
}

type Service struct {
	db      *sqlx.DB
	setting func(string) string
	client  func() Sender

	// Now and Pace are replaced by tests.
	Now  func() time.Time
	Pace time.Duration

	mu     sync.Mutex // one enqueue decision at a time
	bursts map[string]*burst

	statusMu  sync.Mutex
	lastError string
	unknown   []string
}

// New returns a service. client returns nil when no API key is saved.
func New(db *sqlx.DB, setting func(string) string, client func() Sender) *Service {
	return &Service{
		db: db, setting: setting, client: client,
		Now: time.Now,
		// The API allows 60 sends a minute per key.
		Pace:   1100 * time.Millisecond,
		bursts: map[string]*burst{},
	}
}

// Enabled reports whether alerts are switched on. A nil service is off, so
// callers don't have to check.
func (s *Service) Enabled() bool {
	if s == nil || s.db == nil {
		return false
	}
	v := s.setting("notifications_enabled")
	return v == "true" || v == "1"
}

// Burst counts an occurrence of key and reports whether there have been at least
// threshold within window.
func (s *Service) Burst(key string, threshold int, window time.Duration) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	b := s.bursts[key]
	if b == nil {
		if len(s.bursts) >= maxBursts {
			s.makeRoom(now)
		}
		b = &burst{}
		s.bursts[key] = b
	}
	kept := b.times[:0]
	for _, t := range b.times {
		if now.Sub(t) <= window {
			kept = append(kept, t)
		}
	}
	// No need to remember more than it takes to reach the threshold.
	if len(kept) >= threshold {
		kept = kept[1:]
	}
	b.times = append(kept, now)
	b.until = now.Add(window)
	return len(b.times) >= threshold
}

type burst struct {
	times []time.Time
	until time.Time
}

const maxBursts = 5000

// makeRoom drops finished counters, and then ones that strangers create at will
// (per address). Counters for accounts are never thrown out to make room:
// flooding the others must not reset the count of guesses against a person.
func (s *Service) makeRoom(now time.Time) {
	for k, b := range s.bursts {
		if now.After(b.until) {
			delete(s.bursts, k)
		}
	}
	for k := range s.bursts {
		if len(s.bursts) < maxBursts*9/10 {
			return
		}
		if strings.HasPrefix(k, AddressCounter) {
			delete(s.bursts, k)
		}
	}
}

// AddressCounter starts the key of every counter kept per address.
const AddressCounter = "address|"

type subject struct {
	Username   string `db:"username"`
	IsAdmin    bool   `db:"is_admin"`
	Login      bool   `db:"notify_login"`
	Connect    bool   `db:"notify_connect"`
	Disconnect bool   `db:"notify_disconnect"`
}

func (u subject) monitored() bool { return u.Login || u.Connect || u.Disconnect }

// prepare decides whether an event is alerted on, and writes it.
func (s *Service) prepare(ev Event) (d definition, title, body, groupKey string, ok bool) {
	d, known := definitions[ev.Kind]
	if !known {
		log.Printf("notify: unknown event %q", ev.Kind)
		return d, "", "", "", false
	}
	var u subject
	if ev.UserID != "" {
		err := s.db.Get(&u, "SELECT username, is_admin, notify_login, notify_connect, notify_disconnect FROM users WHERE id=?", ev.UserID)
		if err != nil {
			if !errors.Is(err, sql.ErrNoRows) {
				log.Printf("notify: %s: %v", ev.Kind, err)
			}
			if d.class != classSystem {
				return d, "", "", "", false
			}
		}
	}
	switch d.class {
	case classSignIn:
		ok = u.Login
	case classConnect:
		ok = u.Connect
	case classDisconnect:
		ok = u.Disconnect
	case classSecurity:
		ok = u.monitored() || (d.admins && (u.IsAdmin || ev.FullAdmin))
	case classSystem:
		ok = true
	}
	if !ok {
		return d, "", "", "", false
	}
	title, body = render(d, ev, u.Username, s.Now().UTC().Format("2006-01-02 15:04 UTC"))

	subjectKey := ev.UserID
	if subjectKey == "" && !d.outsider {
		subjectKey = ev.IP
	}
	groupKey = string(ev.Kind) + "|" + subjectKey
	// A sign-in from somewhere else is news of its own.
	if d.class == classSignIn {
		groupKey += "|" + ev.IP
	}
	return d, title, body, textsafe.Truncate(groupKey, 190), true
}

// Emit records an event, to be sent shortly if it is one that is alerted on.
func (s *Service) Emit(ev Event) {
	if !s.Enabled() {
		return
	}
	d, title, body, groupKey, ok := s.prepare(ev)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enqueue(ev.Kind, d, title, body, groupKey); err != nil {
		log.Printf("notify: %s: %v", ev.Kind, err)
	}
}

func (s *Service) enqueue(kind Kind, d definition, title, body, groupKey string) error {
	now := s.Now().UTC()
	// One of the same kind still waiting to be sent will say how many there were.
	res, err := s.db.Exec("UPDATE notification_outbox SET extra_count=extra_count+1 WHERE group_key=? AND state='pending' AND attempts=0 LIMIT 1", groupKey)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	// Otherwise, if one went out lately, what follows waits until the window has
	// passed.
	since := now.Add(-groupWindow)
	var prev struct {
		SentAt sql.NullTime `db:"sent_at"`
	}
	err = s.db.Get(&prev, `SELECT sent_at FROM notification_outbox
		WHERE group_key=? AND (created_at > ? OR sent_at > ?) ORDER BY sent_at DESC LIMIT 1`, groupKey, since, since)
	next := now
	switch {
	case err == nil:
		from := now
		if prev.SentAt.Valid {
			from = prev.SentAt.Time
		}
		next = from.Add(groupWindow)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}

	// System events are not capped: they are rare, and include the ones that say
	// alerting itself is being changed.
	if d.class != classSystem || d.outsider {
		var recent int
		query := "SELECT COUNT(*) FROM notification_outbox WHERE created_at > ? AND event <> ? AND category IN ('sign-in','vpn')"
		if d.category == "security" { // without those of Important, which one person can cause in any number
			query = "SELECT COUNT(*) FROM notification_outbox WHERE created_at > ? AND event <> ? AND category = 'security'"
		}
		if err := s.db.Get(&recent, query, now.Add(-time.Hour), string(important)); err != nil {
			return err
		}
		if recent >= hourlyCap {
			var noticed int
			if err := s.db.Get(&noticed, "SELECT COUNT(*) FROM notification_outbox WHERE event=? AND created_at > ?", string(suppressed), now.Add(-time.Hour)); err != nil || noticed > 0 {
				return err
			}
			sd := definitions[suppressed]
			return s.insert(uuid.New().String(), suppressed, sd, sd.title,
				"More events happened than are sent as alerts. See the audit log and connection history.", string(suppressed), now, false, "")
		}
	}
	return s.insert(uuid.New().String(), kind, d, title, body, groupKey, next, false, "")
}

// Important tells these people (user IDs) and the chosen recipients something that no single admin may keep from
// the others. So it goes out even while alerts are switched off, and each one is a message of its own, also with the same
// words as another: somebody could hide a change behind a harmless one. Whoever calls this sees to it that there
// aren't too many. It never asks for an answer.
func (s *Service) Important(title string, lines []string, people []string) error {
	if s == nil || s.db == nil {
		return nil
	}
	emails, err := s.Recipients()
	if err != nil {
		return err
	}
	for _, id := range people {
		var email string
		err := s.db.Get(&email, "SELECT email FROM users WHERE id=? AND is_active=1", id)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		emails = append(emails, email)
	}
	if emails = unique(emails); len(emails) == 0 {
		return nil
	}
	to, err := json.Marshal(emails)
	if err != nil {
		return err
	}
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(textsafe.Line(l, 600) + "\n")
	}
	title, body := textsafe.Line(title, 200), textsafe.Truncate(strings.TrimRight(b.String(), "\n"), 3500)
	id := uuid.New().String()
	return s.insert(id, important, definitions[important], title, body, string(important)+"|"+id, s.Now().UTC(), true, string(to))
}

func (s *Service) insert(id string, kind Kind, d definition, title, body, groupKey string, next time.Time, forced bool, recipients string) error {
	var to any
	if recipients != "" {
		to = recipients
	}
	_, err := s.db.Exec(`INSERT INTO notification_outbox
		(id, event, group_key, category, urgent, title, body, forced, recipients, state, next_attempt_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
		id, string(kind), groupKey, d.category, d.urgent, title, body, forced, to, next, s.Now().UTC())
	return err
}

// Recipients are the chosen people who are still active full admins with an
// email address.
func (s *Service) Recipients() ([]string, error) {
	emails := []string{}
	err := s.db.Select(&emails, `SELECT u.email FROM notification_recipients r JOIN users u ON u.id = r.user_id
		WHERE u.is_admin = 1 AND u.is_active = 1 AND u.email <> '' ORDER BY u.email`)
	return emails, err
}

// SystemNow sends a system alert before the change it is about is applied,
// with the key and recipients as they still are, plus extraEmails. This is for
// changes that could silence alerts. If it can't be sent now it is queued and
// is sent even if notifications have been switched off by then.
func (s *Service) SystemNow(ctx context.Context, ev Event, extraEmails ...string) {
	if !s.Enabled() {
		return
	}
	d, title, body, groupKey, ok := s.prepare(ev)
	if !ok || d.class != classSystem {
		return
	}
	emails, err := s.Recipients()
	if err != nil {
		log.Printf("notify: recipients: %v", err)
	}
	to, err := json.Marshal(unique(append(emails, extraEmails...)))
	if err != nil {
		return
	}
	id := uuid.New().String()
	if err := s.insert(id, ev.Kind, d, title, body, groupKey, s.Now().UTC(), true, string(to)); err != nil {
		log.Printf("notify: %s: %v", ev.Kind, err)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	s.deliver(ctx, id)
}

func unique(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		if k := strings.ToLower(strings.TrimSpace(v)); k != "" && !seen[k] {
			seen[k] = true
			out = append(out, v)
		}
	}
	return out
}

func (s *Service) link() []pushauth.NotificationLink {
	raw := strings.TrimSpace(s.setting("notifications_admin_url"))
	u, err := url.Parse(raw)
	if raw == "" || err != nil || u.Scheme != "https" || u.Host == "" {
		return nil
	}
	return []pushauth.NotificationLink{{Label: "Open ProIdentity Access", URL: raw}}
}

func (s *Service) message(id string, category string, urgent bool, title, body string, recipients []string) pushauth.Notification {
	priority := "normal"
	if urgent {
		priority = "urgent"
	}
	return pushauth.Notification{
		Title: title, Body: body, Priority: priority, Category: category,
		Sender: "ProIdentity Access", Links: s.link(),
		Recipients:     pushauth.NotificationRecipients{Users: recipients},
		IdempotencyKey: id,
	}
}

// SendTest sends one message to the recipients straight away and returns what
// the service said.
func (s *Service) SendTest(ctx context.Context) (*pushauth.NotificationResult, error) {
	sender := s.client()
	if sender == nil {
		return nil, errors.New("no ProIdentity API key is saved")
	}
	recipients, err := s.Recipients()
	if err != nil {
		return nil, err
	}
	if len(recipients) == 0 {
		return nil, errors.New("no recipients are selected")
	}
	res, err := sender.SendNotification(ctx, s.message(uuid.New().String(), "system", false,
		"Test alert", "Alerts from ProIdentity Access reach you.", recipients))
	if err == nil {
		s.noteResult("", res.Unknown)
	}
	return res, err
}

// deliver sends one queued row. It reports whether sending should stop for now.
func (s *Service) deliver(ctx context.Context, id string) (pause bool) {
	// Claim it, so the worker and SystemNow can't both send it.
	res, err := s.db.Exec("UPDATE notification_outbox SET state='sending', attempts=attempts+1 WHERE id=? AND state='pending'", id)
	if err != nil {
		log.Printf("notify: claim: %v", err)
		return true
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false
	}
	var row struct {
		Category   string         `db:"category"`
		Urgent     bool           `db:"urgent"`
		Title      string         `db:"title"`
		Body       string         `db:"body"`
		Extra      int            `db:"extra_count"`
		Recipients sql.NullString `db:"recipients"`
		Attempts   int            `db:"attempts"`
		CreatedAt  time.Time      `db:"created_at"`
	}
	if err := s.db.Get(&row, "SELECT category, urgent, title, body, extra_count, recipients, attempts, created_at FROM notification_outbox WHERE id=?", id); err != nil {
		log.Printf("notify: read: %v", err)
		s.finish(id, "pending", "could not be read", s.Now().Add(time.Minute), "")
		return true
	}
	now := s.Now().UTC()
	if now.Sub(row.CreatedAt) > maxAge {
		s.finish(id, "failed", "could not be delivered within a day", now, "")
		return false
	}
	var recipients []string
	if row.Recipients.Valid {
		_ = json.Unmarshal([]byte(row.Recipients.String), &recipients)
	} else if recipients, err = s.Recipients(); err != nil {
		s.finish(id, "pending", "recipients could not be read", now.Add(time.Minute), "")
		return true
	}
	if len(recipients) == 0 {
		s.finish(id, "failed", "no recipients are selected", now, "")
		return false
	}
	sender := s.client()
	if sender == nil {
		s.finish(id, "pending", "no ProIdentity API key is saved", now.Add(pauseFor), "")
		s.noteResult("No ProIdentity API key is saved.", nil)
		return true
	}
	body := row.Body
	if row.Extra == 1 {
		body += "\n\nPlus 1 more event like this."
	} else if row.Extra > 1 {
		body += "\n\nPlus " + itoa(row.Extra) + " more events like this."
	}

	result, err := sender.SendNotification(ctx, s.message(id, row.Category, row.Urgent, row.Title, body, recipients))
	if err == nil {
		s.finish(id, "sent", "", now, result.ID)
		s.noteResult("", result.Unknown)
		return false
	}

	backoff := 30 * time.Second << min(row.Attempts-1, 7)
	apiErr, refused := pushauth.AsAPIError(err)
	switch {
	case refused && apiErr.Code == "quota_exceeded":
		s.finish(id, "pending", "the ProIdentity plan's notification quota is used up", now.Add(pauseFor), "")
		s.noteResult("The ProIdentity plan's notification quota is used up.", nil)
		return true
	case refused && apiErr.Status == 429:
		wait := apiErr.RetryAfter
		if wait <= 0 {
			wait = time.Minute
		}
		s.finish(id, "pending", "rate limited", now.Add(wait), "")
		return true
	case refused && (apiErr.Status == 401 || apiErr.Status == 403):
		msg := "ProIdentity refuses notifications from this key (" + apiErr.Code + ")."
		s.finish(id, "pending", msg, now.Add(pauseFor), "")
		s.noteResult(msg, nil)
		return true
	case refused && apiErr.Status >= 400 && apiErr.Status < 500:
		// Sending the same thing again would be refused again.
		s.finish(id, "failed", apiErr.Error(), now, "")
		s.noteResult("ProIdentity refused a notification: "+apiErr.Error(), apiErr.Unknown)
		return false
	}
	s.finish(id, "pending", "ProIdentity can't be reached", now.Add(backoff), "")
	s.noteResult("ProIdentity can't be reached.", nil)
	log.Printf("notify: send: %v", err)
	return true
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func (s *Service) finish(id, state, lastError string, next time.Time, remoteID string) {
	var sentAt, remote, errText any
	if state == "sent" {
		sentAt, remote = s.Now().UTC(), textsafe.Truncate(remoteID, 64)
	}
	if lastError != "" {
		errText = textsafe.Truncate(lastError, 250)
	}
	if _, err := s.db.Exec("UPDATE notification_outbox SET state=?, last_error=?, next_attempt_at=?, remote_id=?, sent_at=? WHERE id=?",
		state, errText, next.UTC(), remote, sentAt, id); err != nil {
		log.Printf("notify: update: %v", err)
	}
}

func (s *Service) noteResult(lastError string, unknown []string) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	s.lastError = lastError
	if unknown != nil || lastError == "" {
		s.unknown = unknown
	}
}

// Status is what the last sends found: a problem to show, and addresses that
// aren't members of the ProIdentity organisation.
func (s *Service) Status() (lastError string, unknown []string) {
	if s == nil {
		return "", nil
	}
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	return s.lastError, append([]string{}, s.unknown...)
}

// CancelPending drops what is waiting, except what must still go out.
func (s *Service) CancelPending() {
	if s == nil || s.db == nil {
		return
	}
	if _, err := s.db.Exec("UPDATE notification_outbox SET state='cancelled' WHERE state='pending' AND forced=0"); err != nil {
		log.Printf("notify: cancel: %v", err)
	}
}

// Process sends what is due, once.
func (s *Service) Process(ctx context.Context) {
	if s == nil || s.db == nil {
		return
	}
	query := "SELECT id FROM notification_outbox WHERE state='pending' AND next_attempt_at <= ?"
	if !s.Enabled() {
		query += " AND forced=1"
	}
	var ids []string
	if err := s.db.Select(&ids, query+" ORDER BY created_at LIMIT 20", s.Now().UTC()); err != nil {
		log.Printf("notify: due: %v", err)
		return
	}
	for i, id := range ids {
		if i > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(s.Pace):
			}
		}
		if s.deliver(ctx, id) {
			return
		}
	}
}

// Start runs the sender until ctx ends.
func (s *Service) Start(ctx context.Context) {
	if s == nil || s.db == nil {
		return
	}
	// A restart in the middle of a send: the idempotency key stops a duplicate.
	if _, err := s.db.Exec("UPDATE notification_outbox SET state='pending' WHERE state='sending'"); err != nil {
		log.Printf("notify: resume: %v", err)
	}
	go func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		cleaned := time.Time{}
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			s.Process(ctx)
			if time.Since(cleaned) > time.Hour {
				cleaned = time.Now()
				if _, err := s.db.Exec("DELETE FROM notification_outbox WHERE created_at < ? AND state <> 'pending' LIMIT 5000", s.Now().UTC().Add(-keepFor)); err != nil {
					log.Printf("notify: cleanup: %v", err)
				}
			}
		}
	}()
}
