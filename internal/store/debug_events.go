package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"sync"
	"time"

	"nativesso/internal/debugtrace"
	"nativesso/internal/domain"
)

// Debug logs keep at most this many events per category and none older than four hours, and recording can be
// switched on for at most four hours at a time.
const (
	debugKeep        = 1000
	debugMaxAge      = 4 * time.Hour
	debugMaxDetail   = 256 * 1024
	debugMaxWindow   = 4 * time.Hour
	debugActiveCache = 3 * time.Second
)

// SetDebug switches recording for a category and subject on until the given time, or off when until is nil. The
// subject is "" for a category that has no subjects and a source's ID for a source.
func (s *Store) SetDebug(ctx context.Context, actorID, category, subject string, until *time.Time, remote string) error {
	if category == "" {
		return errors.New("debug category is required")
	}
	if until == nil {
		if _, err := s.db.ExecContext(ctx, s.query(`DELETE FROM debug_settings WHERE category=$1 AND subject=$2`), category, subject); err != nil {
			return err
		}
		s.resetDebugCache()
		return s.Audit(ctx, actorID, "debug.stopped", remote, map[string]any{"category": category, "subject": subject})
	}
	if limit := time.Now().Add(debugMaxWindow + time.Minute); until.After(limit) {
		return errors.New("debugging can be switched on for four hours at most")
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO debug_settings(category,subject,record_until) VALUES($1,$2,$3) ON CONFLICT(category,subject) DO UPDATE SET record_until=excluded.record_until`), category, subject, until.UTC()); err != nil {
		return err
	}
	s.resetDebugCache()
	return s.Audit(ctx, actorID, "debug.started", remote, map[string]any{"category": category, "subject": subject, "until": until.UTC().Format(time.RFC3339)})
}

// DebugUntil returns when recording stops, or nil when it is off.
func (s *Store) DebugUntil(ctx context.Context, category, subject string) (*time.Time, error) {
	var until time.Time
	err := s.db.QueryRowContext(ctx, s.query(`SELECT record_until FROM debug_settings WHERE category=$1 AND subject=$2`), category, subject).Scan(&until)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	until = until.UTC()
	if !until.After(time.Now()) {
		return nil, nil
	}
	return &until, nil
}

// ListDebug returns recorded events, newest first. An empty subject returns the whole category.
func (s *Store) ListDebug(ctx context.Context, category, subject string, limit int) ([]domain.DebugEvent, error) {
	query := `SELECT id,created_at,category,subject,event,outcome,detail FROM debug_events WHERE category=$1 AND created_at>=$2`
	args := []any{category, time.Now().UTC().Add(-debugMaxAge)}
	if subject != "" {
		query += ` AND subject=$3`
		args = append(args, subject)
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ` + itoa(limit)
	rows, err := s.db.QueryContext(ctx, s.query(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.DebugEvent
	for rows.Next() {
		var e domain.DebugEvent
		if err = rows.Scan(&e.ID, &e.CreatedAt, &e.Category, &e.Subject, &e.Event, &e.Outcome, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ClearDebug deletes the recorded events of a category, or of one subject.
func (s *Store) ClearDebug(ctx context.Context, actorID, category, subject, remote string) error {
	query, args := `DELETE FROM debug_events WHERE category=$1`, []any{category}
	if subject != "" {
		query, args = query+` AND subject=$2`, append(args, subject)
	}
	if _, err := s.db.ExecContext(ctx, s.query(query), args...); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "debug.cleared", remote, map[string]any{"category": category, "subject": subject})
}

func itoa(n int) string {
	if n <= 0 || n > 5000 {
		n = 500
	}
	return strconv.Itoa(n)
}

// debugState caches which category and subject pairs are being recorded, so that the code that traces a connection
// does not query the database on every call.
type debugState struct {
	mu      sync.Mutex
	checked time.Time
	active  map[string]time.Time
}

func debugKey(category, subject string) string { return category + "\x00" + subject }

func (s *Store) resetDebugCache() {
	s.debug.mu.Lock()
	s.debug.checked = time.Time{}
	s.debug.mu.Unlock()
}

// DebugActive implements debugtrace.Sink.
func (s *Store) DebugActive(category, subject string) bool {
	s.debug.mu.Lock()
	defer s.debug.mu.Unlock()
	if time.Since(s.debug.checked) > debugActiveCache {
		s.debug.active = map[string]time.Time{}
		// Short timeout: on SQLite the database has one connection, and tracing must never wait for a transaction
		// that the traced code itself may be inside. A lookup that cannot run counts as "not recording".
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		rows, err := s.db.QueryContext(ctx, s.query(`SELECT category,subject,record_until FROM debug_settings WHERE record_until>$1`), time.Now().UTC())
		if err == nil {
			for rows.Next() {
				var c, sub string
				var until time.Time
				if rows.Scan(&c, &sub, &until) == nil {
					s.debug.active[debugKey(c, sub)] = until
				}
			}
			rows.Close()
		}
		s.debug.checked = time.Now()
	}
	until, ok := s.debug.active[debugKey(category, subject)]
	return ok && until.After(time.Now())
}

// DebugRecord implements debugtrace.Sink. A failure to record never disturbs what is being traced.
func (s *Store) DebugRecord(category, subject, event, outcome, detail string) {
	id, err := randomUUID()
	if err != nil {
		return
	}
	if len(detail) > debugMaxDetail {
		detail = detail[:debugMaxDetail] + "\n… (cut)"
	}
	clip := func(v string, n int) string {
		if len(v) > n {
			return v[:n]
		}
		return v
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO debug_events(id,created_at,category,subject,event,outcome,detail) VALUES($1,$2,$3,$4,$5,$6,$7)`),
		id, time.Now().UTC(), category, clip(subject, 200), clip(event, 300), clip(outcome, 2000), detail); err != nil {
		return
	}
	_, _ = s.db.ExecContext(ctx, s.query(`DELETE FROM debug_events WHERE created_at<$1`), time.Now().UTC().Add(-debugMaxAge))
	_, _ = s.db.ExecContext(ctx, s.query(`DELETE FROM debug_events WHERE category=$1 AND id NOT IN (SELECT id FROM debug_events WHERE category=$1 ORDER BY created_at DESC, id DESC LIMIT $2)`), category, debugKeep)
}

var _ debugtrace.Sink = (*Store)(nil)
