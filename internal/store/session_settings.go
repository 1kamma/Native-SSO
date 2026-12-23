package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	"nativesso/internal/domain"
)

func (s *Store) SessionSettings(ctx context.Context) (domain.SessionSettings, error) {
	var ss domain.SessionSettings
	err := s.db.QueryRowContext(ctx, `SELECT session_lifetime_minutes,idle_timeout_minutes FROM session_settings WHERE id=1`).
		Scan(&ss.SessionLifetimeMinutes, &ss.IdleTimeoutMinutes)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.SessionSettings{SessionLifetimeMinutes: 720}, nil
	}
	return ss, err
}

func (s *Store) SaveSessionSettings(ctx context.Context, actorID string, ss domain.SessionSettings, remote string) error {
	_, err := s.db.ExecContext(ctx, s.query(`INSERT INTO session_settings(id,session_lifetime_minutes,idle_timeout_minutes,updated_at) VALUES(1,$1,$2,CURRENT_TIMESTAMP) ON CONFLICT(id) DO UPDATE SET session_lifetime_minutes=excluded.session_lifetime_minutes,idle_timeout_minutes=excluded.idle_timeout_minutes,updated_at=excluded.updated_at`), ss.SessionLifetimeMinutes, ss.IdleTimeoutMinutes)
	if err == nil {
		_ = s.Audit(ctx, actorID, "session_settings.saved", remote, map[string]any{"lifetime_minutes": ss.SessionLifetimeMinutes, "idle_timeout_minutes": ss.IdleTimeoutMinutes})
	}
	return err
}

// SessionIdleRemaining reports how long the session may stay idle, without
// counting the check as activity. An expired session is deleted and false is
// returned; with idle enforcement off (or no idle record yet) the full timeout
// is reported.
func (s *Store) SessionIdleRemaining(ctx context.Context, token string, idleTimeoutMinutes int) (time.Duration, bool, error) {
	timeout := time.Duration(idleTimeoutMinutes) * time.Minute
	if idleTimeoutMinutes <= 0 {
		return 0, true, nil
	}
	digest := sha256.Sum256([]byte(token))
	var idleResetAt *time.Time
	err := s.db.QueryRowContext(ctx, s.query(`SELECT idle_reset_at FROM session_idle WHERE session_hash=$1`), digest[:]).Scan(&idleResetAt)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && idleResetAt == nil) {
		return timeout, true, nil
	}
	if err != nil {
		return 0, false, err
	}
	remaining := timeout - time.Since(*idleResetAt)
	if remaining <= 0 {
		_, _ = s.db.ExecContext(ctx, s.query(`DELETE FROM sessions WHERE token_hash=$1`), digest[:])
		return 0, false, nil
	}
	return remaining, true, nil
}

// TouchSessionIdle updates the idle timestamp for the session. If idleTimeoutMinutes
// is greater than zero and the session has been idle longer than that, the session
// is deleted and false is returned. Returns true when the session should proceed.
func (s *Store) TouchSessionIdle(ctx context.Context, token string, idleTimeoutMinutes int) (bool, error) {
	digest := sha256.Sum256([]byte(token))
	if idleTimeoutMinutes > 0 {
		var idleResetAt *time.Time
		err := s.db.QueryRowContext(ctx, s.query(`SELECT idle_reset_at FROM session_idle WHERE session_hash=$1`), digest[:]).Scan(&idleResetAt)
		if err == nil && idleResetAt != nil && time.Since(*idleResetAt) > time.Duration(idleTimeoutMinutes)*time.Minute {
			// Idle expired — delete the session so the next Session() call finds nothing.
			_, _ = s.db.ExecContext(ctx, s.query(`DELETE FROM sessions WHERE token_hash=$1`), digest[:])
			return false, nil
		}
	}
	_, err := s.db.ExecContext(ctx, s.query(`INSERT INTO session_idle(session_hash,idle_reset_at) VALUES($1,CURRENT_TIMESTAMP) ON CONFLICT(session_hash) DO UPDATE SET idle_reset_at=CURRENT_TIMESTAMP`), digest[:])
	return true, err
}
