package store

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"
)

// Checking the idle time left must not count as activity, and a session idle
// past the timeout is ended by the check itself.
func TestSessionIdleRemaining(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, "idle.db")
	admin, _ := s.UserByUsername(ctx, "admin")
	token, _, err := s.CreateSession(ctx, admin.ID, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(token))
	idleSince := func(ago time.Duration) {
		t.Helper()
		if _, err := s.TouchSessionIdle(ctx, token, 10); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, s.query(`UPDATE session_idle SET idle_reset_at=$1 WHERE session_hash=$2`), time.Now().UTC().Add(-ago), digest[:]); err != nil {
			t.Fatal(err)
		}
	}

	if remaining, active, err := s.SessionIdleRemaining(ctx, token, 0); err != nil || !active || remaining != 0 {
		t.Fatalf("idle timeout off: %v %v %v", remaining, active, err)
	}

	idleSince(4 * time.Minute)
	for range 2 { // asking twice must not reset the clock
		remaining, active, err := s.SessionIdleRemaining(ctx, token, 10)
		if err != nil || !active || remaining > 6*time.Minute+time.Second || remaining < 5*time.Minute {
			t.Fatalf("4 of 10 minutes idle: %v %v %v", remaining, active, err)
		}
	}

	idleSince(11 * time.Minute)
	if _, active, err := s.SessionIdleRemaining(ctx, token, 10); err != nil || active {
		t.Fatalf("11 of 10 minutes idle still active: %v", err)
	}
	if _, err := s.Session(ctx, token); err == nil {
		t.Fatal("the expired session was not ended")
	}
}
