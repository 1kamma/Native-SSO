package store

import (
	"context"
	"strings"
	"time"
)

// AttemptReservation is one failure row written before a credential is checked (AU-1). Counting the row
// together with the budget makes the limit atomic: concurrent requests each see the rows of all the others, so
// no more than the limit can be evaluated. Fail keeps the row as the recorded failure; Release deletes it after a
// success. Both are safe on a nil reservation.
type AttemptReservation struct {
	s        *Store
	id       int64
	username string
	remote   string
}

// reserve inserts the pending failure and reports how long the caller must wait when a budget is exhausted. The
// budgets' limits are given as for blockedFor; the reservation's own row is allowed for here.
func (s *Store) reserve(ctx context.Context, username, ip, remote string, budgets []attemptBudget) (time.Duration, *AttemptReservation, error) {
	var id int64
	if err := s.db.QueryRowContext(ctx, s.query(`INSERT INTO login_attempts(username,ip,success,occurred_at) VALUES($1,$2,false,$3) RETURNING id`), username, ip, time.Now().UTC()).Scan(&id); err != nil {
		return 0, nil, err
	}
	reservation := &AttemptReservation{s: s, id: id, username: username, remote: remote}
	for i := range budgets {
		budgets[i].limit++
	}
	wait, err := s.blockedFor(ctx, budgets)
	if err != nil || wait > 0 {
		reservation.Release()
		return wait, nil, err
	}
	return 0, reservation, nil
}

// ReserveLogin is LoginBlocked for web sign-in that also reserves the attempt. When the returned wait is zero
// the caller must settle the reservation with Fail or Release.
func (s *Store) ReserveLogin(ctx context.Context, username, remote string) (time.Duration, *AttemptReservation, error) {
	username, ip := strings.ToLower(strings.TrimSpace(username)), limitKey(remote)
	return s.reserve(ctx, username, ip, remote, s.loginBudgets(ctx, username, ip))
}

// Fail keeps the reserved row as a failed attempt.
func (r *AttemptReservation) Fail() {
	if r == nil {
		return
	}
	if r.remote != "" {
		r.s.noteUnderAttack(context.Background(), r.username, r.remote)
	}
}

// Settle keeps the reservation as a failure when err is set and releases it otherwise.
func (r *AttemptReservation) Settle(err error) {
	if err != nil {
		r.Fail()
	} else {
		r.Release()
	}
}

// Release removes the reserved row: the credential was correct.
func (r *AttemptReservation) Release() {
	if r == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = r.s.db.ExecContext(ctx, r.s.query(`DELETE FROM login_attempts WHERE id=$1`), r.id)
}

// reserveService is ReserveLogin for LDAP, RADIUS and re-verification checks, which have their own budgets.
func (s *Store) reserveService(ctx context.Context, username, remote string) (time.Duration, *AttemptReservation, error) {
	username, ip := strings.ToLower(strings.TrimSpace(username)), servicePrefix+limitKey(remote)
	return s.reserve(ctx, username, ip, remote, serviceBudgets(username, ip))
}
