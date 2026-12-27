package store

import (
	"context"
	"sync"
	"testing"
)

// AU-1: concurrent attempts are reserved before the credential is checked, so a burst cannot all pass the limit.
func TestConcurrentAttemptsRespectTheLimits(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "au1-concurrent")
	run := func(attempt func() bool) int {
		var mu sync.Mutex
		var wg sync.WaitGroup
		passed := 0
		for i := 0; i < 60; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if attempt() {
					mu.Lock()
					passed++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		return passed
	}
	if n := run(func() bool {
		wait, res, err := database.ReserveLogin(ctx, "victim", "203.0.113.7:1")
		res.Fail()
		return err == nil && wait <= 0
	}); n > maxFailuresPerPair {
		t.Fatalf("%d concurrent password guesses were evaluated, limit %d", n, maxFailuresPerPair)
	}
	if n := run(func() bool {
		wait, res, err := database.reserve(ctx, MFAAttemptKey("u1"), "mfa", "", []attemptBudget{{`username=$2 AND ip='mfa'`, maxSecondFactorFailures, []any{MFAAttemptKey("u1")}}})
		res.Fail()
		return err == nil && wait <= 0
	}); n > maxSecondFactorFailures {
		t.Fatalf("%d concurrent second-factor guesses were evaluated, limit %d", n, maxSecondFactorFailures)
	}
	// a correct credential does not count against the budget
	wait, res, err := database.ReserveLogin(ctx, "fine", "198.51.100.1:1")
	if err != nil || wait > 0 {
		t.Fatal(wait, err)
	}
	res.Release()
	var n int
	_ = database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM login_attempts WHERE username='fine'`).Scan(&n)
	if n != 0 {
		t.Fatalf("released reservation left %d rows", n)
	}
}
