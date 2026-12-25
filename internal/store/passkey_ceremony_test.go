package store

import (
	"context"
	"testing"
	"time"
)

// AU-8: sign-in and step-up passkey challenges are not interchangeable, and a user's stored challenges are capped.
func TestPasskeyCeremoniesAreSeparate(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "passkey-ceremony.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	stepUp, err := database.CreatePasskeyChallenge(ctx, admin.ID, CeremonyStepUp, "/admin", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.PasskeyChallenge(ctx, stepUp, "authentication"); err == nil {
		t.Fatal("a step-up challenge was accepted at sign-in")
	}
	if _, next, err := database.PasskeyChallenge(ctx, stepUp, CeremonyStepUp); err != nil || next != "/admin" {
		t.Fatalf("step-up challenge: %q %v", next, err)
	}
	login, _ := database.CreatePasskeyChallenge(ctx, admin.ID, "authentication", "/x", time.Minute)
	if _, _, err = database.PasskeyChallenge(ctx, login, CeremonyStepUp); err == nil {
		t.Fatal("a sign-in challenge was accepted for step-up")
	}
	if _, next, err := database.PasskeyChallenge(ctx, login, "authentication"); err != nil || next != "/x" {
		t.Fatalf("sign-in challenge: %q %v", next, err)
	}
	for i := 0; i < 3*maxPasskeyChallengesPerUser; i++ {
		if _, err = database.CreatePasskeyChallenge(ctx, admin.ID, "authentication", "", time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	_ = database.db.QueryRowContext(ctx, database.query(`SELECT COUNT(*) FROM passkey_challenges WHERE user_id=$1`), admin.ID).Scan(&n)
	if n > maxPasskeyChallengesPerUser {
		t.Fatalf("%d challenges stored for one user", n)
	}
}
