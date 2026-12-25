package store

import (
	"context"
	"testing"
	"time"
)

// AU-9: a password change removes pending sign-in steps, not just sessions.
func TestPasswordChangeDropsPendingSignInSteps(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "au9-pending.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	if _, err := database.CreatePasskeyChallenge(ctx, admin.ID, "authentication", "", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, database.query(`INSERT INTO mfa_login_challenges(token_hash,user_id,next_path,expires_at) VALUES($1,$2,'',$3)`), hash("t"), admin.ID, time.Now().UTC().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserPassword(ctx, admin.ID, admin.ID, "another long password 123", ""); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"passkey_challenges", "mfa_login_challenges"} {
		var n int
		if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d rows survived the password change (%v)", table, n, err)
		}
	}
}
