package store

import (
	"context"
	"testing"
	"time"
)

func TestFailuresOutsideTheWindowDoNotBlock(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "risk.db")
	for i := 0; i < 6; i++ { database.RecordLoginFailure(ctx, "bob", "10.1.1.1:1") }
	if d, _ := database.LoginBlocked(ctx, "bob", "10.1.1.1:1"); d <= 0 { t.Fatal("not blocked") }
	database.db.ExecContext(ctx, database.tq(`UPDATE login_attempts SET occurred_at=?`), time.Now().Add(-20*time.Minute).UTC())
	if d, _ := database.LoginBlocked(ctx, "bob", "10.1.1.1:1"); d != 0 { t.Error("old failures still block") }
	if got := networkKey("203.0.113.77"); got != "203.0.113.0/24" { t.Errorf("v4 key %q", got) }
	if got := networkKey("2001:db8:1:2::9"); got != "2001:db8:1::/48" { t.Errorf("v6 key %q", got) }
}
