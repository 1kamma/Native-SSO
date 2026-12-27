package store

import (
	"context"
	"fmt"
	"testing"
)

// AU-6: the known-network exemption raises the per-user limit but does not remove it.
func TestKnownNetworkStillHasAPerUserCap(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "au6-known-cap")
	admin, _ := database.UserByUsername(ctx, "admin")
	if err := database.RecordLoginSuccess(ctx, admin.ID, "admin", "", "192.0.2.10:1", false); err != nil {
		t.Fatal(err)
	}
	fail := func(from, to int) {
		for i := from; i < to; i++ {
			if err := database.RecordLoginFailure(ctx, "admin", fmt.Sprintf("198.51.%d.%d:1", i/200, i%200+1)); err != nil {
				t.Fatal(err)
			}
		}
	}
	fail(0, maxFailuresPerKnownUser-1)
	if wait, _ := database.LoginBlocked(ctx, "admin", "192.0.2.10:1"); wait > 0 {
		t.Fatal("the known network was blocked below the cap")
	}
	fail(maxFailuresPerKnownUser-1, maxFailuresPerKnownUser+1)
	if wait, _ := database.LoginBlocked(ctx, "admin", "192.0.2.10:1"); wait <= 0 {
		t.Fatal("the known network had no per-user cap")
	}
}
