package store

import (
	"context"
	"testing"
)

func verifiedOf(t *testing.T, s *Store, id string) bool {
	t.Helper()
	users, err := s.ListUsers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if u.ID == id {
			return u.EmailVerified
		}
	}
	t.Fatal("user not listed")
	return false
}

// Verification belongs to the address: any writer that changes the address (a directory or SCIM sync, for example,
// which write users.email directly) ends it, and a different letter case of the same address does not.
func TestEmailVerificationFollowsTheAddress(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, "verified.db")
	admin, _ := s.UserByUsername(ctx, "admin")
	if err := s.CreateUser(ctx, admin.ID, "hana", "hana@example.com", "Hana", "hana original password", ""); err != nil {
		t.Fatal(err)
	}
	hana, _ := s.UserByUsername(ctx, "hana")
	if verifiedOf(t, s, hana.ID) {
		t.Fatal("new users start unverified")
	}
	if err := s.SetUserEmailVerified(ctx, admin.ID, hana.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	if !verifiedOf(t, s, hana.ID) {
		t.Fatal("not verified after marking")
	}
	if _, err := s.db.ExecContext(ctx, s.query(`UPDATE users SET email=$1 WHERE id=$2`), "HANA@Example.com", hana.ID); err != nil {
		t.Fatal(err)
	}
	if !verifiedOf(t, s, hana.ID) {
		t.Fatal("a different letter case is the same address")
	}
	if _, err := s.db.ExecContext(ctx, s.query(`UPDATE users SET email=$1 WHERE id=$2`), "other@example.com", hana.ID); err != nil {
		t.Fatal(err)
	}
	if verifiedOf(t, s, hana.ID) {
		t.Fatal("a direct change of the address left it verified")
	}
	// Changing it back does not revive an old confirmation silently: it is still recorded for the old address,
	// so going back to that address is verified again, which is correct (it is the address that was confirmed).
	if _, err := s.db.ExecContext(ctx, s.query(`UPDATE users SET email=$1 WHERE id=$2`), "hana@example.com", hana.ID); err != nil {
		t.Fatal(err)
	}
	if !verifiedOf(t, s, hana.ID) {
		t.Fatal("the confirmed address is verified again")
	}
	if err := s.SetUserEmailVerified(ctx, admin.ID, hana.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if verifiedOf(t, s, hana.ID) {
		t.Fatal("still verified after withdrawing")
	}
}
