package store

import (
	"context"
	"testing"
)

// LD-6: names that fold to the same text (case, or Unicode look-alikes such as KELVIN SIGN) cannot coexist.
func TestLookAlikeNamesAreRefused(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, "lookalike.db")
	admin, _ := s.UserByUsername(ctx, "admin")
	if err := s.CreateGroup(ctx, admin.ID, "kube-admins", "", ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Kube-admins", "Kube-Admins", "kube-admins "} {
		if err := s.CreateGroup(ctx, admin.ID, name, "", ""); err == nil {
			t.Errorf("group %q was accepted next to kube-admins", name)
		}
	}
	if err := s.CreateUser(ctx, admin.ID, "kate", "", "Kate", "kate original password", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(ctx, admin.ID, "Kate", "", "Kate", "kate original password", ""); err == nil {
		t.Error("a look-alike user name was accepted")
	}
}
