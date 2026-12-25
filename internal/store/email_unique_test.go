package store

import (
	"context"
	"testing"

	"nativesso/internal/domain"
)

// A new account may not carry another account's address, whichever path creates it.
func TestCreatePathsRejectDuplicateEmail(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, "email-unique.db")
	admin, _ := s.UserByUsername(ctx, "admin")
	if err := s.CreateUser(ctx, admin.ID, "hana", "Hana@Example.com", "Hana", "hana original password", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(ctx, admin.ID, "mallory", "hana@example.com", "Mallory", "mallory original password", ""); err == nil {
		t.Fatal("CreateUser accepted a duplicate email")
	}
	name, email := "mallory2", "HANA@example.com"
	if _, err := s.SCIMCreateUser(ctx, "svc", domain.SCIMUserChange{UserName: &name, Email: &email}); err == nil {
		t.Fatal("SCIMCreateUser accepted a duplicate email")
	}
}
