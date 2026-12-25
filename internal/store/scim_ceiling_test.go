package store

import (
	"context"
	"errors"
	"testing"

	"nativesso/internal/domain"
)

func ceilingGroupID(t *testing.T, s *Store, name string) string {
	t.Helper()
	groups, err := s.ListGroups(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		if g.Name == name {
			return g.ID
		}
	}
	t.Fatalf("group %q not found", name)
	return ""
}

func ceilingRoleID(t *testing.T, s *Store, name string) string {
	t.Helper()
	roles, err := s.ListRoles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range roles {
		if r.Name == name {
			return r.ID
		}
	}
	t.Fatalf("role %q not found", name)
	return ""
}

// AZ-1 / LD-1 / RG-1: SCIM group writes obey the privilege ceiling and reach only groups SCIM provisioned.
func TestSCIMGroupWritesHonourCeilingAndProvisioning(t *testing.T) {
	database, _, admin := newMissingFixture(t)
	ctx := context.Background()
	if err := database.CreateUser(ctx, admin.ID, "mallory", "m@example.com", "Mallory", "a-long-passphrase-1", ""); err != nil {
		t.Fatal(err)
	}
	mallory, _ := database.UserByUsername(ctx, "mallory")
	if err := database.CreateRole(ctx, admin.ID, "Delegates", "", []string{"roles.manage"}, ""); err != nil {
		t.Fatal(err)
	}
	roleID := ceilingRoleID(t, database, "Delegates")
	if err := database.CreateGroup(ctx, admin.ID, "Helpdesk", "", ""); err != nil {
		t.Fatal(err)
	}
	local := ceilingGroupID(t, database, "Helpdesk")
	if err := database.AssignRole(ctx, admin.ID, roleID, "group", local, ""); err != nil {
		t.Fatal(err)
	}
	svc := WithActor(ctx, Actor{ServiceAccount: true, ServiceAccountPermissions: []string{"groups.write"}})
	if _, err := database.SCIMUpdateGroup(svc, "hr", local, domain.SCIMGroupChange{Add: []string{mallory.ID}}); !errors.Is(err, ErrSCIMProtected) {
		t.Fatalf("adding to a local group: %v", err)
	}
	newName := "Renamed"
	if _, err := database.SCIMUpdateGroup(svc, "hr", local, domain.SCIMGroupChange{DisplayName: &newName}); !errors.Is(err, ErrSCIMProtected) {
		t.Fatalf("renaming a local group: %v", err)
	}
	if err := database.SCIMDeleteGroup(svc, "hr", local); !errors.Is(err, ErrSCIMProtected) {
		t.Fatalf("deleting a local group: %v", err)
	}
	name := "Provisioned"
	g, err := database.SCIMCreateGroup(svc, "hr", domain.SCIMGroupChange{DisplayName: &name})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.SCIMUpdateGroup(svc, "hr", g.ID, domain.SCIMGroupChange{Add: []string{mallory.ID}}); err != nil {
		t.Fatalf("a plain provisioned group should still work: %v", err)
	}
	if err = database.AssignRole(ctx, admin.ID, roleID, "group", g.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = database.SCIMUpdateGroup(svc, "hr", g.ID, domain.SCIMGroupChange{Add: []string{admin.ID}}); !errors.Is(err, ErrSCIMProtected) {
		t.Fatalf("adding to a role-carrying group above the token: %v", err)
	}
	if err = database.SCIMDeleteGroup(svc, "hr", g.ID); !errors.Is(err, ErrSCIMProtected) {
		t.Fatalf("deleting a role-carrying group above the token: %v", err)
	}
}
