package store

import (
	"context"
	"errors"
	"testing"
)

// AZ-2 / RG-13: removing members, roles and service accounts is held to the same ceiling as granting.
func TestRemovalsHonourCeiling(t *testing.T) {
	database, _, admin := newMissingFixture(t)
	ctx := context.Background()
	if err := database.CreateRole(ctx, admin.ID, "Delegates", "", []string{"roles.manage"}, ""); err != nil {
		t.Fatal(err)
	}
	roleID := ceilingRoleID(t, database, "Delegates")
	if err := database.CreateGroup(ctx, admin.ID, "Helpdesk", "", ""); err != nil {
		t.Fatal(err)
	}
	gid := ceilingGroupID(t, database, "Helpdesk")
	if err := database.AssignRole(ctx, admin.ID, roleID, "group", gid, ""); err != nil {
		t.Fatal(err)
	}
	if err := database.AddGroupMember(ctx, admin.ID, gid, admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	low := WithActor(ctx, Actor{ServiceAccount: true, ServiceAccountPermissions: []string{"groups.write", "service-accounts.write"}})
	if err := database.RemoveGroupMember(low, "", gid, admin.ID, ""); !errors.Is(err, ErrPrivilege) {
		t.Errorf("RemoveGroupMember: %v", err)
	}
	if err := database.UnassignRole(low, "", roleID, "group", gid, ""); !errors.Is(err, ErrPrivilege) {
		t.Errorf("UnassignRole: %v", err)
	}
	if err := database.DeleteRole(low, "", roleID, ""); !errors.Is(err, ErrPrivilege) {
		t.Errorf("DeleteRole: %v", err)
	}
	acct, _, err := database.CreateServiceAccount(ctx, admin.ID, "bot", roleID, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.DeleteServiceAccount(low, "", acct.ID, ""); !errors.Is(err, ErrPrivilege) {
		t.Errorf("DeleteServiceAccount: %v", err)
	}
	adminCtx := WithActor(ctx, Actor{UserID: admin.ID})
	if err := database.RemoveGroupMember(adminCtx, admin.ID, gid, admin.ID, ""); err != nil {
		t.Errorf("an administrator can still remove: %v", err)
	}
}
