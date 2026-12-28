package store

import (
	"context"
	"testing"
	"time"
)

// AZ-11: a personal API token ends when the rights or credentials it was minted under change, and a
// service-account token is a different credential that none of this touches.
func TestPersonalAPITokensEndWhenRightsOrCredentialsChange(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "az11.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	mk := func(name string) (string, string) {
		t.Helper()
		if err := database.CreateUser(ctx, admin.ID, name, name+"@example.com", name, "correct horse battery 9", ""); err != nil {
			t.Fatal(err)
		}
		u, _ := database.UserByUsername(ctx, name)
		_, token, err := database.CreateUserAPIToken(ctx, u.ID, "", time.Hour, "")
		if err != nil {
			t.Fatal(err)
		}
		return u.ID, token
	}
	alive := func(token string) bool { _, _, err := database.UserByAPIToken(ctx, token); return err == nil }

	_, sa, err := database.CreateServiceAccount(ctx, admin.ID, "robot", "", "")
	if err != nil {
		t.Fatal(err)
	}

	pwID, pwToken := mk("pat")
	if err = database.SetUserPassword(ctx, admin.ID, pwID, "another correct horse 9", ""); err != nil {
		t.Fatal(err)
	}
	if alive(pwToken) {
		t.Error("token survived a password change")
	}

	offID, offToken := mk("olive")
	if err = database.SetUserActive(ctx, admin.ID, offID, false, ""); err != nil {
		t.Fatal(err)
	}
	if alive(offToken) {
		t.Error("token survived disabling the account")
	}

	demID, demToken := mk("dora")
	if err = database.SetUserAdmin(ctx, admin.ID, demID, true, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.SetUserAdmin(ctx, admin.ID, demID, false, ""); err != nil {
		t.Fatal(err)
	}
	if alive(demToken) {
		t.Error("token survived demotion")
	}

	// administrator through a group: leaving the group, and the group losing the flag
	if err = database.CreateGroup(ctx, admin.ID, "Ops", "", ""); err != nil {
		t.Fatal(err)
	}
	groups, _ := database.ListGroups(ctx)
	gid := groups[0].ID
	if err = database.SetGroupAdmin(ctx, admin.ID, gid, true, ""); err != nil {
		t.Fatal(err)
	}
	memID, memToken := mk("gail")
	if err = database.AddGroupMember(ctx, admin.ID, gid, memID, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.RemoveGroupMember(ctx, admin.ID, gid, memID, ""); err != nil {
		t.Fatal(err)
	}
	if alive(memToken) {
		t.Error("token survived removal from an administrators group")
	}
	if err = database.AddGroupMember(ctx, admin.ID, gid, memID, ""); err != nil {
		t.Fatal(err)
	}
	_, memToken, err = database.CreateUserAPIToken(ctx, memID, "", time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = database.SetGroupAdmin(ctx, admin.ID, gid, false, ""); err != nil {
		t.Fatal(err)
	}
	if alive(memToken) {
		t.Error("token survived the group losing administrator status")
	}

	// an unrelated user's token and the service account are untouched
	_, other := mk("ursula")
	if err = database.SetUserPassword(ctx, admin.ID, pwID, "yet another horse 99", ""); err != nil {
		t.Fatal(err)
	}
	if !alive(other) {
		t.Error("another user's token was revoked")
	}
	if _, _, err = database.ServiceAccountByToken(ctx, sa); err != nil {
		t.Errorf("service-account token revoked by a user change: %v", err)
	}
}

// Deleting a role ends the personal tokens of everyone who held it, directly or through a (nested) group.
func TestDeletingARoleRevokesHoldersTokens(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "az11role.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	mk := func(name string) (string, string) {
		t.Helper()
		if err := database.CreateUser(ctx, admin.ID, name, name+"@example.com", name, "correct horse battery 9", ""); err != nil {
			t.Fatal(err)
		}
		u, _ := database.UserByUsername(ctx, name)
		_, token, err := database.CreateUserAPIToken(ctx, u.ID, "", time.Hour, "")
		if err != nil {
			t.Fatal(err)
		}
		return u.ID, token
	}
	alive := func(token string) bool { _, _, err := database.UserByAPIToken(ctx, token); return err == nil }
	if err := database.CreateRole(ctx, admin.ID, "Reader", "", []string{"groups.read"}, ""); err != nil {
		t.Fatal(err)
	}
	roles, _ := database.ListRoles(ctx)
	roleID := roles[0].ID
	for _, name := range []string{"Parent", "Child"} {
		if err := database.CreateGroup(ctx, admin.ID, name, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	ids := map[string]string{}
	groups, _ := database.ListGroups(ctx)
	for _, g := range groups {
		ids[g.Name] = g.ID
	}
	if err := database.AddGroupChild(ctx, admin.ID, ids["Parent"], ids["Child"], ""); err != nil {
		t.Fatal(err)
	}
	directID, direct := mk("dina")
	viaID, via := mk("vera")
	nestedID, nested := mk("nell")
	_, other := mk("otto")
	if err := database.AssignRole(ctx, admin.ID, roleID, "user", directID, ""); err != nil {
		t.Fatal(err)
	}
	if err := database.AddGroupMember(ctx, admin.ID, ids["Parent"], viaID, ""); err != nil {
		t.Fatal(err)
	}
	if err := database.AddGroupMember(ctx, admin.ID, ids["Child"], nestedID, ""); err != nil {
		t.Fatal(err)
	}
	if err := database.AssignRole(ctx, admin.ID, roleID, "group", ids["Parent"], ""); err != nil {
		t.Fatal(err)
	}
	// Assigning the role and joining groups may itself end tokens; mint fresh ones now.
	for id, token := range map[string]*string{directID: &direct, viaID: &via, nestedID: &nested} {
		_, fresh, err := database.CreateUserAPIToken(ctx, id, "", time.Hour, "")
		if err != nil {
			t.Fatal(err)
		}
		*token = fresh
	}
	if !alive(direct) || !alive(via) || !alive(nested) {
		t.Fatal("tokens dead before the role was deleted")
	}
	if err := database.DeleteRole(ctx, admin.ID, roleID, ""); err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{"direct": direct, "group member": via, "nested group member": nested} {
		if alive(token) {
			t.Errorf("%s token survived deleting the role", name)
		}
	}
	if !alive(other) {
		t.Error("an unrelated user's token was revoked")
	}
}
