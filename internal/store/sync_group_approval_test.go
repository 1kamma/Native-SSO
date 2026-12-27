package store

import (
	"context"
	"testing"

	"nativesso/internal/domain"
)

func memberOf(t *testing.T, d *Store, username, groupID string) bool {
	t.Helper()
	u, err := d.UserByUsername(context.Background(), username)
	if err != nil {
		return false
	}
	var n int
	if err = d.db.QueryRow(d.query(`SELECT COUNT(*) FROM group_memberships WHERE user_id=$1 AND group_id=$2`), u.ID, groupID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// LD-9: an unattended (scheduled) sync changes a group that carries roles only after an administrator's run applied
// it with those rights, and stops again when the group's rights change.
func TestScheduledSyncNeedsAnAdministratorsApprovalForRoleGroups(t *testing.T) {
	database, source, admin := newMissingFixture(t)
	ctx := context.Background()
	adminCtx := WithActor(ctx, Actor{UserID: admin.ID})
	group := domain.ExternalLDAPGroup{DN: "cn=helpdesk,ou=groups,dc=example,dc=com", Name: "helpdesk", Members: []string{"uid=eve," + usersOU}}
	sync := func(c context.Context, members ...string) {
		t.Helper()
		var dns []string
		for _, m := range members {
			dns = append(dns, "uid="+m+","+usersOU)
		}
		group.Members = dns
		snap := ldapSnap("eve", "mallory")
		snap.Groups = []domain.ExternalLDAPGroup{group}
		if err := database.SyncLDAPSource(c, admin.ID, source.ID, snap, ""); err != nil {
			t.Fatal(err)
		}
	}
	sync(ctx, "eve") // imports the group, which carries nothing yet
	var gid string
	groups, _ := database.ListGroups(ctx)
	for _, g := range groups {
		if g.Name == "helpdesk" {
			gid = g.ID
		}
	}
	if err := database.CreateRole(adminCtx, admin.ID, "helpdesk-role", "", []string{"users.read"}, ""); err != nil {
		t.Fatal(err)
	}
	roles, _ := database.ListRoles(ctx)
	var roleID string
	for _, r := range roles {
		if r.Name == "helpdesk-role" {
			roleID = r.ID
		}
	}
	if err := database.AssignRole(adminCtx, admin.ID, roleID, "group", gid, ""); err != nil {
		t.Fatal(err)
	}

	// the group now carries a role and no administrator's run has applied it: a scheduled run holds it
	sync(ctx, "mallory")
	if memberOf(t, database, "mallory", gid) || !memberOf(t, database, "eve", gid) {
		t.Fatal("a scheduled sync changed a role group nobody had approved")
	}
	// an administrator's run applies it and approves the group's current rights
	sync(adminCtx, "mallory")
	if !memberOf(t, database, "mallory", gid) {
		t.Fatal("an administrator's run did not apply the group")
	}
	// afterwards scheduled runs keep it up to date
	sync(ctx, "eve")
	if !memberOf(t, database, "eve", gid) || memberOf(t, database, "mallory", gid) {
		t.Fatal("a scheduled run did not follow an approved group")
	}
	// a role added to the group ends the approval
	if err := database.CreateRole(adminCtx, admin.ID, "more", "", []string{"users.write"}, ""); err != nil {
		t.Fatal(err)
	}
	roles, _ = database.ListRoles(ctx)
	for _, r := range roles {
		if r.Name == "more" {
			if err := database.AssignRole(adminCtx, admin.ID, r.ID, "group", gid, ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	sync(ctx, "mallory")
	if memberOf(t, database, "mallory", gid) {
		t.Error("a scheduled run applied a group whose rights grew after approval")
	}
}
