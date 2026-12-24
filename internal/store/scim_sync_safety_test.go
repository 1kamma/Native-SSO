package store

import (
	"context"
	"testing"

	"nativesso/internal/domain"
)

func scimFixture(t *testing.T) (*Store, string, domain.User) {
	t.Helper()
	database := openTestStore(t, "scim-safety")
	ctx := context.Background()
	admin, _ := database.UserByUsername(ctx, "admin")
	if err := database.CreateSCIMSource(ctx, admin.ID, "Upstream", "https://scim.example/v2", "token-token-token", ""); err != nil {
		t.Fatal(err)
	}
	sources, err := database.ListSCIMSources(ctx)
	if err != nil || len(sources) != 1 {
		t.Fatalf("sources: %v %v", sources, err)
	}
	return database, sources[0].ID, admin
}

func scimUsers(names ...string) domain.SCIMSnapshot {
	var snap domain.SCIMSnapshot
	for _, n := range names {
		snap.Users = append(snap.Users, domain.SCIMRemoteUser{ID: "ext-" + n, UserName: n, DisplayName: n, Email: n + "@example.com", Active: true})
	}
	return snap
}

// Z-11 (b): the upstream cannot re-enable an account an administrator disabled.
func TestSCIMSyncDoesNotReEnableADisabledAccount(t *testing.T) {
	database, source, admin := scimFixture(t)
	ctx := context.Background()
	if _, err := database.SyncSCIMSource(ctx, source, scimUsers("kim")); err != nil {
		t.Fatal(err)
	}
	kim, _ := database.UserByUsername(ctx, "kim")
	if err := database.SetUserActive(ctx, admin.ID, kim.ID, false, ""); err != nil { // disabled because it was compromised
		t.Fatal(err)
	}
	if _, err := database.SyncSCIMSource(ctx, source, scimUsers("kim")); err != nil {
		t.Fatal(err)
	}
	if kim, _ = database.UserByUsername(ctx, "kim"); kim.Active {
		t.Fatal("a synchronization re-enabled an account an administrator disabled")
	}
}

// Z-11 (c): an administrator is never disabled by a synchronization, and a mass disappearance is held back.
func TestSCIMSyncNeverDisablesAdministratorsOrMostUsers(t *testing.T) {
	database, source, _ := scimFixture(t)
	ctx := context.Background()
	if _, err := database.SyncSCIMSource(ctx, source, scimUsers("a", "b", "c", "d", "e")); err != nil {
		t.Fatal(err)
	}
	// "a" is promoted locally; the upstream now lists nobody
	a, _ := database.UserByUsername(ctx, "a")
	if _, err := database.db.ExecContext(ctx, database.query(`UPDATE users SET is_admin=true WHERE id=$1`), a.ID); err != nil {
		t.Fatal(err)
	}
	summary, err := database.SyncSCIMSource(ctx, source, domain.SCIMSnapshot{})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		if u, _ := database.UserByUsername(ctx, n); !u.Active {
			t.Errorf("%s was disabled by a snapshot that lists nobody (%s)", n, summary)
		}
	}
	// one user leaving is applied
	if _, err = database.SyncSCIMSource(ctx, source, scimUsers("a", "b", "c", "d")); err != nil {
		t.Fatal(err)
	}
	if e, _ := database.UserByUsername(ctx, "e"); e.Active {
		t.Error("a single departure was not applied")
	}
	if u, _ := database.UserByUsername(ctx, "a"); !u.Active {
		t.Error("the administrator was disabled")
	}
}

// Z-11 (a), (d): administrator-group membership and role-carrying groups survive a scheduled synchronization.
func TestSCIMSyncProtectsAdministratorAndRoleGroups(t *testing.T) {
	database, source, admin := scimFixture(t)
	ctx := context.Background()
	snap := scimUsers("p", "q")
	snap.Groups = []domain.SCIMRemoteGroup{{ID: "g1", DisplayName: "ops", MemberIDs: []string{"ext-p"}}}
	if _, err := database.SyncSCIMSource(ctx, source, snap); err != nil {
		t.Fatal(err)
	}
	groups, _ := database.ListGroups(ctx)
	var gid string
	for _, g := range groups {
		if g.Name == "ops" {
			gid = g.ID
		}
	}
	if err := database.SetGroupAdmin(ctx, admin.ID, gid, true, ""); err != nil {
		t.Fatal(err)
	}
	snap.Groups[0].MemberIDs = []string{"ext-q"}
	if _, err := database.SyncSCIMSource(ctx, source, snap); err != nil { // scheduled: no actor
		t.Fatal(err)
	}
	p, _ := database.UserByUsername(ctx, "p")
	q, _ := database.UserByUsername(ctx, "q")
	if ok, _ := database.IsEffectiveAdmin(ctx, q.ID); ok {
		t.Fatal("a scheduled synchronization promoted a user through an administrator group")
	}
	if ok, _ := database.IsEffectiveAdmin(ctx, p.ID); !ok {
		t.Error("the administrator group lost its member")
	}
	// the group disappears upstream: it carries the administrator designation, so it is kept (unlinked), not deleted
	snap.Groups = nil
	if _, err := database.SyncSCIMSource(ctx, source, snap); err != nil {
		t.Fatal(err)
	}
	if ok, _ := database.IsEffectiveAdmin(ctx, p.ID); !ok {
		t.Error("deleting the vanished group removed administrator rights")
	}
}
