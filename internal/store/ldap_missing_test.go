package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"nativesso/internal/domain"
	"nativesso/internal/ldapsource"
	"nativesso/internal/testldap"
)

const usersOU = "ou=users,dc=example,dc=com"

func ldapSnap(names ...string) domain.ExternalLDAPSnapshot {
	var s domain.ExternalLDAPSnapshot
	for _, n := range names {
		s.Users = append(s.Users, domain.ExternalLDAPUser{DN: "uid=" + n + "," + usersOU, Username: n, DisplayName: strings.ToUpper(n[:1]) + n[1:], Email: n + "@example.com"})
	}
	return s
}

func newMissingFixture(t *testing.T) (*Store, domain.LDAPSource, domain.User) {
	t.Helper()
	database := openTestStore(t, "missing-"+strings.ReplaceAll(t.Name(), "/", "-")+".db")
	ctx := context.Background()
	admin, _ := database.UserByUsername(ctx, "admin")
	server := testldap.Start(t, nil)
	source, err := database.CreateLDAPSource(ctx, admin.ID, domain.LDAPSource{Name: "Directory", URL: server.URL, BaseDN: "dc=example,dc=com", UserBaseDN: usersOU, GroupBaseDN: "ou=groups,dc=example,dc=com", UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(objectClass=groupOfNames)", UsernameAttr: "uid", EmailAttr: "mail", DisplayNameAttr: "cn", GroupNameAttr: "cn", GroupMemberAttr: "member", BindDN: "cn=writer,dc=example,dc=com", BindPassword: "writer-secret"}, "")
	if err != nil {
		t.Fatal(err)
	}
	return database, source, admin
}

func activeOf(t *testing.T, d *Store, name string) bool {
	t.Helper()
	u, err := d.UserByUsername(context.Background(), name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return u.Active
}

func missingNames(t *testing.T, d *Store) map[string]domain.MissingLDAPUser {
	t.Helper()
	list, err := d.ListMissingLDAPUsers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]domain.MissingLDAPUser{}
	for _, m := range list {
		out[m.Username] = m
	}
	return out
}

func auditTypes(t *testing.T, d *Store) map[string]int {
	t.Helper()
	events, _ := d.ListAuditEvents(context.Background(), 500)
	out := map[string]int{}
	for _, e := range events {
		out[e.EventType]++
	}
	return out
}

func TestMissingUsersAreDisabledListedAndLogged(t *testing.T) {
	ctx := context.Background()
	d, source, admin := newMissingFixture(t)
	sync := func(s domain.ExternalLDAPSnapshot) {
		t.Helper()
		if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, s, ""); err != nil {
			t.Fatal(err)
		}
	}
	sync(ldapSnap("alice", "bob", "carol", "dave", "erin", "frank"))
	for _, n := range []string{"alice", "bob", "carol", "dave", "erin", "frank"} {
		if !activeOf(t, d, n) {
			t.Fatalf("%s should start active", n)
		}
	}
	if len(missingNames(t, d)) != 0 {
		t.Fatal("nobody is missing yet")
	}

	// erin and frank disappear (2 of 6 = 33%, under the 50% check): disabled, listed with the directory's explanation
	gone := ldapSnap("alice", "bob", "carol", "dave")
	gone.Diagnose = func(dns []string) map[string]string {
		out := map[string]string{}
		for _, dn := range dns {
			out[dn] = "the entry no longer exists in the directory: it was deleted or moved"
		}
		return out
	}
	sync(gone)
	if activeOf(t, d, "erin") || activeOf(t, d, "frank") || !activeOf(t, d, "alice") {
		t.Fatal("erin and frank should be disabled and the others untouched")
	}
	list := missingNames(t, d)
	if len(list) != 2 || list["erin"].Active || !strings.Contains(list["erin"].Reason, "deleted or moved") || list["erin"].SourceName != "Directory" || list["erin"].MissingSince.IsZero() {
		t.Fatalf("list: %+v", list)
	}
	types := auditTypes(t, d)
	if types["ldap_source.user_missing"] != 2 {
		t.Errorf("one audit event per user expected, got %d", types["ldap_source.user_missing"])
	}
	events, _ := d.ListAuditEvents(ctx, 50)
	logged := false
	for _, e := range events {
		if e.EventType != "ldap_source.user_missing" {
			continue
		}
		var fields struct{ Username, Action, Reason string }
		if err := json.Unmarshal([]byte(e.Payload), &fields); err != nil {
			t.Fatal(err)
		}
		if fields.Username == "erin" && fields.Action == "disabled" && strings.Contains(fields.Reason, "deleted or moved") {
			logged = true
		}
	}
	if !logged {
		t.Error("the audit event should name the user, the action and the reason")
	}
	// the next sync does not log them again
	sync(gone)
	if auditTypes(t, d)["ldap_source.user_missing"] != 2 {
		t.Error("a user still missing was logged again")
	}

	// a user disabled by an administrator stays disabled when the directory still has them
	if err := d.SetUserActive(ctx, admin.ID, mustUser(t, d, "dave"), false, ""); err != nil {
		t.Fatal(err)
	}
	sync(gone)
	if activeOf(t, d, "dave") {
		t.Error("the sync re-enabled a user an administrator disabled")
	}
	if _, listed := missingNames(t, d)["dave"]; listed {
		t.Error("a present user is listed as missing")
	}

	// erin comes back: enabled again by the sync and removed from the list; frank is still gone
	back := ldapSnap("alice", "bob", "carol", "dave", "erin")
	sync(back)
	if !activeOf(t, d, "erin") {
		t.Error("a user that came back stays disabled")
	}
	list = missingNames(t, d)
	if _, ok := list["erin"]; ok || len(list) != 1 {
		t.Errorf("list after erin returned: %+v", list)
	}
	if activeOf(t, d, "dave") {
		t.Error("dave (disabled by the administrator) was enabled by erin's return")
	}
	if auditTypes(t, d)["ldap_source.user_restored"] != 1 {
		t.Error("the return should be logged")
	}
}

func mustUser(t *testing.T, d *Store, name string) string {
	t.Helper()
	u, err := d.UserByUsername(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func TestSafetyCheckHoldsBackMassDisabling(t *testing.T) {
	ctx := context.Background()
	d, source, admin := newMissingFixture(t)
	run := func(s domain.ExternalLDAPSnapshot) {
		t.Helper()
		if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, s, ""); err != nil {
			t.Fatal(err)
		}
	}
	run(ldapSnap("alice", "bob", "carol", "dave", "erin", "frank"))

	// five of six vanish at once: nothing is disabled, everything is listed, and the hold is recorded
	run(ldapSnap("alice"))
	for _, n := range []string{"alice", "bob", "carol", "dave", "erin", "frank"} {
		if !activeOf(t, d, n) {
			t.Errorf("%s was disabled although the check should have held it back", n)
		}
	}
	list := missingNames(t, d)
	if len(list) != 5 || !list["bob"].Active {
		t.Fatalf("held users should be listed as still active: %+v", list)
	}
	holds, _ := d.ListLDAPSyncHolds(ctx)
	if len(holds) != 1 || holds[0].SourceID != source.ID || !strings.Contains(holds[0].Note, "5 of 6") {
		t.Fatalf("holds: %+v", holds)
	}
	if loaded, _ := d.LDAPSource(ctx, source.ID); loaded.Sync.GuardAt == nil || !strings.Contains(loaded.Sync.GuardNote, "none were disabled") {
		t.Errorf("source options: %+v", loaded.Sync)
	}
	if auditTypes(t, d)["ldap_source.sync_held_back"] != 1 {
		t.Error("the hold should be logged")
	}

	// a person looks and confirms: they are disabled and the hold is cleared
	n, err := d.DisableAllMissingLDAPUsers(ctx, admin.ID, source.ID, "")
	if err != nil || n != 5 {
		t.Fatalf("disable all: %d %v", n, err)
	}
	if activeOf(t, d, "bob") || !activeOf(t, d, "alice") {
		t.Error("confirming should disable the listed users only")
	}
	if holds, _ = d.ListLDAPSyncHolds(ctx); len(holds) != 0 {
		t.Error("the hold was not cleared")
	}
	// and they come back by themselves when the directory has them again
	run(ldapSnap("alice", "bob", "carol", "dave", "erin", "frank"))
	for _, name := range []string{"bob", "frank"} {
		if !activeOf(t, d, name) {
			t.Errorf("%s did not come back", name)
		}
	}
	if len(missingNames(t, d)) != 0 {
		t.Error("the list should be empty again")
	}

	// an empty answer is held back however few users there are
	run(domain.ExternalLDAPSnapshot{})
	if !activeOf(t, d, "alice") {
		t.Error("an empty directory answer disabled everyone")
	}
	if holds, _ = d.ListLDAPSyncHolds(ctx); len(holds) != 1 {
		t.Error("an empty answer should be held back")
	}
	// a later normal sync clears the hold
	run(ldapSnap("alice", "bob", "carol", "dave", "erin", "frank"))
	if holds, _ = d.ListLDAPSyncHolds(ctx); len(holds) != 0 {
		t.Error("the hold stays after a normal sync")
	}

	// the threshold is a setting, and 100 turns the check off
	if err = d.SaveLDAPSyncOptions(ctx, admin.ID, source.ID, true, 0, ""); err == nil {
		t.Error("0 percent accepted")
	}
	if err = d.SaveLDAPSyncOptions(ctx, admin.ID, source.ID, true, 101, ""); err == nil {
		t.Error("101 percent accepted")
	}
	if err = d.SaveLDAPSyncOptions(ctx, admin.ID, source.ID, true, 100, ""); err != nil {
		t.Fatal(err)
	}
	run(ldapSnap("alice"))
	if activeOf(t, d, "bob") {
		t.Error("with the check off, the users should be disabled")
	}
}

func TestDisablingMissingUsersCanBeSwitchedOffPerSource(t *testing.T) {
	ctx := context.Background()
	d, source, admin := newMissingFixture(t)
	run := func(s domain.ExternalLDAPSnapshot) {
		t.Helper()
		if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, s, ""); err != nil {
			t.Fatal(err)
		}
	}
	run(ldapSnap("alice", "bob", "carol", "dave", "erin", "frank"))
	if err := d.SaveLDAPSyncOptions(ctx, admin.ID, source.ID, false, 50, "127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	if loaded, _ := d.LDAPSource(ctx, source.ID); loaded.Sync.DeactivateMissing || loaded.Sync.GuardPercent != 50 {
		t.Fatalf("options not stored: %+v", loaded.Sync)
	}
	run(ldapSnap("alice", "bob", "carol", "dave"))
	if !activeOf(t, d, "erin") || !activeOf(t, d, "frank") {
		t.Error("with disabling switched off the accounts must stay active")
	}
	if list := missingNames(t, d); len(list) != 2 || !list["erin"].Active {
		t.Errorf("they should still be listed: %+v", list)
	}
	// switching it back on applies at the next sync
	if err := d.SaveLDAPSyncOptions(ctx, admin.ID, source.ID, true, 50, ""); err != nil {
		t.Fatal(err)
	}
	run(ldapSnap("alice", "bob", "carol", "dave"))
	if activeOf(t, d, "erin") || activeOf(t, d, "frank") {
		t.Error("switching disabling back on should disable the users still missing")
	}
}

func TestMovedUsersAreFollowedNotDisabled(t *testing.T) {
	ctx := context.Background()
	d, source, admin := newMissingFixture(t)
	run := func(s domain.ExternalLDAPSnapshot) error { return d.SyncLDAPSource(ctx, admin.ID, source.ID, s, "") }
	if err := run(ldapSnap("alice", "bob", "carol", "dave")); err != nil {
		t.Fatal(err)
	}
	before := mustUser(t, d, "bob")
	moved := ldapSnap("alice", "carol", "dave")
	moved.Users = append(moved.Users, domain.ExternalLDAPUser{DN: "uid=bob,ou=archive," + usersOU, Username: "bob", DisplayName: "Bob", Email: "bob@example.com"})
	if err := run(moved); err != nil {
		t.Fatalf("a moved user broke the synchronization: %v", err)
	}
	if mustUser(t, d, "bob") != before || !activeOf(t, d, "bob") {
		t.Error("the moved user must stay the same, enabled account")
	}
	if len(missingNames(t, d)) != 0 {
		t.Error("a moved user is not missing")
	}
	if auditTypes(t, d)["ldap_source.user_moved"] != 1 {
		t.Error("the move should be logged")
	}
	// and stays linked under the new DN
	if err := run(moved); err != nil {
		t.Fatal(err)
	}
	if len(missingNames(t, d)) != 0 {
		t.Error("still not missing after another sync")
	}
}

func TestDismissAndDeleteMissingUsers(t *testing.T) {
	ctx := context.Background()
	d, source, admin := newMissingFixture(t)
	run := func(s domain.ExternalLDAPSnapshot) {
		t.Helper()
		if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, s, ""); err != nil {
			t.Fatal(err)
		}
	}
	run(ldapSnap("alice", "bob", "carol", "dave", "erin", "frank"))
	run(ldapSnap("alice", "bob", "carol", "dave"))
	erin, frank := mustUser(t, d, "erin"), mustUser(t, d, "frank")

	if err := d.DismissMissingLDAPUser(ctx, admin.ID, source.ID, erin, ""); err != nil {
		t.Fatal(err)
	}
	if _, ok := missingNames(t, d)["erin"]; ok {
		t.Error("a dismissed user is still listed")
	}
	run(ldapSnap("alice", "bob", "carol", "dave")) // still missing: stays dismissed
	if _, ok := missingNames(t, d)["erin"]; ok {
		t.Error("a dismissed user came back to the list")
	}
	if activeOf(t, d, "erin") {
		t.Error("dismissing must not change the account")
	}
	if err := d.DismissMissingLDAPUser(ctx, admin.ID, source.ID, mustUser(t, d, "alice"), ""); err == nil {
		t.Error("dismissed a user that is not missing")
	}

	// deleting: only a disabled, listed, non-administrator account
	if err := d.DeleteMissingLDAPUser(ctx, admin.ID, source.ID, mustUser(t, d, "alice"), ""); err == nil {
		t.Error("deleted a user that is not missing")
	}
	if err := d.DeleteMissingLDAPUser(ctx, admin.ID, source.ID, frank, ""); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := d.UserByUsername(ctx, "frank"); err == nil {
		t.Error("the deleted user still exists")
	}
	if _, ok := missingNames(t, d)["frank"]; ok {
		t.Error("the deleted user is still listed")
	}
	if auditTypes(t, d)["user.deleted"] != 1 {
		t.Error("the deletion should be logged")
	}
	// a deleted user that shows up in the directory again is simply imported afresh
	run(ldapSnap("alice", "bob", "carol", "dave", "frank"))
	if !activeOf(t, d, "frank") {
		t.Error("a user that returns after being deleted is not imported again")
	}

	// an active held user cannot be deleted before it is disabled
	run(ldapSnap("alice"))
	bob := mustUser(t, d, "bob")
	if err := d.DeleteMissingLDAPUser(ctx, admin.ID, source.ID, bob, ""); err == nil || !strings.Contains(err.Error(), "disable") {
		t.Errorf("deleting an enabled account: %v", err)
	}
}

func TestDiagnoseExplainsWhyAnEntryIsMissing(t *testing.T) {
	server := testldap.Start(t, nil)
	server.Add("uid=present,"+usersOU, map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"present"}, "cn": {"Present"}}, false)
	server.Add("uid=nofilter,"+usersOU, map[string][]string{"objectClass": {"person"}, "uid": {"nofilter"}, "cn": {"No Filter"}}, false)
	server.Add("uid=nouid,"+usersOU, map[string][]string{"objectClass": {"inetOrgPerson"}, "cn": {"No Uid"}}, false)
	server.Add("uid=outside,ou=elsewhere,dc=example,dc=com", map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"outside"}, "cn": {"Outside"}}, false)
	source := domain.LDAPSource{URL: server.URL, BaseDN: "dc=example,dc=com", UserBaseDN: usersOU, GroupBaseDN: "ou=groups,dc=example,dc=com", UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(objectClass=groupOfNames)", UsernameAttr: "uid", EmailAttr: "mail", DisplayNameAttr: "cn", GroupNameAttr: "cn", GroupMemberAttr: "member"}
	got := ldapsource.Diagnose(source, []string{"uid=gone," + usersOU, "uid=nofilter," + usersOU, "uid=nouid," + usersOU, "uid=outside,ou=elsewhere,dc=example,dc=com", "uid=present," + usersOU})
	for dn, want := range map[string]string{
		"uid=gone," + usersOU:                        "no longer exists",
		"uid=nofilter," + usersOU:                    "no longer matches the user filter",
		"uid=nouid," + usersOU:                       "no uid attribute",
		"uid=outside,ou=elsewhere,dc=example,dc=com": "outside the user base DN",
		"uid=present," + usersOU:                     "exists and matches",
	} {
		if !strings.Contains(got[dn], want) {
			t.Errorf("%s: %q does not mention %q", dn, got[dn], want)
		}
	}
}

// Migrate runs on every start, so the schema step must not fail or repeat its data step when an LDAP user is disabled.
func TestMigrateBackfillsOnceAndSurvivesRestarts(t *testing.T) {
	ctx := context.Background()
	d, source, admin := newMissingFixture(t)
	if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, ldapSnap("alice", "bob", "carol"), ""); err != nil {
		t.Fatal(err)
	}
	if err := d.SetUserActive(ctx, admin.ID, mustUser(t, d, "bob"), false, ""); err != nil {
		t.Fatal(err)
	}

	// a database from before ldap_user_states existed, holding a disabled LDAP user
	for _, statement := range []string{`DROP TABLE ldap_user_states`, `DELETE FROM nativesso_schema WHERE version>=47`} {
		if _, err := d.db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Migrate(ctx); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	var tracked, bySync int
	d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ldap_user_states`).Scan(&tracked)
	d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ldap_user_states WHERE disabled_by_sync=`+d.boolLiteral(true)).Scan(&bySync)
	if tracked != 1 || bySync != 1 {
		t.Fatalf("the disabled LDAP user should be recorded once: %d rows, %d by sync", tracked, bySync)
	}

	// restarts neither fail nor record more users
	if err := d.SetUserActive(ctx, admin.ID, mustUser(t, d, "carol"), false, ""); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := d.Migrate(ctx); err != nil {
			t.Fatalf("restart %d: %v", i, err)
		}
	}
	d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ldap_user_states`).Scan(&tracked)
	if tracked != 1 {
		t.Errorf("a restart recorded %d users", tracked)
	}

	// bob (disabled by a sync, before tracking) comes back with the directory; carol (disabled by an administrator) does not
	if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, ldapSnap("alice", "bob", "carol"), ""); err != nil {
		t.Fatal(err)
	}
	if !activeOf(t, d, "bob") {
		t.Error("a user disabled by an earlier synchronization should come back")
	}
	if activeOf(t, d, "carol") {
		t.Error("a user an administrator disabled was enabled")
	}
}
