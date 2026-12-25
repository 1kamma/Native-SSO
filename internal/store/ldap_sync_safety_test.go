package store

import (
	"context"
	"testing"

	"nativesso/internal/domain"
)

// M-3: a linked directory entry renamed onto another account's name (case aside) is refused.
func TestSyncRefusesRenameOntoAnExistingName(t *testing.T) {
	database, source, admin := newMissingFixture(t)
	ctx := context.Background()
	if err := database.SyncLDAPSource(ctx, admin.ID, source.ID, ldapSnap("bob"), ""); err != nil {
		t.Fatal(err)
	}
	// the directory now reports the same entry as "Admin": it would sit next to the local "admin"
	renamed := domain.ExternalLDAPSnapshot{Users: []domain.ExternalLDAPUser{{DN: "uid=bob," + usersOU, Username: "Admin", DisplayName: "Bob", Email: "bob@example.com"}}}
	if err := database.SyncLDAPSource(ctx, admin.ID, source.ID, renamed, ""); err != nil {
		t.Fatalf("the synchronization should carry on: %v", err)
	}
	if _, err := database.UserByUsername(ctx, "bob"); err != nil {
		t.Fatalf("the user lost their name: %v", err)
	}
	var n int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE lower(username)='admin'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("two accounts now differ only in case: %d %v", n, err)
	}
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE event_type='ldap_source.rename_refused'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("the refusal was audited %d times: %v", n, err)
	}
}

// FE-3: one directory entry whose name is already taken is skipped; the rest of the sync still happens.
func TestSyncSkipsAClashingUsernameInsteadOfAborting(t *testing.T) {
	database, source, admin := newMissingFixture(t)
	ctx := context.Background()
	snap := domain.ExternalLDAPSnapshot{Users: []domain.ExternalLDAPUser{
		{DN: "uid=admin," + usersOU, Username: "admin", DisplayName: "Fake", Email: "fake@example.com"},
		{DN: "uid=dave," + usersOU, Username: "dave", DisplayName: "Dave", Email: "dave@example.com"},
	}}
	if err := database.SyncLDAPSource(ctx, admin.ID, source.ID, snap, ""); err != nil {
		t.Fatalf("a clashing name aborted the sync: %v", err)
	}
	if _, err := database.UserByUsername(ctx, "dave"); err != nil {
		t.Errorf("the other user was not imported: %v", err)
	}
	var n int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE event_type='ldap_source.import_refused'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("the refusal was audited %d times: %v", n, err)
	}
}

// M-4: a directory email another account already uses is not stored.
func TestSyncDoesNotGiveAnAccountAnotherAccountsEmail(t *testing.T) {
	database, source, admin := newMissingFixture(t)
	ctx := context.Background()
	snap := domain.ExternalLDAPSnapshot{Users: []domain.ExternalLDAPUser{{DN: "uid=mal," + usersOU, Username: "mal", DisplayName: "Mal", Email: "A@example.com"}}}
	if err := database.SyncLDAPSource(ctx, admin.ID, source.ID, snap, ""); err != nil {
		t.Fatal(err)
	}
	mal, err := database.UserByUsername(ctx, "mal")
	if err != nil {
		t.Fatal(err)
	}
	if mal.Email != "" {
		t.Errorf("a new directory user took the administrator's address: %q", mal.Email)
	}
	// an existing user changing their directory email onto someone else's is refused too
	if err = database.SyncLDAPSource(ctx, admin.ID, source.ID, ldapSnap("cat"), ""); err != nil {
		t.Fatal(err)
	}
	snap = domain.ExternalLDAPSnapshot{Users: []domain.ExternalLDAPUser{{DN: "uid=cat," + usersOU, Username: "cat", DisplayName: "Cat", Email: "a@example.com"}}}
	if err = database.SyncLDAPSource(ctx, admin.ID, source.ID, snap, ""); err != nil {
		t.Fatal(err)
	}
	if cat, _ := database.UserByUsername(ctx, "cat"); cat.Email != "cat@example.com" {
		t.Errorf("the email was taken over: %q", cat.Email)
	}
}

// Z-3: a scheduled synchronization (no administrator behind it) does not change who is in an administrator group.
func TestSyncHoldsBackAdministratorGroupMembership(t *testing.T) {
	database, source, admin := newMissingFixture(t)
	ctx := context.Background()
	group := domain.ExternalLDAPGroup{DN: "cn=ops,ou=groups,dc=example,dc=com", Name: "ops", Members: []string{"uid=eve," + usersOU}}
	snap := ldapSnap("eve")
	snap.Groups = []domain.ExternalLDAPGroup{group}
	if err := database.SyncLDAPSource(ctx, admin.ID, source.ID, snap, ""); err != nil {
		t.Fatal(err)
	}
	groups, _ := database.ListGroups(ctx)
	var gid string
	for _, g := range groups {
		if g.Name == "ops" {
			gid = g.ID
		}
	}
	if gid == "" {
		t.Fatal("the group was not imported")
	}
	if err := database.SetGroupAdmin(ctx, admin.ID, gid, true, ""); err != nil { // an administrator designates it
		t.Fatal(err)
	}
	eve, _ := database.UserByUsername(ctx, "eve")
	if ok, _ := database.IsEffectiveAdmin(ctx, eve.ID); !ok {
		t.Fatal("precondition: eve should be an administrator through the group")
	}
	// the directory now lists mallory in the group and drops eve; the scheduled run (no actor) must not apply it
	snap = ldapSnap("eve", "mallory")
	group.Members = []string{"uid=mallory," + usersOU}
	snap.Groups = []domain.ExternalLDAPGroup{group}
	if err := database.SyncLDAPSource(ctx, "", source.ID, snap, ""); err != nil {
		t.Fatal(err)
	}
	mallory, _ := database.UserByUsername(ctx, "mallory")
	if ok, _ := database.IsEffectiveAdmin(ctx, mallory.ID); ok {
		t.Fatal("a scheduled synchronization promoted a directory user to administrator")
	}
	if ok, _ := database.IsEffectiveAdmin(ctx, eve.ID); !ok {
		t.Error("the held-back group lost its existing member")
	}
	// run by an administrator it applies
	adminCtx := WithActor(ctx, Actor{UserID: admin.ID})
	if err := database.SyncLDAPSource(adminCtx, admin.ID, source.ID, snap, ""); err != nil {
		t.Fatal(err)
	}
	if ok, _ := database.IsEffectiveAdmin(ctx, mallory.ID); !ok {
		t.Error("an administrator-run synchronization did not apply the change")
	}
}
