package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/ldapsource"
	"nativesso/internal/testldap"
)

// A user synchronized from an LDAP source signs in against the directory, so
// password resets and profile edits must reach the directory or be refused.
func TestLDAPWriteBackThroughStore(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "writeback.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	server := testldap.Start(t, nil)
	server.Add("cn=writer,dc=example,dc=com", map[string][]string{"cn": {"writer"}, "userPassword": {"writer-secret"}}, true)
	aliceDN := "uid=alice,ou=users,dc=example,dc=com"
	server.Add(aliceDN, map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"alice"}, "cn": {"Alice"}, "mail": {"alice@example.com"}, "userPassword": {"directory-password-1"}}, false)
	source, err := database.CreateLDAPSource(ctx, admin.ID, domain.LDAPSource{Name: "Directory", URL: server.URL, BaseDN: "dc=example,dc=com", UserBaseDN: "ou=users,dc=example,dc=com", GroupBaseDN: "ou=groups,dc=example,dc=com", UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(objectClass=groupOfNames)", UsernameAttr: "uid", EmailAttr: "mail", DisplayNameAttr: "cn", GroupNameAttr: "cn", GroupMemberAttr: "member", BindDN: "cn=writer,dc=example,dc=com", BindPassword: "writer-secret"}, "")
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := ldapsource.Fetch(source)
	if err != nil {
		t.Fatal(err)
	}
	if err = database.SyncLDAPSource(ctx, admin.ID, source.ID, snapshot, ""); err != nil {
		t.Fatal(err)
	}
	alice, err := database.UserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}

	// Write-back off: both changes are refused and nothing is written anywhere.
	if err = database.SetUserPassword(ctx, admin.ID, alice.ID, "brand-new-password", ""); err == nil || !strings.Contains(err.Error(), "managed by LDAP source") {
		t.Fatalf("password with write-back off: %v", err)
	}
	if err = database.UpdateUserProfile(ctx, admin.ID, alice.ID, "alice@example.com", "Alice Cohen", ""); err == nil || !strings.Contains(err.Error(), "managed by LDAP source") {
		t.Fatalf("profile with write-back off: %v", err)
	}
	if got := server.Get(aliceDN, "cn"); got[0] != "Alice" {
		t.Fatalf("directory changed: %v", got)
	}

	// Enable write-back on the source; the settings must round-trip.
	source.WriteProfile, source.PasswordWrite = true, domain.LDAPPasswordModify
	if err = database.UpdateLDAPSource(ctx, admin.ID, source, ""); err != nil {
		t.Fatal(err)
	}
	if loaded, _ := database.LDAPSource(ctx, source.ID); !loaded.WriteProfile || loaded.PasswordWrite != domain.LDAPPasswordModify {
		t.Fatalf("write-back settings not stored: %+v", loaded)
	}
	if listed, _ := database.ListLDAPSources(ctx); len(listed) != 1 || !listed[0].WriteProfile || listed[0].PasswordWrite != domain.LDAPPasswordModify {
		t.Fatalf("write-back settings not listed: %+v", listed)
	}

	session, _, _ := database.CreateSession(ctx, alice.ID, time.Hour, "")
	if err = database.SetUserPassword(ctx, admin.ID, alice.ID, "short", ""); err == nil {
		t.Fatal("short password accepted")
	}
	if err = database.SetUserPassword(ctx, admin.ID, alice.ID, "brand-new-password", ""); err != nil {
		t.Fatal(err)
	}
	if _, err = database.Session(ctx, session); err == nil {
		t.Fatal("session survived the password reset")
	}
	if _, err = database.Authenticate(ctx, "alice", "brand-new-password"); err != nil {
		t.Fatalf("new directory password rejected: %v", err)
	}
	if _, err = database.Authenticate(ctx, "alice", "directory-password-1"); err == nil {
		t.Fatal("old directory password still accepted")
	}

	if err = database.UpdateUserProfile(ctx, admin.ID, alice.ID, "not an email", "Alice", ""); err == nil {
		t.Fatal("invalid email accepted")
	}
	if err = database.UpdateUserProfile(ctx, admin.ID, alice.ID, "alice.cohen@example.com", "Alice Cohen", ""); err != nil {
		t.Fatal(err)
	}
	if got := server.Get(aliceDN, "mail"); len(got) != 1 || got[0] != "alice.cohen@example.com" {
		t.Fatalf("directory mail %v", got)
	}
	// The next synchronization reads the written values back instead of undoing the edit.
	if snapshot, err = ldapsource.Fetch(source); err != nil {
		t.Fatal(err)
	}
	if err = database.SyncLDAPSource(ctx, admin.ID, source.ID, snapshot, ""); err != nil {
		t.Fatal(err)
	}
	if alice, _ = database.UserByUsername(ctx, "alice"); alice.DisplayName != "Alice Cohen" || alice.Email != "alice.cohen@example.com" {
		t.Fatalf("profile after sync: %+v", alice)
	}

	// A directory refusal leaves the local profile unchanged.
	source.BindPassword = "wrong"
	if err = database.UpdateLDAPSource(ctx, admin.ID, source, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.UpdateUserProfile(ctx, admin.ID, alice.ID, "x@example.com", "X", ""); err == nil {
		t.Fatal("change accepted although the directory refused it")
	}
	if alice, _ = database.UserByUsername(ctx, "alice"); alice.DisplayName != "Alice Cohen" {
		t.Fatalf("local profile changed after a directory refusal: %+v", alice)
	}

	// Local users are edited locally, as before.
	if err = database.CreateUser(ctx, admin.ID, "bob", "", "Bob", "bob local password", ""); err != nil {
		t.Fatal(err)
	}
	bob, _ := database.UserByUsername(ctx, "bob")
	if err = database.UpdateUserProfile(ctx, admin.ID, bob.ID, "bob@example.com", "Bob Levi", ""); err != nil {
		t.Fatal(err)
	}
	if bob, _ = database.UserByUsername(ctx, "bob"); bob.Email != "bob@example.com" || bob.DisplayName != "Bob Levi" {
		t.Fatalf("local profile %+v", bob)
	}
	if err = database.SetUserPassword(ctx, admin.ID, bob.ID, "bob new password", ""); err != nil {
		t.Fatal(err)
	}
	if _, err = database.Authenticate(ctx, "bob", "bob new password"); err != nil {
		t.Fatal(err)
	}
}
