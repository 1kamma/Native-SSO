package store

import (
	"context"
	"strings"
	"testing"

	"nativesso/internal/domain"
)

func TestMovedAdministratorIsNotRelinkedByUsername(t *testing.T) {
	ctx := context.Background()
	d, source, admin := newMissingFixture(t)
	run := func(s domain.ExternalLDAPSnapshot) error { return d.SyncLDAPSource(ctx, admin.ID, source.ID, s, "") }
	if err := run(ldapSnap("alice", "bob", "carol", "dave")); err != nil {
		t.Fatal(err)
	}
	bob := mustUser(t, d, "bob")
	if err := d.SetUserAdmin(ctx, admin.ID, bob, true, ""); err != nil {
		t.Fatal(err)
	}
	moved := ldapSnap("alice", "carol", "dave")
	moved.Users = append(moved.Users, domain.ExternalLDAPUser{DN: "uid=bob,ou=elsewhere," + usersOU, Username: "bob", DisplayName: "Bob"})
	_ = run(moved)
	var dn string
	if err := d.db.QueryRowContext(ctx, d.query(`SELECT external_dn FROM external_ldap_users WHERE user_id=$1`), bob).Scan(&dn); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dn, "elsewhere") {
		t.Fatalf("an administrator was relinked to a different entry: %s", dn)
	}
	if auditTypes(t, d)["ldap_source.user_move_held"] != 1 {
		t.Error("the held move should be logged")
	}
}
