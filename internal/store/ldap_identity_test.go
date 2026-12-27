package store

import (
	"context"
	"strings"
	"testing"

	"nativesso/internal/domain"
)

func idUser(name, uid, dn string) domain.ExternalLDAPUser {
	return domain.ExternalLDAPUser{DN: dn, Username: name, UniqueID: uid, DisplayName: strings.ToUpper(name[:1]) + name[1:], Email: name + "@example.com"}
}

func snapOf(users ...domain.ExternalLDAPUser) domain.ExternalLDAPSnapshot {
	return domain.ExternalLDAPSnapshot{Users: users}
}

func withIdentity(t *testing.T, d *Store, source domain.LDAPSource, adminID, mode, attr string) {
	t.Helper()
	full, err := d.LDAPSource(context.Background(), source.ID)
	if err != nil {
		t.Fatal(err)
	}
	full.IdentityMode, full.IdentityAttr = mode, attr
	if err = d.UpdateLDAPSource(context.Background(), adminID, full, ""); err != nil {
		t.Fatal(err)
	}
}

func linkedDN(t *testing.T, d *Store, username string) string {
	t.Helper()
	u, err := d.UserByUsername(context.Background(), username)
	if err != nil {
		t.Fatalf("%s: %v", username, err)
	}
	var dn string
	if err = d.db.QueryRow(d.query(`SELECT external_dn FROM external_ldap_users WHERE user_id=$1`), u.ID).Scan(&dn); err != nil {
		t.Fatalf("no link for %s: %v", username, err)
	}
	return dn
}

func userCount(t *testing.T, d *Store) int {
	t.Helper()
	var n int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The setting is stored, listed and changed, and is the DN for a source that never set it.
func TestLDAPIdentitySettingIsStored(t *testing.T) {
	d, source, admin := newMissingFixture(t)
	ctx := context.Background()
	got, _ := d.LDAPSource(ctx, source.ID)
	if got.IdentityMode != domain.LDAPIdentityDN || got.IdentityAttr != "" {
		t.Fatalf("default: %q %q", got.IdentityMode, got.IdentityAttr)
	}
	withIdentity(t, d, source, admin.ID, domain.LDAPIdentityUUID, "nsUniqueId")
	got, _ = d.LDAPSource(ctx, source.ID)
	if got.IdentityMode != domain.LDAPIdentityUUID || got.IdentityAttr != "nsUniqueId" {
		t.Errorf("stored: %q %q", got.IdentityMode, got.IdentityAttr)
	}
	listed, _ := d.ListLDAPSources(ctx)
	if len(listed) != 1 || listed[0].IdentityMode != domain.LDAPIdentityUUID {
		t.Errorf("listed: %+v", listed)
	}
	// the attribute belongs to the UUID mode only
	withIdentity(t, d, source, admin.ID, domain.LDAPIdentityLogin, "ignored")
	if got, _ = d.LDAPSource(ctx, source.ID); got.IdentityMode != domain.LDAPIdentityLogin || got.IdentityAttr != "" {
		t.Errorf("login mode: %q %q", got.IdentityMode, got.IdentityAttr)
	}
	// nothing that holds credentials, no DN, no unknown mode
	full, _ := d.LDAPSource(ctx, source.ID)
	for _, bad := range []struct{ mode, attr string }{{"uuid", "userPassword"}, {"uuid", "dn"}, {"uuid", "bad name"}, {"sideways", ""}} {
		full.IdentityMode, full.IdentityAttr = bad.mode, bad.attr
		if err := d.UpdateLDAPSource(ctx, admin.ID, full, ""); err == nil {
			t.Errorf("accepted mode %q attribute %q", bad.mode, bad.attr)
		}
	}
	if !identityChanged(domain.LDAPSource{}, domain.LDAPSource{IdentityMode: "uuid"}) || identityChanged(domain.LDAPSource{}, domain.LDAPSource{IdentityMode: "dn"}) {
		t.Error("identityChanged")
	}
}

// By UUID an entry that is renamed or moved keeps its account, an administrator's included, because the ID is not
// something the entry's owner can choose. No second account appears.
func TestSyncByUUIDFollowsARenamedEntry(t *testing.T) {
	d, source, admin := newMissingFixture(t)
	ctx := context.Background()
	withIdentity(t, d, source, admin.ID, domain.LDAPIdentityUUID, "")
	old, moved := "uid=ann,"+usersOU, "uid=ann,ou=moved,dc=example,dc=com"
	if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, snapOf(idUser("ann", "AAAA-1111", old), idUser("bob", "BBBB-2222", "uid=bob,"+usersOU)), ""); err != nil {
		t.Fatal(err)
	}
	ann, _ := d.UserByUsername(ctx, "ann")
	if err := d.SetUserAdmin(ctx, admin.ID, ann.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	before := userCount(t, d)
	// ann is renamed in the directory (and so is her login name); the UUID is the same
	if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, snapOf(idUser("ann.new", "aaaa-1111", moved), idUser("bob", "BBBB-2222", "uid=bob,"+usersOU)), ""); err != nil {
		t.Fatal(err)
	}
	if userCount(t, d) != before {
		t.Errorf("a second account appeared (%d -> %d)", before, userCount(t, d))
	}
	if got := linkedDN(t, d, "ann.new"); got != strings.ToLower(moved) {
		t.Errorf("the link still points at %q", got)
	}
	again, _ := d.UserByUsername(ctx, "ann.new")
	if again.ID != ann.ID || !again.IsAdmin {
		t.Errorf("the account did not follow the entry: %+v", again)
	}
	if countAudit(t, d, "ldap_source.user_moved") != 1 || countAudit(t, d, "ldap_source.user_move_held") != 0 {
		t.Errorf("moved %d, held %d", countAudit(t, d, "ldap_source.user_moved"), countAudit(t, d, "ldap_source.user_move_held"))
	}
}

// Another entry carrying a linked account's UUID takes over nothing it should not: its DN is linked to someone else.
func TestSyncByUUIDRefusesAConflict(t *testing.T) {
	d, source, admin := newMissingFixture(t)
	ctx := context.Background()
	withIdentity(t, d, source, admin.ID, domain.LDAPIdentityUUID, "")
	if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, snapOf(idUser("ann", "uuid-ann", "uid=ann,"+usersOU), idUser("bob", "uuid-bob", "uid=bob,"+usersOU)), ""); err != nil {
		t.Fatal(err)
	}
	bob, _ := d.UserByUsername(ctx, "bob")
	// the entry at bob's DN now claims ann's UUID
	if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, snapOf(idUser("ann", "uuid-ann", "uid=ann,"+usersOU), idUser("bob", "uuid-ann", "uid=bob,"+usersOU)), ""); err != nil {
		t.Fatal(err)
	}
	if countAudit(t, d, "ldap_source.identity_duplicate") == 0 {
		t.Error("two entries with one UUID were not reported")
	}
	if got, _ := d.UserByUsername(ctx, "bob"); got.ID != bob.ID {
		t.Error("bob's account changed")
	}
	// one entry of a different DN with a UUID that belongs to ann, while ann's own entry is gone: ann's account follows
	// it, but never onto the DN that is already linked to bob
	d2, source2, admin2 := newMissingFixture(t)
	withIdentity(t, d2, source2, admin2.ID, domain.LDAPIdentityUUID, "")
	if err := d2.SyncLDAPSource(ctx, admin2.ID, source2.ID, snapOf(idUser("ann", "uuid-ann", "uid=ann,"+usersOU), idUser("bob", "uuid-bob", "uid=bob,"+usersOU)), ""); err != nil {
		t.Fatal(err)
	}
	if err := d2.SyncLDAPSource(ctx, admin2.ID, source2.ID, snapOf(idUser("bob", "uuid-ann", "uid=bob,"+usersOU)), ""); err != nil {
		t.Fatal(err)
	}
	if countAudit(t, d2, "ldap_source.identity_conflict") != 1 {
		t.Errorf("a DN linked to one account that presents the UUID of another was not refused (%d)", countAudit(t, d2, "ldap_source.identity_conflict"))
	}
}

// Entries without the attribute fall back to the DN and are reported, and the first sync after switching to UUIDs
// links the keys to the accounts that already exist.
func TestSyncByUUIDBackfillsAndFallsBack(t *testing.T) {
	d, source, admin := newMissingFixture(t)
	ctx := context.Background()
	if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, snapOf(idUser("ann", "", "uid=ann,"+usersOU)), ""); err != nil {
		t.Fatal(err)
	}
	ann, _ := d.UserByUsername(ctx, "ann")
	withIdentity(t, d, source, admin.ID, domain.LDAPIdentityUUID, "")
	if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, snapOf(idUser("ann", "uuid-ann", "uid=ann,"+usersOU), idUser("cy", "", "uid=cy,"+usersOU)), ""); err != nil {
		t.Fatal(err)
	}
	var key string
	if err := d.db.QueryRow(d.query(`SELECT external_key FROM ldap_user_keys WHERE user_id=$1`), ann.ID).Scan(&key); err != nil || key != "uuid:uuid-ann" {
		t.Fatalf("the key was not linked to the existing account: %q %v", key, err)
	}
	if _, err := d.UserByUsername(ctx, "cy"); err != nil {
		t.Error("an entry without the attribute was not imported by its DN")
	}
	if countAudit(t, d, "ldap_source.identity_missing") != 1 {
		t.Errorf("entries without the attribute were not reported: %d", countAudit(t, d, "ldap_source.identity_missing"))
	}
	// and now that DN change is followed
	if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, snapOf(idUser("ann", "uuid-ann", "uid=ann,ou=elsewhere,dc=example,dc=com"), idUser("cy", "", "uid=cy,"+usersOU)), ""); err != nil {
		t.Fatal(err)
	}
	if got := linkedDN(t, d, "ann"); !strings.Contains(got, "elsewhere") {
		t.Errorf("link: %s", got)
	}
}

// The login name mode follows a moved entry by its login name, but holds an administrator's account, as every
// move by name is held: the name can be edited in the directory.
func TestSyncByLoginNameHoldsAdministrators(t *testing.T) {
	d, source, admin := newMissingFixture(t)
	ctx := context.Background()
	withIdentity(t, d, source, admin.ID, domain.LDAPIdentityLogin, "")
	if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, snapOf(idUser("ann", "", "uid=ann,"+usersOU), idUser("bob", "", "uid=bob,"+usersOU)), ""); err != nil {
		t.Fatal(err)
	}
	ann, _ := d.UserByUsername(ctx, "ann")
	bob, _ := d.UserByUsername(ctx, "bob")
	if err := d.SetUserAdmin(ctx, admin.ID, bob.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	before := userCount(t, d)
	if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, snapOf(idUser("ann", "", "uid=ann,ou=moved,dc=example,dc=com"), idUser("bob", "", "uid=bob,ou=moved,dc=example,dc=com")), ""); err != nil {
		t.Fatal(err)
	}
	if got := linkedDN(t, d, "ann"); !strings.Contains(got, "ou=moved") {
		t.Errorf("a moved entry was not followed by its login name: %s", got)
	}
	if got, _ := d.UserByUsername(ctx, "ann"); got.ID != ann.ID {
		t.Error("ann's account changed")
	}
	if got := linkedDN(t, d, "bob"); strings.Contains(got, "ou=moved") {
		t.Errorf("an administrator's account followed a move by name: %s", got)
	}
	if countAudit(t, d, "ldap_source.user_move_held") != 1 {
		t.Errorf("the held move was not reported (%d)", countAudit(t, d, "ldap_source.user_move_held"))
	}
	if userCount(t, d) != before {
		t.Errorf("accounts changed: %d -> %d", before, userCount(t, d))
	}
}

// The default is unchanged: by DN, with the username fallback and the hold on administrators.
func TestSyncByDNKeepsItsBehaviour(t *testing.T) {
	d, source, admin := newMissingFixture(t)
	ctx := context.Background()
	if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, snapOf(idUser("ann", "uuid-ann", "uid=ann,"+usersOU)), ""); err != nil {
		t.Fatal(err)
	}
	// a UUID that changes means nothing when the source matches by DN
	if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, snapOf(idUser("ann", "another-uuid", "uid=ann,"+usersOU)), ""); err != nil {
		t.Fatal(err)
	}
	var keys int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM ldap_user_keys`).Scan(&keys); err != nil || keys != 0 {
		t.Errorf("keys were stored for a source that matches by DN: %d %v", keys, err)
	}
	if userCount(t, d) != 2 { // admin and ann
		t.Errorf("accounts: %d", userCount(t, d))
	}
}
