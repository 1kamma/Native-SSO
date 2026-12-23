package store

import (
	"context"
	"strings"
	"testing"

	"nativesso/internal/domain"
	"nativesso/internal/ldapsource"
	"nativesso/internal/testldap"
)

func groupIDByName(t *testing.T, database *Store, name string) string {
	t.Helper()
	groups, err := database.ListGroups(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range groups {
		if group.Name == name {
			return group.ID
		}
	}
	t.Fatalf("group %q not found", name)
	return ""
}

// Membership edits of a synchronized user and group must reach the directory,
// or be refused: synchronization would otherwise silently undo them.
func TestLDAPGroupMembershipWriteThrough(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "groupwrite.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	server := testldap.Start(t, nil)
	server.Add("cn=writer,dc=example,dc=com", map[string][]string{"cn": {"writer"}, "userPassword": {"writer-secret"}}, true)
	aliceDN, staffDN, devsDN, allDN := "uid=alice,ou=users,dc=example,dc=com", "cn=staff,ou=groups,dc=example,dc=com", "cn=devs,ou=groups,dc=example,dc=com", "cn=all,ou=groups,dc=example,dc=com"
	server.Add(aliceDN, map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"alice"}, "cn": {"Alice"}}, false)
	server.Add(staffDN, map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"staff"}, "member": {staffDN}}, false)
	server.Add(allDN, map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"all"}, "member": {allDN}}, false)
	server.Add(devsDN, map[string][]string{"objectClass": {"posixGroup"}, "cn": {"devs"}, "gidNumber": {"10001"}}, false)
	source, err := database.CreateLDAPSource(ctx, admin.ID, domain.LDAPSource{Name: "Directory", URL: server.URL, BaseDN: "dc=example,dc=com", UserBaseDN: "ou=users,dc=example,dc=com", GroupBaseDN: "ou=groups,dc=example,dc=com", UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(cn=*)", UsernameAttr: "uid", EmailAttr: "mail", DisplayNameAttr: "cn", GroupNameAttr: "cn", GroupMemberAttr: "member", BindDN: "cn=writer,dc=example,dc=com", BindPassword: "writer-secret"}, "")
	if err != nil {
		t.Fatal(err)
	}
	sync := func() {
		snapshot, fetchErr := ldapsource.Fetch(source)
		if fetchErr != nil {
			t.Fatal(fetchErr)
		}
		if fetchErr = database.SyncLDAPSource(ctx, admin.ID, source.ID, snapshot, ""); fetchErr != nil {
			t.Fatal(fetchErr)
		}
	}
	sync()
	alice, _ := database.UserByUsername(ctx, "alice")
	staff, devs, all := groupIDByName(t, database, "staff"), groupIDByName(t, database, "devs"), groupIDByName(t, database, "all")

	// Group write-back is off by default: refused, and nothing changes anywhere.
	if err = database.AddGroupMember(ctx, admin.ID, staff, alice.ID, ""); err == nil || !strings.Contains(err.Error(), "enable group write-back") {
		t.Fatalf("add with write-back off: %v", err)
	}
	if got := server.Get(staffDN, "member"); len(got) != 1 || got[0] != staffDN {
		t.Fatalf("directory changed: %v", got)
	}

	source.WriteGroups = true
	if err = database.UpdateLDAPSource(ctx, admin.ID, source, ""); err != nil {
		t.Fatal(err)
	}
	if loaded, _ := database.LDAPSource(ctx, source.ID); !loaded.WriteGroups {
		t.Fatal("group write-back not stored")
	}

	if err = database.AddGroupMember(ctx, admin.ID, staff, alice.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got := server.Get(staffDN, "member"); len(got) != 1 || got[0] != aliceDN {
		t.Fatalf("groupOfNames member %v", got)
	}
	if err = database.AddGroupMember(ctx, admin.ID, devs, alice.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got := server.Get(devsDN, "memberUid"); len(got) != 1 || got[0] != "alice" {
		t.Fatalf("posixGroup memberUid %v", got)
	}
	if err = database.AddGroupChild(ctx, admin.ID, all, staff, ""); err != nil {
		t.Fatal(err)
	}
	if got := server.Get(allDN, "member"); len(got) != 1 || got[0] != staffDN {
		t.Fatalf("nested group %v", got)
	}

	// A synchronization reads the written state back instead of undoing it.
	sync()
	groups, _ := database.ListGroups(ctx)
	for _, group := range groups {
		if group.Name == "staff" && (len(group.Members) != 1 || group.Members[0].Name != "alice") {
			t.Fatalf("staff after sync: %+v", group.Members)
		}
		if group.Name == "devs" && len(group.Members) != 1 {
			t.Fatalf("devs after sync: %+v", group.Members)
		}
		if group.Name == "all" && len(group.Children) != 1 {
			t.Fatalf("all after sync: %+v", group.Children)
		}
	}

	if err = database.RemoveGroupMember(ctx, admin.ID, staff, alice.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got := server.Get(staffDN, "member"); len(got) != 1 || got[0] != staffDN {
		t.Fatalf("placeholder not restored: %v", got)
	}
	if err = database.RemoveGroupMember(ctx, admin.ID, devs, alice.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got := server.Get(devsDN, "memberUid"); len(got) != 0 {
		t.Fatalf("memberUid %v", got)
	}
	if err = database.RemoveGroupChild(ctx, admin.ID, all, staff, ""); err != nil {
		t.Fatal(err)
	}
	if got := server.Get(allDN, "member"); len(got) != 1 || got[0] != allDN {
		t.Fatalf("nesting not removed: %v", got)
	}

	// A local user cannot join a directory group; local groups stay local.
	if err = database.CreateUser(ctx, admin.ID, "bob", "", "Bob", "bob local password", ""); err != nil {
		t.Fatal(err)
	}
	bob, _ := database.UserByUsername(ctx, "bob")
	if err = database.AddGroupMember(ctx, admin.ID, staff, bob.ID, ""); err == nil || !strings.Contains(err.Error(), "only users from that directory") {
		t.Fatalf("local user in directory group: %v", err)
	}
	if err = database.CreateGroup(ctx, admin.ID, "local-team", "", ""); err != nil {
		t.Fatal(err)
	}
	team := groupIDByName(t, database, "local-team")
	if err = database.AddGroupMember(ctx, admin.ID, team, alice.ID, ""); err != nil {
		t.Fatalf("directory user in a local group: %v", err)
	}
	if err = database.AddGroupMember(ctx, admin.ID, team, bob.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.AddGroupChild(ctx, admin.ID, team, staff, ""); err == nil {
		t.Fatal("directory group nested in a local group")
	}

	// A directory refusal leaves the local state unchanged.
	source.BindPassword = "wrong"
	if err = database.UpdateLDAPSource(ctx, admin.ID, source, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.AddGroupMember(ctx, admin.ID, staff, alice.ID, ""); err == nil {
		t.Fatal("accepted although the directory refused")
	}
	groups, _ = database.ListGroups(ctx)
	for _, group := range groups {
		if group.Name == "staff" && len(group.Members) != 0 {
			t.Fatalf("local membership added despite refusal: %+v", group.Members)
		}
	}
}

func TestCreateUsersAndGroupsInLDAP(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "create.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	server := testldap.Start(t, nil)
	server.Add("cn=writer,dc=example,dc=com", map[string][]string{"cn": {"writer"}, "userPassword": {"writer-secret"}}, true)
	source, err := database.CreateLDAPSource(ctx, admin.ID, domain.LDAPSource{Name: "Directory", URL: server.URL, BaseDN: "dc=example,dc=com", UserBaseDN: "ou=users,dc=example,dc=com", GroupBaseDN: "ou=groups,dc=example,dc=com", UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(objectClass=groupOfNames)", UsernameAttr: "uid", EmailAttr: "mail", DisplayNameAttr: "cn", GroupNameAttr: "cn", GroupMemberAttr: "member", BindDN: "cn=writer,dc=example,dc=com", BindPassword: "writer-secret"}, "")
	if err != nil {
		t.Fatal(err)
	}

	// Off by default.
	if err = database.CreateLDAPUser(ctx, admin.ID, source.ID, domain.LDAPNewUser{Username: "bob", DisplayName: "Bob"}, ""); err == nil {
		t.Fatal("created a user with creation disabled")
	}

	source.WriteGroups = true
	source.Provision = domain.LDAPProvisioning{CreateUsers: true, CreateGroups: true, UserClasses: "inetOrgPerson", GroupKind: domain.LDAPGroupOfNames}
	if err = database.UpdateLDAPSource(ctx, admin.ID, source, ""); err != nil {
		t.Fatal(err)
	}
	if loaded, _ := database.LDAPSource(ctx, source.ID); loaded.Provision != source.Provision {
		t.Fatalf("provisioning not stored: %+v", loaded.Provision)
	}
	if listed, _ := database.ListLDAPSources(ctx); len(listed) != 1 || listed[0].Provision != source.Provision || !listed[0].WriteGroups {
		t.Fatalf("provisioning not listed: %+v", listed)
	}

	if err = database.CreateLDAPUser(ctx, admin.ID, source.ID, domain.LDAPNewUser{Username: "bob", Email: "bob@example.com", DisplayName: "Bob Levi", Password: "bob directory password"}, ""); err != nil {
		t.Fatal(err)
	}
	if !server.Has("uid=bob,ou=users,dc=example,dc=com") {
		t.Fatal("user not in the directory")
	}
	if _, err = database.Authenticate(ctx, "bob", "bob directory password"); err != nil {
		t.Fatalf("new user cannot sign in through the directory: %v", err)
	}
	if err = database.CreateLDAPUser(ctx, admin.ID, source.ID, domain.LDAPNewUser{Username: "bob", DisplayName: "Bob"}, ""); err == nil {
		t.Fatal("duplicate user accepted")
	}
	if err = database.CreateLDAPUser(ctx, admin.ID, source.ID, domain.LDAPNewUser{Username: "admin", DisplayName: "Impostor"}, ""); err == nil {
		t.Fatal("local username collision accepted")
	}
	if server.Has("uid=admin,ou=users,dc=example,dc=com") {
		t.Fatal("collision was written to the directory before the local check")
	}

	if err = database.CreateLDAPGroup(ctx, admin.ID, source.ID, domain.LDAPNewGroup{Name: "staff", Description: "All staff"}, ""); err != nil {
		t.Fatal(err)
	}
	staff := groupIDByName(t, database, "staff")
	if !server.Has("cn=staff,ou=groups,dc=example,dc=com") {
		t.Fatal("group not in the directory")
	}
	bob, _ := database.UserByUsername(ctx, "bob")
	if err = database.AddGroupMember(ctx, admin.ID, staff, bob.ID, ""); err != nil {
		t.Fatalf("the created user must be addable to the created group: %v", err)
	}
	if got := server.Get("cn=staff,ou=groups,dc=example,dc=com", "member"); len(got) != 1 || got[0] != "uid=bob,ou=users,dc=example,dc=com" {
		t.Fatalf("member %v", got)
	}
	if err = database.CreateLDAPGroup(ctx, admin.ID, source.ID, domain.LDAPNewGroup{Name: "staff"}, ""); err == nil {
		t.Fatal("duplicate group accepted")
	}

	notes, err := database.DetectLDAPSource(ctx, admin.ID, source.ID, "")
	if err != nil || len(notes) == 0 {
		t.Fatalf("detect: %v %v", notes, err)
	}
}
