package ldapsource

import (
	"strings"
	"testing"

	"nativesso/internal/domain"
	"nativesso/internal/testldap"
)

const (
	usersBase  = "ou=users,dc=example,dc=com"
	groupsBase = "ou=groups,dc=example,dc=com"
	aliceDN    = "uid=alice,ou=users,dc=example,dc=com"
)

func provisionSource(t *testing.T) (*testldap.Server, domain.LDAPSource) {
	t.Helper()
	server, source := directory(t, nil)
	source.UserBaseDN, source.GroupBaseDN = usersBase, groupsBase
	source.WriteGroups = true
	source.Provision = domain.LDAPProvisioning{CreateUsers: true, CreateGroups: true, UserClasses: "inetOrgPerson", GroupKind: domain.LDAPGroupOfNames}
	return server, source
}

func TestGroupOfNamesMembership(t *testing.T) {
	server, source := provisionSource(t)
	groupDN := "cn=staff,ou=groups,dc=example,dc=com"
	server.Add(groupDN, map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"staff"}, "member": {groupDN}}, false)
	if err := SetGroupMember(source, groupDN, "alice", true); err != nil {
		t.Fatal(err)
	}
	if got := server.Get(groupDN, "member"); len(got) != 1 || got[0] != aliceDN {
		t.Fatalf("member after add (placeholder should be gone): %v", got)
	}
	if err := SetGroupMember(source, groupDN, "alice", true); err != nil {
		t.Fatalf("adding twice must be a no-op: %v", err)
	}
	if got := server.Get(groupDN, "member"); len(got) != 1 {
		t.Fatalf("duplicate member: %v", got)
	}
	if err := SetGroupMember(source, groupDN, "alice", false); err != nil {
		t.Fatal(err)
	}
	if got := server.Get(groupDN, "member"); len(got) != 1 || got[0] != groupDN {
		t.Fatalf("removing the last member must leave the placeholder: %v", got)
	}
	if err := SetGroupMember(source, groupDN, "alice", false); err != nil {
		t.Fatalf("removing twice must be a no-op: %v", err)
	}
}

func TestPosixGroupMembership(t *testing.T) {
	server, source := provisionSource(t)
	groupDN := "cn=devs,ou=groups,dc=example,dc=com"
	server.Add(groupDN, map[string][]string{"objectClass": {"posixGroup"}, "cn": {"devs"}, "gidNumber": {"10001"}}, false)
	if err := SetGroupMember(source, groupDN, "alice", true); err != nil {
		t.Fatal(err)
	}
	if got := server.Get(groupDN, "memberUid"); len(got) != 1 || got[0] != "alice" {
		t.Fatalf("memberUid: %v", got)
	}
	if err := SetGroupMember(source, groupDN, "alice", false); err != nil {
		t.Fatal(err)
	}
	if got := server.Get(groupDN, "memberUid"); len(got) != 0 {
		t.Fatalf("memberUid not removed: %v", got)
	}
}

func TestGroupWriteBackIsOffUnlessEnabled(t *testing.T) {
	server, source := provisionSource(t)
	groupDN := "cn=staff,ou=groups,dc=example,dc=com"
	server.Add(groupDN, map[string][]string{"objectClass": {"groupOfNames"}, "member": {groupDN}}, false)
	source.WriteGroups = false
	if err := SetGroupMember(source, groupDN, "alice", true); err == nil {
		t.Fatal("wrote a member with group write-back disabled")
	}
	if got := server.Get(groupDN, "member"); len(got) != 1 {
		t.Fatalf("directory changed: %v", got)
	}
}

func TestGroupNesting(t *testing.T) {
	server, source := provisionSource(t)
	parent, child := "cn=all,ou=groups,dc=example,dc=com", "cn=staff,ou=groups,dc=example,dc=com"
	server.Add(parent, map[string][]string{"objectClass": {"groupOfNames"}, "member": {parent}}, false)
	server.Add(child, map[string][]string{"objectClass": {"groupOfNames"}, "member": {child}}, false)
	if err := SetGroupChild(source, parent, child, true); err != nil {
		t.Fatal(err)
	}
	if got := server.Get(parent, "member"); len(got) != 1 || got[0] != child {
		t.Fatalf("nested member: %v", got)
	}
	posix := "cn=devs,ou=groups,dc=example,dc=com"
	server.Add(posix, map[string][]string{"objectClass": {"posixGroup"}}, false)
	if err := SetGroupChild(source, posix, child, true); err == nil {
		t.Fatal("a posixGroup cannot contain groups")
	}
}

func TestCreateInetOrgPersonUser(t *testing.T) {
	server, source := provisionSource(t)
	dn, err := CreateUser(source, domain.LDAPNewUser{Username: "bob", Email: "bob@example.com", DisplayName: "Bob Builder", Password: "correct-horse-battery"})
	if err != nil {
		t.Fatal(err)
	}
	if dn != "uid=bob,ou=users,dc=example,dc=com" {
		t.Fatalf("dn %q", dn)
	}
	for attr, want := range map[string]string{"uid": "bob", "mail": "bob@example.com", "cn": "Bob Builder", "sn": "Builder", "givenName": "Bob", "userPassword": "correct-horse-battery"} {
		if got := server.Get(dn, attr); len(got) != 1 || got[0] != want {
			t.Errorf("%s = %v, want %s", attr, got, want)
		}
	}
	if err = Authenticate(source, "bob", "correct-horse-battery"); err != nil {
		t.Fatalf("new user cannot bind: %v", err)
	}
	if _, err = CreateUser(source, domain.LDAPNewUser{Username: "bob", DisplayName: "Bob"}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err = CreateUser(source, domain.LDAPNewUser{Username: "x,ou=evil", DisplayName: "X"}); err == nil {
		t.Fatal("DN injection accepted")
	}
	if _, err = CreateUser(source, domain.LDAPNewUser{Username: "carol", DisplayName: "Carol", Password: "short"}); err == nil {
		t.Fatal("short password accepted")
	}
	source.Provision.CreateUsers = false
	if _, err = CreateUser(source, domain.LDAPNewUser{Username: "dave", DisplayName: "Dave"}); err == nil {
		t.Fatal("created a user with creation disabled")
	}
}

func TestCreatePosixUserAllocatesIDs(t *testing.T) {
	server, source := provisionSource(t)
	source.Provision.UserClasses = "inetOrgPerson,posixAccount,shadowAccount"
	source.Provision.UserExtraAttrs = "gecos={displayname}\ndescription=created for {username}"
	server.Add("uid=old,ou=users,dc=example,dc=com", map[string][]string{"uid": {"old"}, "uidNumber": {"10040"}}, false)
	dn, err := CreateUser(source, domain.LDAPNewUser{Username: "bob", DisplayName: "Bob Builder", ExtraAttrs: "description=override"})
	if err != nil {
		t.Fatal(err)
	}
	for attr, want := range map[string]string{"uidNumber": "10041", "gidNumber": "10041", "homeDirectory": "/home/bob", "loginShell": "/bin/bash", "gecos": "Bob Builder", "description": "override"} {
		if got := server.Get(dn, attr); len(got) != 1 || got[0] != want {
			t.Errorf("%s = %v, want %s", attr, got, want)
		}
	}
	source.Provision.DefaultGID = 500
	dn, err = CreateUser(source, domain.LDAPNewUser{Username: "carol", DisplayName: "Carol", HomeDirectory: "/home/staff/{username}", LoginShell: "/bin/zsh"})
	if err != nil {
		t.Fatal(err)
	}
	for attr, want := range map[string]string{"uidNumber": "10042", "gidNumber": "500", "homeDirectory": "/home/staff/carol", "loginShell": "/bin/zsh"} {
		if got := server.Get(dn, attr); len(got) != 1 || got[0] != want {
			t.Errorf("%s = %v, want %s", attr, got, want)
		}
	}
}

// LD-3: a request cannot choose privileged or duplicate POSIX ids, a home outside the template root, an unlisted shell
// or identity attributes.
func TestCreateRefusesPrivilegedPosixValues(t *testing.T) {
	server, source := provisionSource(t)
	source.Provision.UserClasses = "inetOrgPerson,posixAccount,shadowAccount"
	server.Add("uid=old,ou=users,dc=example,dc=com", map[string][]string{"uid": {"old"}, "uidNumber": {"10040"}}, false)
	for name, in := range map[string]domain.LDAPNewUser{
		"low uid":      {Username: "m1", DisplayName: "M", UIDNumber: 1000},
		"taken uid":    {Username: "m2", DisplayName: "M", UIDNumber: 10040},
		"sudo gid":     {Username: "m3", DisplayName: "M", GIDNumber: 27},
		"root home":    {Username: "m4", DisplayName: "M", HomeDirectory: "/root"},
		"traversal":    {Username: "m5", DisplayName: "M", HomeDirectory: "/home/../root"},
		"odd shell":    {Username: "m6", DisplayName: "M", LoginShell: "/tmp/evil"},
		"uid override": {Username: "m7", DisplayName: "M", ExtraAttrs: "uid=alice"},
		"mail":         {Username: "m8", DisplayName: "M", ExtraAttrs: "mail=ceo@example.com"},
	} {
		if _, err := CreateUser(source, in); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, _, err := CreateGroup(source, domain.LDAPNewGroup{Name: "wheelish", Kind: domain.LDAPPosixGroup, GIDNumber: 27}); err == nil {
		t.Error("a posixGroup with gidNumber 27 was accepted")
	}
}

func TestCreateGroups(t *testing.T) {
	server, source := provisionSource(t)
	dn, _, err := CreateGroup(source, domain.LDAPNewGroup{Name: "staff", Description: "All staff"})
	if err != nil {
		t.Fatal(err)
	}
	if got := server.Get(dn, "member"); len(got) != 1 || got[0] != dn {
		t.Fatalf("groupOfNames needs a placeholder member: %v", got)
	}
	if got := server.Get(dn, "description"); len(got) != 1 || got[0] != "All staff" {
		t.Fatalf("description %v", got)
	}
	if _, _, err = CreateGroup(source, domain.LDAPNewGroup{Name: "staff"}); err == nil {
		t.Fatal("duplicate group accepted")
	}

	server.Add("cn=old,ou=groups,dc=example,dc=com", map[string][]string{"gidNumber": {"10007"}}, false)
	dn, gid, err := CreateGroup(source, domain.LDAPNewGroup{Name: "devs", Kind: domain.LDAPPosixGroup})
	if err != nil {
		t.Fatal(err)
	}
	if gid != 10008 {
		t.Fatalf("gid %d", gid)
	}
	if got := server.Get(dn, "objectClass"); strings.Join(got, ",") != "top,posixGroup" {
		t.Fatalf("classes %v", got)
	}
	if got := server.Get(dn, "memberUid"); len(got) != 0 {
		t.Fatalf("posixGroup must start empty: %v", got)
	}

	dn, _, err = CreateGroup(source, domain.LDAPNewGroup{Name: "uniq", Kind: domain.LDAPGroupOfUniqueNames, ExtraAttrs: "businessCategory=ops"})
	if err != nil {
		t.Fatal(err)
	}
	if got := server.Get(dn, "uniqueMember"); len(got) != 1 {
		t.Fatalf("uniqueMember %v", got)
	}
	if got := server.Get(dn, "businessCategory"); len(got) != 1 || got[0] != "ops" {
		t.Fatalf("extra attribute %v", got)
	}
}

func TestPresetsAndValidation(t *testing.T) {
	source := validSource()
	if err := ApplyPreset(&source, "posix"); err != nil {
		t.Fatal(err)
	}
	if source.GroupMemberAttr != "memberUid" || source.Provision.GroupKind != domain.LDAPPosixGroup || !strings.Contains(source.Provision.UserClasses, "posixAccount") {
		t.Fatalf("preset not applied: %+v", source)
	}
	if err := ApplyPreset(&source, "nope"); err == nil {
		t.Fatal("unknown preset accepted")
	}
	source.Provision.UserExtraAttrs = "not valid"
	if err := ValidateProvisioning(source); err == nil {
		t.Fatal("malformed attribute line accepted")
	}
	source.Provision.UserExtraAttrs, source.Provision.UserClasses = "", "inet Org;Person)"
	if err := ValidateProvisioning(source); err == nil {
		t.Fatal("invalid object class accepted")
	}
	source.Provision.UserClasses, source.Provision.CreateUsers, source.BindDN = "inetOrgPerson", true, ""
	if err := Validate(source); err == nil {
		t.Fatal("creation without a bind DN accepted")
	}
}

func TestDetect(t *testing.T) {
	server, source := provisionSource(t)
	server.Add("uid=posix,ou=users,dc=example,dc=com", map[string][]string{"objectClass": {"inetOrgPerson", "posixAccount", "top"}, "uid": {"posix"}, "homeDirectory": {"/export/home/posix"}, "loginShell": {"/bin/ksh"}, "gidNumber": {"2000"}}, false)
	server.Add("cn=g,ou=groups,dc=example,dc=com", map[string][]string{"objectClass": {"posixGroup", "top", "extensibleObject"}, "cn": {"g"}}, false)
	source.UserFilter, source.GroupFilter = "(uid=posix)", "(cn=g)"
	got, err := Detect(source)
	if err != nil {
		t.Fatal(err)
	}
	p := got.Provision
	if p.UserClasses != "inetOrgPerson,posixAccount" || p.HomeTemplate != "/export/home/{username}" || p.LoginShell != "/bin/ksh" || p.DefaultGID != 2000 || p.GroupKind != domain.LDAPPosixGroup || p.GroupExtraClasses != "extensibleObject" || p.UserRDNAttr != "uid" {
		t.Fatalf("detected %+v", p)
	}
	if !p.CreateUsers || !p.CreateGroups {
		t.Fatal("detection must keep the creation switches")
	}
}
