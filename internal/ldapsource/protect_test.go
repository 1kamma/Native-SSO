package ldapsource

import (
	"strings"
	"testing"

	"nativesso/internal/domain"
	"nativesso/internal/testldap"
)

func TestBuiltInHeuristicStillProtectsWithEmptyLists(t *testing.T) {
	server, source := directory(t, nil)
	source.PasswordWrite = domain.LDAPPasswordModify
	server.Add("uid=boss,ou=users,dc=example,dc=com", map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"boss"}, "adminCount": {"1"}, "userPassword": {"boss-password-1"}}, false)
	if err := SetPassword(source, "boss", "new-password-123"); err == nil || !strings.Contains(err.Error(), "privileged") {
		t.Fatalf("adminCount=1 entry was written: %v", err)
	}
}

func TestSignInWorksForAdminCountUser(t *testing.T) {
	server, source := directory(t, nil)
	server.Add("uid=boss,ou=users,dc=example,dc=com", map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"boss"}, "adminCount": {"1"}, "userPassword": {"boss-password-1"}}, false)
	if err := Authenticate(source, "boss", "boss-password-1"); err != nil {
		t.Fatalf("a privileged directory account cannot sign in: %v", err)
	}
}

func TestConfiguredDNSubtreeProtectsOpenLDAPEntry(t *testing.T) {
	server, source := directory(t, nil)
	source.PasswordWrite, source.WriteProfile = domain.LDAPPasswordModify, true
	server.Add("uid=root,ou=users,dc=example,dc=com", map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"root"}, "cn": {"Root"}, "userPassword": {"x-password-123"}}, false)
	server.Add("uid=svc,ou=admins,ou=users,dc=example,dc=com", map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"svc"}, "cn": {"Svc"}, "userPassword": {"x-password-123"}}, false)
	source.ProtectedDNs = []string{"OU=Admins, OU=users,dc=example,dc=com", "uid=root,ou=users,dc=example,dc=com"}
	for _, name := range []string{"svc", "root"} {
		if err := SetPassword(source, name, "new-password-123"); err == nil || !strings.Contains(err.Error(), "protected") {
			t.Fatalf("%s: password written: %v", name, err)
		}
	}
	display := "Changed"
	if err := UpdateProfile(source, "svc", ProfileChange{DisplayName: &display}); err == nil {
		t.Fatal("profile of a protected entry written")
	}
	if got := server.Get("uid=svc,ou=admins,ou=users,dc=example,dc=com", "cn"); len(got) != 1 || got[0] != "Svc" {
		t.Fatalf("protected entry changed: %v", got)
	}
	// An unprotected entry still writes, and protected entries still sign in.
	if err := SetPassword(source, "alice", "new-password-123"); err != nil {
		t.Fatalf("unprotected entry refused: %v", err)
	}
	if err := Authenticate(source, "svc", "x-password-123"); err != nil {
		t.Fatalf("protected entry cannot sign in: %v", err)
	}
}

func TestConfiguredGroupProtectsMembersDirectAndNested(t *testing.T) {
	server, source := directory(t, nil)
	source.PasswordWrite = domain.LDAPPasswordModify
	source.GroupBaseDN = "ou=groups,dc=example,dc=com"
	server.Add("uid=carol,ou=users,dc=example,dc=com", map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"carol"}, "userPassword": {"x-password-123"}}, false)
	server.Add("uid=dave,ou=users,dc=example,dc=com", map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"dave"}, "userPassword": {"x-password-123"}}, false)
	server.Add("cn=inner,ou=groups,dc=example,dc=com", map[string][]string{"objectClass": {"groupOfNames"}, "member": {"uid=dave,ou=users,dc=example,dc=com"}}, false)
	server.Add("cn=admins,ou=groups,dc=example,dc=com", map[string][]string{"objectClass": {"groupOfNames"}, "member": {"uid=carol,ou=users,dc=example,dc=com", "cn=inner,ou=groups,dc=example,dc=com"}}, false)
	source.ProtectedGroups = []string{"CN=Admins,ou=groups,dc=example,dc=com"}
	for _, name := range []string{"carol", "dave"} {
		if err := SetPassword(source, name, "new-password-123"); err == nil || !strings.Contains(err.Error(), "protected") {
			t.Fatalf("%s: password written: %v", name, err)
		}
	}
	if err := SetPassword(source, "alice", "new-password-123"); err != nil {
		t.Fatalf("non-member refused: %v", err)
	}
}

func TestDNListParsingAndMatching(t *testing.T) {
	list, err := ParseDNList("ou=a,dc=x\n OU=A, DC=x ;cn=b,dc=x\n\n")
	if err != nil || len(list) != 2 {
		t.Fatalf("%v %v", list, err)
	}
	if _, err = ParseDNList("not a dn"); err == nil {
		t.Fatal("accepted an invalid DN")
	}
	if !dnWithin("uid=a,OU=Admins,dc=x", "ou=admins, dc=x") || !dnWithin("ou=admins,dc=x", "ou=admins,dc=x") {
		t.Fatal("subtree did not match")
	}
	if dnWithin("uid=a,ou=notadmins,dc=x", "ou=admins,dc=x") || dnWithin("dc=x", "ou=admins,dc=x") {
		t.Fatal("unrelated DN matched")
	}
	source := validSource()
	source.ProtectedDNs = []string{"bogus"}
	if err = Validate(source); err == nil {
		t.Fatal("Validate accepted a bad protected DN")
	}
}

func protectedGroupSource(t *testing.T) (*testldap.Server, domain.LDAPSource) {
	t.Helper()
	server, source := provisionSource(t)
	for _, dn := range []string{"cn=admins,ou=groups,dc=example,dc=com", "cn=staff,ou=groups,dc=example,dc=com", "cn=vault,ou=secure,ou=groups,dc=example,dc=com", "cn=Domain Admins,ou=groups,dc=example,dc=com"} {
		server.Add(dn, map[string][]string{"objectClass": {"groupOfNames"}, "member": {dn}}, false)
	}
	source.ProtectedGroups = []string{"CN=Admins,ou=groups,dc=example,dc=com"}
	source.ProtectedDNs = []string{"ou=secure,ou=groups,dc=example,dc=com"}
	return server, source
}

func TestGroupWriteBackRefusesProtectedTargets(t *testing.T) {
	_, source := protectedGroupSource(t)
	if err := SetGroupMember(source, "cn=admins,ou=groups,dc=example,dc=com", "alice", true); err == nil || !strings.Contains(err.Error(), "protected group") {
		t.Fatalf("added to a protected group: %v", err)
	}
	if err := SetGroupMember(source, "cn=vault,ou=secure,ou=groups,dc=example,dc=com", "alice", true); err == nil || !strings.Contains(err.Error(), "protected DN") {
		t.Fatalf("added to a group under a protected DN: %v", err)
	}
	if err := SetGroupChild(source, "cn=admins,ou=groups,dc=example,dc=com", "cn=staff,ou=groups,dc=example,dc=com", true); err == nil || !strings.Contains(err.Error(), "protected group") {
		t.Fatalf("nested into a protected group: %v", err)
	}
	if err := SetGroupChild(source, "cn=staff,ou=groups,dc=example,dc=com", "cn=admins,ou=groups,dc=example,dc=com", true); err == nil || !strings.Contains(err.Error(), "group to nest") {
		t.Fatalf("nested a protected group: %v", err)
	}
	if err := SetGroupMember(source, "cn=Domain Admins,ou=groups,dc=example,dc=com", "alice", true); err == nil || !strings.Contains(err.Error(), "built-in") {
		t.Fatalf("added to a built-in admin group: %v", err)
	}
}

func TestGroupWriteBackAllowsOrdinaryGroupsAndRemovingProtectedUser(t *testing.T) {
	server, source := protectedGroupSource(t)
	staff := "cn=staff,ou=groups,dc=example,dc=com"
	if err := SetGroupMember(source, staff, "alice", true); err != nil {
		t.Fatalf("ordinary group refused: %v", err)
	}
	// alice becomes protected; she can still be removed from the ordinary group but not added.
	source.ProtectedDNs = append(source.ProtectedDNs, aliceDN)
	if err := SetGroupMember(source, staff, "alice", false); err != nil {
		t.Fatalf("protected user could not be removed from an ordinary group: %v", err)
	}
	for _, m := range server.Get(staff, "member") {
		if m == aliceDN {
			t.Fatal("alice still a member")
		}
	}
	if err := SetGroupMember(source, staff, "alice", true); err == nil {
		t.Fatal("a protected user was added")
	}
}

func TestGroupWriteBackRefusesRemovalFromProtectedGroup(t *testing.T) {
	_, source := protectedGroupSource(t)
	admins := "cn=admins,ou=groups,dc=example,dc=com"
	if err := SetGroupMember(source, admins, "alice", false); err == nil || !strings.Contains(err.Error(), "protected group") {
		t.Fatalf("removed from a protected group: %v", err)
	}
	if err := SetGroupChild(source, admins, "cn=staff,ou=groups,dc=example,dc=com", false); err == nil {
		t.Fatal("un-nested from a protected group")
	}
}

func TestCreateUnderProtectedDNRefused(t *testing.T) {
	_, source := protectedGroupSource(t)
	source.ProtectedDNs = []string{usersBase, "ou=secure,ou=groups,dc=example,dc=com"}
	if _, err := CreateUser(source, domain.LDAPNewUser{Username: "mallory", DisplayName: "Mallory"}); err == nil || !strings.Contains(err.Error(), "protected DN") {
		t.Fatalf("user created under a protected DN: %v", err)
	}
	source.GroupBaseDN = "ou=secure,ou=groups,dc=example,dc=com"
	if _, _, err := CreateGroup(source, domain.LDAPNewGroup{Name: "evil"}); err == nil || !strings.Contains(err.Error(), "protected DN") {
		t.Fatalf("group created under a protected DN: %v", err)
	}
}
