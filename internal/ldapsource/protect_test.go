package ldapsource

import (
	"strings"
	"testing"

	"nativesso/internal/domain"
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
