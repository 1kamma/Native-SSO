package ldapsource

import "testing"

func TestAuthenticateDNBindsTheLinkedEntryOnly(t *testing.T) {
	server, source := directory(t, nil)
	alice := "uid=alice,ou=users,dc=example,dc=com"
	if err := AuthenticateDN(source, alice, "old-password-1"); err != nil {
		t.Fatalf("linked entry: %v", err)
	}
	// A look-alike entry with the same uid and its own password must not sign in as the linked account.
	server.Add("uid=alice,ou=evil,dc=example,dc=com", map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"alice"}, "userPassword": {"evil-password-1"}}, false)
	if err := AuthenticateDN(source, alice, "evil-password-1"); err == nil {
		t.Fatal("look-alike password accepted for the linked entry")
	}
	// An entry that left the user filter no longer authenticates.
	server.Add(alice, map[string][]string{"objectClass": {"person"}, "uid": {"alice"}, "userPassword": {"old-password-1"}}, false)
	if err := AuthenticateDN(source, alice, "old-password-1"); err == nil {
		t.Fatal("entry outside the user filter authenticated")
	}
}
