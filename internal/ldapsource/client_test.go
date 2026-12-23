package ldapsource

import (
	"testing"

	"nativesso/internal/domain"
)

func validSource() domain.LDAPSource {
	return domain.LDAPSource{URL: "ldaps://ldap.example.com:636", BaseDN: "dc=example,dc=com", UserBaseDN: "ou=users,dc=example,dc=com", GroupBaseDN: "ou=groups,dc=example,dc=com", UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(objectClass=groupOfNames)", UsernameAttr: "uid", GroupNameAttr: "cn", GroupMemberAttr: "member"}
}

func TestRequiresTransportSecurityOutsideLoopback(t *testing.T) {
	source := validSource()
	if err := Validate(source); err != nil {
		t.Fatal(err)
	}
	source.URL = "ldap://ldap.example.com:389"
	if err := Validate(source); err == nil {
		t.Fatal("accepted an unencrypted external LDAP connection")
	}
	source.StartTLS = true
	if err := Validate(source); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsIncompleteBindCredentials(t *testing.T) {
	source := validSource()
	source.BindDN = "cn=reader,dc=example,dc=com"
	if err := Validate(source); err == nil {
		t.Fatal("accepted a bind DN without a password")
	}
}
