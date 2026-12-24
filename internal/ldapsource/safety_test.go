package ldapsource

import (
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// L-6: credentials are never imported.
func TestSecretAttributesCannotBeImported(t *testing.T) {
	for _, name := range []string{"userPassword", "USERPASSWORD", "unicodePwd", "ms-Mcs-AdmPwd", "msLAPS-Password", "msDS-ManagedPassword", "sambaNTPassword", "userPassword;binary", "krbPrincipalKey"} {
		if !IsSecretAttribute(name) {
			t.Errorf("%q is not recognised as secret", name)
		}
		if _, err := ParseAttributeList("mail, " + name); err == nil {
			t.Errorf("%q was accepted for import", name)
		}
	}
	if names, err := ParseAttributeList("mail, department, telephoneNumber"); err != nil || len(names) != 3 {
		t.Errorf("ordinary attributes were refused: %v %v", names, err)
	}
}

// Z-9 / L-7: write-back does not reach privileged directory accounts.
func TestPrivilegedDirectoryAccountsAreRecognised(t *testing.T) {
	entry := func(attrs map[string][]string) *ldap.Entry {
		return ldap.NewEntry("uid=x,dc=example,dc=com", attrs)
	}
	for name, attrs := range map[string]map[string][]string{
		"adminCount":     {"adminCount": {"1"}},
		"domain admins":  {"memberOf": {"CN=Domain Admins,CN=Users,DC=example,DC=com"}},
		"administrators": {"memberOf": {"cn=administrators,cn=builtin,dc=example,dc=com"}},
	} {
		if !privilegedEntry(entry(attrs)) {
			t.Errorf("%s was not treated as privileged", name)
		}
	}
	for name, attrs := range map[string]map[string][]string{
		"plain":      {"uid": {"x"}},
		"admin zero": {"adminCount": {"0"}},
		"other":      {"memberOf": {"CN=Staff,OU=Groups,DC=example,DC=com"}},
	} {
		if privilegedEntry(entry(attrs)) {
			t.Errorf("%s was treated as privileged", name)
		}
	}
}
