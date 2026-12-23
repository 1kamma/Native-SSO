package store

import (
	"context"
	"strings"
	"testing"

	"nativesso/internal/domain"
)

// A synchronization copies the source's import attributes to its users and
// replaces them on the next one; OIDC claims can then release them.
func TestDirectoryAttributesSyncAndClaims(t *testing.T) {
	ctx := context.Background()
	d := openTestStore(t, "dirattrs.db")
	admin, _ := d.UserByUsername(ctx, "admin")
	source, err := d.CreateLDAPSource(ctx, admin.ID, domain.LDAPSource{Name: "Directory", URL: "ldaps://ldap.example.com", BaseDN: "dc=example,dc=com", UserBaseDN: "ou=users,dc=example,dc=com", GroupBaseDN: "ou=groups,dc=example,dc=com", UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(objectClass=groupOfNames)", UsernameAttr: "uid", EmailAttr: "mail", DisplayNameAttr: "cn", GroupNameAttr: "cn", GroupMemberAttr: "member", ImportAttributes: []string{"givenName", "telephoneNumber", "department"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	if loaded, _ := d.LDAPSource(ctx, source.ID); strings.Join(loaded.ImportAttributes, " ") != "givenName telephoneNumber department" {
		t.Fatalf("import list not saved: %v", loaded.ImportAttributes)
	}

	dn := "uid=Carol,ou=Users,dc=example,dc=com"
	sync := func(attrs map[string][]string) {
		t.Helper()
		if err := d.SyncLDAPSource(ctx, admin.ID, source.ID, domain.ExternalLDAPSnapshot{Users: []domain.ExternalLDAPUser{{DN: dn, Username: "carol", Email: "carol@example.com", DisplayName: "Carol", Attributes: attrs}}}, ""); err != nil {
			t.Fatal(err)
		}
	}
	sync(map[string][]string{"givenName": {"Carol"}, "telephoneNumber": {"111", "222"}, "department": {"R&D"}})
	carol, err := d.UserByUsername(ctx, "carol")
	if err != nil {
		t.Fatal(err)
	}
	attrs, err := d.UserDirectoryAttributes(ctx, carol.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := domain.DirectoryValues(attrs, "TELEPHONENUMBER"); strings.Join(got, ",") != "111,222" {
		t.Errorf("multi-valued attribute: %v", got)
	}
	if got := domain.DirectoryValues(attrs, "dn"); len(got) != 1 || got[0] != dn {
		t.Errorf("DN not kept as written: %v", got)
	}

	client, _, err := d.CreateOIDCClient(ctx, admin.ID, "App", []string{"https://app.example/cb"}, true, "")
	if err != nil {
		t.Fatal(err)
	}
	for claim, m := range map[string][2]string{"given_name": {"ldap_attribute", "givenName"}, "phones": {"ldap_attribute_all", "telephoneNumber"}, "dept": {"ldap_attribute", "department"}, "ldap_dn": {"ldap_dn", ""}, "missing": {"ldap_attribute", "title"}} {
		if err := d.SetClaimMapping(ctx, admin.ID, client.ID, claim, m[0], m[1], ""); err != nil {
			t.Fatalf("%s: %v", claim, err)
		}
	}
	claims, err := d.ResolveClaims(ctx, carol, client.ID, "openid")
	if err != nil {
		t.Fatal(err)
	}
	if claims["given_name"] != "Carol" || claims["dept"] != "R&D" || claims["ldap_dn"] != dn {
		t.Errorf("claims: %v", claims)
	}
	if phones, ok := claims["phones"].([]string); !ok || strings.Join(phones, ",") != "111,222" {
		t.Errorf("all values: %#v", claims["phones"])
	}
	if _, ok := claims["missing"]; ok {
		t.Error("a claim was sent for an attribute the user lacks")
	}

	// The next synchronization replaces the values: a removed attribute is gone.
	sync(map[string][]string{"givenName": {"Caroline"}})
	claims, _ = d.ResolveClaims(ctx, carol, client.ID, "openid")
	if claims["given_name"] != "Caroline" {
		t.Errorf("updated value: %v", claims["given_name"])
	}
	if _, ok := claims["dept"]; ok {
		t.Error("a removed attribute is still released")
	}

	// A local user has no directory values.
	if claims, _ = d.ResolveClaims(ctx, admin, client.ID, "openid"); claims["given_name"] != nil || claims["ldap_dn"] != nil {
		t.Errorf("local user got directory claims: %v", claims)
	}
}

func TestDirectoryMappingValidation(t *testing.T) {
	ctx := context.Background()
	d := openTestStore(t, "dirmap.db")
	admin, _ := d.UserByUsername(ctx, "admin")
	client, _, err := d.CreateOIDCClient(ctx, admin.ID, "App", []string{"https://app.example/cb"}, true, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][2]string{{"ldap_attribute", ""}, {"ldap_attribute_all", "bad name"}, {"ldap_attribute", "dn"}, {"static", ""}} {
		if err := d.SetClaimMapping(ctx, admin.ID, client.ID, "x", bad[0], bad[1], ""); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if err := d.SetClaimMapping(ctx, admin.ID, client.ID, "x", "email", "ignored", ""); err != nil {
		t.Error(err)
	}
}
