package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"nativesso/internal/domain"
)

func TestSAMLReleasesDirectoryAttributes(t *testing.T) {
	user := domain.User{ID: "u1", Username: "carol"}
	directory := []domain.DirectoryAttribute{{Name: "dn", Values: []string{"uid=carol,dc=example,dc=com"}}, {Name: "telephoneNumber", Values: []string{"111", "222"}}, {Name: "givenName", Values: []string{"Carol"}}}
	attrs, order := samlAttributes(user, nil, directory, []domain.SAMLAttributeMapping{
		{Attribute: "firstName", Source: "ldap_attribute", Value: "GIVENNAME"},
		{Attribute: "phone", Source: "ldap_attribute", Value: "telephoneNumber"},
		{Attribute: "phones", Source: "ldap_attribute_all", Value: "telephoneNumber"},
		{Attribute: "distinguishedName", Source: "ldap_dn"},
		{Attribute: "title", Source: "ldap_attribute", Value: "title"},
	})
	if strings.Join(order, ",") != "firstName,phone,phones,distinguishedName" {
		t.Errorf("order/omission: %v", order)
	}
	if attrs["firstName"][0] != "Carol" || len(attrs["phone"]) != 1 || strings.Join(attrs["phones"], ",") != "111,222" || attrs["distinguishedName"][0] != "uid=carol,dc=example,dc=com" {
		t.Errorf("attributes: %v", attrs)
	}
}

// The source form saves the import list, the mapping forms accept directory
// sources, and a synchronized user's page lists the imported values.
func TestDirectoryAttributesInTheAdminPages(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	f.login()
	form := url.Values{"name": {"Directory"}, "url": {"ldaps://ldap.example.com"}, "base_dn": {"dc=example,dc=com"}, "import_attributes": {"givenName, department"}}
	if resp, body := f.post("/admin/sources/ldap", form); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create source: %d %s", resp.StatusCode, body)
	}
	sources, err := f.db.ListLDAPSources(ctx)
	if err != nil || len(sources) != 1 || strings.Join(sources[0].ImportAttributes, " ") != "givenName department" {
		t.Fatalf("import list: %+v %v", sources, err)
	}
	_, edit := f.page("/admin/sources/ldap/" + sources[0].ID)
	if !strings.Contains(edit, `value="givenName department"`) {
		t.Error("edit form does not show the import list")
	}
	form.Set("import_attributes", "bad name!")
	if _, body := f.post("/admin/sources/ldap", form); !strings.Contains(body, "not an LDAP attribute name") {
		t.Error("invalid attribute name accepted")
	}

	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.SyncLDAPSource(ctx, admin.ID, sources[0].ID, domain.ExternalLDAPSnapshot{Users: []domain.ExternalLDAPUser{{DN: "uid=dana,ou=users,dc=example,dc=com", Username: "dana", Email: "dana@example.com", DisplayName: "Dana", Attributes: map[string][]string{"department": {"Physics"}}}}}, ""); err != nil {
		t.Fatal(err)
	}
	dana, _ := f.db.UserByUsername(ctx, "dana")
	if _, page := f.page("/admin/users/" + dana.ID); !strings.Contains(page, "Directory attributes") || !strings.Contains(page, "Physics") || !strings.Contains(page, "uid=dana,ou=users,dc=example,dc=com") {
		t.Error("user page does not list directory attributes")
	}

	if resp, body := f.post("/admin/applications/claims", url.Values{"client_id": {f.clientID}, "claim": {"department"}, "source": {"ldap_attribute"}, "value": {"department"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("claim mapping: %d %s", resp.StatusCode, body)
	}
	if _, apps := f.page("/admin/applications"); !strings.Contains(apps, "Directory attribute (first value)") {
		t.Error("mapping not listed with its source label")
	}
	claims, err := f.db.ResolveClaims(ctx, dana, f.clientID, "openid")
	if err != nil || claims["department"] != "Physics" {
		t.Errorf("claim: %v %v", claims, err)
	}
}
