package httpserver

import (
	"context"
	"net/url"
	"strings"
	"testing"
)

// LD-18: protected DNs and groups are set on the create and edit forms, validated as DNs, stored and shown again.
func TestLDAPSourceProtectedDNsAndGroupsOnTheForms(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	_, body := f.page("/admin/sources")
	for _, want := range []string{`name="protected_dns"`, `name="protected_groups"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the create form lacks %q", want)
		}
	}
	base := func(csrf string) url.Values {
		return url.Values{"csrf": {csrf}, "name": {"Directory"}, "url": {"ldaps://ldap.example.com:636"}, "base_dn": {"dc=example,dc=com"}, "user_filter": {"(objectClass=user)"}, "group_filter": {"(objectClass=group)"}, "username_attr": {"uid"}, "group_name_attr": {"cn"}, "group_member_attr": {"member"}, "active": {"true"}}
	}
	form := base(f.hidden(body, "csrf"))
	form.Set("protected_dns", "ou=admins,dc=example,dc=com\nuid=root,ou=people,dc=example,dc=com")
	form.Set("protected_groups", "cn=wheel,ou=groups,dc=example,dc=com")
	if resp, page := f.postForm("/admin/sources/ldap", form, false); resp.StatusCode != 303 {
		t.Fatalf("create: %d %s", resp.StatusCode, errorShown(page))
	}
	sources, _ := f.db.ListLDAPSources(context.Background())
	if len(sources) != 1 || len(sources[0].ProtectedDNs) != 2 || len(sources[0].ProtectedGroups) != 1 || sources[0].ProtectedGroups[0] != "cn=wheel,ou=groups,dc=example,dc=com" {
		t.Fatalf("stored: %+v", sources)
	}
	_, edit := f.page("/admin/sources/ldap/" + sources[0].ID)
	if !strings.Contains(edit, "ou=admins,dc=example,dc=com\nuid=root,ou=people,dc=example,dc=com") || !strings.Contains(edit, "cn=wheel,ou=groups,dc=example,dc=com") {
		t.Error("the edit form does not show the stored lists")
	}
	form = base(f.hidden(edit, "csrf"))
	form.Set("protected_dns", "this is not a DN")
	if resp, page := f.postForm("/admin/sources/ldap/"+sources[0].ID, form, false); resp.StatusCode == 303 || !strings.Contains(errorShown(page), "not a valid DN") {
		t.Errorf("an invalid DN: %d %q", resp.StatusCode, errorShown(page))
	}
	form.Set("protected_dns", "")
	form.Set("protected_groups", "")
	if resp, page := f.postForm("/admin/sources/ldap/"+sources[0].ID, form, false); resp.StatusCode != 303 {
		t.Fatalf("clear: %d %s", resp.StatusCode, errorShown(page))
	}
	if got, _ := f.db.LDAPSource(context.Background(), sources[0].ID); len(got.ProtectedDNs) != 0 || len(got.ProtectedGroups) != 0 {
		t.Errorf("lists not cleared: %+v %+v", got.ProtectedDNs, got.ProtectedGroups)
	}
}
