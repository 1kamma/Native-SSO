package httpserver

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"nativesso/internal/domain"
)

// The administrator chooses how a source identifies its users on the create and edit forms, and it is kept.
func TestLDAPSourceIdentityCanBeChosenOnTheForms(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	_, body := f.page("/admin/sources")
	for _, want := range []string{"Identify directory users by", `name="identity_mode" value="dn" checked`, `name="identity_mode" value="uuid"`, `name="identity_mode" value="login"`, `name="identity_attr"`, "objectGUID", "entryUUID", "nsUniqueId", "ipaUniqueID", "sAMAccountName"} {
		if !strings.Contains(body, want) {
			t.Errorf("the create form lacks %q", want)
		}
	}
	form := url.Values{"csrf": {f.hidden(body, "csrf")}, "name": {"Directory"}, "url": {"ldaps://ldap.example.com:636"}, "base_dn": {"dc=example,dc=com"}, "user_filter": {"(objectClass=user)"}, "group_filter": {"(objectClass=group)"}, "username_attr": {"sAMAccountName"}, "group_name_attr": {"cn"}, "group_member_attr": {"member"}, "identity_mode": {"uuid"}, "identity_attr": {" objectGUID "}}
	if resp, page := f.postForm("/admin/sources/ldap", form, false); resp.StatusCode != 303 {
		t.Fatalf("create: %d %s", resp.StatusCode, errorShown(page))
	}
	sources, _ := f.db.ListLDAPSources(context.Background())
	if len(sources) != 1 || sources[0].IdentityMode != domain.LDAPIdentityUUID || sources[0].IdentityAttr != "objectGUID" {
		t.Fatalf("stored: %+v", sources)
	}
	_, list := f.page("/admin/sources")
	if !strings.Contains(list, "Identified by unique ID") {
		t.Error("the list does not say how the source identifies users")
	}
	_, edit := f.page("/admin/sources/ldap/" + sources[0].ID)
	if !strings.Contains(edit, `name="identity_mode" value="uuid" checked`) || !strings.Contains(edit, `name="identity_attr" list="identity-attrs" placeholder="automatic" value="objectGUID"`) {
		t.Error("the edit form does not show the stored choice")
	}
	// change it to the login name, then try something that is refused
	form = url.Values{"csrf": {f.hidden(edit, "csrf")}, "source_id": {sources[0].ID}, "name": {"Directory"}, "url": {"ldaps://ldap.example.com:636"}, "base_dn": {"dc=example,dc=com"}, "user_filter": {"(objectClass=user)"}, "group_filter": {"(objectClass=group)"}, "username_attr": {"sAMAccountName"}, "group_name_attr": {"cn"}, "group_member_attr": {"member"}, "active": {"true"}, "identity_mode": {"login"}}
	if resp, page := f.postForm("/admin/sources/ldap/"+sources[0].ID, form, false); resp.StatusCode != 303 {
		t.Fatalf("update: %d %s", resp.StatusCode, errorShown(page))
	}
	if got, _ := f.db.LDAPSource(context.Background(), sources[0].ID); got.IdentityMode != domain.LDAPIdentityLogin {
		t.Errorf("after the update: %q", got.IdentityMode)
	}
	form.Set("identity_mode", "uuid")
	form.Set("identity_attr", "userPassword")
	if resp, page := f.postForm("/admin/sources/ldap/"+sources[0].ID, form, false); resp.StatusCode == 303 || !strings.Contains(errorShown(page), "cannot be used") {
		t.Errorf("a credential attribute as the unique ID: %d %q", resp.StatusCode, errorShown(page))
	}
}
