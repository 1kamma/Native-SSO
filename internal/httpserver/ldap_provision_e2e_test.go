package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"nativesso/internal/domain"
	"nativesso/internal/testldap"
)

// Source settings for writing to the directory, and creating users and groups
// in it from the administration forms.
func TestCreateUsersAndGroupsInDirectoryForms(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	server := testldap.Start(t, nil)
	server.Add("cn=writer,dc=example,dc=com", map[string][]string{"cn": {"writer"}, "userPassword": {"writer-secret"}}, true)
	source, err := f.db.CreateLDAPSource(ctx, admin.ID, domain.LDAPSource{Name: "Directory", URL: server.URL, BaseDN: "dc=example,dc=com", UserBaseDN: "ou=users,dc=example,dc=com", GroupBaseDN: "ou=groups,dc=example,dc=com", UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(objectClass=groupOfNames)", UsernameAttr: "uid", EmailAttr: "mail", DisplayNameAttr: "cn", GroupNameAttr: "cn", GroupMemberAttr: "member", BindDN: "cn=writer,dc=example,dc=com", BindPassword: "writer-secret"}, "")
	if err != nil {
		t.Fatal(err)
	}
	f.login()

	// Not offered until the source allows it.
	if _, pg := f.page("/admin"); strings.Contains(pg, `name="directory"`) {
		t.Fatal("users can be created in a directory that does not allow it")
	}

	_, pg := f.page("/admin/sources/ldap/" + source.ID)
	for _, field := range []string{`name="write_groups"`, `name="create_users"`, `name="create_groups"`, `name="preset"`, `name="user_classes"`, `name="user_extra_attrs"`} {
		if !strings.Contains(pg, field) {
			t.Fatalf("the source edit page lacks %s", field)
		}
	}
	form := url.Values{"csrf": {f.hidden(pg, "csrf")}, "name": {"Directory"}, "url": {source.URL}, "active": {"true"}, "base_dn": {source.BaseDN}, "user_base_dn": {source.UserBaseDN}, "group_base_dn": {source.GroupBaseDN}, "user_filter": {source.UserFilter}, "group_filter": {source.GroupFilter}, "username_attr": {"uid"}, "email_attr": {"mail"}, "display_name_attr": {"cn"}, "group_name_attr": {"cn"}, "group_member_attr": {"member"}, "bind_dn": {source.BindDN},
		"write_groups": {"true"}, "create_users": {"true"}, "create_groups": {"true"}, "user_classes": {"inetOrgPerson,posixAccount"}, "group_kind": {"posixGroup"}, "user_extra_attrs": {"gecos={displayname}"}}
	if resp, body := f.postForm("/admin/sources/ldap/"+source.ID, form, false); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d %s", resp.StatusCode, body)
	}
	loaded, _ := f.db.LDAPSource(ctx, source.ID)
	if !loaded.WriteGroups || !loaded.Provision.CreateUsers || loaded.Provision.UserClasses != "inetOrgPerson,posixAccount" || loaded.Provision.GroupKind != domain.LDAPPosixGroup || loaded.BindPassword != "writer-secret" {
		t.Fatalf("settings not saved: %+v", loaded)
	}
	form.Set("user_extra_attrs", "bad line without equals")
	if resp, _ := f.postForm("/admin/sources/ldap/"+source.ID, form, false); resp.StatusCode == http.StatusSeeOther {
		t.Error("a malformed attribute line was saved")
	}

	// A preset replaces filters, attributes and creation options but keeps the switches.
	form.Set("user_extra_attrs", "")
	form.Set("preset", "openldap")
	form.Set("group_member_attr", "memberUid")
	if resp, body := f.postForm("/admin/sources/ldap/"+source.ID, form, false); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("preset: %d %s", resp.StatusCode, body)
	}
	if loaded, _ = f.db.LDAPSource(ctx, source.ID); loaded.GroupMemberAttr != "member" || loaded.Provision.UserClasses != "inetOrgPerson" || loaded.Provision.GroupKind != domain.LDAPGroupOfNames || !loaded.Provision.CreateUsers {
		t.Fatalf("preset not applied: %+v", loaded)
	}

	// Create a user in the directory from the users form.
	_, pg = f.page("/admin")
	if !strings.Contains(pg, `<option value="`+source.ID+`">LDAP: Directory</option>`) {
		t.Fatal("the users form does not offer the directory")
	}
	userForm := url.Values{"csrf": {f.hidden(pg, "csrf")}, "directory": {source.ID}, "username": {"bob"}, "display_name": {"Bob Levi"}, "email": {"bob@example.com"}, "password": {"bob directory password"}}
	if resp, body := f.postForm("/admin/users", userForm, false); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create user: %d %s", resp.StatusCode, body)
	}
	if !server.Has("uid=bob,ou=users,dc=example,dc=com") {
		t.Fatal("the user was not written to the directory")
	}
	if bob, err := f.db.UserByUsername(ctx, "bob"); err != nil || bob.Email != "bob@example.com" {
		t.Fatalf("user not linked locally: %+v %v", bob, err)
	}
	if resp, body := f.postForm("/admin/users", userForm, false); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "already exists") {
		t.Fatalf("duplicate: %d", resp.StatusCode)
	}
	userForm.Set("username", "carol")
	userForm.Set("uid_number", "abc")
	if resp, body := f.postForm("/admin/users", userForm, false); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "UID number must be a whole number") {
		t.Fatalf("bad uid: %d", resp.StatusCode)
	}

	// Create a group, then add the user: the change goes to the directory.
	_, pg = f.page("/admin/groups")
	groupForm := url.Values{"csrf": {f.hidden(pg, "csrf")}, "directory": {source.ID}, "name": {"staff"}, "description": {"All staff"}}
	if resp, body := f.postForm("/admin/groups", groupForm, false); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create group: %d %s", resp.StatusCode, body)
	}
	if !server.Has("cn=staff,ou=groups,dc=example,dc=com") {
		t.Fatal("the group was not written to the directory")
	}
	groups, _ := f.db.ListGroups(ctx)
	var staff, bobID string
	for _, group := range groups {
		if group.Name == "staff" {
			staff = group.ID
		}
	}
	if bob, _ := f.db.UserByUsername(ctx, "bob"); true {
		bobID = bob.ID
	}
	if resp, body := f.postForm("/admin/groups/members", url.Values{"csrf": {f.hidden(pg, "csrf")}, "group_id": {staff}, "user_id": {bobID}}, false); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("add member: %d %s", resp.StatusCode, body)
	}
	if got := server.Get("cn=staff,ou=groups,dc=example,dc=com", "member"); len(got) != 1 || got[0] != "uid=bob,ou=users,dc=example,dc=com" {
		t.Fatalf("directory member %v", got)
	}
	if resp, body := f.postForm("/admin/groups/members/remove", url.Values{"csrf": {f.hidden(pg, "csrf")}, "group_id": {staff}, "user_id": {bobID}}, false); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("remove member: %d %s", resp.StatusCode, body)
	}
	if got := server.Get("cn=staff,ou=groups,dc=example,dc=com", "member"); len(got) != 1 || got[0] != "cn=staff,ou=groups,dc=example,dc=com" {
		t.Fatalf("directory member after removal %v", got)
	}

	// Detect saves what it finds and opens the settings.
	server.Add("uid=alice,ou=users,dc=example,dc=com", map[string][]string{"objectClass": {"inetOrgPerson", "posixAccount"}, "uid": {"alice"}, "homeDirectory": {"/export/alice"}}, false)
	if resp, body := f.postForm("/admin/sources/ldap/detect", url.Values{"csrf": {f.hidden(pg, "csrf")}, "source_id": {source.ID}}, false); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("detect: %d %s", resp.StatusCode, body)
	}
}
