package httpserver

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"nativesso/internal/domain"
)

func ldapUsers(names ...string) domain.ExternalLDAPSnapshot {
	var s domain.ExternalLDAPSnapshot
	for _, n := range names {
		s.Users = append(s.Users, domain.ExternalLDAPUser{DN: "uid=" + n + ",ou=users,dc=example,dc=com", Username: n, DisplayName: strings.ToUpper(n[:1]) + n[1:], Email: n + "@example.com"})
	}
	return s
}

func TestDeletedUsersMenuAndActions(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	source, err := f.db.CreateLDAPSource(ctx, admin.ID, domain.LDAPSource{Name: "Corp directory", URL: "ldap://127.0.0.1:1", BaseDN: "dc=example,dc=com", UserBaseDN: "ou=users,dc=example,dc=com", GroupBaseDN: "ou=groups,dc=example,dc=com", UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(objectClass=groupOfNames)", UsernameAttr: "uid", EmailAttr: "mail", DisplayNameAttr: "cn", GroupNameAttr: "cn", GroupMemberAttr: "member"}, "")
	if err != nil {
		t.Fatal(err)
	}
	sync := func(s domain.ExternalLDAPSnapshot) {
		t.Helper()
		if err := f.db.SyncLDAPSource(ctx, admin.ID, source.ID, s, ""); err != nil {
			t.Fatal(err)
		}
	}
	sync(ldapUsers("alice", "bob", "carol", "dave", "erin", "frank"))
	gone := ldapUsers("alice", "bob", "carol", "dave")
	gone.Diagnose = func(dns []string) map[string]string {
		out := map[string]string{}
		for _, dn := range dns {
			out[dn] = "the entry no longer exists in the directory: it was deleted or moved"
		}
		return out
	}
	sync(gone)

	f.login()
	// it is a menu entry on the admin pages
	for _, p := range []string{"/admin", "/admin/audit", "/admin/service-accounts"} {
		if _, b := f.page(p); !strings.Contains(b, `href="/admin/deleted-users">Deleted users</a>`) {
			t.Errorf("%s has no Deleted users entry", p)
		}
	}
	resp, body := f.page("/admin/deleted-users")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("page: %d", resp.StatusCode)
	}
	for _, want := range []string{"<h1>Deleted users</h1>", "erin", "frank", "Corp directory", "deleted or moved", "2 listed", `class="active" href="/admin/deleted-users"`, "Delete the account erin"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, "alice@example.com") {
		t.Error("a present user is listed")
	}
	csrf := f.hidden(body, "csrf")
	act := func(path string, values url.Values) (*http.Response, string) {
		if values.Get("csrf") == "" {
			values.Set("csrf", csrf)
		}
		return f.postForm(path, values, false)
	}
	id := func(name string) string { u, _ := f.db.UserByUsername(ctx, name); return u.ID }

	// refused without CSRF; unknown users
	if resp, _ = act("/admin/deleted-users/dismiss", url.Values{"csrf": {"wrong"}, "source_id": {source.ID}, "user_id": {id("erin")}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("no CSRF: %d", resp.StatusCode)
	}
	if resp, body = act("/admin/deleted-users/delete", url.Values{"source_id": {source.ID}, "user_id": {id("alice")}}); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "not on the list") {
		t.Errorf("deleting a present user: %d", resp.StatusCode)
	}

	// dismiss and delete
	if resp, _ = act("/admin/deleted-users/dismiss", url.Values{"source_id": {source.ID}, "user_id": {id("erin")}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("dismiss: %d", resp.StatusCode)
	}
	if _, b := f.page("/admin/deleted-users"); strings.Contains(b, "<b>erin</b>") || !strings.Contains(b, "1 listed") {
		t.Error("a dismissed user is still listed")
	}
	if resp, _ = act("/admin/deleted-users/delete", url.Values{"source_id": {source.ID}, "user_id": {id("frank")}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	if _, err = f.db.UserByUsername(ctx, "frank"); err == nil {
		t.Error("frank still exists")
	}

	// the safety check: a mass disappearance is held back, shown, and can be confirmed
	sync(ldapUsers("alice"))
	_, body = f.page("/admin/deleted-users")
	if !strings.Contains(body, "Corp directory: disabling was held back") || !strings.Contains(body, "none were disabled") || !strings.Contains(body, "Disable them anyway") || !strings.Contains(body, "Still enabled") {
		t.Fatalf("hold banner missing:\n%s", body[strings.Index(body, "<main"):])
	}
	if u, _ := f.db.UserByUsername(ctx, "bob"); !u.Active {
		t.Fatal("bob was disabled although the sync was held back")
	}
	_, edit := f.page("/admin/sources/ldap/" + source.ID)
	if !strings.Contains(edit, "The last synchronization was held back") {
		t.Error("the source page should show the hold")
	}
	if resp, _ = act("/admin/deleted-users/disable", url.Values{"source_id": {source.ID}, "user_id": {id("bob")}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("disable one: %d", resp.StatusCode)
	}
	if u, _ := f.db.UserByUsername(ctx, "bob"); u.Active {
		t.Error("bob should be disabled")
	}
	if resp, _ = act("/admin/deleted-users/disable-all", url.Values{"source_id": {source.ID}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("disable all: %d", resp.StatusCode)
	}
	if u, _ := f.db.UserByUsername(ctx, "carol"); u.Active {
		t.Error("carol should be disabled")
	}
	if _, b := f.page("/admin/deleted-users"); strings.Contains(b, "disabling was held back") {
		t.Error("the hold stays after confirming")
	}

	// per-source settings: shown, saved, validated
	_, edit = f.page("/admin/sources/ldap/" + source.ID)
	for _, want := range []string{"When a user disappears from the directory", `name="guard_percent"`, `name="deactivate_missing" value="true" checked`} {
		if !strings.Contains(edit, want) {
			t.Errorf("source page lacks %q", want)
		}
	}
	ecsrf := f.hidden(edit, "csrf")
	save := func(values url.Values) *http.Response {
		values.Set("csrf", ecsrf)
		values.Set("source_id", source.ID)
		r, _ := f.postForm("/admin/sources/ldap/sync-options", values, false)
		return r
	}
	if r := save(url.Values{"deactivate_missing": {"false"}, "guard_percent": {"30"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save options: %d", r.StatusCode)
	}
	if o, _ := f.db.LDAPSyncOptions(ctx, source.ID); o.DeactivateMissing || o.GuardPercent != 30 {
		t.Errorf("stored options: %+v", o)
	}
	if r := save(url.Values{"deactivate_missing": {"true"}, "guard_percent": {"abc"}}); r.StatusCode != http.StatusBadRequest {
		t.Errorf("a bad percentage: %d", r.StatusCode)
	}
	if r := save(url.Values{"deactivate_missing": {"true"}, "guard_percent": {"500"}}); r.StatusCode != http.StatusBadRequest {
		t.Errorf("an out-of-range percentage: %d", r.StatusCode)
	}
	if r, _ := f.postForm("/admin/sources/ldap/sync-options", url.Values{"csrf": {"wrong"}, "source_id": {source.ID}, "guard_percent": {"50"}}, false); r.StatusCode != http.StatusForbidden {
		t.Errorf("options without CSRF: %d", r.StatusCode)
	}

	// someone who may read users but not change them sees the list without actions
	if err = f.db.CreateUser(ctx, admin.ID, "viewer", "viewer@example.com", "Viewer", "correct horse battery 9", ""); err != nil {
		t.Fatal(err)
	}
	viewer, _ := f.db.UserByUsername(ctx, "viewer")
	if err = f.db.CreateRole(ctx, admin.ID, "User readers", "", []string{"users.read"}, ""); err != nil {
		t.Fatal(err)
	}
	roles, _ := f.db.ListRoles(ctx)
	for _, r := range roles {
		if r.Name == "User readers" {
			if err = f.db.AssignRole(ctx, admin.ID, r.ID, "user", viewer.ID, ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.http.Jar, _ = cookiejar.New(nil)
	_, lp := f.page("/login")
	if r, _ := f.postForm("/login", url.Values{"csrf": {f.hidden(lp, "csrf")}, "username": {"viewer"}, "password": {"correct horse battery 9"}}, false); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("viewer login: %d", r.StatusCode)
	}
	resp, body = f.page("/admin/deleted-users")
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "/admin/deleted-users/delete") || strings.Contains(body, "Disable them anyway") {
		t.Errorf("a read-only viewer sees actions: %d", resp.StatusCode)
	}
	vcsrf := f.hidden(body, "csrf")
	if r, _ := f.postForm("/admin/deleted-users/dismiss", url.Values{"csrf": {vcsrf}, "source_id": {source.ID}, "user_id": {id("carol")}}, false); r.StatusCode != http.StatusForbidden {
		t.Errorf("a read-only viewer changed the list: %d", r.StatusCode)
	}
	if r, _ := f.page("/admin/sources/ldap/" + source.ID); r.StatusCode == http.StatusOK {
		t.Error("a viewer without ldap.manage opened the source settings")
	}
}
