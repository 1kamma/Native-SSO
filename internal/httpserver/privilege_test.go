package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"nativesso/internal/domain"
)

// The delegated-permission escalations of the audit (Z-1, Z-4, Z-5, Z-6, Z-7): nobody may grant,
// assign or change more than they hold themselves.
func TestDelegatedPermissionsCannotEscalate(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	for _, n := range []string{"sam", "una", "rol", "gwy", "app", "vic"} {
		f.db.CreateUser(ctx, admin.ID, n, n+"@example.com", n, n+" original password", "")
	}
	id := func(n string) string { u, _ := f.db.UserByUsername(ctx, n); return u.ID }
	grant(t, f, "sam", "service-accounts.read", "service-accounts.write") // Z-1
	grant(t, f, "una", "users.read", "users.write")                       // Z-5, Z-7
	grant(t, f, "rol", "roles.manage", "users.read")                      // a delegated holder of more rights than una
	grant(t, f, "gwy", "groups.read", "groups.write")                     // Z-6
	grant(t, f, "app", "applications.read", "applications.write")         // Z-4

	post := func(who, path string, v url.Values) (*http.Response, string) {
		u := f.asUser(who, who+" original password")
		_, pg := u.page("/account/security")
		v.Set("csrf", u.hidden(pg, "csrf"))
		return u.postForm(path, v, false)
	}
	refused := func(name string, resp *http.Response, body string) {
		t.Helper()
		if resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusOK && !strings.Contains(body, "error") {
			t.Errorf("%s was allowed: %d", name, resp.StatusCode)
		}
	}

	// Z-1: service-accounts.write cannot mint a key holding permissions it does not hold
	resp, body := post("sam", "/admin/service-accounts", url.Values{"name": {"escalate"}, "permissions": {"roles.manage", "users.write"}})
	refused("a key with permissions its creator lacks", resp, body)
	if accounts, _ := f.db.ListServiceAccounts(ctx); len(accounts) != 0 {
		t.Errorf("a service account was created: %d", len(accounts))
	}
	// ... but a key within its own rights is fine
	if resp, _ = post("sam", "/admin/service-accounts", url.Values{"name": {"ok"}, "permissions": {"service-accounts.read"}}); resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusSeeOther {
		t.Errorf("a key within the creator's rights was refused: %d", resp.StatusCode)
	}

	// Z-5: users.write cannot reset the password of a user who holds roles.manage, but can for an ordinary user
	resp, body = post("una", "/admin/users/password", url.Values{"user_id": {id("rol")}, "password": {"taken over password"}})
	refused("a password reset of a delegated administrator", resp, body)
	if _, err := f.db.Authenticate(ctx, "rol", "taken over password"); err == nil {
		t.Error("the delegated administrator's password was replaced")
	}
	if resp, _ = post("una", "/admin/users/password", url.Values{"user_id": {id("vic")}, "password": {"ordinary reset password"}}); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("reset of an ordinary user was refused: %d", resp.StatusCode)
	}
	resp, body = post("una", "/admin/users/profile", url.Values{"user_id": {id("rol")}, "display_name": {"x"}, "email": {"una@example.com"}})
	refused("an email change of a delegated administrator", resp, body)

	// Z-7: users.write cannot disable an administrator, nor someone who holds more than it
	resp, body = post("una", "/admin/users/status", url.Values{"user_id": {admin.ID}, "active": {"false"}})
	refused("disabling an administrator", resp, body)
	resp, body = post("una", "/admin/users/status", url.Values{"user_id": {id("rol")}, "active": {"false"}})
	refused("disabling a delegated administrator", resp, body)

	// Z-6: groups.write cannot join a group that carries rights it lacks
	f.db.CreateGroup(ctx, admin.ID, "Role holders", "", "")
	groups, _ := f.db.ListGroups(ctx)
	var gid string
	for _, g := range groups {
		if g.Name == "Role holders" {
			gid = g.ID
		}
	}
	f.db.CreateRole(ctx, admin.ID, "managers", "", []string{"roles.manage"}, "")
	roles, _ := f.db.ListRoles(ctx)
	for _, r := range roles {
		if r.Name == "managers" {
			f.db.AssignRole(ctx, admin.ID, r.ID, "group", gid, "")
		}
	}
	resp, body = post("gwy", "/admin/groups/members", url.Values{"group_id": {gid}, "user_id": {id("gwy")}})
	refused("joining a group that grants roles.manage", resp, body)

	// roles.manage cannot create a role above its own rights
	resp, body = post("rol", "/admin/roles", url.Values{"name": {"superrole"}, "permissions": {"ldap.manage"}})
	refused("a role with a permission its creator lacks", resp, body)

	// Z-4: applications.write cannot replace the signing keys
	for _, path := range []string{"/admin/oidc/key/generate", "/admin/saml/key/stage"} {
		resp, body = post("app", path, url.Values{"key_type": {"rsa"}})
		refused("signing key change through "+path, resp, body)
	}
	// ... an administrator still can
	f.login()
	if resp, _ = f.post("/admin/oidc/key/generate", url.Values{"key_type": {"rsa"}}); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("an administrator could not generate a signing key: %d", resp.StatusCode)
	}
}

// C-1: a saved connector secret must not be reused when the destination changes.
func TestSavedSecretIsNotReusedForAnotherDestination(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	source, err := f.db.CreateRADIUSSource(ctx, admin.ID, domain.RADIUSSource{Name: "Tokens", Server: "radius.example.com:1812", Secret: "a-long-shared-secret-1", TimeoutSecs: 2, Active: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	f.login()
	form := func(server, secret string) url.Values {
		return url.Values{"name": {"Tokens"}, "server": {server}, "secret": {secret}, "timeout_seconds": {"2"}, "active": {"true"}}
	}
	path := "/admin/sources/radius/" + source.ID
	// moving to another server with the secret field left blank is refused
	resp, body := f.post(path, form("attacker.example.net:1812", ""))
	if resp.StatusCode == http.StatusSeeOther || !strings.Contains(body, "enter the shared secret again") {
		t.Fatalf("the saved secret was kept for a new server: %d", resp.StatusCode)
	}
	if got, _ := f.db.RADIUSSource(ctx, source.ID); got.Server != "radius.example.com:1812" {
		t.Errorf("the server was changed: %s", got.Server)
	}
	// the same server with a blank secret keeps it, and a new server with a new secret works
	if resp, _ = f.post(path, form("radius.example.com:1812", "")); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("an unchanged destination was refused: %d", resp.StatusCode)
	}
	if resp, _ = f.post(path, form("radius2.example.com:1812", "another-long-shared-secret-2")); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("a new destination with a new secret was refused: %d", resp.StatusCode)
	}
}

// FE-8: newly granting the groups scope releases directory data and needs users.read.
func TestGroupsScopeNeedsUsersRead(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.SetOIDCClientScopes(ctx, admin.ID, f.clientID, []string{"profile", "email"}, ""); err != nil {
		t.Fatal(err)
	}
	f.db.CreateUser(ctx, admin.ID, "app", "app@example.com", "app", "app original password", "")
	grant(t, f, "app", "applications.read", "applications.write")
	u := f.asUser("app", "app original password")
	_, pg := u.page("/account/security")
	csrf := u.hidden(pg, "csrf")
	form := func(scopes ...string) url.Values {
		return url.Values{"csrf": {csrf}, "client_id": {f.clientID}, "action": {"scopes"}, "scope": scopes}
	}
	if resp, body := u.postForm("/admin/applications/manage", form("profile", "email", "groups"), false); resp.StatusCode == http.StatusSeeOther {
		t.Errorf("groups scope granted without users.read: %s", body)
	}
	if resp, _ := u.postForm("/admin/applications/manage", form("profile"), false); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("an ordinary scope change was refused: %d", resp.StatusCode)
	}
}

// S-6: a claim mapping that releases directory data needs users.read, not just applications.write.
func TestDirectoryClaimMappingsNeedUsersRead(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "app", "app@example.com", "app", "app original password", "")
	grant(t, f, "app", "applications.read", "applications.write")
	u := f.asUser("app", "app original password")
	_, pg := u.page("/account/security")
	csrf := u.hidden(pg, "csrf")
	form := func(source string) url.Values {
		return url.Values{"csrf": {csrf}, "client_id": {f.clientID}, "claim": {"roles"}, "source": {source}, "value": {""}}
	}
	for _, source := range []string{"groups", "is_admin", "ldap_attribute"} {
		resp, body := u.postForm("/admin/applications/claims", form(source), false)
		if resp.StatusCode == http.StatusSeeOther {
			t.Errorf("%s mapping allowed without users.read: %d %s", source, resp.StatusCode, body)
		}
	}
	if resp, _ := u.postForm("/admin/applications/claims", form("email"), false); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("an email mapping should still be allowed: %d", resp.StatusCode)
	}
}
