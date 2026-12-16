package httpserver

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
)

func TestSignInLandsOnTheRightScreen(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	for _, n := range []string{"alice", "gus", "ops"} { f.db.CreateUser(ctx, admin.ID, n, n+"@example.com", n, n+" original password", "") }
	grant(t, f, "gus", "groups.read")        // delegated: may see groups only
	f.db.CreateGroup(ctx, admin.ID, "Ops", "", "")
	groups, _ := f.db.ListGroups(ctx)
	f.db.SetGroupAdmin(ctx, admin.ID, groups[0].ID, true, "")
	ops, _ := f.db.UserByUsername(ctx, "ops")
	f.db.AddGroupMember(ctx, admin.ID, groups[0].ID, ops.ID, "")

	landing := func(username, password string) string {
		view := f.asUserNoCheck(username, password)
		resp, _ := view.attempt(username, password)
		return resp.Header.Get("Location")
	}
	for username, want := range map[string]string{
		"alice": "/account/security", // ordinary user -> self-management
		"gus":   "/admin/groups",     // delegated administrator -> the area they manage
		"ops":   "/admin",            // administrator through a group -> administration
		"admin": "/admin",            // the administrator flag -> administration
	} {
		password := username + " original password"
		if username == "admin" { password = "correct horse battery staple" }
		if got := landing(username, password); got != want { t.Errorf("%s lands on %q, want %q", username, got, want) }
	}

	// "/" sends signed-in people to the same place
	alice := f.asUser("alice", "alice original password")
	resp, _ := alice.page("/")
	if resp.Header.Get("Location") != "/account/security" { t.Errorf("/ for a user: %q", resp.Header.Get("Location")) }
	resp, body := alice.page("/account/security")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "My account") { t.Errorf("the self-management screen did not render for an ordinary user: %d", resp.StatusCode) }
	if strings.Contains(body, "Administration</a>") { t.Error("an ordinary user is offered an Administration link") }
	adminView := f.asUser("admin", "correct horse battery staple")
	if _, adminBody := adminView.page("/account/security"); !strings.Contains(adminBody, `href="/admin">Administration</a>`) { t.Error("an administrator's security page lacks the Administration link") }
	if resp, _ = adminView.page("/"); resp.Header.Get("Location") != "/admin" { t.Errorf("/ for an administrator: %q", resp.Header.Get("Location")) }

	// an ordinary user opening an administration page is sent home, not shown an error; changes stay forbidden
	for _, path := range []string{"/admin", "/admin/groups", "/admin/roles", "/admin/pki", "/admin/audit"} {
		resp, _ = alice.page(path)
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/account/security" { t.Errorf("%s for a user: %d %q", path, resp.StatusCode, resp.Header.Get("Location")) }
	}
	_, pg := alice.page("/account/security")
	if resp, _ = alice.postForm("/admin/users", url.Values{"csrf": {alice.hidden(pg, "csrf")}, "username": {"x"}, "display_name": {"x"}, "password": {"a long enough password"}}, false); resp.StatusCode != http.StatusForbidden { t.Errorf("a user created an account: %d", resp.StatusCode) }
	// the delegated administrator is sent to the area they do manage, not to /account
	gus := f.asUser("gus", "gus original password")
	if resp, _ = gus.page("/admin/roles"); resp.Header.Get("Location") != "/admin/groups" { t.Errorf("/admin/roles for a delegated user: %q", resp.Header.Get("Location")) }
	// anonymous visitors still go to sign-in
	if resp, _ = f.page("/admin/groups"); resp.Header.Get("Location") != "/login" { t.Errorf("anonymous: %q", resp.Header.Get("Location")) }
}

// asUserNoCheck returns a view with a fresh cookie jar without signing in.
func (f *oidcFixture) asUserNoCheck(string, string) *oidcFixture {
	other := *f
	jar, _ := cookiejar.New(nil)
	other.http = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &other
}

// attempt performs the password sign-in form and returns the response.
func (f *oidcFixture) attempt(username, password string) (*http.Response, string) {
	_, pg := f.page("/login")
	return f.postForm("/login", url.Values{"csrf": {f.hidden(pg, "csrf")}, "username": {username}, "password": {password}}, false)
}
