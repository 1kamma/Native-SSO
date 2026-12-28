package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func (f *oidcFixture) coopOf(path string, cookie *http.Cookie) string {
	f.t.Helper()
	req, _ := http.NewRequest("GET", f.issuer+path, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, _ := f.do(req)
	values := resp.Header.Values("Cross-Origin-Opener-Policy")
	if len(values) != 1 {
		f.t.Fatalf("%s: Cross-Origin-Opener-Policy present %d times: %v", path, len(values), values)
	}
	return values[0]
}

// A sign-in popup (HashiCorp Vault) only works when the application opts in, and then only its own sign-in pages relax COOP.
func TestPopupSignInRelaxesCOOPPerApplication(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, err := f.db.Authenticate(ctx, "admin", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := f.db.CreateOIDCClient(ctx, admin.ID, "Other", []string{"https://other.example/cb"}, true, "")
	if err != nil {
		t.Fatal(err)
	}
	authorize := "/oauth2/authorize?" + f.authorizeParams("openid").Encode()
	otherAuthorize := "/oauth2/authorize?client_id=" + other.ID
	loginFor := func(next string) string { return "/login?next=" + url.QueryEscape(next) }
	mfaCookie := func(next string) *http.Cookie {
		token, err := f.db.CreateMFAChallenge(ctx, admin.ID, next, "password", 10*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: "nativesso_mfa_challenge", Value: token}
	}
	check := func(label, path string, cookie *http.Cookie, want string) {
		t.Helper()
		if got := f.coopOf(path, cookie); got != want {
			t.Errorf("%s: COOP %q, want %q", label, got, want)
		}
	}

	// Default off: everything stays same-origin.
	check("authorize off", authorize, nil, "same-origin")
	check("login off", loginFor(authorize), nil, "same-origin")
	check("plain login", "/login", nil, "same-origin")
	check("mfa off", "/login/mfa", mfaCookie(authorize), "same-origin")

	if err = f.db.SetOIDCClientPopupSignIn(ctx, admin.ID, f.clientID, true, ""); err != nil {
		t.Fatal(err)
	}
	check("authorize on", authorize, nil, "unsafe-none")
	check("login on", loginFor(authorize), nil, "unsafe-none")
	check("step-up on", "/step-up?next="+url.QueryEscape(authorize), nil, "unsafe-none")
	check("mfa on", "/login/mfa", mfaCookie(authorize), "unsafe-none")
	check("authorize other client", otherAuthorize, nil, "same-origin")
	check("authorize unknown client", "/oauth2/authorize?client_id=nope", nil, "same-origin")
	check("authorize no client", "/oauth2/authorize", nil, "same-origin")
	check("login other client", loginFor(otherAuthorize), nil, "same-origin")
	check("login unknown client", loginFor("/oauth2/authorize?client_id=nope"), nil, "same-origin")
	check("login non-local next", loginFor("//evil.example/oauth2/authorize?client_id="+f.clientID), nil, "same-origin")
	check("login other path", loginFor("/oauth2/authorizex?client_id="+f.clientID), nil, "same-origin")
	check("login without next", "/login", nil, "same-origin")
	check("mfa other client", "/login/mfa", mfaCookie(otherAuthorize), "same-origin")
	check("mfa unknown challenge", "/login/mfa", &http.Cookie{Name: "nativesso_mfa_challenge", Value: "bogus"}, "same-origin")

	// Signed in: consent page of the flow, and admin/account pages.
	f.login()
	check("consent page", authorize, nil, "unsafe-none")
	check("admin page", "/admin/applications", nil, "same-origin")
	check("account page", "/account/security", nil, "same-origin")

	// The administrator form turns it off and on again.
	resp, _ := f.post("/admin/applications/manage", url.Values{"client_id": {f.clientID}, "action": {"popup"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("popup setting status %d", resp.StatusCode)
	}
	check("authorize off again", authorize, nil, "same-origin")
	if _, page := f.page("/admin/applications"); !strings.Contains(page, "Allow sign-in in a popup window") {
		t.Error("applications page has no popup checkbox")
	}
	f.post("/admin/applications/manage", url.Values{"client_id": {f.clientID}, "action": {"popup"}, "allow_popup": {"true"}})
	if c, err := f.db.OIDCClient(ctx, f.clientID); err != nil || !c.AllowPopupSignIn {
		t.Fatalf("setting not stored: %v %+v", err, c)
	}
	check("authorize on via form", authorize, nil, "unsafe-none")
}
