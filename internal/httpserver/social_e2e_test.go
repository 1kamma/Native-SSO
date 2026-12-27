package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"nativesso/internal/domain"
	"nativesso/internal/socialoidc"
)

// socialPair is a local server (the relying party) and a remote NativeSSO
// acting as the external OpenID Connect provider.
type socialPair struct {
	t      *testing.T
	local  *oidcFixture
	remote *oidcFixture
	source domain.SocialSource
}

func newSocialPair(t *testing.T, allowCreate bool, domains string) *socialPair {
	t.Helper()
	var wrap func(Backend) Backend
	if allowCreate && domains == "" {
		wrap = func(b Backend) Backend { return verifiedProviderFixture{b} }
	}
	p := &socialPair{t: t, local: configuredFixture(t, false, wrap), remote: newOIDCFixture(t)}
	ctx := context.Background()
	rAdmin, _ := p.remote.db.UserByUsername(ctx, "admin")
	client, secret, err := p.remote.db.CreateOIDCClient(ctx, rAdmin.ID, "Local", []string{p.local.issuer + "/login/social/callback"}, true, "")
	p.remote.publishTestApp("oidc")
	if err != nil {
		t.Fatal(err)
	}
	lAdmin, _ := p.local.db.UserByUsername(ctx, "admin")
	if allowCreate && domains == "" {
		domains = "example.com"
	}
	err = p.local.db.CreateSocialSource(ctx, lAdmin.ID, domain.SocialSource{Name: "Remote ID", Issuer: p.remote.issuer, ClientID: client.ID, ClientSecret: secret, AllowCreate: allowCreate, AllowedDomains: domains}, "")
	if err != nil {
		t.Fatal(err)
	}
	sources, _ := p.local.db.ListSocialSources(ctx, false)
	p.source = sources[0]
	// each source has its own redirect URI (FE-2)
	if err = p.remote.db.UpdateOIDCClient(ctx, rAdmin.ID, client.ID, "Local", []string{p.local.issuer + "/login/social/callback/" + p.source.ID}, ""); err != nil {
		t.Fatal(err)
	}
	p.remote.login()
	return p
}

// authenticateAtRemote follows the redirect to the provider as the signed-in
// remote user, approves consent and returns the callback URL.
func (p *socialPair) authenticateAtRemote(authURL string) string {
	p.t.Helper()
	req, _ := http.NewRequest("GET", authURL, nil)
	resp, page := p.remote.do(req)
	if resp.StatusCode != http.StatusOK {
		p.t.Fatalf("remote authorize page: %d %s", resp.StatusCode, page)
	}
	u, _ := url.Parse(authURL)
	form := u.Query()
	form.Set("csrf", p.remote.hidden(page, "csrf"))
	form.Set("decision", "allow")
	resp, _ = p.remote.postForm("/oauth2/authorize", form, false)
	if resp.StatusCode != http.StatusSeeOther {
		p.t.Fatalf("remote consent: %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

func (p *socialPair) start(path string, post url.Values) (*http.Response, string) {
	p.t.Helper()
	var req *http.Request
	if post != nil {
		req, _ = http.NewRequest("POST", p.local.issuer+path, strings.NewReader(post.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req, _ = http.NewRequest("GET", p.local.issuer+path, nil)
	}
	resp, _ := p.local.do(req)
	return resp, resp.Header.Get("Location")
}

func (p *socialPair) callback(location string) *http.Response {
	req, _ := http.NewRequest("GET", location, nil)
	resp, _ := p.local.do(req)
	return resp
}

// FE-2: a code delivered to another source's callback path is refused, so a malicious source cannot have its state
// completed at an honest provider's redirect URI.
func TestSocialCallbackMustMatchTheStateSource(t *testing.T) {
	p := newSocialPair(t, true, "")
	_, authURL := p.start("/login/social/"+p.source.ID, nil)
	callbackURL := p.authenticateAtRemote(authURL)
	wrong := strings.Replace(callbackURL, "/login/social/callback/"+p.source.ID, "/login/social/callback/other-source", 1)
	if wrong == callbackURL {
		t.Fatalf("callback %q has no per-source path", callbackURL)
	}
	resp := p.callback(wrong)
	if loc := resp.Header.Get("Location"); !strings.Contains(loc, "error=social_failed") {
		t.Errorf("callback for the wrong source: %d %q", resp.StatusCode, loc)
	}
}

func TestSocialSignInCreatesAccountWithoutTakingOverLocalOnes(t *testing.T) {
	p := newSocialPair(t, true, "")
	ctx := context.Background()

	resp, authURL := p.start("/login/social/"+p.source.ID, nil)
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(authURL, p.remote.issuer+"/oauth2/authorize") {
		t.Fatalf("start: %d %q", resp.StatusCode, authURL)
	}
	for _, want := range []string{"code_challenge_method=S256", "nonce=", "state=", "response_type=code"} {
		if !strings.Contains(authURL, want) {
			t.Errorf("authorization request lacks %s", want)
		}
	}
	callbackURL := p.authenticateAtRemote(authURL)
	resp = p.callback(callbackURL)
	if resp.StatusCode != http.StatusSeeOther || strings.Contains(resp.Header.Get("Location"), "error=") {
		t.Fatalf("callback: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// the remote "admin" must NOT have been merged into the local administrator
	created, err := p.local.db.UserByUsername(ctx, "remote-id-admin")
	if err != nil || created.IsAdmin {
		t.Fatalf("expected a fresh non-admin account remote-id-admin, got %#v %v", created, err)
	}
	if local, _ := p.local.db.UserByUsername(ctx, "admin"); !local.IsAdmin || local.ID == created.ID {
		t.Fatal("the local administrator was touched")
	}
	if _, err = p.local.db.Authenticate(ctx, "admin-2", "any password at all"); err == nil {
		t.Fatal("a social account must not have a usable password")
	}
	identities, _ := p.local.db.ListSocialIdentities(ctx, created.ID)
	if len(identities) != 1 || !identities[0].Provisioned {
		t.Fatalf("identities: %#v", identities)
	}

	// the session works
	req, _ := http.NewRequest("GET", p.local.issuer+"/account/security", nil)
	if r, _ := p.local.do(req); r.StatusCode != http.StatusOK {
		t.Errorf("session not established: %d", r.StatusCode)
	}

	// state is single use and bound to the browser that started the flow
	if r := p.callback(callbackURL); !strings.Contains(r.Header.Get("Location"), "error=social_failed") {
		t.Errorf("replayed callback: %q", r.Header.Get("Location"))
	}
	_, authURL = p.start("/login/social/"+p.source.ID, nil)
	callbackURL = p.authenticateAtRemote(authURL)
	// a different browser (no state cookie) presenting the same valid state
	noCookie, _ := http.NewRequest("GET", callbackURL, nil)
	other := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err = other.Do(noCookie)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp.Header.Get("Location"), "error=social_failed") {
		t.Errorf("callback without the state cookie: %q", resp.Header.Get("Location"))
	}
	resp.Body.Close()

	// signing in again reuses the account
	_, authURL = p.start("/login/social/"+p.source.ID, nil)
	if r := p.callback(p.authenticateAtRemote(authURL)); strings.Contains(r.Header.Get("Location"), "error=") {
		t.Fatalf("second sign-in: %q", r.Header.Get("Location"))
	}
	users, _ := p.local.db.ListUsers(ctx)
	count := 0
	for _, u := range users {
		if u.Username == "admin" || u.Username == "remote-id-admin" {
			count++
		}
	}
	if count != 2 {
		t.Errorf("a second sign-in created another account (%d admin-like users)", count)
	}

	// a provisioned account cannot be unlinked from its only provider
	if err = p.local.db.UnlinkSocialIdentity(ctx, created.ID, p.source.ID, ""); err == nil {
		t.Error("unlinked the only way into a passwordless account")
	}
}

func TestSocialSignInWithoutAutoCreationAndAccountLinking(t *testing.T) {
	p := newSocialPair(t, false, "")
	ctx := context.Background()

	// unlinked identity is refused when sign-up is off
	_, authURL := p.start("/login/social/"+p.source.ID, nil)
	if r := p.callback(p.authenticateAtRemote(authURL)); !strings.Contains(r.Header.Get("Location"), "error=social_unlinked") {
		t.Fatalf("unlinked: %q", r.Header.Get("Location"))
	}

	// linking requires a signed-in user and a CSRF token
	if resp, _ := p.start("/account/security/social/link", url.Values{"source_id": {p.source.ID}, "csrf": {"x"}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("anonymous link: %d", resp.StatusCode)
	}
	p.local.login()
	req, _ := http.NewRequest("GET", p.local.issuer+"/account/security", nil)
	_, page := p.local.do(req)
	if !strings.Contains(page, "Link Remote ID") {
		t.Fatal("the account page does not offer to link the provider")
	}
	if resp, _ := p.start("/account/security/social/link", url.Values{"source_id": {p.source.ID}, "csrf": {"wrong"}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("bad CSRF: %d", resp.StatusCode)
	}
	resp, authURL := p.start("/account/security/social/link", url.Values{"source_id": {p.source.ID}, "csrf": {p.local.hidden(page, "csrf")}, "verification": {"correct horse battery staple"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("link start: %d", resp.StatusCode)
	}
	resp = p.callback(p.authenticateAtRemote(authURL))
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/account/security" {
		t.Fatalf("link callback: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	admin, _ := p.local.db.UserByUsername(ctx, "admin")
	if ids, _ := p.local.db.ListSocialIdentities(ctx, admin.ID); len(ids) != 1 || ids[0].Provisioned {
		t.Fatalf("link not recorded: %#v", ids)
	}

	// now social sign-in lands on the linked local account
	p.local.http.Jar.SetCookies(mustURL(p.local.issuer), []*http.Cookie{{Name: "nativesso_session", Value: "", MaxAge: -1, Path: "/"}})
	_, authURL = p.start("/login/social/"+p.source.ID+"?next=%2Faccount%2Fsecurity", nil)
	resp = p.callback(p.authenticateAtRemote(authURL))
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/account/security" {
		t.Fatalf("linked sign-in: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// unlinking a linked (non-provisioned) identity works and removes the way in
	if err := p.local.db.UnlinkSocialIdentity(ctx, admin.ID, p.source.ID, ""); err != nil {
		t.Fatal(err)
	}
	p.local.http.Jar.SetCookies(mustURL(p.local.issuer), []*http.Cookie{{Name: "nativesso_session", Value: "", MaxAge: -1, Path: "/"}})
	_, authURL = p.start("/login/social/"+p.source.ID, nil)
	if r := p.callback(p.authenticateAtRemote(authURL)); !strings.Contains(r.Header.Get("Location"), "error=social_unlinked") {
		t.Errorf("unlinked identity still signs in: %q", r.Header.Get("Location"))
	}

	// a paused source is not offered and cannot start a flow
	if err := p.local.db.SetSocialSourceActive(ctx, admin.ID, p.source.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if resp, _ := p.start("/login/social/"+p.source.ID, nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("paused source: %d", resp.StatusCode)
	}
}

func TestSocialDomainRestrictionNeedsVerifiedEmail(t *testing.T) {
	// the remote NativeSSO never marks emails verified, so a domain rule must refuse its users
	p := newSocialPair(t, true, "example.com")
	_, authURL := p.start("/login/social/"+p.source.ID, nil)
	if r := p.callback(p.authenticateAtRemote(authURL)); !strings.Contains(r.Header.Get("Location"), "error=social_denied") {
		t.Fatalf("unverified email was accepted: %q", r.Header.Get("Location"))
	}
	users, _ := p.local.db.ListUsers(context.Background())
	if len(users) != 1 {
		t.Errorf("a denied sign-in created an account: %d users", len(users))
	}
}

func TestSocialSourceValidation(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	for name, src := range map[string]domain.SocialSource{
		"http issuer": {Name: "x", Issuer: "http://idp.example.com", ClientID: "c"},
		"no client":   {Name: "x", Issuer: "https://idp.example.com"},
		"no openid":   {Name: "x", Issuer: "https://idp.example.com", ClientID: "c", Scopes: "email"},
		"bad domain":  {Name: "x", Issuer: "https://idp.example.com", ClientID: "c", AllowedDomains: "not a domain"},
		"no name":     {Issuer: "https://idp.example.com", ClientID: "c"},
	} {
		if err := f.db.CreateSocialSource(ctx, admin.ID, src, ""); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := f.db.CreateSocialSource(ctx, admin.ID, domain.SocialSource{Name: "ok", Issuer: "https://accounts.google.com/", ClientID: "c", AllowedDomains: "@Example.com, corp.example.org"}, ""); err != nil {
		t.Fatal(err)
	}
	list, _ := f.db.ListSocialSources(ctx, false)
	if list[0].Issuer != "https://accounts.google.com" || list[0].AllowedDomains != "example.com,corp.example.org" || list[0].ClientSecret != "" {
		t.Errorf("normalization: %#v", list[0])
	}
}

// NativeSSO issues email_verified=false. This positive provisioning fixture
// models a verified external provider after ID token validation. The negative
// case above exercises an unchanged NativeSSO token end to end.
type verifiedProviderFixture struct{ Backend }

func (v verifiedProviderFixture) SocialSignIn(ctx context.Context, s domain.SocialSource, c socialoidc.Claims, remote string) (domain.User, error) {
	c.EmailVerified = true
	return v.Backend.SocialSignIn(ctx, s, c, remote)
}
