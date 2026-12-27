package httpserver

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"nativesso/internal/config"
	"nativesso/internal/domain"
	"nativesso/internal/keys"
	protocol "nativesso/internal/oidc"
	"nativesso/internal/store"
	"nativesso/internal/testdb"
)

type oidcFixture struct {
	t        *testing.T
	server   *httptest.Server
	http     *http.Client
	clientID string
	secret   string
	redirect string
	verifier string
	issuer   string
	db       *store.Store
}

// Use the database selected for this test run.
func newOIDCFixture(t *testing.T) *oidcFixture { return configuredFixture(t, false, nil) }
func configuredFixture(t *testing.T, strongAdmin bool, wrap func(Backend) Backend) *oidcFixture {
	t.Helper()
	ctx := context.Background()
	database := testdb.Open(t)
	var err error
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	admin, err := database.Authenticate(ctx, "admin", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	f := &oidcFixture{t: t, redirect: "https://client.example/callback", verifier: strings.Repeat("v", 64)}
	client, secret, err := database.CreateOIDCClient(ctx, admin.ID, "Example", []string{f.redirect}, true, "")
	if err != nil {
		t.Fatal(err)
	}
	// the test application may ask for every scope (new clients get only openid profile email by default)
	if err = database.SetOIDCClientScopes(ctx, admin.ID, client.ID, []string{"profile", "email", "groups", "offline_access"}, ""); err != nil {
		t.Fatal(err)
	}
	f.clientID, f.secret, f.db = client.ID, secret, database
	f.publishTestApp("oidc")
	var handler http.Handler
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(f.server.Close)
	f.issuer = f.server.URL
	var backend Backend = database
	if wrap != nil {
		backend = wrap(database)
	}
	handler = New(config.Config{RequireAdminMFA: strongAdmin, Issuer: f.issuer, OIDCEnabled: true, SAMLEnabled: true, SCIMEnabled: true, DatabaseDriver: "sqlite", SMTPHost: "smtp.example.com", TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}, backend)
	jar, _ := cookiejar.New(nil)
	f.http = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return f
}

func (f *oidcFixture) challenge() string {
	sum := sha256.Sum256([]byte(f.verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (f *oidcFixture) do(req *http.Request) (*http.Response, string) {
	f.t.Helper()
	resp, err := f.http.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func (f *oidcFixture) postForm(path string, values url.Values, basic bool) (*http.Response, string) {
	f.t.Helper()
	req, _ := http.NewRequest("POST", f.issuer+path, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		req.SetBasicAuth(f.clientID, f.secret)
	}
	return f.do(req)
}

func (f *oidcFixture) hidden(body, name string) string {
	marker := `name="` + name + `" value="`
	i := strings.Index(body, marker)
	if i < 0 {
		f.t.Fatalf("no %s field in page", name)
	}
	rest := body[i+len(marker):]
	return rest[:strings.Index(rest, `"`)]
}

func (f *oidcFixture) login() {
	f.t.Helper()
	req, _ := http.NewRequest("GET", f.issuer+"/login", nil)
	_, page := f.do(req)
	resp, _ := f.postForm("/login", url.Values{"csrf": {f.hidden(page, "csrf")}, "username": {"admin"}, "password": {"correct horse battery staple"}}, false)
	if resp.StatusCode != http.StatusSeeOther {
		f.t.Fatalf("login status %d", resp.StatusCode)
	}
}

func (f *oidcFixture) authorizeParams(scope string) url.Values {
	return url.Values{"response_type": {"code"}, "client_id": {f.clientID}, "redirect_uri": {f.redirect}, "scope": {scope}, "state": {"st-1"}, "nonce": {"n-1"}, "code_challenge": {f.challenge()}, "code_challenge_method": {"S256"}}
}

// authorize drives consent and returns the authorization code.
func (f *oidcFixture) authorize(scope string) string {
	f.t.Helper()
	params := f.authorizeParams(scope)
	req, _ := http.NewRequest("GET", f.issuer+"/oauth2/authorize?"+params.Encode(), nil)
	resp, page := f.do(req)
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("authorize page status %d: %s", resp.StatusCode, page)
	}
	params.Set("csrf", f.hidden(page, "csrf"))
	params.Set("decision", "allow")
	resp, _ = f.postForm("/oauth2/authorize", params, false)
	loc, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusSeeOther || err != nil {
		f.t.Fatalf("consent status %d location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if loc.Query().Get("state") != "st-1" {
		f.t.Fatalf("state not echoed: %s", loc)
	}
	if !strings.HasPrefix(loc.String(), f.redirect) {
		f.t.Fatalf("redirected away from registered URI: %s", loc)
	}
	return loc.Query().Get("code")
}

func (f *oidcFixture) exchange(code string) (*http.Response, map[string]any) {
	f.t.Helper()
	resp, body := f.postForm("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {f.redirect}, "code_verifier": {f.verifier}}, true)
	var out map[string]any
	_ = json.Unmarshal([]byte(body), &out)
	return resp, out
}

func (f *oidcFixture) verifyIDToken(token string, key *rsa.PublicKey) map[string]any {
	f.t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		f.t.Fatalf("malformed ID token %q", token)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		f.t.Fatalf("ID token signature: %v", err)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		f.t.Fatal(err)
	}
	return claims
}

func (f *oidcFixture) jwksKey() *rsa.PublicKey {
	f.t.Helper()
	resp, err := http.Get(f.issuer + "/oauth2/jwks")
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var set struct {
		Keys []struct{ Kty, Alg, Use, N, E string }
	}
	if err = json.NewDecoder(resp.Body).Decode(&set); err != nil || len(set.Keys) == 0 {
		f.t.Fatalf("jwks: %v", err)
	}
	n, _ := base64.RawURLEncoding.DecodeString(set.Keys[0].N)
	e, _ := base64.RawURLEncoding.DecodeString(set.Keys[0].E)
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
}

func TestOIDCDiscoveryDocument(t *testing.T) {
	f := newOIDCFixture(t)
	resp, err := http.Get(f.issuer + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc map[string]any
	if err = json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc["issuer"] != f.issuer {
		t.Fatalf("issuer %v", doc["issuer"])
	}
	for _, field := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint", "revocation_endpoint", "response_types_supported", "subject_types_supported", "id_token_signing_alg_values_supported"} {
		if doc[field] == nil {
			t.Errorf("discovery missing %s", field)
		}
	}
	for _, endpoint := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint"} {
		if s, _ := doc[endpoint].(string); !strings.HasPrefix(s, f.issuer+"/") {
			t.Errorf("%s %q not under issuer", endpoint, s)
		}
	}
}

func TestOIDCAuthorizationCodeFlowEndToEnd(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	code := f.authorize("openid profile email offline_access")
	resp, tokens := f.exchange(code)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("token status %d: %v", resp.StatusCode, tokens)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("token response must send Cache-Control: no-store")
	}
	if tokens["token_type"] != "Bearer" || tokens["access_token"] == "" || tokens["refresh_token"] == nil {
		t.Fatalf("token set %v", tokens)
	}
	claims := f.verifyIDToken(tokens["id_token"].(string), f.jwksKey())
	if claims["iss"] != f.issuer || claims["aud"] != f.clientID || claims["nonce"] != "n-1" || claims["sub"] == "" {
		t.Fatalf("ID token claims %v", claims)
	}
	if claims["exp"].(float64) <= claims["iat"].(float64) {
		t.Error("exp must be after iat")
	}
	if claims["at_hash"] != protocolAtHash(tokens["access_token"].(string)) {
		t.Errorf("at_hash %v", claims["at_hash"])
	}
	if auth, _ := claims["auth_time"].(float64); auth == 0 || time.Since(time.Unix(int64(auth), 0)) > time.Minute {
		t.Errorf("auth_time %v", claims["auth_time"])
	}

	req, _ := http.NewRequest("GET", f.issuer+"/oauth2/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tokens["access_token"].(string))
	uresp, body := f.do(req)
	var info map[string]any
	_ = json.Unmarshal([]byte(body), &info)
	if uresp.StatusCode != http.StatusOK || info["sub"] != claims["sub"] {
		t.Fatalf("userinfo %d %v", uresp.StatusCode, info)
	}

	// refresh rotation: old token must stop working
	refresh := tokens["refresh_token"].(string)
	resp, body = f.postForm("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh status %d: %s", resp.StatusCode, body)
	}
	var refreshed map[string]any
	_ = json.Unmarshal([]byte(body), &refreshed)
	if rc := f.verifyIDToken(refreshed["id_token"].(string), f.jwksKey()); rc["auth_time"] != claims["auth_time"] {
		t.Errorf("a refreshed ID token must keep the original auth_time: %v vs %v", rc["auth_time"], claims["auth_time"])
	}
	resp, _ = f.postForm("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}, true)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("rotated refresh token reusable: %d", resp.StatusCode)
	}
	// S-5: a scope withdrawn from the client is not carried forward by a refresh
	adminUser, _ := f.db.UserByUsername(context.Background(), "admin")
	if err := f.db.SetOIDCClientScopes(context.Background(), adminUser.ID, f.clientID, []string{"profile", "email"}, ""); err != nil {
		t.Fatal(err)
	}
	if resp, body = f.postForm("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshed["refresh_token"].(string)}}, true); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "invalid_scope") {
		t.Errorf("a refresh kept a withdrawn scope: %d %s", resp.StatusCode, body)
	}
	if err := f.db.SetOIDCClientScopes(context.Background(), adminUser.ID, f.clientID, []string{"profile", "email", "groups", "offline_access"}, ""); err != nil {
		t.Fatal(err)
	}
	// authorization codes are single use, and presenting a used one revokes what it produced (RFC 6749 4.1.2)
	if resp, _ = f.exchange(code); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("code reuse status %d", resp.StatusCode)
	}
	req, _ = http.NewRequest("GET", f.issuer+"/oauth2/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tokens["access_token"].(string))
	if uresp, _ = f.do(req); uresp.StatusCode == http.StatusOK {
		t.Error("the access token from a replayed code still works")
	}
}

func TestOIDCTokenEndpointRejections(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	code := f.authorize("openid")
	wrongVerifier := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {f.redirect}, "code_verifier": {strings.Repeat("x", 64)}}
	if resp, _ := f.postForm("/oauth2/token", wrongVerifier, true); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("wrong verifier status %d", resp.StatusCode)
	}
	code = f.authorize("openid")
	badRedirect := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"https://evil.example/cb"}, "code_verifier": {f.verifier}}
	if resp, _ := f.postForm("/oauth2/token", badRedirect, true); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("redirect mismatch status %d", resp.StatusCode)
	}
	noAuth := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {f.redirect}, "code_verifier": {f.verifier}}
	resp, body := f.postForm("/oauth2/token", noAuth, false)
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "invalid_client") {
		t.Errorf("unauthenticated client: %d %s", resp.StatusCode, body)
	}
	if resp, _ := f.postForm("/oauth2/token", url.Values{"grant_type": {"password"}}, true); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unsupported grant status %d", resp.StatusCode)
	}
}

func TestOIDCAuthorizationRequestValidation(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	cases := map[string]func(url.Values){
		"missing PKCE":          func(v url.Values) { v.Del("code_challenge") },
		"plain PKCE":            func(v url.Values) { v.Set("code_challenge_method", "plain") },
		"unregistered redirect": func(v url.Values) { v.Set("redirect_uri", "https://evil.example/cb") },
		"implicit response":     func(v url.Values) { v.Set("response_type", "token") },
		"no openid scope":       func(v url.Values) { v.Set("scope", "profile") },
		"unknown client":        func(v url.Values) { v.Set("client_id", "nope") },
	}
	for name, mutate := range cases {
		params := f.authorizeParams("openid")
		mutate(params)
		req, _ := http.NewRequest("GET", f.issuer+"/oauth2/authorize?"+params.Encode(), nil)
		resp, _ := f.do(req)
		if resp.StatusCode == http.StatusOK || strings.HasPrefix(resp.Header.Get("Location"), "https://evil.example") {
			t.Errorf("%s: accepted (status %d, location %q)", name, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}

func TestOIDCRevocationEndpoint(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	_, tokens := f.exchange(f.authorize("openid"))
	access := tokens["access_token"].(string)
	if resp, _ := f.postForm("/oauth2/revoke", url.Values{"token": {access}}, true); resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke status %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", f.issuer+"/oauth2/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	if resp, _ := f.do(req); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("revoked token accepted: %d", resp.StatusCode)
	}
	if resp, _ := f.postForm("/oauth2/revoke", url.Values{"token": {access}}, false); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unauthenticated revoke: %d", resp.StatusCode)
	}
}

func protocolAtHash(token string) string { return protocol.AccessTokenHash(token, keys.RS256) }

// authorizeRedirect issues an authorization request and returns the redirect target.
func (f *oidcFixture) authorizeRedirect(params url.Values) (*http.Response, *url.URL) {
	f.t.Helper()
	req, _ := http.NewRequest("GET", f.issuer+"/oauth2/authorize?"+params.Encode(), nil)
	resp, _ := f.do(req)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	return resp, loc
}

func TestOIDCErrorsAfterRedirectValidationReturnToClient(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	cases := map[string]struct {
		mutate func(url.Values)
		code   string
	}{
		"missing PKCE":      {func(v url.Values) { v.Del("code_challenge") }, "invalid_request"},
		"plain PKCE":        {func(v url.Values) { v.Set("code_challenge_method", "plain") }, "invalid_request"},
		"implicit response": {func(v url.Values) { v.Set("response_type", "token") }, "unsupported_response_type"},
		"no openid scope":   {func(v url.Values) { v.Set("scope", "profile") }, "invalid_scope"},
		"unknown scope":     {func(v url.Values) { v.Set("scope", "openid admin") }, "invalid_scope"},
		"request object":    {func(v url.Values) { v.Set("request", "eyJhbGciOiJub25lIn0.e30.") }, "request_not_supported"},
		"request_uri":       {func(v url.Values) { v.Set("request_uri", "https://client.example/req") }, "request_uri_not_supported"},
		"bad prompt":        {func(v url.Values) { v.Set("prompt", "bogus") }, "invalid_request"},
		"bad max_age":       {func(v url.Values) { v.Set("max_age", "-1") }, "invalid_request"},
		"none with login":   {func(v url.Values) { v.Set("prompt", "none login") }, "invalid_request"},
	}
	for name, c := range cases {
		params := f.authorizeParams("openid")
		c.mutate(params)
		resp, loc := f.authorizeRedirect(params)
		if resp.StatusCode != http.StatusSeeOther || loc == nil || !strings.HasPrefix(loc.String(), f.redirect) {
			t.Errorf("%s: want redirect to client, got %d %v", name, resp.StatusCode, loc)
			continue
		}
		if loc.Query().Get("error") != c.code || loc.Query().Get("state") != "st-1" || loc.Query().Get("iss") != f.issuer {
			t.Errorf("%s: redirect %v", name, loc)
		}
	}
}

func TestOIDCPromptNoneAndMaxAge(t *testing.T) {
	f := newOIDCFixture(t)
	params := f.authorizeParams("openid")
	params.Set("prompt", "none")
	if _, loc := f.authorizeRedirect(params); loc.Query().Get("error") != "login_required" || !strings.HasPrefix(loc.String(), f.redirect) {
		t.Fatalf("anonymous prompt=none: %v", loc)
	}
	f.login()
	if _, loc := f.authorizeRedirect(params); loc.Query().Get("error") != "consent_required" {
		t.Fatalf("signed-in prompt=none: %v", loc)
	}

	// prompt=login sends the user to sign in again, without the prompt in next. The session is not ended by that
	// GET (any page could otherwise sign the user out); a successful sign-in replaces it.
	params = f.authorizeParams("openid")
	time.Sleep(1100 * time.Millisecond) // marker resolution is one second
	params.Set("prompt", "login")
	resp, loc := f.authorizeRedirect(params)
	if resp.StatusCode != http.StatusSeeOther || loc.Path != "/login" || !strings.Contains(loc.Query().Get("next"), "login_after=") {
		t.Fatalf("prompt=login: %d %v", resp.StatusCode, loc)
	}
	// FE-7: the old session cannot use the return URL: it is sent to sign in again
	nextURL, _ := url.Parse(loc.Query().Get("next"))
	if _, again := f.authorizeRedirect(nextURL.Query()); again.Path != "/login" {
		t.Fatalf("a stale session used the return URL: %v", again)
	}
	// a forged marker is no better
	forged := nextURL.Query()
	forged.Set("login_after", "1.AAAA")
	if _, again := f.authorizeRedirect(forged); again.Path != "/login" {
		t.Fatalf("a forged marker was accepted: %v", again)
	}
	// the session is still there until the user signs in again
	if _, loc = f.authorizeRedirect(f.authorizeParams("openid")); loc.Path == "/login" {
		t.Fatalf("prompt=login ended the session with a GET: %v", loc)
	}
	oldCookie := sessionCookieValue(f)
	f.login()
	if sessionCookieValue(f) == oldCookie {
		t.Fatal("signing in again kept the old session token")
	}
	if _, err := f.db.Session(context.Background(), oldCookie); err == nil {
		t.Fatal("the old session is still valid after the user signed in again")
	}

	// max_age=0 with a session older than a second forces re-authentication
	f.login()
	time.Sleep(1100 * time.Millisecond)
	params = f.authorizeParams("openid")
	params.Set("max_age", "0")
	if _, loc = f.authorizeRedirect(params); loc.Path != "/login" || !strings.Contains(loc.Query().Get("next"), "max_age") {
		t.Fatalf("max_age: %v", loc)
	}
}

// TestAdminPagesRender walks every admin page with real data so template
// mistakes (for example in the management forms) fail here.
func TestAdminPagesRender(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	for _, name := range []string{"Parent", "Child"} {
		if err := f.db.CreateGroup(ctx, admin.ID, name, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	groups, _ := f.db.ListGroups(ctx)
	if err := f.db.AddGroupMember(ctx, admin.ID, groups[0].ID, admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.db.AddGroupChild(ctx, admin.ID, groups[0].ID, groups[1].ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateRole(ctx, admin.ID, "Reader", "", []string{"groups.read", "applications.read@application:" + f.clientID}, ""); err != nil {
		t.Fatal(err)
	}
	roles, _ := f.db.ListRoles(ctx)
	if err := f.db.AssignRole(ctx, admin.ID, roles[0].ID, "user", admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.db.CreateServiceAccount(ctx, admin.ID, "ci", roles[0].ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetClaimMapping(ctx, admin.ID, f.clientID, "dept", "static", "x", ""); err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateProxyApp(ctx, admin.ID, domain.ProxyApp{Name: "Wiki", ExternalURL: "https://wiki.example.com", Mode: "proxy", UpstreamURL: "http://10.0.0.5:8080"}, f.issuer, ""); err != nil {
		t.Fatal(err)
	}
	f.publishTestApp("proxy")
	f.login()
	for _, path := range []string{"/admin", "/admin/groups", "/admin/roles", "/admin/service-accounts", "/admin/applications", "/admin/audit", "/admin/policies", "/admin/sources", "/admin/saml", "/admin/saml/sources", "/admin/scim", "/admin/social", "/admin/proxy", "/admin/radius/policy", "/admin/radius/sessions", "/admin/branding", "/admin/pki", "/admin/pki/requests", "/admin/pki/certificates", "/admin/pki/inspect", "/admin/tasks", "/admin/notifications"} {
		req, _ := http.NewRequest("GET", f.issuer+path, nil)
		resp, body := f.do(req)
		if resp.StatusCode != http.StatusOK || strings.Contains(body, "internal server error") {
			t.Errorf("%s: status %d", path, resp.StatusCode)
		}
		switch path {
		case "/admin/groups":
			if !strings.Contains(body, "/admin/groups/members/remove") || !strings.Contains(body, "/admin/groups/children/remove") {
				t.Error("group removal forms missing")
			}
		case "/admin/roles":
			if !strings.Contains(body, "/admin/roles/unassign") || !strings.Contains(body, "/admin/roles/delete") {
				t.Error("role forms missing")
			}
		case "/admin/service-accounts":
			if !strings.Contains(body, "/admin/service-accounts/token") {
				t.Error("service account forms missing")
			}
		case "/admin":
			if !strings.Contains(body, "/admin/users/password") {
				t.Error("user forms missing")
			}
		case "/admin/applications":
			if !strings.Contains(body, "/admin/applications/manage") || !strings.Contains(body, "dept") {
				t.Error("application forms missing")
			}
		}
	}
}

func (f *oidcFixture) page(path string) (*http.Response, string) {
	req, _ := http.NewRequest("GET", f.issuer+path, nil)
	return f.do(req)
}

func (f *oidcFixture) queuedResetLink() string {
	f.t.Helper()
	msg, err := f.db.ClaimDueEmail(context.Background(), "test", time.Minute)
	if err != nil {
		f.t.Fatalf("no reset email queued: %v", err)
	}
	i := strings.Index(msg.Body, f.issuer+"/login/reset?token=")
	if i < 0 {
		f.t.Fatalf("no link in email:\n%s", msg.Body)
	}
	link := msg.Body[i:]
	return strings.Fields(link)[0]
}

func TestPasswordRecoveryByEmail(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateUser(ctx, admin.ID, "dana", "dana@example.com", "Dana", "dana original password", ""); err != nil {
		t.Fatal(err)
	}

	request := func(identifier string) string {
		_, page := f.page("/login/forgot")
		resp, body := f.postForm("/login/forgot", url.Values{"csrf": {f.hidden(page, "csrf")}, "identifier": {identifier}}, false)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("forgot status %d", resp.StatusCode)
		}
		return body
	}
	known, unknown := request("dana@example.com"), request("nobody@example.com")
	if !strings.Contains(known, "If an account matches") || !strings.Contains(unknown, "If an account matches") {
		t.Fatal("response must be the same wording for known and unknown accounts")
	}
	link := f.queuedResetLink()
	if _, err := f.db.ClaimDueEmail(ctx, "test", time.Minute); err == nil {
		t.Fatal("unknown address produced an email")
	}

	// request inside the cooldown sends nothing new
	request("dana")
	if _, err := f.db.ClaimDueEmail(ctx, "test", time.Minute); err == nil {
		t.Fatal("cooldown ignored")
	}

	token := strings.TrimPrefix(link, f.issuer+"/login/reset?token=")
	if resp, _ := f.page("/login/reset?token=wrong"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad token status %d", resp.StatusCode)
	}
	resp, page := f.page("/login/reset?token=" + token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset page status %d", resp.StatusCode)
	}
	csrf := f.hidden(page, "csrf")
	if resp, _ := f.postForm("/login/reset", url.Values{"csrf": {csrf}, "token": {token}, "password": {"another strong password"}, "confirm": {"different"}}, false); resp.StatusCode != http.StatusBadRequest {
		t.Error("mismatched confirmation accepted")
	}
	if resp, _ := f.postForm("/login/reset", url.Values{"csrf": {csrf}, "token": {token}, "password": {"short"}, "confirm": {"short"}}, false); resp.StatusCode != http.StatusBadRequest {
		t.Error("weak password accepted")
	}
	if resp, _ := f.postForm("/login/reset", url.Values{"csrf": {"forged"}, "token": {token}, "password": {"another strong password"}, "confirm": {"another strong password"}}, false); resp.StatusCode != http.StatusBadRequest {
		t.Error("bad CSRF accepted")
	}
	resp, _ = f.postForm("/login/reset", url.Values{"csrf": {csrf}, "token": {token}, "password": {"another strong password"}, "confirm": {"another strong password"}}, false)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("reset status %d", resp.StatusCode)
	}

	if _, err := f.db.Authenticate(ctx, "dana", "dana original password"); err == nil {
		t.Error("old password still works")
	}
	if _, err := f.db.Authenticate(ctx, "dana", "another strong password"); err != nil {
		t.Errorf("new password rejected: %v", err)
	}
	resp, _ = f.page("/login/reset?token=" + token)
	if resp.StatusCode != http.StatusBadRequest {
		t.Error("reset link was reusable")
	}
}

func TestPasswordRecoveryDisabledWithoutSMTP(t *testing.T) {
	f := newOIDCFixture(t)
	handler := New(config.Config{Issuer: f.issuer}, fakeBackend{})
	for _, path := range []string{"/login/forgot", "/login/reset?token=x"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404 when email is not configured", path, rec.Code)
		}
	}
}

// publishTestApp opts existing protocol fixtures into all-user access.
func (f *oidcFixture) publishTestApp(kind string) {
	f.t.Helper()
	ctx := context.Background()
	apps, err := f.db.ListApps(ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, app := range apps {
		if app.Kind == kind {
			if err = f.db.SetAppAccessSettings(ctx, "", kind, app.ID, false, "", ""); err != nil {
				f.t.Fatal(err)
			}
		}
	}
}

func TestProductionAdminStepUp(t *testing.T) {
	f := configuredFixture(t, true, nil)
	f.login()
	resp, _ := f.page("/admin/applications")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/step-up?") {
		t.Fatal("password-only access to admin", resp.StatusCode)
	}
	if resp, _ = f.page("/account/security"); resp.StatusCode != http.StatusOK {
		t.Fatal("enrollment blocked")
	}
	if resp, _ = f.postForm("/setup", url.Values{}, false); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatal("web bootstrap still available", resp.StatusCode)
	}
}

func sessionCookieValue(f *oidcFixture) string {
	u, _ := url.Parse(f.issuer)
	for _, c := range f.http.Jar.Cookies(u) {
		if c.Name == "nativesso_session" {
			return c.Value
		}
	}
	return ""
}

// S-5: a client may be granted only the scopes it is allowed; new clients get the basic ones, older ones are unrestricted.
func TestOIDCClientScopeAllowList(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.login()
	asked := func(scope string) (string, string) {
		params := f.authorizeParams(scope)
		_, loc := f.authorizeRedirect(params)
		return loc.Query().Get("error"), loc.Query().Get("error_description")
	}
	// narrow the client to the defaults
	if err := f.db.SetOIDCClientScopes(ctx, admin.ID, f.clientID, nil, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := f.db.OIDCClient(ctx, f.clientID); err != nil || got.AllowedScopes != "openid" || !got.ScopesRestricted {
		t.Fatalf("scopes after a narrow save: %+v %v", got, err)
	}
	for _, scope := range []string{"openid groups", "openid offline_access", "openid profile"} {
		if e, desc := asked(scope); e != "invalid_scope" || !strings.Contains(desc, "not allowed") {
			t.Errorf("%q was not refused: %q %q", scope, e, desc)
		}
	}
	if e, _ := asked("openid"); e == "invalid_scope" {
		t.Error("openid itself was refused")
	}
	if err := f.db.SetOIDCClientScopes(ctx, admin.ID, f.clientID, []string{"profile", "email"}, ""); err != nil {
		t.Fatal(err)
	}
	if e, _ := asked("openid profile email"); e == "invalid_scope" {
		t.Error("an allowed scope was refused")
	}
	if e, _ := asked("openid profile email groups"); e != "invalid_scope" {
		t.Error("groups was granted without being allowed")
	}
	if err := f.db.SetOIDCClientScopes(ctx, admin.ID, f.clientID, []string{"bogus"}, ""); err == nil {
		t.Error("an unsupported scope was accepted")
	}
	// a client created now starts with the basic scopes; one that predates the list (no row) may ask for anything
	fresh, _, err := f.db.CreateOIDCClient(ctx, admin.ID, "Fresh", []string{"https://client.example/callback"}, true, "")
	if err != nil || !fresh.ScopesRestricted || fresh.AllowedScopes != "openid profile email" {
		t.Fatalf("a new client's scopes: %+v %v", fresh, err)
	}
	if fresh.ScopeAllowed("offline_access") || !fresh.ScopeAllowed("email") {
		t.Error("ScopeAllowed disagrees with the default list")
	}
	if !(domain.OIDCClient{}).ScopeAllowed("offline_access") {
		t.Error("a client with no list (older release) must stay unrestricted")
	}
}

// S-5: the application page shows the scope list and saving it works; an older client is shown as unrestricted.
func TestApplicationPageEditsScopes(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	f.login()
	if _, body := f.page("/admin/applications"); !strings.Contains(body, `name="scope" value="groups"`) || !strings.Contains(body, "Save scopes") {
		t.Fatal("the scope list is not on the applications page")
	}
	resp, body := f.post("/admin/applications/manage", url.Values{"client_id": {f.clientID}, "action": {"scopes"}, "scope": {"profile", "groups"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d %s", resp.StatusCode, body)
	}
	if got, _ := f.db.OIDCClient(ctx, f.clientID); got.AllowedScopes != "openid profile groups" {
		t.Errorf("stored scopes %q", got.AllowedScopes)
	}
	if resp, _ = f.post("/admin/applications/manage", url.Values{"client_id": {f.clientID}, "action": {"scopes"}, "scope": {"nonsense"}}); resp.StatusCode == http.StatusSeeOther {
		t.Error("an unsupported scope was saved")
	}
}
