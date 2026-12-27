package httpserver

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"nativesso/internal/domain"
)

// FE-4: a group name with a comma must not add groups to the comma-separated header.
func TestIdentityHeadersDropGroupsWithCommas(t *testing.T) {
	h := &handler{}
	header := http.Header{}
	h.setIdentityHeaders(header, domain.User{Username: "u"}, []string{"staff", "staff,app-admins", "ops"})
	for _, name := range []string{"Remote-Groups", "X-Nativesso-Groups"} {
		if got := header.Get(name); got != "staff,ops" {
			t.Errorf("%s = %q", name, got)
		}
	}
}

// FE-10: well-known identity headers sent by the client never reach the upstream.
func TestStripIdentityHeadersRemovesCommonTrustedHeaders(t *testing.T) {
	header := http.Header{}
	for _, n := range []string{"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Preferred-Username", "X-Forwarded-Groups", "X-Auth-Request-User", "X-Remote-User", "X-WEBAUTH-USER", "Remote-User", "X-Forwarded-For", "Accept"} {
		header.Set(n, "x")
	}
	stripIdentityHeaders(header)
	if len(header) != 2 || header.Get("X-Forwarded-For") == "" || header.Get("Accept") == "" {
		t.Errorf("remaining headers: %v", header)
	}
}

type outpostEnv struct {
	f       *oidcFixture
	appURL  string // http://localhost:PORT, a different cookie jar entry than the issuer's 127.0.0.1
	appHost string
	groupID string
	app     domain.ProxyApp
}

func newOutpostEnv(t *testing.T, mode, upstream string) *outpostEnv {
	t.Helper()
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	u, _ := url.Parse(f.issuer)
	e := &outpostEnv{f: f, appURL: "http://localhost:" + u.Port(), appHost: "localhost:" + u.Port()}
	if err := f.db.CreateGroup(ctx, admin.ID, "staff", "", ""); err != nil {
		t.Fatal(err)
	}
	groups, _ := f.db.ListGroups(ctx)
	e.groupID = groups[0].ID
	if err := f.db.CreateProxyApp(ctx, admin.ID, domain.ProxyApp{Name: "Wiki", ExternalURL: e.appURL, Mode: mode, UpstreamURL: upstream, RequiredGroupID: e.groupID}, f.issuer, ""); err != nil {
		t.Fatal(err)
	}
	apps, _ := f.db.ListProxyApps(ctx)
	e.app = apps[0]
	f.login()
	return e
}

func (e *outpostEnv) get(rawurl string, header map[string]string) (*http.Response, string) {
	e.f.t.Helper()
	req, _ := http.NewRequest("GET", rawurl, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	return e.f.do(req)
}

// authCall plays the reverse proxy: it forwards the browser's app-host cookie to the auth endpoint.
func (e *outpostEnv) authCall(path string, withCookie bool, extra map[string]string) (*http.Response, string) {
	e.f.t.Helper()
	header := map[string]string{"X-Forwarded-Host": e.appHost, "X-Forwarded-Uri": "/secret?a=1", "Accept": "text/html"}
	for k, v := range extra {
		header[k] = v
	}
	if c := e.outpostCookie(); withCookie && c != "" {
		header["Cookie"] = "nativesso_outpost=" + c
	}
	// use a client without the jar so only the explicitly forwarded cookie is sent
	req, _ := http.NewRequest("GET", e.f.issuer+path, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		e.f.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func (e *outpostEnv) outpostCookie() string {
	u, _ := url.Parse(e.appURL)
	for _, c := range e.f.http.Jar.Cookies(u) {
		if c.Name == "nativesso_outpost" {
			return c.Value
		}
	}
	return ""
}

// signIn runs the browser flow and returns where it ended.
func (e *outpostEnv) signIn(returnPath string) (*http.Response, string) {
	e.f.t.Helper()
	resp, _ := e.get(e.appURL+"/outpost.nativesso/start?rd="+url.QueryEscape(returnPath), nil)
	if resp.StatusCode != http.StatusSeeOther {
		e.f.t.Fatalf("start: %d", resp.StatusCode)
	}
	resp, body := e.get(resp.Header.Get("Location"), nil) // issuer /authorize
	if resp.StatusCode != http.StatusSeeOther {
		return resp, body
	}
	resp, body = e.get(resp.Header.Get("Location"), nil) // app /callback
	return resp, body
}

func TestOutpostForwardAuthFlow(t *testing.T) {
	e := newOutpostEnv(t, "forward", "")
	ctx := context.Background()
	admin, _ := e.f.db.UserByUsername(ctx, "admin")

	// before signing in
	resp, _ := e.authCall("/outpost.nativesso/auth", false, nil)
	want := e.appURL + "/outpost.nativesso/start?rd=%2Fsecret%3Fa%3D1"
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != want {
		t.Errorf("browser redirect: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, _ = e.authCall("/outpost.nativesso/auth/nginx", false, nil); resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Location") != "" {
		t.Errorf("nginx variant: %d", resp.StatusCode)
	}
	if resp, _ = e.authCall("/outpost.nativesso/auth", false, map[string]string{"Accept": "application/json"}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("API client: %d", resp.StatusCode)
	}
	if resp, _ = e.authCall("/outpost.nativesso/auth", false, map[string]string{"X-Forwarded-Host": "unknown.example.com"}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("unknown host: %d", resp.StatusCode)
	}

	// signed in to NativeSSO but not in the required group: refused at authorize
	resp, body := e.signIn("/secret?a=1")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "do not have access") {
		t.Fatalf("non-member: %d %s", resp.StatusCode, body)
	}
	if e.outpostCookie() != "" {
		t.Fatal("a session was issued to a non-member")
	}

	if err := e.f.db.AddGroupMember(ctx, admin.ID, e.groupID, admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	resp, _ = e.signIn("/secret?a=1")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/secret?a=1" {
		t.Fatalf("callback: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if e.outpostCookie() == "" {
		t.Fatal("no application session cookie")
	}

	resp, _ = e.authCall("/outpost.nativesso/auth", true, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-NativeSSO-User") != "admin" || resp.Header.Get("Remote-User") != "admin" || resp.Header.Get("X-NativeSSO-Groups") != "staff" || resp.Header.Get("X-NativeSSO-Email") != "admin@example.com" {
		t.Fatalf("authenticated: %d %v", resp.StatusCode, resp.Header)
	}

	// the token only works for the application it was issued for
	if resp, _ = e.authCall("/outpost.nativesso/auth", true, map[string]string{"X-Forwarded-Host": "unknown.example.com"}); resp.StatusCode == http.StatusOK {
		t.Error("a session worked for an unregistered host")
	}

	// membership is re-checked on every request
	if err := e.f.db.RemoveGroupMember(ctx, admin.ID, e.groupID, admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	if resp, _ = e.authCall("/outpost.nativesso/auth", true, nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("revoked membership: %d", resp.StatusCode)
	}
	_ = e.f.db.AddGroupMember(ctx, admin.ID, e.groupID, admin.ID, "")
	if resp, _ = e.authCall("/outpost.nativesso/auth", true, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("restored membership: %d", resp.StatusCode)
	}

	// sign out ends the session server-side
	cookie := e.outpostCookie()
	e.get(e.appURL+"/outpost.nativesso/sign_out", nil)
	if resp, _ = e.authCall("/outpost.nativesso/auth", false, map[string]string{"Cookie": "nativesso_outpost=" + cookie}); resp.StatusCode == http.StatusOK {
		t.Error("session survived sign-out")
	}

}

func TestOutpostRejectsForgedStateAndReplays(t *testing.T) {
	e := newOutpostEnv(t, "forward", "")
	ctx := context.Background()
	admin, _ := e.f.db.UserByUsername(ctx, "admin")
	_ = e.f.db.AddGroupMember(ctx, admin.ID, e.groupID, admin.ID, "")

	resp, _ := e.get(e.appURL+"/outpost.nativesso/start?rd=%2F", nil)
	authorize := resp.Header.Get("Location")
	resp, _ = e.get(authorize, nil)
	callback := resp.Header.Get("Location")

	// another browser (no state cookie) cannot complete the flow with the code
	other := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", callback, nil)
	r2, err := other.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusBadRequest {
		t.Errorf("callback without state cookie: %d", r2.StatusCode)
	}

	if resp, _ = e.get(callback, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("legitimate callback: %d", resp.StatusCode)
	}
	if resp, _ = e.get(callback, nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("replayed callback: %d", resp.StatusCode)
	}
	// authorize cannot be reused to mint a second code
	if resp, _ = e.get(authorize, nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("reused authorize link: %d", resp.StatusCode)
	}
	// open-redirect attempts fall back to the root
	resp, _ = e.get(e.appURL+"/outpost.nativesso/start?rd=%2F%2Fevil.example%2F", nil)
	state := resp.Header.Get("Location")
	resp, _ = e.get(state, nil)
	if resp, _ = e.get(resp.Header.Get("Location"), nil); resp.Header.Get("Location") != "/" {
		t.Errorf("unsafe rd honoured: %q", resp.Header.Get("Location"))
	}
	// the authorize endpoint exists only on the NativeSSO host
	if resp, _ = e.get(e.appURL+"/outpost.nativesso/authorize?app="+e.app.ID+"&state=x", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("authorize served on the app host: %d", resp.StatusCode)
	}
}

func TestOutpostReverseProxyMode(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookies := []string{}
		for _, c := range r.Cookies() {
			cookies = append(cookies, c.Name)
		}
		json.NewEncoder(w).Encode(map[string]any{"path": r.URL.RequestURI(), "host": r.Host, "user": r.Header.Get("X-NativeSSO-User"), "remote": r.Header.Get("Remote-User"), "groups": r.Header.Get("Remote-Groups"), "cookies": cookies, "xff": r.Header.Get("X-Forwarded-For"), "xfh": r.Header.Get("X-Forwarded-Host")})
	}))
	defer upstream.Close()
	e := newOutpostEnv(t, "proxy", upstream.URL)
	ctx := context.Background()
	admin, _ := e.f.db.UserByUsername(ctx, "admin")
	_ = e.f.db.AddGroupMember(ctx, admin.ID, e.groupID, admin.ID, "")

	// anonymous: browsers are sent to sign in, API clients get 401
	resp, _ := e.get(e.appURL+"/wiki/page?x=1", map[string]string{"Accept": "text/html"})
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != e.appURL+"/outpost.nativesso/start?rd=%2Fwiki%2Fpage%3Fx%3D1" {
		t.Errorf("anonymous browser: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, _ = e.get(e.appURL+"/wiki/page", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("anonymous API: %d", resp.StatusCode)
	}

	resp, _ = e.signIn("/wiki/page?x=1")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign in: %d", resp.StatusCode)
	}

	// spoofed identity headers are replaced and the session cookie is withheld
	resp, body := e.get(e.appURL+"/wiki/page?x=1", map[string]string{"X-NativeSSO-User": "root", "Remote-User": "root", "Cookie": "sid=abc; nativesso_outpost=" + e.outpostCookie()})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxied: %d %s", resp.StatusCode, body)
	}
	var got map[string]any
	_ = json.Unmarshal([]byte(body), &got)
	if got["path"] != "/wiki/page?x=1" || got["user"] != "admin" || got["remote"] != "admin" || got["groups"] != "staff" {
		t.Errorf("upstream saw %v", got)
	}
	if got["host"] != e.appHost {
		t.Errorf("host not preserved: %v", got["host"])
	}
	cookies, _ := got["cookies"].([]any)
	if len(cookies) != 1 || cookies[0] != "sid" {
		t.Errorf("cookies reaching the app: %v", cookies)
	}
	if got["xff"] == "" || got["xfh"] != e.appHost {
		t.Errorf("forwarding headers: %v", got)
	}

	// losing group membership blocks the very next request
	_ = e.f.db.RemoveGroupMember(ctx, admin.ID, e.groupID, admin.ID, "")
	if resp, _ = e.get(e.appURL+"/wiki/page", nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("revoked: %d", resp.StatusCode)
	}
	_ = e.f.db.AddGroupMember(ctx, admin.ID, e.groupID, admin.ID, "")

	// an unreachable upstream is a clean 502, not a crash
	upstream.Close()
	if resp, _ = e.get(e.appURL+"/wiki/page", nil); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("dead upstream: %d", resp.StatusCode)
	}
	// the NativeSSO host itself is never proxied
	if resp, _ = e.get(e.f.issuer+"/health/live", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("issuer host: %d", resp.StatusCode)
	}
}

func TestProxyAppValidation(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	for name, app := range map[string]domain.ProxyApp{
		"path in url":        {Name: "a", ExternalURL: "https://app.example.com/wiki", Mode: "forward"},
		"plain http remote":  {Name: "a", ExternalURL: "http://app.example.com", Mode: "forward"},
		"credentials":        {Name: "a", ExternalURL: "https://u:p@app.example.com", Mode: "forward"},
		"issuer host":        {Name: "a", ExternalURL: f.issuer, Mode: "forward"},
		"proxy w/o upstream": {Name: "a", ExternalURL: "https://app.example.com", Mode: "proxy"},
		"upstream creds":     {Name: "a", ExternalURL: "https://app.example.com", Mode: "proxy", UpstreamURL: "http://u:p@10.0.0.1"},
		"unknown mode":       {Name: "a", ExternalURL: "https://app.example.com", Mode: "magic"},
		"missing group":      {Name: "a", ExternalURL: "https://app.example.com", Mode: "forward", RequiredGroupID: "nope"},
		"long session":       {Name: "a", ExternalURL: "https://app.example.com", Mode: "forward", SessionHours: 9999},
		"no name":            {ExternalURL: "https://app.example.com", Mode: "forward"},
	} {
		if err := f.db.CreateProxyApp(ctx, admin.ID, app, f.issuer, ""); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	ok := domain.ProxyApp{Name: "ok", ExternalURL: "https://App.Example.com/", Mode: "forward"}
	if err := f.db.CreateProxyApp(ctx, admin.ID, ok, f.issuer, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateProxyApp(ctx, admin.ID, domain.ProxyApp{Name: "dup", ExternalURL: "https://app.example.com", Mode: "forward"}, f.issuer, ""); err == nil {
		t.Error("two applications on one host")
	}
	apps, _ := f.db.ListProxyApps(ctx)
	if apps[0].Host != "app.example.com" || apps[0].ExternalURL != "https://App.Example.com" || apps[0].SessionHours != 8 {
		t.Errorf("normalization: %#v", apps[0])
	}
}

func TestSafeNextRejectsOpenRedirects(t *testing.T) {
	for _, bad := range []string{"", "https://evil.example/", "//evil.example/", "/\\evil.example", "/a\\b", "/ok\r\nSet-Cookie: x=1", "/ok\x00", "evil", "javascript:alert(1)"} {
		if got := safeNext(bad); got != "" {
			t.Errorf("safeNext(%q) = %q, want it rejected", bad, got)
		}
	}
	for _, good := range []string{"/", "/wiki/page?x=1&y=2", "/a%20b", "/outpost.nativesso/start?rd=%2Fx"} {
		if got := safeNext(good); got != good {
			t.Errorf("safeNext(%q) = %q", good, got)
		}
	}
}

func TestOutpostStartRawReturnPath(t *testing.T) {
	e := newOutpostEnv(t, "forward", "")
	ctx := context.Background()
	admin, _ := e.f.db.UserByUsername(ctx, "admin")
	_ = e.f.db.AddGroupMember(ctx, admin.ID, e.groupID, admin.ID, "")
	// nginx cannot URL-encode $request_uri, so the target arrives unencoded and contains '&'
	resp, _ := e.get(e.appURL+"/outpost.nativesso/start?rd_raw=/report?year=2026&format=pdf", nil)
	resp, _ = e.get(resp.Header.Get("Location"), nil)
	resp, _ = e.get(resp.Header.Get("Location"), nil)
	if resp.Header.Get("Location") != "/report?year=2026&format=pdf" {
		t.Errorf("the raw return path was cut or altered: %q", resp.Header.Get("Location"))
	}
	// hostile values fall back to the root
	resp, _ = e.get(e.appURL+"/outpost.nativesso/start?rd_raw=//evil.example/x", nil)
	resp, _ = e.get(resp.Header.Get("Location"), nil)
	if resp, _ = e.get(resp.Header.Get("Location"), nil); resp.Header.Get("Location") != "/" {
		t.Errorf("hostile rd_raw honoured: %q", resp.Header.Get("Location"))
	}
}

func TestForwardAuthAcceptsOtherProxyConventions(t *testing.T) {
	e := newOutpostEnv(t, "forward", "")
	ctx := context.Background()
	admin, _ := e.f.db.UserByUsername(ctx, "admin")
	_ = e.f.db.AddGroupMember(ctx, admin.ID, e.groupID, admin.ID, "")
	// ingress-nginx style: the original URL in X-Original-URL, no X-Forwarded-Host
	resp, _ := e.authCall("/outpost.nativesso/auth", false, map[string]string{"X-Forwarded-Host": "", "X-Forwarded-Uri": "", "X-Original-Url": e.appURL + "/deep/page?x=1&y=2"})
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != e.appURL+"/outpost.nativesso/start?rd=%2Fdeep%2Fpage%3Fx%3D1%26y%3D2" {
		t.Errorf("X-Original-URL: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// Envoy style: the original path is appended to the check URL and any method may be used
	resp, _ = e.authCall("/outpost.nativesso/auth/some/original/path?k=v&z=1", false, map[string]string{"X-Forwarded-Uri": ""})
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != e.appURL+"/outpost.nativesso/start?rd=%2Fsome%2Foriginal%2Fpath%3Fk%3Dv%26z%3D1" {
		t.Errorf("appended path: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	req, _ := http.NewRequest("POST", e.f.issuer+"/outpost.nativesso/auth/api/items", nil)
	req.Header.Set("X-Forwarded-Host", e.appHost)
	if r2, err := http.DefaultClient.Do(req); err != nil || r2.StatusCode != http.StatusUnauthorized {
		t.Errorf("POST subrequest: %v", r2)
	}
	// the nginx variant keeps its exact meaning
	if resp, _ = e.authCall("/outpost.nativesso/auth/nginx", false, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("nginx variant: %d", resp.StatusCode)
	}
}

// Z-10: an application session ends with the NativeSSO session that approved it.
func TestOutpostSessionEndsWithTheIdentityProviderSession(t *testing.T) {
	e := newOutpostEnv(t, "forward", "")
	ctx := context.Background()
	admin, _ := e.f.db.UserByUsername(ctx, "admin")
	if err := e.f.db.AddGroupMember(ctx, admin.ID, e.groupID, admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	if resp, _ := e.signIn("/x"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign in: %d", resp.StatusCode)
	}
	if resp, _ := e.authCall("/outpost.nativesso/auth", true, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated: %d", resp.StatusCode)
	}
	// signing out of NativeSSO ends the application session too, though its own expiry is days away
	if resp, _ := e.f.post("/logout", url.Values{}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	if resp, _ := e.authCall("/outpost.nativesso/auth", true, nil); resp.StatusCode == http.StatusOK {
		t.Error("the application session survived the identity provider sign-out")
	}
}

// FE-11: raising an application's sign-in requirement applies to application sessions that are already open.
func TestOutpostSessionIsRecheckedAgainstANewRequirement(t *testing.T) {
	e := newOutpostEnv(t, "forward", "")
	ctx := context.Background()
	admin, _ := e.f.db.UserByUsername(ctx, "admin")
	if err := e.f.db.AddGroupMember(ctx, admin.ID, e.groupID, admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	if resp, _ := e.signIn("/x"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign in: %d", resp.StatusCode)
	}
	if resp, _ := e.authCall("/outpost.nativesso/auth", true, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated: %d", resp.StatusCode)
	}
	if err := e.f.db.SetAppAccessSettings(ctx, admin.ID, domain.AppProxy, e.app.ID, false, domain.AuthPasskey, ""); err != nil {
		t.Fatal(err)
	}
	if resp, _ := e.authCall("/outpost.nativesso/auth", true, nil); resp.StatusCode == http.StatusOK {
		t.Error("an open application session ignored the raised requirement")
	}
}

// C-8: when the proxy appends to a client-supplied X-Forwarded-Host, the proxy's own (last) value counts.
func TestForwardedHostTakesTheProxysValue(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(context.WithValue(r.Context(), trustedPeerKey{}, true))
	r.Header.Set("X-Forwarded-Host", "attacker.example.com, app.example.com")
	if got := forwardedHost(r); got != "app.example.com" {
		t.Errorf("forwardedHost = %q", got)
	}
	r.Header.Set("X-Forwarded-Host", "app.example.com")
	if got := forwardedHost(r); got != "app.example.com" {
		t.Errorf("forwardedHost = %q", got)
	}
}

// A proxied application's own error responses are not NativeSSO's: they are not logged (they can hold user data),
// and they do not use up the client's allowance of rejection lines.
func TestProxiedApplicationErrorsAreNotLogged(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"no such item","owner":"ann@example.com","secret":"UPSTREAM-BODY"}`))
	}))
	defer upstream.Close()
	e := newOutpostEnv(t, "proxy", upstream.URL)
	ctx := context.Background()
	admin, _ := e.f.db.UserByUsername(ctx, "admin")
	_ = e.f.db.AddGroupMember(ctx, admin.ID, e.groupID, admin.ID, "")
	if resp, _ := e.signIn("/"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign in: %d", resp.StatusCode)
	}
	logs := captureLogs(t)
	for i := 0; i < 30; i++ {
		resp, body := e.get(e.appURL+"/api/items/"+strconv.Itoa(i), map[string]string{"Cookie": "nativesso_outpost=" + e.outpostCookie()})
		if resp.StatusCode != http.StatusNotFound || !strings.Contains(body, "UPSTREAM-BODY") {
			t.Fatalf("the application's answer was changed: %d %s", resp.StatusCode, body)
		}
	}
	if out := logs.String(); strings.Contains(out, "UPSTREAM-BODY") || strings.Contains(out, "request rejected") {
		t.Errorf("a proxied application's responses were logged:\n%.400s", out)
	}
}
