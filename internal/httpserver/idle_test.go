package httpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"nativesso/internal/config"
	"nativesso/internal/domain"
	"nativesso/internal/testdb"
)

// idleClock lets a test declare the session idle past its timeout.
type idleClock struct {
	Backend
	expired bool
	touches int
}

func (b *idleClock) TouchSessionIdle(ctx context.Context, token string, minutes int) (bool, error) {
	b.touches++
	if b.expired {
		_ = b.Backend.DeleteSession(ctx, token)
		return false, nil
	}
	return b.Backend.TouchSessionIdle(ctx, token, minutes)
}

func (b *idleClock) SessionIdleRemaining(ctx context.Context, token string, minutes int) (time.Duration, bool, error) {
	if b.expired {
		_ = b.Backend.DeleteSession(ctx, token)
		return 0, false, nil
	}
	return b.Backend.SessionIdleRemaining(ctx, token, minutes)
}

func newIdleFixture(t *testing.T) (*oidcFixture, *idleClock) {
	t.Helper()
	ctx := context.Background()
	database := testdb.Open(t)
	if err := database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateInitialAdmin(ctx, "admin", "admin@example.com", "Administrator", "correct horse battery staple", ""); err != nil {
		t.Fatal(err)
	}
	admin, _ := database.UserByUsername(ctx, "admin")
	if err := database.SaveSessionSettings(ctx, admin.ID, domain.SessionSettings{SessionLifetimeMinutes: 720, IdleTimeoutMinutes: 15}, ""); err != nil {
		t.Fatal(err)
	}
	clock := &idleClock{Backend: database}
	f := &oidcFixture{t: t, db: database}
	f.server = httptest.NewServer(New(config.Config{Issuer: "http://placeholder", DatabaseDriver: "sqlite"}, clock))
	t.Cleanup(f.server.Close)
	f.issuer = f.server.URL
	jar, _ := cookiejar.New(nil)
	f.http = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	f.login()
	return f, clock
}

var idleTokens = map[*oidcFixture]string{}

// idleToken returns the session's CSRF token, which the page script sends as a header. It is fetched once, before
// a test starts counting activity, because loading a page is itself activity.
func idleToken(f *oidcFixture) string {
	if idleTokens[f] == "" {
		_, pg := f.page("/account/security")
		idleTokens[f] = f.hidden(pg, "csrf")
	}
	return idleTokens[f]
}

func idleReply(t *testing.T, f *oidcFixture, method, path string) map[string]any {
	t.Helper()
	req, _ := http.NewRequest(method, f.issuer+path, nil)
	if method == "POST" {
		req.Header.Set("X-CSRF-Token", idleToken(f))
	}
	resp, body := f.do(req)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%s %s: %d %q", method, path, resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	var reply map[string]any
	if err := json.Unmarshal([]byte(body), &reply); err != nil {
		t.Fatalf("%s: %v %q", path, err, body)
	}
	return reply
}

func TestIdleSignOut(t *testing.T) {
	f, clock := newIdleFixture(t)
	idleToken(f)

	// An active session reports the time left; asking does not count as activity.
	before := clock.touches
	reply := idleReply(t, f, "GET", "/session/idle")
	if reply["active"] != true || reply["remaining_seconds"].(float64) <= 0 || reply["remaining_seconds"].(float64) > 15*60 {
		t.Fatalf("active session: %v", reply)
	}
	if clock.touches != before {
		t.Error("the idle status check reset the idle clock")
	}

	// Activity on a quiet page is reported and resets the clock.
	if reply = idleReply(t, f, "POST", "/session/activity"); reply["active"] != true || clock.touches != before+1 {
		t.Errorf("activity: %v touches=%d", reply, clock.touches-before)
	}

	// Past the timeout the status check ends the session.
	clock.expired = true
	if reply = idleReply(t, f, "GET", "/session/idle"); reply["active"] != false {
		t.Fatalf("expired session still active: %v", reply)
	}
	u, _ := url.Parse(f.issuer)
	cookies := map[string]string{}
	for _, c := range f.http.Jar.Cookies(u) {
		cookies[c.Name] = c.Value
	}
	if _, ok := cookies["nativesso_session"]; ok {
		t.Error("session cookie kept after idle sign-out")
	}
	if !strings.Contains(cookies["flash"], "without+activity") {
		t.Errorf("no sign-out explanation: %q", cookies["flash"])
	}

	// Going back to a signed-in page now leads to sign-in.
	clock.expired = false
	if resp, _ := f.page("/admin/applications"); resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/login") {
		t.Errorf("signed-in page after idle sign-out: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if reply = idleReply(t, f, "GET", "/session/idle"); reply["active"] != false {
		t.Errorf("no session reported active: %v", reply)
	}
}

// A request after the timeout (with scripts off, or an old tab) also ends the
// session and explains why on the sign-in page.
func TestIdleExpiryOnRequest(t *testing.T) {
	f, clock := newIdleFixture(t)
	clock.expired = true
	resp, _ := f.page("/admin/applications")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/login") {
		t.Fatalf("expired request: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	explained := false
	for _, c := range resp.Cookies() {
		explained = explained || (c.Name == "flash" && strings.Contains(c.Value, "without+activity"))
	}
	if !explained {
		t.Error("no sign-out explanation")
	}
}

// A-16: a page on another site cannot keep a session alive by posting activity without the CSRF header.
func TestSessionActivityNeedsTheCSRFHeader(t *testing.T) {
	f, clock := newIdleFixture(t)
	before := clock.touches
	req, _ := http.NewRequest("POST", f.issuer+"/session/activity", nil)
	if resp, _ := f.do(req); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("activity without the header: %d", resp.StatusCode)
	}
	if clock.touches != before {
		t.Error("a forged activity report reset the idle clock")
	}
}
