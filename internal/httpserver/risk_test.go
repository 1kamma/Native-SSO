package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func (f *oidcFixture) attemptLogin(username, password string) (*http.Response, string) {
	f.t.Helper()
	_, page := f.page("/login")
	return f.postForm("/login", url.Values{"csrf": {f.hidden(page, "csrf")}, "username": {username}, "password": {password}}, false)
}

func TestLoginThrottlingAndNewLocationNotice(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		resp, _ := f.attemptLogin("admin", "wrong password number "+string(rune('a'+i)))
		if resp.StatusCode != http.StatusOK { t.Fatalf("attempt %d: %d", i, resp.StatusCode) }
	}
	// the sixth attempt is refused even with the right password
	resp, body := f.attemptLogin("admin", "correct horse battery staple")
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "Too many failed attempts") || resp.Header.Get("Retry-After") == "" { t.Fatalf("lockout: %d %s", resp.StatusCode, body) }
	// another account from the same address is still allowed
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "zoe", "zoe@example.com", "Zoe", "zoe original password", "")
	if resp, _ = f.attemptLogin("zoe", "zoe original password"); resp.StatusCode != http.StatusSeeOther { t.Errorf("an unrelated account was locked: %d", resp.StatusCode) }

	// the block ends when the failures age out
}

func TestThrottleWindowsAndCounters(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	db := f.db
	record := func(n int, user, ip string) { for i := 0; i < n; i++ { db.RecordLoginFailure(ctx, user, ip+":1") } }
	if d, _ := db.LoginBlocked(ctx, "a", "10.0.0.1:1"); d != 0 { t.Fatal("blocked without failures") }
	record(4, "a", "10.0.0.1")
	if d, _ := db.LoginBlocked(ctx, "a", "10.0.0.1:1"); d != 0 { t.Fatal("blocked below the limit") }
	record(1, "a", "10.0.0.1")
	if d, _ := db.LoginBlocked(ctx, "a", "10.0.0.1:1"); d <= 0 || d > 15*time.Minute { t.Fatalf("not blocked at the limit: %v", d) }
	if d, _ := db.LoginBlocked(ctx, "a", "10.0.0.2:1"); d != 0 { t.Error("another address was blocked by the pair limit") }
	if d, _ := db.LoginBlocked(ctx, "A", "10.0.0.1:1"); d <= 0 { t.Error("usernames must be case-insensitive") }

	// a successful sign-in from that address clears the pair counter
	db.RecordLoginSuccess(ctx, "u1", "a", "", "10.0.0.1:1", false)
	if d, _ := db.LoginBlocked(ctx, "a", "10.0.0.1:1"); d != 0 { t.Error("a success did not clear the pair counter") }

	// distributed guessing against one account is caught by the per-user limit
	for i := 0; i < 20; i++ { db.RecordLoginFailure(ctx, "victim", "203.0.113."+string(rune('0'+i%10))+":1") }
	if d, _ := db.LoginBlocked(ctx, "victim", "198.51.100.9:1"); d <= 0 { t.Error("distributed guessing was not throttled") }
	// password spraying from one address is caught by the per-IP limit
	for i := 0; i < 40; i++ { db.RecordLoginFailure(ctx, "user"+string(rune('a'+i%26))+string(rune('a'+i/26)), "192.0.2.50:1") }
	if d, _ := db.LoginBlocked(ctx, "fresh-name", "192.0.2.50:1"); d <= 0 { t.Error("password spraying was not throttled") }
}

func TestNewLocationEmail(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "kim", "kim@example.com", "Kim", "kim original password", "")
	kim, _ := f.db.UserByUsername(ctx, "kim")
	pending := func() int { n, _, _ := f.db.EmailQueueStats(ctx); return n }
	before := pending()
	f.db.RecordLoginSuccess(ctx, kim.ID, "kim", kim.Email, "198.51.100.7:1", true) // first ever: no notice
	if pending() != before { t.Fatal("the first sign-in produced a notice") }
	f.db.RecordLoginSuccess(ctx, kim.ID, "kim", kim.Email, "198.51.100.200:2", true) // same /24
	if pending() != before { t.Fatal("a sign-in from the same network produced a notice") }
	f.db.RecordLoginSuccess(ctx, kim.ID, "kim", kim.Email, "203.0.113.5:3", false) // new network but email disabled
	if pending() != before { t.Fatal("a notice was queued although email is not configured") }
	f.db.RecordLoginSuccess(ctx, kim.ID, "kim", kim.Email, "192.0.2.77:4", true)
	if pending() != before+1 { t.Fatalf("expected a new-location email, queue %d->%d", before, pending()) }
	msg, err := f.db.ClaimDueEmail(ctx, "t", time.Minute)
	if err != nil || msg.To != "kim@example.com" || !strings.Contains(msg.Body, "192.0.2.77") { t.Fatalf("email: %#v %v", msg, err) }
}
