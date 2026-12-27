package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"nativesso/internal/clientaddr"
	"nativesso/internal/domain"
)

// M-2: LDAP and RADIUS failures were recorded with ip='service' and never counted toward the
// per-address limits. They now carry the real address and have their own budget.
func TestServiceFailuresAreCountedPerAddressAndDoNotLockTheWebSignIn(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "service-throttle")
	attacker := clientaddr.With(ctx, "198.51.100.9:4000")
	for i := 0; i < maxFailuresPerPair; i++ {
		if _, err := database.Authenticate(attacker, "admin", fmt.Sprint("wrong guess number ", i)); err == nil {
			t.Fatal("a wrong password was accepted")
		}
	}
	// the sixth guess from that address is refused even with the right password
	if _, err := database.Authenticate(attacker, "admin", "correct horse battery staple"); err == nil {
		t.Fatal("the per-address limit did not apply to service logins")
	}
	// the real address is recorded, not the literal 'service'
	var n int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM login_attempts WHERE ip='svc:198.51.100.9'`).Scan(&n); err != nil || n != maxFailuresPerPair {
		t.Fatalf("recorded failures: %d %v", n, err)
	}
	// the owner from elsewhere can still bind, and the web sign-in is not locked by service failures
	if _, err := database.Authenticate(clientaddr.With(ctx, "203.0.113.5:1"), "admin", "correct horse battery staple"); err != nil {
		t.Fatalf("another address was locked out: %v", err)
	}
	if wait, err := database.LoginBlocked(ctx, "admin", "203.0.113.5:1"); err != nil || wait > 0 {
		t.Fatalf("service failures locked the web sign-in: %v %v", wait, err)
	}
	// 20 service failures for the name from many addresses lock the service channel, not the web one
	for i := 0; i < maxFailuresPerUser; i++ {
		database.recordServiceFailure(ctx, "admin", fmt.Sprintf("192.0.2.%d:1", i+1))
	}
	if wait, _ := database.LoginBlocked(ctx, "admin", "203.0.113.77:1"); wait > 0 {
		t.Fatal("a service flood locked the web sign-in of an unfamiliar network")
	}
}

// A-6: sending failures for a known name must not lock the owner out from the networks they use.
func TestPerUserLockDoesNotApplyToAKnownNetwork(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "known-network")
	admin, _ := database.UserByUsername(ctx, "admin")
	if err := database.RecordLoginSuccess(ctx, admin.ID, "admin", "", "192.0.2.10:1", false); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxFailuresPerUser+5; i++ { // an attacker spreads failures over many addresses
		if err := database.RecordLoginFailure(ctx, "admin", fmt.Sprintf("198.51.%d.%d:1", i/200, i%200+1)); err != nil {
			t.Fatal(err)
		}
	}
	if wait, _ := database.LoginBlocked(ctx, "admin", "192.0.2.10:1"); wait > 0 {
		t.Error("the owner was locked out of a network they have used")
	}
	if wait, _ := database.LoginBlocked(ctx, "admin", "203.0.113.200:1"); wait <= 0 {
		t.Error("an unfamiliar network was not subject to the per-user limit")
	}
	var audited int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE event_type='auth.account_under_attack'`).Scan(&audited); err != nil || audited != 1 {
		t.Errorf("the attack was audited %d times, want once: %v", audited, err)
	}
}

// A-10: one IPv6 /64 is one client.
func TestIPv6AddressesOfOneSubnetShareTheLimits(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "ipv6-throttle")
	for i := 0; i < maxFailuresPerIP; i++ {
		_ = database.RecordLoginFailure(ctx, fmt.Sprint("victim", i), fmt.Sprintf("[2001:db8:1:2:%x::1]:1", i+1))
	}
	if wait, _ := database.LoginBlocked(ctx, "anyone", "[2001:db8:1:2:ffff::9]:1"); wait <= 0 {
		t.Error("addresses of one /64 escaped the per-address limit")
	}
	if wait, _ := database.LoginBlocked(ctx, "anyone", "[2001:db8:9:9::1]:1"); wait > 0 {
		t.Error("an unrelated network was limited")
	}
}

// A-9 and A-14: signing out other sessions also ends OIDC and API tokens; a reset link dies with an email change.
func TestRevokeOthersEndsTokensAndEmailChangeEndsResetLinks(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "revoke-others")
	admin, _ := database.UserByUsername(ctx, "admin")
	current, _, err := database.CreateSession(ctx, admin.ID, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.CreateSession(ctx, admin.ID, time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.CreateUserAPIToken(ctx, admin.ID, "ci", time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	var tokens int
	database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_api_tokens`).Scan(&tokens)
	if tokens != 1 {
		t.Fatalf("precondition: %d API tokens", tokens)
	}
	if n, err := database.RevokeOtherSessions(ctx, admin.ID, current, ""); err != nil || n != 1 {
		t.Fatalf("revoke others: %d %v", n, err)
	}
	database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_api_tokens`).Scan(&tokens)
	if tokens != 0 {
		t.Error("an API token survived sign out everywhere else")
	}
	if _, err = database.Session(ctx, current); err != nil {
		t.Error("the current session was ended")
	}
	// A-14
	if _, err = database.db.ExecContext(ctx, database.query(`INSERT INTO password_reset_tokens(token_hash,user_id,expires_at) VALUES($1,$2,$3)`), []byte{1}, admin.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = database.UpdateUserProfile(ctx, admin.ID, admin.ID, "new-address@example.com", "Admin", ""); err != nil {
		t.Fatal(err)
	}
	var links int
	database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM password_reset_tokens`).Scan(&links)
	if links != 0 {
		t.Error("a reset link survived an email change")
	}
}

// S-8: presenting an already redeemed authorization code revokes the tokens it produced.
func TestReusedAuthorizationCodeRevokesItsTokens(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "code-reuse")
	admin, _ := database.UserByUsername(ctx, "admin")
	client, _, err := database.CreateOIDCClient(ctx, admin.ID, "Example", []string{"https://client.example/callback"}, true, "")
	if err != nil {
		t.Fatal(err)
	}
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	code, err := database.CreateAuthorizationCode(ctx, admin.ID, client.ID, client.RedirectURIs[0], "openid offline_access", "n", challenge, time.Now(), domain.Assurance{})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := database.ConsumeAuthorizationCode(ctx, code, client.ID, client.RedirectURIs[0], verifier)
	if err != nil {
		t.Fatal(err)
	}
	access, _, err := database.IssueOIDCTokens(ctx, admin.ID, client.ID, grant.Scope, time.Now(), domain.Assurance{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.UserByAccessToken(ctx, access); err != nil {
		t.Fatalf("precondition: the token should work: %v", err)
	}
	if _, err = database.ConsumeAuthorizationCode(ctx, code, client.ID, client.RedirectURIs[0], verifier); err == nil {
		t.Fatal("the code was accepted twice")
	}
	if _, _, err = database.UserByAccessToken(ctx, access); err == nil {
		t.Error("the access token issued from a replayed code still works")
	}
}

// C-5: the owner-only permission is applied to a file: URL with an empty authority too.
func TestSQLiteFileURLFormsAreRestricted(t *testing.T) {
	dir := t.TempDir()
	for name, url := range map[string]string{"plain": "file:" + dir + "/a.db", "authority": "file://" + dir + "/b.db", "query": "file:" + dir + "/c.db?cache=shared"} {
		path := dir + "/" + map[string]string{"plain": "a.db", "authority": "b.db", "query": "c.db"}[name]
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		restrictSQLiteFiles(url)
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v %v", name, info.Mode().Perm(), err)
		}
	}
}

// A-15: raising a session's assurance gives it a new token and CSRF token.
func TestRotateSessionKeepsTheSessionAndRetiresTheOldToken(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "rotate-session")
	admin, _ := database.UserByUsername(ctx, "admin")
	old, oldCSRF, err := database.CreateSession(ctx, admin.ID, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = database.MarkSessionMFA(ctx, old, "totp", ""); err != nil {
		t.Fatal(err)
	}
	next, csrf, err := database.RotateSession(ctx, old)
	if err != nil || next == old || csrf == oldCSRF {
		t.Fatalf("rotate: %v", err)
	}
	if _, err = database.Session(ctx, old); err == nil {
		t.Error("the old token still works")
	}
	session, err := database.Session(ctx, next)
	if err != nil || session.User.ID != admin.ID || session.MFAAt == nil || session.CSRFToken != csrf {
		t.Fatalf("the rotated session lost its state: %+v %v", session, err)
	}
	if _, _, err = database.RotateSession(ctx, old); err == nil {
		t.Error("an already rotated token was rotated again")
	}
}

// R-5: configured destinations that the egress filter now refuses are found, so the server can warn about them.
func TestPrivateEgressTargetsAreListed(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "egress-targets")
	admin, _ := database.UserByUsername(ctx, "admin")
	if err := database.CreateSCIMSource(ctx, admin.ID, "Local", "http://127.0.0.1:9000/scim/v2", "token-token-token", ""); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSCIMSource(ctx, admin.ID, "Public", "https://scim.example.com/v2", "token-token-token", ""); err != nil {
		t.Fatal(err)
	}
	got := database.PrivateEgressTargets(ctx)
	if len(got) != 1 || !strings.Contains(got[0], "Local") {
		t.Errorf("targets: %v", got)
	}
}

// R-7: origins of proxy logins that were never completed are removed with the expired login.
func TestCleanupRemovesOriginsOfAbandonedProxyLogins(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "proxy-origin-cleanup")
	if _, err := database.db.ExecContext(ctx, database.query(`INSERT INTO proxy_login_origin(state_hash,idp_session_hash) VALUES($1,$2)`), []byte{0x0a}, []byte{0x0b}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.runCleanup(ctx, 30); err != nil {
		t.Fatal(err)
	}
	var n int
	database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM proxy_login_origin`).Scan(&n)
	if n != 0 {
		t.Errorf("%d abandoned origins left", n)
	}
}

// R-11: PostgreSQL cannot type a parameter that the statement does not otherwise use (or one used only in
// "$1=$1"), so every cleanup statement either uses $1 in a typed comparison or has no argument at all.
func TestCleanupStatementsBindOnlyWhatTheyUse(t *testing.T) {
	now := time.Now()
	for _, st := range cleanupStatements(now, now) {
		hasPlaceholder := strings.Contains(st.sql, "$")
		switch {
		case st.arg == nil && hasPlaceholder:
			t.Errorf("a statement without an argument has a placeholder: %s", st.sql)
		case st.arg != nil && !strings.Contains(st.sql, "<$1") && !strings.Contains(st.sql, "<=$1"):
			t.Errorf("an argument is bound but not compared with a column: %s", st.sql)
		case strings.Contains(st.sql, "$1=$1"):
			t.Errorf("an untyped self-comparison: %s", st.sql)
		}
	}
}

// R-16: the startup warning lists every destination the egress filter refuses.
func TestPrivateEgressWarningMatchesTheFilter(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "egress-warning")
	hosts := map[string]bool{
		"http://[::ffff:127.0.0.1]:9/scim": true, "http://169.254.169.254/scim": true, "http://0.0.0.0:9/scim": true,
		"http://[64:ff9b::a00:1]/scim": true, "http://localhost:9/scim": true, "http://10.1.2.3/scim": true, "http://[fe80::1]/scim": true,
		"https://scim.example.com/scim": false,
	}
	i := 0
	for url := range hosts {
		i++
		// inserted directly: the form validation would already refuse most of these, but older rows can hold any of them
		if _, err := database.db.ExecContext(ctx, database.query(`INSERT INTO scim_sources(id,name,base_url,token) VALUES($1,$2,$3,'t')`), "id"+string(rune('a'+i)), "s"+string(rune('a'+i)), url); err != nil {
			t.Fatalf("%s: %v", url, err)
		}
	}
	got := strings.Join(database.PrivateEgressTargets(ctx), "\n")
	for url, refused := range hosts {
		host := strings.TrimPrefix(strings.TrimPrefix(url, "http://"), "https://")
		host = host[:strings.Index(host, "/")]
		if refused != strings.Contains(got, host) {
			t.Errorf("%s: refused=%v but listed=%v\n%s", url, refused, strings.Contains(got, host), got)
		}
	}
}

// A-17: a password check takes at least the timing floor, however quickly the answer is known.
func TestPasswordChecksTakeAtLeastTheTimingFloor(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "timing-floor")
	database.SetTimingFloor(300 * time.Millisecond)
	for name, run := range map[string]func(){
		"an unknown user":  func() { database.AuthenticateInteractive(ctx, "nobody-at-all", "whatever password") },
		"a wrong password": func() { database.AuthenticateInteractive(ctx, "admin", "wrong password entirely") },
		"the right one":    func() { database.AuthenticateInteractive(ctx, "admin", "correct horse battery staple") },
		"a service bind":   func() { database.Authenticate(ctx, "admin", "correct horse battery staple") },
		"a disabled floor": func() {},
	} {
		start := time.Now()
		run()
		took := time.Since(start)
		if name == "a disabled floor" {
			continue
		}
		if took < 290*time.Millisecond {
			t.Errorf("%s was answered in %v, below the floor", name, took)
		}
	}
	database.SetTimingFloor(0)
	start := time.Now()
	database.AuthenticateInteractive(ctx, "nobody-at-all", "whatever password")
	if time.Since(start) > 280*time.Millisecond {
		t.Error("with the floor off a check was still delayed")
	}
}

// AU-2: submitted usernames shaped like internal keys must not fill a user's second-factor budget.
func TestSubmittedUsernamesCannotLockSecondFactor(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "au2-mfa-key")
	for i := 0; i < 3*maxSecondFactorFailures; i++ {
		_ = database.RecordLoginFailure(ctx, "mfa:victim-id", fmt.Sprintf("198.51.100.%d:1", i+1))
	}
	if blocked, err := database.secondFactorBlocked(ctx, "victim-id"); err != nil || blocked {
		t.Fatalf("anonymous rows locked the second factor: %v %v", blocked, err)
	}
	for i := 0; i < maxSecondFactorFailures; i++ {
		_, _ = database.db.ExecContext(ctx, database.query(`INSERT INTO login_attempts(username,user_id,ip,success,occurred_at) VALUES($1,'victim-id','mfa',false,$2)`), MFAAttemptKey("victim-id"), time.Now().UTC())
	}
	if blocked, _ := database.secondFactorBlocked(ctx, "victim-id"); !blocked {
		t.Fatal("real failures no longer lock")
	}
}
