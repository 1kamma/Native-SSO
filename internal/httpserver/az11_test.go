package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"nativesso/internal/domain"
)

func TestTokenFreshnessCapsTheLifetime(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	at := func(ago time.Duration) domain.Session { m := now.Add(-ago); return domain.Session{MFAAt: &m} }
	policy := domain.AuthenticationDecision{RequireMFA: true, MaxAgeMinutes: 30}

	if _, applies := tokenFreshness(domain.AuthenticationDecision{}, at(0), now); applies {
		t.Error("a user without a policy is capped")
	}
	if _, applies := tokenFreshness(domain.AuthenticationDecision{RequireMFA: true}, at(0), now); applies {
		t.Error("a policy without a max age is capped")
	}
	remaining, applies := tokenFreshness(policy, at(10*time.Minute), now)
	if !applies || remaining != 20*time.Minute {
		t.Fatalf("remaining %v %v", remaining, applies)
	}
	if got, short, err := cappedTokenLifetime(24*time.Hour, remaining); err != nil || !short || got != 20*time.Minute {
		t.Errorf("long request: %v %v %v", got, short, err)
	}
	if got, short, err := cappedTokenLifetime(15*time.Minute, remaining); err != nil || short || got != 15*time.Minute {
		t.Errorf("short request: %v %v %v", got, short, err)
	}
	// stale, exhausted or never stepped up: step-up is needed first
	for name, session := range map[string]domain.Session{"expired": at(45 * time.Minute), "never": {}, "nearly gone": at(27 * time.Minute)} {
		remaining, applies = tokenFreshness(policy, session, now)
		if !applies {
			t.Fatalf("%s: policy not applied", name)
		}
		if _, _, err := cappedTokenLifetime(time.Hour, remaining); err == nil {
			t.Errorf("%s: a token was allowed", name)
		}
	}
}

func TestPersonalTokenLifetimeFollowsTheAdminPolicy(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.login()
	_, page := f.page("/account/api")
	csrf := f.hidden(page, "csrf")
	create := func(lifetime string) (*http.Response, string) {
		return f.postForm("/account/api/tokens", url.Values{"csrf": {csrf}, "lifetime": {lifetime}, "verification": {"correct horse battery staple"}}, false)
	}
	count := func() int { tokens, _ := f.db.ListUserAPITokens(ctx, admin.ID); return len(tokens) }
	expiry := func() time.Duration {
		tokens, _ := f.db.ListUserAPITokens(ctx, admin.ID)
		if len(tokens) == 0 {
			t.Fatal("no token")
		}
		return time.Until(tokens[0].ExpiresAt)
	}

	// no policy: today's limits
	if resp, _ := create("24h"); resp.StatusCode != http.StatusOK {
		t.Fatalf("no policy: %d", resp.StatusCode)
	}
	if d := expiry(); d < 23*time.Hour+50*time.Minute {
		t.Errorf("no policy expiry %v", d)
	}

	// a policy with a short MFA age: the session has to have stepped up, then the token is capped
	if _, err := f.db.CreateAuthenticationPolicy(ctx, admin.ID, domain.AuthenticationPolicy{Name: "Admins", Priority: 1, Context: "admin", SubjectKind: "administrator", MaxAgeMinutes: 10}, ""); err != nil {
		t.Fatal(err)
	}
	if resp, _ := create("1h"); resp.StatusCode != http.StatusPreconditionRequired || count() != 1 {
		t.Errorf("without step-up: %d, %d tokens", resp.StatusCode, count())
	}
	for _, c := range f.http.Jar.Cookies(mustURL(f.issuer)) {
		if c.Name == "nativesso_session" {
			if err := f.db.MarkSessionMFA(ctx, c.Value, "totp", ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	resp, body := create("24h")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "shorter than you asked for") {
		t.Fatalf("capped create: %d", resp.StatusCode)
	}
	if d := expiry(); d > 10*time.Minute || d < 9*time.Minute {
		t.Errorf("capped expiry %v", d)
	}
	if _, form := f.page("/account/api"); !strings.Contains(form, "keeps your multifactor sign-in fresh until") {
		t.Error("the page does not explain the cap")
	}
	// a window too short to be worth a token needs a fresh step-up
	policies, _ := f.db.ListAuthenticationPolicies(ctx)
	for _, p := range policies {
		_ = f.db.SetAuthenticationPolicyActive(ctx, admin.ID, p.ID, false, "")
	}
	if _, err := f.db.CreateAuthenticationPolicy(ctx, admin.ID, domain.AuthenticationPolicy{Name: "Tight", Priority: 1, Context: "admin", SubjectKind: "administrator", MaxAgeMinutes: 1}, ""); err != nil {
		t.Fatal(err)
	}
	before := count()
	if resp, _ = create("1h"); resp.StatusCode != http.StatusPreconditionRequired || count() != before {
		t.Errorf("tight window: %d", resp.StatusCode)
	}
}

func TestServiceAccountTokensIgnoreTheMFAWindow(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	token := f.scimToken("robot", "users.read")
	if _, err := f.db.CreateAuthenticationPolicy(ctx, admin.ID, domain.AuthenticationPolicy{Name: "Admins", Priority: 1, Context: "admin", SubjectKind: "administrator", MaxAgeMinutes: 1}, ""); err != nil {
		t.Fatal(err)
	}
	if r, got := f.api(token, "GET", "/whoami", ""); r.StatusCode != http.StatusOK || got["type"] != "service_account" {
		t.Errorf("service account: %d %v", r.StatusCode, got)
	}
}

func TestPersonalTokenStopsWorkingWhenItsCredentialsChange(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	mk := func(name string) (string, string) {
		if err := f.db.CreateUser(ctx, admin.ID, name, name+"@example.com", name, "correct horse battery 9", ""); err != nil {
			t.Fatal(err)
		}
		u, _ := f.db.UserByUsername(ctx, name)
		_, token, err := f.db.CreateUserAPIToken(ctx, u.ID, "", time.Hour, "")
		if err != nil {
			t.Fatal(err)
		}
		return u.ID, token
	}
	works := func(token string) bool {
		r, _ := f.api(token, "GET", "/whoami", "")
		return r.StatusCode == http.StatusOK
	}

	id, token := mk("pat")
	if !works(token) {
		t.Fatal("token does not work")
	}
	if err := f.db.SetUserPassword(ctx, admin.ID, id, "another correct horse 9", ""); err != nil || works(token) {
		t.Errorf("after a password change: %v", err)
	}
	id, token = mk("olive")
	if err := f.db.SetUserActive(ctx, admin.ID, id, false, ""); err != nil || works(token) {
		t.Errorf("after disabling: %v", err)
	}
	id, token = mk("dora")
	_ = f.db.SetUserAdmin(ctx, admin.ID, id, true, "")
	_, token = func() (any, string) {
		_, tok, _ := f.db.CreateUserAPIToken(ctx, id, "", time.Hour, "")
		return nil, tok
	}()
	if err := f.db.SetUserAdmin(ctx, admin.ID, id, false, ""); err != nil || works(token) {
		t.Errorf("after demotion: %v", err)
	}
}
