package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The access test shows the claims, attributes or headers the application receives, with the values a sign-in uses.
func TestAccessTestShowsReleasedData(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.login()
	test := func(app, scope string) string {
		t.Helper()
		q := url.Values{"test_user": {admin.ID}, "test_app": {app}}
		if scope != "" {
			q.Set("test_scope", scope)
		}
		resp, pg := f.page("/admin/access?" + q.Encode())
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("access test %s: %d", app, resp.StatusCode)
		}
		i := strings.Index(pg, `class="release-preview"`)
		if i < 0 {
			t.Fatalf("no released data shown for %s", app)
		}
		return pg[i:]
	}

	// OIDC: the claims for the application's allowed scopes, email_verified included.
	got := test("oidc:"+f.clientID, "")
	for _, want := range []string{"<code>sub</code>", admin.ID, "<code>email</code>", "admin@example.com", "<code>email_verified</code>", "<code>false</code>", "<code>preferred_username</code>", "Vaultwarden"} {
		if !strings.Contains(got, want) {
			t.Errorf("OIDC preview lacks %q", want)
		}
	}
	// Verifying the address shows at once; a narrower scope drops the email claims.
	if err := f.db.SetUserEmailVerified(ctx, "", admin.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	if got = test("oidc:"+f.clientID, ""); !strings.Contains(got, "<code>true</code>") {
		t.Error("email_verified=true not shown after verifying")
	}
	if got = test("oidc:"+f.clientID, "openid"); strings.Contains(got, "<code>email</code>") || !strings.Contains(got, "<code>sub</code>") {
		t.Error("scope openid alone still shows the email claim")
	}

	// SAML: NameID and the default attributes.
	if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, "urn:preview", "Preview SP", "https://sp.example.com/acs", "email", ""); err != nil {
		t.Fatal(err)
	}
	sps, _ := f.db.ListSAMLServiceProviders(ctx)
	var spID string
	for _, sp := range sps {
		if sp.EntityID == "urn:preview" {
			spID = sp.ID
		}
	}
	got = test("saml:"+spID, "")
	for _, want := range []string{"NameID", "emailAddress", "admin@example.com", "<code>uid</code>", "<code>email</code>"} {
		if !strings.Contains(got, want) {
			t.Errorf("SAML preview lacks %q", want)
		}
	}
}
