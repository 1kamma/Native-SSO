package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestACSRegistered(t *testing.T) {
	registered := []string{"https://sp.example.com/saml/acs", "https://other.example.com:8443/acs?tenant=1"}
	for requested, want := range map[string]bool{
		"https://sp.example.com/saml/acs":             true,
		"https://SP.Example.com/saml/acs":             true,
		"HTTPS://sp.example.com:443/saml/acs":         true,
		"https://other.example.com:8443/acs?tenant=1": true,
		"https://sp.example.com/saml/acs/":            false, // a different path
		"https://sp.example.com/SAML/acs":             false,
		"http://sp.example.com/saml/acs":              false,
		"https://sp.example.com:8443/saml/acs":        false,
		"https://other.example.com:8443/acs?tenant=2": false,
		"https://evil.example/saml/acs":               false,
		"https://sp.example.com/saml/acs#x":           false,
	} {
		if got := acsRegistered(registered, requested); got != want {
			t.Errorf("%s: got %v, want %v", requested, got, want)
		}
	}
}

// A mismatch names the requested and the registered ACS URLs, so the
// administrator can see what to fix.
func TestSAMLACSMismatchExplainsItself(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, spEntity, "Example SP", spACS, "email", ""); err != nil {
		t.Fatal(err)
	}
	f.publishTestApp("saml")
	f.login()
	sso := func(acs string) (*http.Response, string) {
		return f.page("/saml/sso?" + url.Values{"SAMLRequest": {authnRequest("_r1", spEntity, acs, true)}}.Encode())
	}
	if resp, body := sso("https://SP.EXAMPLE.COM:443/acs"); resp.StatusCode != http.StatusOK || !strings.Contains(body, `action="https://SP.EXAMPLE.COM:443/acs"`) {
		t.Errorf("same address in another form was refused: %d", resp.StatusCode)
	}
	resp, body := sso(spACS + "/")
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, spACS+"/") || !strings.Contains(body, "Registered ACS URLs:\n  "+spACS) {
		t.Errorf("mismatch not explained: %d %q", resp.StatusCode, body)
	}
}

func TestACSWildcards(t *testing.T) {
	registered := []string{"https://monitor.example.com/*", "https://app.example.com/sso/*/acs"}
	for requested, want := range map[string]bool{
		"https://monitor.example.com/index_sso.php?acs":  true,
		"https://monitor.example.com/":                   true,
		"https://MONITOR.example.com:443/a/b?c=d":        true,
		"https://app.example.com/sso/tenant-1/acs":       true,
		"https://app.example.com/sso/a/b/acs":            true,
		"https://app.example.com/sso/tenant-1/acs/extra": false,
		"http://monitor.example.com/index_sso.php?acs":   false, // a wildcard never changes the scheme
		"https://monitor.example.com:8443/x":             false, // nor the port
		"https://evil.example.com/x":                     false,
		"https://monitor.example.com.evil.example/x":     false,
		"https://monitor.example.com/*":                  false, // the request itself must be a real URL
	} {
		if got := acsRegistered(registered, requested); got != want {
			t.Errorf("%s: got %v, want %v", requested, got, want)
		}
	}
	for _, c := range []struct {
		pattern, value string
		want           bool
	}{
		{"/a*", "/abca", true}, {"/a*a", "/abca", true}, {"/a*b*a", "/abca", true},
		{"/a*b*c", "/abca", false}, {"/x*", "/abca", false}, {"/a*a", "/a", false}, {"/*", "/", true},
	} {
		if got := globMatch(c.pattern, c.value); got != c.want {
			t.Errorf("globMatch(%q, %q) = %v", c.pattern, c.value, got)
		}
	}
}

// Wildcards are accepted only in the path and query; a provider with only
// patterns must name its ACS URL in each request.
func TestSAMLWildcardRegistration(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	t.Setenv("NATIVESSO_ALLOW_WILDCARD_ACS", "")
	if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, "urn:default", "Test", "https://sp.example.com/*", "email", ""); err == nil {
		t.Fatal("default accepted wildcard")
	}
	t.Setenv("NATIVESSO_ALLOW_WILDCARD_ACS", "true")
	for _, bad := range []string{"https://*.example.com/acs", "https://sp.example.com*/acs", "https://*/acs", "https://sp.example.com/acs#*"} {
		if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, "urn:bad:"+bad, "Bad", bad, "email", ""); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, spEntity, "Zabbix", "https://sp.example.com/*", "email", ""); err != nil {
		t.Fatal(err)
	}
	f.publishTestApp("saml")
	f.login()
	sso := func(acs string) (*http.Response, string) {
		return f.page("/saml/sso?" + url.Values{"SAMLRequest": {authnRequest("_w1", spEntity, acs, true)}}.Encode())
	}
	if resp, body := sso("https://sp.example.com/index_sso.php?acs"); resp.StatusCode != http.StatusOK || !strings.Contains(body, `action="https://sp.example.com/index_sso.php?acs"`) {
		t.Errorf("wildcard ACS refused: %d %s", resp.StatusCode, body)
	}
	if resp, body := sso(""); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "only wildcard") {
		t.Errorf("no ACS with only patterns: %d %q", resp.StatusCode, body)
	}
}
