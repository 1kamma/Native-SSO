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
		if got := acsRegistered(registered, requested); got != want { t.Errorf("%s: got %v, want %v", requested, got, want) }
	}
}

// A mismatch names the requested and the registered ACS URLs, so the
// administrator can see what to fix.
func TestSAMLACSMismatchExplainsItself(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, spEntity, "Example SP", spACS, "email", ""); err != nil { t.Fatal(err) }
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
