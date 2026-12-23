package httpserver

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The admin pages must show every protocol address an application needs, and
// they must be the same addresses the discovery document and metadata publish.
func TestApplicationPagesShowConnectionDetails(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()

	resp, body := f.page("/.well-known/openid-configuration")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("discovery status %d", resp.StatusCode)
	}
	var discovery map[string]any
	if err := json.Unmarshal([]byte(body), &discovery); err != nil {
		t.Fatal(err)
	}
	want := []string{f.issuer + "/.well-known/openid-configuration"}
	for _, key := range []string{"issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri", "revocation_endpoint"} {
		value, _ := discovery[key].(string)
		if value == "" {
			t.Fatalf("discovery has no %s", key)
		}
		want = append(want, value)
	}

	// Always on the page, and inside the existing application's details.
	_, page := f.page("/admin/applications")
	for _, address := range want {
		if strings.Count(page, "<code>"+address+"</code>") < 2 {
			t.Errorf("applications page does not show %s in the panel and per application", address)
		}
	}
	if !strings.Contains(page, "<code>"+f.clientID+"</code>") {
		t.Error("client ID missing")
	}

	// Right after registering, next to the one-time secret.
	resp, page = f.post("/admin/applications", url.Values{"name": {"Wiki"}, "client_type": {"confidential"}, "redirect_uris": {"https://wiki.example/callback"}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register status %d", resp.StatusCode)
	}
	notice := page[strings.Index(page, `<div class="notice">`):]
	notice = notice[:strings.Index(notice, `id="endpoints"`)]
	if !strings.Contains(notice, "copy it now") {
		t.Fatal("secret notice missing")
	}
	for _, address := range want {
		if !strings.Contains(notice, "<code>"+address+"</code>") {
			t.Errorf("creation notice does not show %s", address)
		}
	}

	// SAML: identity provider details are always shown and match the metadata.
	_, metadata := f.page("/saml/metadata")
	_, page = f.page("/admin/saml")
	for _, address := range []string{f.issuer + "/saml/metadata", f.issuer + "/saml/sso", f.issuer + "/saml/slo"} {
		if !strings.Contains(metadata, address) {
			t.Fatalf("metadata does not contain %s", address)
		}
		if !strings.Contains(page, "<code>"+address+"</code>") {
			t.Errorf("SAML page does not show %s", address)
		}
	}
	if !strings.Contains(page, "BEGIN CERTIFICATE") || !strings.Contains(page, "SHA-256 fingerprint") {
		t.Error("signing certificate missing")
	}
	if strings.Contains(page, "SAML is turned off") {
		t.Error("disabled warning shown while SAML is on")
	}

	// Registering a service provider lands on its details.
	resp, _ = f.post("/admin/saml", url.Values{"name": {"Payroll"}, "entity_id": {"https://payroll.example/sp"}, "acs_url": {"https://payroll.example/acs"}, "name_id_format": {"email"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("SAML register status %d", resp.StatusCode)
	}
	location := resp.Header.Get("Location")
	if !strings.HasPrefix(location, "/admin/applications?saml_created=") {
		t.Fatalf("redirect %q", location)
	}
	_, page = f.page(location)
	if !strings.Contains(page, "Payroll registered") || !strings.Contains(page, "<code>https://payroll.example/acs</code>") || strings.Count(page, "<code>"+f.issuer+"/saml/sso</code>") < 2 {
		t.Error("new service provider notice is missing its details")
	}
}
