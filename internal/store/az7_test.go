package store

import (
	"context"
	"testing"

	"nativesso/internal/domain"
)

// AZ-7: a proxy application cannot take over a host the IdP itself answers on.
func TestProxyAppRefusesIdPHosts(t *testing.T) {
	database, _, admin := newMissingFixture(t)
	ctx := context.Background()
	if err := database.SaveBrand(ctx, admin.ID, domain.Brand{Host: "login.corp.example", Name: "Corp"}, ""); err != nil {
		t.Fatal(err)
	}
	for name, app := range map[string]struct{ url, issuer string }{
		"explicit default port": {"https://sso.example:443", "https://sso.example"},
		"issuer with port":      {"https://sso.example", "https://sso.example:443"},
		"upper case":            {"https://SSO.Example", "https://sso.example"},
		"brand host":            {"https://login.corp.example", "https://sso.example"},
	} {
		if err := database.CreateProxyApp(ctx, admin.ID, domain.ProxyApp{Name: "x", ExternalURL: app.url, Mode: "forward"}, app.issuer, ""); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
