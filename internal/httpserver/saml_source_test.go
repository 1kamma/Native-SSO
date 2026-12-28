package httpserver

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"nativesso/internal/domain"
)

type samlPair struct {
	t             *testing.T
	local, remote *oidcFixture
	sourceID      string
}

func newSAMLPair(t *testing.T, allowCreate bool) *samlPair {
	t.Helper()
	p := &samlPair{t: t, local: newOIDCFixture(t), remote: newOIDCFixture(t)}
	ctx := context.Background()
	rAdmin, _ := p.remote.db.UserByUsername(ctx, "admin")
	lAdmin, _ := p.local.db.UserByUsername(ctx, "admin")
	cert := p.remote.samlIDPCert()
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	err := p.local.db.CreateSAMLSource(ctx, lAdmin.ID, domain.SAMLSource{Name: "Remote IdP", IdPEntityID: p.remote.issuer + "/saml/metadata", SSOURL: p.remote.issuer + "/saml/sso", IdPCertPEM: certPEM, AllowedDomains: "example.com", AllowCreate: allowCreate, EmailTrusted: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	sources, _ := p.local.db.ListSAMLSources(ctx, false)
	p.sourceID = sources[0].ID
	// register this server as a service provider at the remote IdP
	err = p.remote.db.CreateSAMLServiceProvider(ctx, rAdmin.ID, p.local.issuer+"/saml/sp/"+p.sourceID, "Local", p.local.issuer+"/saml/sp/"+p.sourceID+"/acs", "email", "")
	p.remote.publishTestApp("saml")
	if err != nil {
		t.Fatal(err)
	}
	p.remote.login()
	return p
}

// round trip: start at local, authenticate at remote, return the form values the browser would POST to the ACS.
func (p *samlPair) response(start string) (samlResponse, relay string) {
	p.t.Helper()
	req, _ := http.NewRequest("GET", p.local.issuer+start, nil)
	resp, _ := p.local.do(req)
	if resp.StatusCode != http.StatusSeeOther {
		p.t.Fatalf("start: %d", resp.StatusCode)
	}
	target := resp.Header.Get("Location")
	if !strings.HasPrefix(target, p.remote.issuer+"/saml/sso?") {
		p.t.Fatalf("redirected to %q", target)
	}
	req, _ = http.NewRequest("GET", target, nil)
	_, page := p.remote.do(req)
	if !strings.Contains(page, "SAMLResponse") {
		p.t.Fatalf("the remote IdP did not answer:\n%s", page)
	}
	return html.UnescapeString(p.remote.hidden(page, "SAMLResponse")), html.UnescapeString(p.remote.hidden(page, "RelayState"))
}

func (p *samlPair) acs(samlResponse, relay string) *http.Response {
	p.t.Helper()
	resp, _ := p.local.postForm("/saml/sp/"+p.sourceID+"/acs", url.Values{"SAMLResponse": {samlResponse}, "RelayState": {relay}}, false)
	return resp
}

func TestSAMLSourceSignInAndAttacks(t *testing.T) {
	p := newSAMLPair(t, true)
	ctx := context.Background()

	// SP metadata is published
	if _, md := p.local.page("/saml/sp/" + p.sourceID + "/metadata"); !strings.Contains(md, "AssertionConsumerService") || !strings.Contains(md, p.local.issuer+"/saml/sp/"+p.sourceID+"/acs") {
		t.Errorf("SP metadata: %s", md)
	}

	samlResp, relay := p.response("/login/saml/" + p.sourceID)
	resp := p.acs(samlResp, relay)
	if resp.StatusCode != http.StatusSeeOther || strings.Contains(resp.Header.Get("Location"), "error=") {
		t.Fatalf("sign-in: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	created, err := p.local.db.UserByUsername(ctx, "remote-idp-admin")
	if err != nil || created.IsAdmin || created.Email != "" { // the address belongs to the local administrator, so the new account does not get it
		t.Fatalf("expected a fresh non-admin account: %#v %v", created, err)
	}
	if local, _ := p.local.db.UserByUsername(ctx, "admin"); !local.IsAdmin || local.ID == created.ID {
		t.Fatal("the local administrator was touched")
	}
	if _, err = p.local.db.Authenticate(ctx, "admin-2", "whatever at all"); err == nil {
		t.Error("a SAML-created account has a usable password")
	}
	if r, _ := p.local.page("/account/security"); r.StatusCode != http.StatusOK {
		t.Error("no session after SAML sign-in")
	}

	// the same response cannot be replayed (state is single use)
	if r := p.acs(samlResp, relay); !strings.Contains(r.Header.Get("Location"), "error=social_failed") {
		t.Errorf("replay: %q", r.Header.Get("Location"))
	}

	// a response for a different request is refused even with a valid signature
	_, relay2 := p.response("/login/saml/" + p.sourceID)
	if r := p.acs(samlResp, relay2); !strings.Contains(r.Header.Get("Location"), "error=social_failed") {
		t.Errorf("a response to another request was accepted: %q", r.Header.Get("Location"))
	}

	// tampering with the assertion breaks the signature
	good, relay3 := p.response("/login/saml/" + p.sourceID)
	raw, _ := base64.StdEncoding.DecodeString(good)
	evil := strings.Replace(string(raw), "admin@example.com", "root@example.com", -1)
	if r := p.acs(base64.StdEncoding.EncodeToString([]byte(evil)), relay3); !strings.Contains(r.Header.Get("Location"), "error=social_failed") {
		t.Errorf("tampered assertion accepted: %q", r.Header.Get("Location"))
	}

	// without the state cookie (another browser) the flow cannot be completed
	good4, relay4 := p.response("/login/saml/" + p.sourceID)
	stranger := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := stranger.PostForm(p.local.issuer+"/saml/sp/"+p.sourceID+"/acs", url.Values{"SAMLResponse": {good4}, "RelayState": {relay4}})
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if !strings.Contains(r.Header.Get("Location"), "error=social_failed") {
		t.Errorf("login CSRF: %q", r.Header.Get("Location"))
	}

	// signed with another key: refused
	other := newOIDCFixture(t)
	oAdmin, _ := other.db.UserByUsername(ctx, "admin")
	src, _ := p.local.db.SAMLSource(ctx, p.sourceID)
	other.db.CreateSAMLServiceProvider(ctx, oAdmin.ID, p.local.issuer+"/saml/sp/"+p.sourceID, "Local", p.local.issuer+"/saml/sp/"+p.sourceID+"/acs", "email", "")
	other.publishTestApp("saml")
	other.login()
	good5, relay5 := p.response("/login/saml/" + p.sourceID)
	_ = good5
	// ask the impostor IdP for an assertion carrying the right request ID
	req, _ := http.NewRequest("GET", p.local.issuer+"/login/saml/"+p.sourceID, nil)
	startResp, _ := p.local.do(req)
	loc, _ := url.Parse(startResp.Header.Get("Location"))
	req, _ = http.NewRequest("GET", other.issuer+"/saml/sso?"+loc.RawQuery, nil)
	_, impostor := other.do(req)
	if r := p.acs(html.UnescapeString(other.hidden(impostor, "SAMLResponse")), loc.Query().Get("RelayState")); !strings.Contains(r.Header.Get("Location"), "error=social_failed") {
		t.Errorf("an assertion signed by another key was accepted: %q", r.Header.Get("Location"))
	}
	_, _ = relay5, src
}

func TestSAMLSourceRequiresExplicitLinkingWhenCreationIsOff(t *testing.T) {
	p := newSAMLPair(t, false)
	ctx := context.Background()
	samlResp, relay := p.response("/login/saml/" + p.sourceID)
	if r := p.acs(samlResp, relay); !strings.Contains(r.Header.Get("Location"), "error=social_unlinked") {
		t.Fatalf("unlinked: %q", r.Header.Get("Location"))
	}

	// link from Account security as the local administrator
	p.local.login()
	_, pg := p.local.page("/account/security")
	if !strings.Contains(pg, "Link Remote IdP") {
		t.Fatal("the account page does not offer to link the source")
	}
	if resp, _ := p.local.postForm("/account/security/saml/link", url.Values{"csrf": {"forged"}, "source_id": {p.sourceID}}, false); resp.StatusCode != http.StatusForbidden {
		t.Errorf("CSRF: %d", resp.StatusCode)
	}
	resp, _ := p.local.postForm("/account/security/saml/link", url.Values{"csrf": {p.local.hidden(pg, "csrf")}, "source_id": {p.sourceID}, "verification": {"correct horse battery staple"}}, false)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("link start: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", resp.Header.Get("Location"), nil)
	_, page := p.remote.do(req)
	r := p.acs(html.UnescapeString(p.remote.hidden(page, "SAMLResponse")), html.UnescapeString(p.remote.hidden(page, "RelayState")))
	if r.Header.Get("Location") != "/account/security" {
		t.Fatalf("link callback: %q", r.Header.Get("Location"))
	}
	admin, _ := p.local.db.UserByUsername(ctx, "admin")
	if links, _ := p.local.db.ListSAMLLinks(ctx, admin.ID); len(links) != 1 || links[0].Provisioned {
		t.Fatalf("links: %#v", links)
	}

	// now signing in lands on the linked account (after dropping the session)
	p.local.http.Jar.SetCookies(mustURL(p.local.issuer), []*http.Cookie{{Name: "nativesso_session", Value: "", MaxAge: -1, Path: "/"}})
	samlResp, relay = p.response("/login/saml/" + p.sourceID)
	if r := p.acs(samlResp, relay); strings.Contains(r.Header.Get("Location"), "error=") {
		t.Errorf("linked sign-in: %q", r.Header.Get("Location"))
	}
	if err := p.local.db.UnlinkSAMLSourceIdentity(ctx, admin.ID, p.sourceID, ""); err != nil {
		t.Fatal(err)
	}
}

func TestSAMLSourceValidation(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.samlIDPCert().Raw}))
	for name, src := range map[string]domain.SAMLSource{
		"http SSO URL": {Name: "x", IdPEntityID: "e", SSOURL: "http://idp.example.com/sso", IdPCertPEM: cert},
		"no cert":      {Name: "x", IdPEntityID: "e", SSOURL: "https://idp.example.com/sso"},
		"bad cert":     {Name: "x", IdPEntityID: "e", SSOURL: "https://idp.example.com/sso", IdPCertPEM: "nonsense"},
		"no entity":    {Name: "x", SSOURL: "https://idp.example.com/sso", IdPCertPEM: cert},
		"bad domain":   {Name: "x", IdPEntityID: "e", SSOURL: "https://idp.example.com/sso", IdPCertPEM: cert, AllowedDomains: "not a domain"},
	} {
		if err := f.db.CreateSAMLSource(ctx, admin.ID, src, ""); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := f.db.CreateSAMLSource(ctx, admin.ID, domain.SAMLSource{Name: "ok", IdPEntityID: "e", SSOURL: "https://idp.example.com/sso", IdPCertPEM: cert}, ""); err != nil {
		t.Fatal(err)
	}
}

// RG-8: the admin page tells the administrator that a source trusted for email is not recorded as verified, and
// offers the opt-in; after the opt-in the notice is gone.
func TestSAMLSourcesPageShowsVerifiedTrustNotice(t *testing.T) {
	p := newSAMLPair(t, true)
	p.local.login()
	_, body := p.local.page("/admin/saml/sources")
	if !strings.Contains(body, "data-saml-verify-notice") || !strings.Contains(body, "Record emails as verified") || !strings.Contains(body, "mail attribute") {
		t.Fatalf("no notice for a source trusted for email only:\n%s", body)
	}
	if !strings.Contains(body, `name="email_verified_trusted"`) {
		t.Error("no checkbox on the add form")
	}
	if err := p.local.db.SetSAMLSourceEmailVerifiedTrusted(context.Background(), "", p.sourceID, true, ""); err != nil {
		t.Fatal(err)
	}
	if _, body = p.local.page("/admin/saml/sources"); strings.Contains(body, "data-saml-verify-notice") || !strings.Contains(body, "Stop recording emails as verified") {
		t.Error("the notice remained after the opt-in")
	}
}
