package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// FE-12: the token endpoint refuses credentials sent in the URL query.
func TestTokenEndpointRefusesSecretsInTheURL(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	code := f.consent(f.authorizeParams("openid"))
	form := url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {f.redirect}, "code_verifier": {f.verifier}}
	resp, _ := f.postForm("/oauth2/token?code="+url.QueryEscape(code), form, true)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("code in the query accepted: %d", resp.StatusCode)
	}
	form.Set("code", code)
	if resp, body := f.postForm("/oauth2/token", form, true); resp.StatusCode != http.StatusOK {
		t.Errorf("body parameters: %d %s", resp.StatusCode, body)
	}
}

// Confidential clients such as memos may not send PKCE. It stays required by
// default and can be made optional per application; public clients never.
func TestConfidentialClientCanMakePKCEOptional(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	noPKCE := f.authorizeParams("openid")
	noPKCE.Del("code_challenge")
	noPKCE.Del("code_challenge_method")

	// Default: refused with an error sent back to the application.
	_, loc := f.authorizeRedirect(noPKCE)
	if loc == nil || loc.Query().Get("error") != "invalid_request" || !strings.Contains(loc.Query().Get("error_description"), "PKCE") {
		t.Fatalf("request without PKCE was not refused: %v", loc)
	}

	// The administrator makes PKCE optional for this application.
	resp, _ := f.post("/admin/applications/manage", url.Values{"client_id": {f.clientID}, "action": {"pkce"}, "require_pkce": {"false"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("pkce setting status %d", resp.StatusCode)
	}
	_, page := f.page("/admin/applications")
	if !strings.Contains(page, "PKCE optional") {
		t.Error("applications page does not show PKCE as optional")
	}

	code := f.consent(noPKCE)
	// A verifier for a code issued without a challenge is a downgrade attempt.
	resp, _ = f.postForm("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {f.redirect}, "code_verifier": {f.verifier}}, true)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("verifier without challenge accepted: %d", resp.StatusCode)
	}

	code = f.consent(noPKCE)
	resp, body := f.postForm("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {f.redirect}}, true)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "id_token") {
		t.Fatalf("exchange without PKCE failed: %d %s", resp.StatusCode, body)
	}

	// PKCE is still enforced when the client sends it.
	withPKCE := f.authorizeParams("openid")
	code = f.consent(withPKCE)
	resp, _ = f.postForm("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {f.redirect}, "code_verifier": {strings.Repeat("w", 64)}}, true)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("wrong verifier accepted: %d", resp.StatusCode)
	}
	withPKCE.Set("code_challenge_method", "plain")
	if _, loc = f.authorizeRedirect(withPKCE); loc == nil || loc.Query().Get("error") != "invalid_request" {
		t.Errorf("plain PKCE accepted: %v", loc)
	}

	// Public clients cannot opt out.
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	public, _, err := f.db.CreateOIDCClient(ctx, admin.ID, "SPA", []string{"https://spa.example/cb"}, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.db.SetOIDCClientPKCEOptional(ctx, admin.ID, public.ID, true, ""); err == nil {
		t.Error("public client allowed to drop PKCE")
	}

	// And it can be required again.
	f.post("/admin/applications/manage", url.Values{"client_id": {f.clientID}, "action": {"pkce"}, "require_pkce": {"true"}})
	if _, loc = f.authorizeRedirect(noPKCE); loc == nil || loc.Query().Get("error") != "invalid_request" {
		t.Errorf("PKCE not required again: %v", loc)
	}
}

// consent shows the consent page for params, allows it and returns the code.
func (f *oidcFixture) consent(params url.Values) string {
	f.t.Helper()
	resp, page := f.page("/oauth2/authorize?" + params.Encode())
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("authorize status %d: %s", resp.StatusCode, page)
	}
	// Submit what the consent form itself carries, as a browser would.
	form := url.Values{"decision": {"allow"}}
	for _, name := range []string{"csrf", "response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method"} {
		if !strings.Contains(page, `name="`+name+`"`) {
			f.t.Fatalf("consent form has no %s field", name)
		}
		form.Set(name, f.hidden(page, name))
	}
	resp, _ = f.postForm("/oauth2/authorize", form, false)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc == nil || loc.Query().Get("code") == "" {
		f.t.Fatalf("no code: %d %v", resp.StatusCode, loc)
	}
	return loc.Query().Get("code")
}
