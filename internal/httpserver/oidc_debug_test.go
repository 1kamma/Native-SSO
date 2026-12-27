package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"nativesso/internal/debugtrace"
)

// The OpenID Connect message log records a real sign-in with the authorization code flow: the authorize request,
// the token exchange with the ID token's claims, and userinfo, and none of the secrets.
func TestOIDCMessageLogRecordsAFlowWithoutSecrets(t *testing.T) {
	f := newOIDCFixture(t)
	debugtrace.Install(f.db)
	t.Cleanup(func() { debugtrace.Install(nil) })
	f.login()
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	until := time.Now().Add(15 * time.Minute)
	if err := f.db.SetDebug(ctx, admin.ID, "oidc", "", &until, ""); err != nil {
		t.Fatal(err)
	}
	code := f.authorize("openid profile email")
	resp, tokens := f.exchange(code)
	if resp.StatusCode != http.StatusOK || tokens["access_token"] == nil {
		t.Fatalf("token exchange: %d %v", resp.StatusCode, tokens)
	}
	// a failed exchange is recorded with its error
	if resp, _ = f.exchange("not-a-valid-code"); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad code: %d", resp.StatusCode)
	}

	_, body := f.page("/admin/oidc/debug")
	for _, want := range []string{"OpenID Connect message log", "authorize (GET)", "authorize (POST)", "token (authorization_code)", "invalid_grant", "ID token", "&#34;nonce&#34;: &#34;n-1&#34;", "&#34;iss&#34;", "grant_type: authorization_code", "client_id: " + f.clientID, "Recording until"} {
		if !strings.Contains(body, want) {
			t.Errorf("the log lacks %q", want)
		}
	}
	for secret, what := range map[string]string{code: "the authorization code", tokens["access_token"].(string): "the access token", f.verifier: "the PKCE verifier", f.secret: "the client secret"} {
		if secret != "" && strings.Contains(body, secret) {
			t.Errorf("%s is in the log", what)
		}
	}
	if idToken, _ := tokens["id_token"].(string); idToken != "" && strings.Contains(body, idToken) {
		t.Error("the raw ID token is in the log")
	}
	events, _ := f.db.ListDebug(ctx, "oidc", "", 50)
	if len(events) < 4 {
		t.Errorf("%d events recorded", len(events))
	}

	// stopped: nothing more is recorded
	if err := f.db.SetDebug(ctx, admin.ID, "oidc", "", nil, ""); err != nil {
		t.Fatal(err)
	}
	before := len(events)
	f.exchange("another-bad-code")
	if after, _ := f.db.ListDebug(ctx, "oidc", "", 50); len(after) != before {
		t.Errorf("recorded after it was stopped: %d -> %d", before, len(after))
	}
}

// Both logs can be found: they are in the sidebar of the administration pages, and the short paths lead to them.
func TestMessageLogsAreReachable(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	_, body := f.page("/admin")
	for _, want := range []string{`href="/admin/saml/debug"`, `href="/admin/oidc/debug"`, "SAML message log", "OIDC message log"} {
		if !strings.Contains(body, want) {
			t.Errorf("the sidebar lacks %q", want)
		}
	}
	for short, target := range map[string]string{"/saml/debug": "/admin/saml/debug", "/oidc/debug": "/admin/oidc/debug"} {
		resp, _ := f.page(short)
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != target {
			t.Errorf("%s: %d %q", short, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	for _, path := range []string{"/admin/saml/debug", "/admin/oidc/debug"} {
		if resp, page := f.page(path); resp.StatusCode != http.StatusOK || !strings.Contains(page, "Start recording") {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}
	// the control works from the page
	resp, _ := f.post("/admin/oidc/debug", url.Values{"action": {"start"}, "minutes": {"15"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("start: %d", resp.StatusCode)
	}
	if _, page := f.page("/admin/oidc/debug"); !strings.Contains(page, "Recording until") || !strings.Contains(page, "Stop recording") {
		t.Error("the page does not show that recording is on")
	}
	if resp, _ = f.post("/admin/oidc/debug", url.Values{"action": {"start"}, "minutes": {"9999"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a window of 9999 minutes: %d", resp.StatusCode)
	}
}

// The debug pages are for administrators only.
func TestDebugLogsAreAdminOnly(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateUser(ctx, admin.ID, "ann", "ann@example.com", "Ann", "ann long password", ""); err != nil {
		t.Fatal(err)
	}
	ann := f.asUser("ann", "ann long password")
	for _, path := range []string{"/admin/oidc/debug", "/admin/saml/debug", "/admin/debug/source?kind=ldap&id=x"} {
		if resp, _ := ann.page(path); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s for a plain user: %d", path, resp.StatusCode)
		}
	}
	if resp, _ := ann.postForm("/admin/oidc/debug", url.Values{"action": {"start"}, "minutes": {"15"}}, false); resp.StatusCode != http.StatusForbidden {
		t.Errorf("start by a plain user: %d", resp.StatusCode)
	}
}

// Message log pages: reading a message needs no script (it is a <details> block), and the copy and expand-all
// buttons work in a browser.
func TestMessageLogButtonsInABrowser(t *testing.T) {
	body := `<section id="log"><details class="debug-event"><summary>one</summary><pre id="ev-1">first &amp; message</pre><button type="button" data-copy-target="ev-1" id="copy">Copy</button></details>
<details class="debug-event"><summary>two</summary><pre id="ev-2">second</pre></details></section>
<button type="button" data-details-all="open" data-details-scope="#log" id="openall">Expand all</button>
<button type="button" data-details-all="close" data-details-scope="#log" id="closeall">Collapse all</button>`
	result := runPage(t, body, `
var ds=document.querySelectorAll('#log details');
document.getElementById('openall').click(); out.opened=ds[0].open&&ds[1].open;
document.getElementById('closeall').click(); out.closed=!ds[0].open&&!ds[1].open;
var copy=document.getElementById('copy');
// with a clipboard: the text of the message is what is copied, and the button confirms it
Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:function(t){out.copiedText=t;return Promise.resolve();}}});
copy.click();
setTimeout(function(){
  out.labelAfterClipboard=copy.textContent;
  // without one (an address that is not secure): the fallback still confirms
  Object.defineProperty(navigator,'clipboard',{configurable:true,value:undefined});
  copy.textContent='Copy'; copy.click();
  out.labelAfterFallback=copy.textContent;
  document.getElementById('out').textContent=JSON.stringify(out);
}, 300);`)
	if result["opened"] != true || result["closed"] != true || result["copiedText"] != "first & message" || result["labelAfterClipboard"] != "Copied" || result["labelAfterFallback"] != "Copied" {
		t.Errorf("buttons: %v", result)
	}
}
