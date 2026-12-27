package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"nativesso/internal/debugtrace"
	"nativesso/internal/domain"
)

func errorShown(body string) string {
	i := strings.Index(body, `<div class="error">`)
	if i < 0 {
		return ""
	}
	shown := body[i:]
	if j := strings.Index(shown, "</div>"); j >= 0 {
		shown = shown[:j]
	}
	return shown
}

// Without debugging a failed test shows a general message; with debugging switched on for that source it shows the
// exact error and the source's trace has the whole attempt.
func TestSourceDebugShowsTheRealErrorAndTheTrace(t *testing.T) {
	old := connectorFailureFloor
	connectorFailureFloor = 0
	t.Cleanup(func() { connectorFailureFloor = old })
	f := newOIDCFixture(t)
	debugtrace.Install(f.db)
	t.Cleanup(func() { debugtrace.Install(nil) })
	f.login()
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	source, err := f.db.CreateRADIUSSource(ctx, admin.ID, domain.RADIUSSource{Name: "Probe", Server: "127.0.0.1:1", Secret: "a-long-shared-secret-1", TimeoutSecs: 1, Active: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	probe := func() string {
		_, body := f.post("/admin/sources/radius/test", url.Values{"source_id": {source.ID}, "username": {"alice"}, "password": {"PASSWORD-OF-ALICE"}})
		return errorShown(body)
	}
	if shown := probe(); !strings.Contains(shown, problemUnreachable) || strings.Contains(strings.ToLower(shown), "refused") {
		t.Fatalf("without debugging: %q", shown)
	}

	resp, _ := f.post("/admin/debug/source", url.Values{"kind": {"radius"}, "id": {source.ID}, "action": {"start"}, "minutes": {"15"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("start: %d", resp.StatusCode)
	}
	shown := probe()
	if !strings.Contains(shown, "debugging is on for this source") || !strings.Contains(strings.ToLower(shown), "refused") {
		t.Errorf("with debugging: %q", shown)
	}

	_, page := f.page("/admin/debug/source?kind=radius&id=" + source.ID)
	for _, want := range []string{"Debug: Probe", "Recording until", "RADIUS Access-Request for alice", "Action failed: radius.test", "User-Password: [redacted]", "Exact error"} {
		if !strings.Contains(page, want) {
			t.Errorf("the trace page lacks %q", want)
		}
	}
	if strings.Contains(page, "PASSWORD-OF-ALICE") || strings.Contains(page, "a-long-shared-secret-1") {
		t.Error("a secret is on the trace page")
	}

	// another source is not traced, an unknown kind is not found, and stopping returns the general message
	other, _ := f.db.CreateRADIUSSource(ctx, admin.ID, domain.RADIUSSource{Name: "Other", Server: "127.0.0.1:1", Secret: "a-long-shared-secret-2", TimeoutSecs: 1, Active: true}, "")
	f.post("/admin/sources/radius/test", url.Values{"source_id": {other.ID}, "username": {"bob"}, "password": {"x"}})
	if events, _ := f.db.ListDebug(ctx, "source", other.ID, 10); len(events) != 0 {
		t.Errorf("a source that was not switched on was traced: %d events", len(events))
	}
	if resp, _ = f.page("/admin/debug/source?kind=bogus&id=x"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown kind: %d", resp.StatusCode)
	}
	f.post("/admin/debug/source", url.Values{"kind": {"radius"}, "id": {source.ID}, "action": {"stop"}})
	if shown = probe(); strings.Contains(shown, "debugging is on") || strings.Contains(strings.ToLower(shown), "refused") {
		t.Errorf("after stopping: %q", shown)
	}
	// the events stay for reading until they are deleted
	if events, _ := f.db.ListDebug(ctx, "source", source.ID, 50); len(events) == 0 {
		t.Error("the events vanished when recording stopped")
	}
	f.post("/admin/debug/source", url.Values{"kind": {"radius"}, "id": {source.ID}, "action": {"clear"}})
	if events, _ := f.db.ListDebug(ctx, "source", source.ID, 50); len(events) != 0 {
		t.Errorf("%d events after clearing", len(events))
	}
}

// A social sign-in traced end to end: the callback, the discovery and token requests to the provider (without the
// code or the client secret), the verified claims, and the decision about the account.
func TestSocialSourceTraceFollowsASignIn(t *testing.T) {
	p := newSocialPair(t, true, "")
	debugtrace.Install(p.local.db)
	t.Cleanup(func() { debugtrace.Install(nil) })
	ctx := context.Background()
	lAdmin, _ := p.local.db.UserByUsername(ctx, "admin")
	until := time.Now().Add(15 * time.Minute)
	if err := p.local.db.SetDebug(ctx, lAdmin.ID, "source", p.source.ID, &until, ""); err != nil {
		t.Fatal(err)
	}
	_, authURL := p.start("/login/social/"+p.source.ID, nil)
	callbackURL := p.authenticateAtRemote(authURL)
	if resp := p.callback(callbackURL); resp.StatusCode != http.StatusSeeOther || strings.Contains(resp.Header.Get("Location"), "error=") {
		t.Fatalf("callback: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	events, err := p.local.db.ListDebug(ctx, "source", p.source.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, e := range events {
		all.WriteString(e.Event + " | " + e.Outcome + "\n" + e.Detail + "\n----\n")
	}
	trace := all.String()
	for _, want := range []string{"Callback received", "HTTP GET", "/.well-known/openid-configuration", "HTTP POST", "/oauth2/token", "grant_type: authorization_code", "client_secret: [redacted]", "code: [redacted]", "ID token verified", "email: admin@example.com", "Account decision", "signed in as remote-id-admin"} {
		if !strings.Contains(trace, want) {
			t.Errorf("the trace lacks %q", want)
		}
	}
	secrets := map[string]string{p.source.ClientSecret: "the client secret", p.remote.verifier: "the PKCE verifier"}
	for value, what := range secrets {
		if value != "" && strings.Contains(trace, value) {
			t.Errorf("%s is in the trace", what)
		}
	}
	if code := strings.Index(callbackURL, "code="); code >= 0 {
		value := strings.SplitN(callbackURL[code+5:], "&", 2)[0]
		if value != "" && strings.Contains(trace, value) {
			t.Error("the authorization code is in the trace")
		}
	}
}

// A SAML sign-in source traced: the response, each check that passed, the attributes and the account decision.
func TestSAMLSourceTraceFollowsASignIn(t *testing.T) {
	p := newSAMLPair(t, true)
	debugtrace.Install(p.local.db)
	t.Cleanup(func() { debugtrace.Install(nil) })
	ctx := context.Background()
	lAdmin, _ := p.local.db.UserByUsername(ctx, "admin")
	until := time.Now().Add(15 * time.Minute)
	if err := p.local.db.SetDebug(ctx, lAdmin.ID, "source", p.sourceID, &until, ""); err != nil {
		t.Fatal(err)
	}
	samlResponse, relay := p.response("/login/saml/" + p.sourceID)
	if resp := p.acs(samlResponse, relay); resp.StatusCode != http.StatusSeeOther || strings.Contains(resp.Header.Get("Location"), "error=") {
		t.Fatalf("sign-in: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// and a replay is refused with the reason
	p.acs(samlResponse, relay)
	events, _ := p.local.db.ListDebug(ctx, "source", p.sourceID, 50)
	var all strings.Builder
	for _, e := range events {
		all.WriteString(e.Event + " | " + e.Outcome + "\n" + e.Detail + "\n----\n")
	}
	trace := all.String()
	for _, want := range []string{"Response received", "Response validated", "The response passed every check", "NameID", "Attributes", "Account decision", "Sign-in failed"} {
		if !strings.Contains(trace, want) {
			t.Errorf("the trace lacks %q:\n%s", want, trace)
		}
	}
}
