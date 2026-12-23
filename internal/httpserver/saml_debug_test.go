package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The SAML message log records nothing until an administrator starts it;
// then it keeps the decoded request, NativeSSO's answer and the response it
// sends, and only administrators can read it.
func TestSAMLMessageLog(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, spEntity, "Example SP", spACS, "email", ""); err != nil {
		t.Fatal(err)
	}
	f.publishTestApp("saml")
	f.login()
	sso := func(acs string) {
		f.page("/saml/sso?" + url.Values{"SAMLRequest": {authnRequest("_r1", spEntity, acs, true)}, "RelayState": {"relay-123"}}.Encode())
	}

	sso(spACS + "/wrong")
	if messages, _ := f.db.ListSAMLDebug(ctx, 100); len(messages) != 0 {
		t.Fatalf("recorded while off: %d", len(messages))
	}

	if resp, _ := f.post("/admin/saml/debug", url.Values{"action": {"start"}, "minutes": {"15"}}); resp.StatusCode >= 400 {
		t.Fatalf("start: %d", resp.StatusCode)
	}
	sso(spACS + "/wrong")
	sso(spACS)

	messages, err := f.db.ListSAMLDebug(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	var refused, received, sent bool
	for _, m := range messages {
		switch {
		case m.Direction == "in" && strings.Contains(m.Outcome, "does not match"):
			refused = m.Party == spEntity && m.MessageType == "AuthnRequest" && m.RelayState == "relay-123" && strings.Contains(m.XML, "_r1")
		case m.Direction == "in" && strings.HasPrefix(m.Outcome, "200"):
			received = m.Binding == "HTTP-Redirect"
		case m.Direction == "out":
			sent = m.MessageType == "Response" && m.Endpoint == spACS && m.RelayState == "relay-123" && strings.Contains(m.XML, "Assertion")
		}
	}
	if !refused || !received || !sent {
		t.Fatalf("refused=%v received=%v sent=%v in %+v", refused, received, sent, messages)
	}

	_, body := f.page("/admin/saml/debug")
	if !strings.Contains(body, "Recording until") || !strings.Contains(body, "AuthnRequest") || !strings.Contains(body, "does not match") {
		t.Errorf("log page incomplete")
	}
	f.post("/admin/saml/debug", url.Values{"action": {"stop"}})
	if until, _ := f.db.SAMLDebugUntil(ctx); until != nil && time.Now().Before(*until) {
		t.Error("still recording after stop")
	}
	f.post("/admin/saml/debug", url.Values{"action": {"clear"}})
	if messages, _ := f.db.ListSAMLDebug(ctx, 100); len(messages) != 0 {
		t.Errorf("clear left %d messages", len(messages))
	}
}

func TestSAMLMessageLogIsAdminOnly(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateUser(ctx, admin.ID, "plain", "plain@example.com", "Plain", "plain-password-123", ""); err != nil {
		t.Fatal(err)
	}
	grant(t, f, "plain", "applications.read", "applications.write")
	user := f.asUser("plain", "plain-password-123")
	if resp, _ := user.page("/admin/saml/debug"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("non-admin viewing: %d", resp.StatusCode)
	}
	_, pg := user.page("/admin/applications")
	if resp, _ := user.postForm("/admin/saml/debug", url.Values{"csrf": {user.hidden(pg, "csrf")}, "action": {"start"}, "minutes": {"15"}}, false); resp.StatusCode != http.StatusForbidden {
		t.Errorf("non-admin starting: %d", resp.StatusCode)
	}
	if until, _ := f.db.SAMLDebugUntil(ctx); until != nil {
		t.Error("a non-administrator started recording")
	}
}
