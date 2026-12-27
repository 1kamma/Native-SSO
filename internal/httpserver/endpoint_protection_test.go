package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"nativesso/internal/domain"
)

func TestSessionFreshForChanges(t *testing.T) {
	now := time.Now()
	old, recent := now.Add(-time.Hour), now.Add(-time.Minute)
	for name, tc := range map[string]struct {
		session domain.Session
		want    bool
	}{
		"just signed in":                   {domain.Session{AuthenticatedAt: recent}, true},
		"signed in long ago":               {domain.Session{AuthenticatedAt: old}, false},
		"recent step-up on an old session": {domain.Session{AuthenticatedAt: old, MFAAt: &recent}, true},
		"old step-up":                      {domain.Session{AuthenticatedAt: old, MFAAt: &old}, false},
		"unknown":                          {domain.Session{}, false},
	} {
		if got := sessionFreshForChanges(tc.session); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestEndpointProtectionCanBeSetPerApplication(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	client, _, err := f.db.CreateOIDCClient(ctx, admin.ID, "Example", []string{"https://app.example/cb"}, true, "")
	if err != nil {
		t.Fatal(err)
	}
	_, body := f.page("/admin/applications")
	if !strings.Contains(body, "Protection of redirect URI changes") {
		t.Fatal("the protection setting is not on the application page")
	}
	resp, _ := f.post("/admin/applications/protection", url.Values{"kind": {"oidc"}, "id": {client.ID}, "level": {"rights"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d", resp.StatusCode)
	}
	if level, _ := f.db.EndpointProtection(ctx, "oidc", client.ID); level != "rights" {
		t.Errorf("level %q", level)
	}
	if resp, _ = f.post("/admin/applications/protection", url.Values{"kind": {"oidc"}, "id": {client.ID}, "level": {"nonsense"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("an unknown level: %d", resp.StatusCode)
	}
}
