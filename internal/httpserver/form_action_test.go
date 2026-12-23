package httpserver

import (
	"net/http"
	"strings"
	"testing"
)

func formAction(resp *http.Response) string {
	for _, part := range strings.Split(resp.Header.Get("Content-Security-Policy"), ";") {
		if p := strings.TrimSpace(part); strings.HasPrefix(p, "form-action") {
			return p
		}
	}
	return ""
}

// Browsers apply form-action to the redirects after a form post, so the
// consent and sign-in forms must allow the application's origin or the final
// redirect to its callback is blocked.
func TestSignInFormsMayRedirectToApplications(t *testing.T) {
	f := newOIDCFixture(t)
	resp, _ := f.page("/login")
	if got := formAction(resp); got != "form-action 'self' https://client.example" {
		t.Errorf("login form-action = %q", got)
	}

	f.login()
	resp, body := f.page("/oauth2/authorize?" + f.authorizeParams("openid").Encode())
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `name="decision"`) {
		t.Fatalf("consent page not shown: %d", resp.StatusCode)
	}
	if got := formAction(resp); got != "form-action 'self' https://client.example" {
		t.Errorf("consent form-action = %q", got)
	}

	// Everything else stays same-origin only.
	resp, _ = f.page("/admin")
	if got := formAction(resp); got != "form-action 'self'" {
		t.Errorf("admin form-action = %q", got)
	}
}

func TestOriginOf(t *testing.T) {
	for raw, want := range map[string]string{
		"https://memos.saret.dev/auth/callback": "https://memos.saret.dev",
		"http://127.0.0.1:8080/cb":              "http://127.0.0.1:8080",
		"com.example.app:/callback":             "",
		"javascript:alert(1)":                   "",
		"https://a.example';script-src *":       "",
	} {
		if got := originOf(raw); got != want {
			t.Errorf("originOf(%q) = %q, want %q", raw, got, want)
		}
	}
}
