package httpserver

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"nativesso/internal/config"
)

// AU-12 and AU-1: credential endpoints have an in-memory token bucket in front of the database budgets.
func TestCredentialEndpointsAreRateLimited(t *testing.T) {
	server := New(config.Config{Issuer: "https://sso.example.com"}, fakeBackend{})
	for _, path := range []string{"/login", "/login/mfa", "/login/challenge", "/step-up/totp", "/login/passkey/finish"} {
		limited := false
		for i := 0; i < 200 && !limited; i++ {
			request := httptest.NewRequest(http.MethodPost, path, nil)
			request.RemoteAddr = "198.51.100.77:1234"
			response := httptest.NewRecorder()
			server.ServeHTTP(response, request)
			limited = response.Code == http.StatusTooManyRequests
		}
		if !limited {
			t.Errorf("%s: 200 posts were never limited", path)
		}
		// GET pages are not limited by this class
	}
}
