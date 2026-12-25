package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"nativesso/internal/config"
)

type successCounter struct {
	mfaLoginBackend
	successes *int
}

func (b successCounter) RecordLoginSuccess(context.Context, string, string, string, string, bool) error {
	*b.successes++
	return nil
}

// AU-10: a correct password with the second factor still pending is not recorded as a successful sign-in.
func TestPasswordAloneIsNotRecordedAsSuccess(t *testing.T) {
	csrf, _ := newSignedToken()
	form := url.Values{"csrf": {csrf}, "username": {"alice"}, "password": {"password"}}
	request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "__Host-nativesso_login_csrf", Value: csrf})
	response := httptest.NewRecorder()
	count := 0
	New(config.Config{Issuer: "https://sso.example.com"}, successCounter{successes: &count}).ServeHTTP(response, request)
	if response.Header().Get("Location") != "/login/mfa" {
		t.Fatalf("unexpected redirect %q", response.Header().Get("Location"))
	}
	if count != 0 {
		t.Fatalf("recorded %d successes before the second factor", count)
	}
}
