package httpserver

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRateLimiterRefusesBurstAndBoundsKeys(t *testing.T) {
	l := newRateLimiter()
	for i := 0; i < 3; i++ {
		if !l.allow("a", 3, 0) {
			t.Fatalf("request %d refused inside the burst", i)
		}
	}
	if l.allow("a", 3, 0) {
		t.Fatal("request beyond the burst was allowed")
	}
	if !l.allow("b", 3, 0) {
		t.Fatal("another key shares the bucket")
	}
	for i := 0; i < maxLimiterKeys+10; i++ {
		l.allow(string(rune(i))+"-k", 1, 0)
	}
	if len(l.buckets) > maxLimiterKeys {
		t.Fatalf("limiter grew to %d keys", len(l.buckets))
	}
}

func TestACSRejectsDotSegmentsInWildcardMatch(t *testing.T) {
	registered := []string{"https://app.example.com/saml/*"}
	if !acsRegistered(registered, "https://app.example.com/saml/acs?x=1") {
		t.Fatal("a normal wildcard match was refused")
	}
	for _, bad := range []string{
		"https://app.example.com/saml/../admin/x", "https://app.example.com/saml/%2e%2e/admin", "https://app.example.com/saml/a%2fb",
		"https://app.example.com/saml//evil", "https://app.example.com/saml/a\\b", "https://app.example.com/saml/./x",
	} {
		if acsRegistered(registered, bad) {
			t.Errorf("%q matched the wildcard registration", bad)
		}
	}
}

func TestSecurityHeadersAddHSTSOnlyForHTTPS(t *testing.T) {
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	https := httptest.NewRecorder()
	securityHeadersFor("https://sso.example.com", next).ServeHTTP(https, httptest.NewRequest("GET", "/", nil))
	if https.Header().Get("Strict-Transport-Security") == "" {
		t.Error("no HSTS for an https issuer")
	}
	plain := httptest.NewRecorder()
	securityHeadersFor("http://127.0.0.1:8080", next).ServeHTTP(plain, httptest.NewRequest("GET", "/", nil))
	if plain.Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS sent for a plain-http issuer")
	}
}
