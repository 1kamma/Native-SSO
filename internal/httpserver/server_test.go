package httpserver

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"nativesso/internal/config"
)

func TestHealth(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/health/ready", nil)
	response := httptest.NewRecorder()
	New(config.Config{Issuer: "https://sso.example.com"}).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("unexpected status %d", response.Code)
	}
	if response.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("security headers missing")
	}
}

func TestDiscoveryDoesNotClaimIncompleteOIDC(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	response := httptest.NewRecorder()
	New(config.Config{Issuer: "https://sso.example.com"}).ServeHTTP(response, request)
	if response.Code != http.StatusNotImplemented {
		t.Fatalf("unexpected status %d", response.Code)
	}
}
