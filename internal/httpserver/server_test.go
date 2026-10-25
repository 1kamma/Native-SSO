package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"nativesso/internal/config"
	"nativesso/internal/domain"
)

type fakeBackend struct{}
func (fakeBackend) Initialized(context.Context) (bool, error) { return true, nil }
func (fakeBackend) CreateInitialAdmin(context.Context, string, string, string, string, string) error { return nil }
func (fakeBackend) Authenticate(context.Context, string, string) (domain.User, error) { return domain.User{}, nil }
func (fakeBackend) CreateSession(context.Context, string, time.Duration, string) (string, string, error) { return "", "", nil }
func (fakeBackend) Session(context.Context, string) (domain.Session, error) { return domain.Session{}, context.Canceled }
func (fakeBackend) DeleteSession(context.Context, string) error { return nil }
func (fakeBackend) ListUsers(context.Context) ([]domain.User, error) { return nil, nil }
func (fakeBackend) CreateUser(context.Context, string, string, string, string, string, string) error { return nil }

func TestRootRedirectsToLogin(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	New(config.Config{Issuer: "https://sso.example.com"}, fakeBackend{}).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/login" { t.Fatalf("unexpected response %d %q", response.Code, response.Header().Get("Location")) }
}

func TestDiscoveryDoesNotClaimIncompleteOIDC(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	response := httptest.NewRecorder()
	New(config.Config{Issuer: "https://sso.example.com"}, fakeBackend{}).ServeHTTP(response, request)
	if response.Code != http.StatusNotImplemented { t.Fatalf("unexpected status %d", response.Code) }
}
