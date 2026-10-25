package httpserver

import (
	"context"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strings"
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
func (fakeBackend) ListGroups(context.Context) ([]domain.Group, error) { return nil, nil }
func (fakeBackend) CreateGroup(context.Context, string, string, string, string) error { return nil }
func (fakeBackend) AddGroupMember(context.Context, string, string, string, string) error { return nil }
func (fakeBackend) AddGroupChild(context.Context, string, string, string, string) error { return nil }
func (fakeBackend) ListRoles(context.Context) ([]domain.Role, error) { return nil, nil }
func (fakeBackend) CreateRole(context.Context, string, string, string, []string, string) error { return nil }
func (fakeBackend) AssignRole(context.Context, string, string, string, string, string) error { return nil }
func (fakeBackend) HasPermission(context.Context, string, string) (bool, error) { return true, nil }
func (fakeBackend) ListServiceAccounts(context.Context) ([]domain.ServiceAccount, error) { return nil, nil }
func (fakeBackend) CreateServiceAccount(context.Context, string, string, string, string) (domain.ServiceAccount, string, error) { return domain.ServiceAccount{}, "", nil }
func (fakeBackend) ServiceAccountByToken(context.Context, string) (domain.ServiceAccount, []string, error) { return domain.ServiceAccount{}, nil, context.Canceled }
func (fakeBackend) ListAuditEvents(context.Context, int) ([]domain.AuditEvent, error) { return nil, nil }
func (fakeBackend) CreateOIDCClient(context.Context, string, string, []string, bool, string) (domain.OIDCClient, string, error) { return domain.OIDCClient{}, "", nil }
func (fakeBackend) ListOIDCClients(context.Context) ([]domain.OIDCClient, error) { return nil, nil }
func (fakeBackend) OIDCClient(context.Context, string) (domain.OIDCClient, error) { return domain.OIDCClient{}, context.Canceled }
func (fakeBackend) AuthenticateOIDCClient(context.Context, string, string) (domain.OIDCClient, error) { return domain.OIDCClient{}, context.Canceled }
func (fakeBackend) CreateAuthorizationCode(context.Context, string, string, string, string, string, string) (string, error) { return "", nil }
func (fakeBackend) ConsumeAuthorizationCode(context.Context, string, string, string, string) (domain.AuthorizationGrant, error) { return domain.AuthorizationGrant{}, context.Canceled }
func (fakeBackend) IssueOIDCTokens(context.Context, string, string, string) (string, string, error) { return "", "", nil }
func (fakeBackend) RotateRefreshToken(context.Context, string, string) (domain.RefreshGrant, string, string, error) { return domain.RefreshGrant{}, "", "", context.Canceled }
func (fakeBackend) UserByAccessToken(context.Context, string) (domain.User, string, error) { return domain.User{}, "", context.Canceled }
func (fakeBackend) SigningKey(context.Context) (*rsa.PrivateKey, string, error) { return nil, "", context.Canceled }

func TestRootRedirectsToLogin(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	New(config.Config{Issuer: "https://sso.example.com"}, fakeBackend{}).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/login" { t.Fatalf("unexpected response %d %q", response.Code, response.Header().Get("Location")) }
}

func TestDiscoveryAdvertisesAuthorizationCodeWithPKCE(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	response := httptest.NewRecorder()
	New(config.Config{Issuer: "https://sso.example.com", OIDCEnabled: true}, fakeBackend{}).ServeHTTP(response, request)
	if response.Code != http.StatusOK { t.Fatalf("unexpected status %d", response.Code) }
	body := response.Body.String()
	if !strings.Contains(body, `"authorization_endpoint":"https://sso.example.com/oauth2/authorize"`) || !strings.Contains(body, `"code_challenge_methods_supported":["S256"]`) { t.Fatalf("unexpected discovery: %s", body) }
}

func TestRejectsUnsafeLoginReturnPath(t *testing.T) {
	if got := safeNext("//evil.example"); got != "" { t.Fatalf("accepted unsafe path %q", got) }
	if got := safeNext("/oauth2/authorize?client_id=x"); got == "" { t.Fatal("rejected local path") }
}

func TestOIDCIsDisabledByDefault(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	response := httptest.NewRecorder()
	New(config.Config{Issuer: "https://sso.example.com"}, fakeBackend{}).ServeHTTP(response, request)
	if response.Code != http.StatusNotFound { t.Fatalf("unexpected status %d", response.Code) }
}
