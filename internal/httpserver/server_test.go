package httpserver

import (
	"context"
	"crypto"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"nativesso/internal/config"
	"nativesso/internal/domain"
	"nativesso/internal/saml"
	"nativesso/internal/socialoidc"
	"nativesso/internal/store"
)

type fakeBackend struct{}

func (fakeBackend) Initialized(context.Context) (bool, error) { return true, nil }
func (fakeBackend) CreateInitialAdmin(context.Context, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) Authenticate(context.Context, string, string) (domain.User, error) {
	return domain.User{}, nil
}
func (fakeBackend) CreateSession(context.Context, string, time.Duration, string) (string, string, error) {
	return "", "", nil
}
func (fakeBackend) CreateAssuredSession(context.Context, string, time.Duration, string, string) (string, string, error) {
	return "", "", nil
}
func (fakeBackend) Session(context.Context, string) (domain.Session, error) {
	return domain.Session{}, context.Canceled
}
func (fakeBackend) MarkSessionMFA(context.Context, string, string, string) error { return nil }
func (fakeBackend) DeleteSession(context.Context, string) error                  { return nil }
func (fakeBackend) ListUsers(context.Context) ([]domain.User, error)             { return nil, nil }
func (fakeBackend) CreateUser(context.Context, string, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) ListGroups(context.Context) ([]domain.Group, error)                { return nil, nil }
func (fakeBackend) CreateGroup(context.Context, string, string, string, string) error { return nil }
func (fakeBackend) CreateLDAPUser(context.Context, string, string, domain.LDAPNewUser, string) error {
	return nil
}
func (fakeBackend) CreateLDAPGroup(context.Context, string, string, domain.LDAPNewGroup, string) error {
	return nil
}
func (fakeBackend) DetectLDAPSource(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}
func (fakeBackend) AddGroupMember(context.Context, string, string, string, string) error { return nil }
func (fakeBackend) AddGroupChild(context.Context, string, string, string, string) error  { return nil }
func (fakeBackend) ListRoles(context.Context) ([]domain.Role, error)                     { return nil, nil }
func (fakeBackend) CreateRole(context.Context, string, string, string, []string, string) error {
	return nil
}
func (fakeBackend) AssignRole(context.Context, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) HasPermission(context.Context, string, string) (bool, error) { return true, nil }
func (fakeBackend) ListServiceAccounts(context.Context) ([]domain.ServiceAccount, error) {
	return nil, nil
}
func (fakeBackend) CreateServiceAccount(context.Context, string, string, string, string) (domain.ServiceAccount, string, error) {
	return domain.ServiceAccount{}, "", nil
}
func (fakeBackend) ServiceAccountByToken(context.Context, string) (domain.ServiceAccount, []string, error) {
	return domain.ServiceAccount{}, nil, context.Canceled
}
func (fakeBackend) ListAuditEvents(context.Context, int) ([]domain.AuditEvent, error) {
	return nil, nil
}
func (fakeBackend) CreateOIDCClient(context.Context, string, string, []string, bool, string) (domain.OIDCClient, string, error) {
	return domain.OIDCClient{}, "", nil
}
func (fakeBackend) ListOIDCClients(context.Context) ([]domain.OIDCClient, error) { return nil, nil }
func (fakeBackend) OIDCClient(context.Context, string) (domain.OIDCClient, error) {
	return domain.OIDCClient{}, context.Canceled
}
func (fakeBackend) AuthenticateOIDCClient(context.Context, string, string) (domain.OIDCClient, error) {
	return domain.OIDCClient{}, context.Canceled
}
func (fakeBackend) CreateAuthorizationCode(context.Context, string, string, string, string, string, string, time.Time, domain.Assurance) (string, error) {
	return "", nil
}
func (fakeBackend) ConsumeAuthorizationCode(context.Context, string, string, string, string) (domain.AuthorizationGrant, error) {
	return domain.AuthorizationGrant{}, context.Canceled
}
func (fakeBackend) IssueOIDCTokens(context.Context, string, string, string, time.Time, domain.Assurance) (string, string, error) {
	return "", "", nil
}
func (fakeBackend) UpdateOIDCClient(context.Context, string, string, string, []string, string) error {
	return nil
}
func (fakeBackend) RotateOIDCClientSecret(context.Context, string, string, string) (string, error) {
	return "", nil
}
func (fakeBackend) SetOIDCClientPKCEOptional(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) DeleteOIDCClient(context.Context, string, string, string) error { return nil }
func (fakeBackend) ResolveClaims(context.Context, domain.User, string, string) (map[string]any, error) {
	return nil, nil
}
func (fakeBackend) AccessTokenClient(context.Context, string) (string, error) { return "", nil }
func (fakeBackend) SetClaimMapping(context.Context, string, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) DeleteClaimMapping(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) ScopeFor(context.Context, string, string, string) (domain.Scope, error) {
	return domain.Scope{}, nil
}
func (fakeBackend) SetUserAdmin(context.Context, string, string, bool, string) error  { return nil }
func (fakeBackend) IsEffectiveAdmin(context.Context, string) (bool, error)            { return false, nil }
func (fakeBackend) SetGroupAdmin(context.Context, string, string, bool, string) error { return nil }
func (fakeBackend) GroupGrantsAdmin(context.Context, string) (bool, error)            { return false, nil }
func (fakeBackend) RemoveGroupMember(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) RemoveGroupChild(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) DeleteRole(context.Context, string, string, string) error { return nil }
func (fakeBackend) UnassignRole(context.Context, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) SetServiceAccountActive(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) CreateUserAPIToken(context.Context, string, string, time.Duration, string) (domain.UserAPIToken, string, error) {
	return domain.UserAPIToken{}, "", nil
}
func (fakeBackend) ListUserAPITokens(context.Context, string) ([]domain.UserAPIToken, error) {
	return nil, nil
}
func (fakeBackend) RevokeUserAPIToken(context.Context, string, string, string) error { return nil }
func (fakeBackend) UserByAPIToken(context.Context, string) (domain.User, domain.UserAPIToken, error) {
	return domain.User{}, domain.UserAPIToken{}, context.Canceled
}
func (fakeBackend) DeleteServiceAccount(context.Context, string, string, string) error { return nil }
func (fakeBackend) RotateServiceAccountToken(context.Context, string, string, string) (string, error) {
	return "", nil
}
func (fakeBackend) AuthenticateInteractive(context.Context, string, string) (domain.User, *domain.RADIUSChallenge, error) {
	return domain.User{}, nil, context.Canceled
}
func (fakeBackend) ContinueRADIUSChallenge(context.Context, string, string) (domain.User, *domain.RADIUSChallenge, string, error) {
	return domain.User{}, nil, "", context.Canceled
}
func (fakeBackend) LoginBlocked(context.Context, string, string) (time.Duration, error) {
	return 0, nil
}
func (fakeBackend) ReserveLogin(context.Context, string, string) (time.Duration, *store.AttemptReservation, error) {
	return 0, nil, nil
}
func (fakeBackend) RecordLoginFailure(context.Context, string, string) error { return nil }
func (fakeBackend) RecordLoginSuccess(context.Context, string, string, string, string, bool) error {
	return nil
}
func (fakeBackend) CreateCA(context.Context, string, store.CAParams, string) (string, error) {
	return "", nil
}
func (fakeBackend) ListCAs(context.Context) ([]domain.PKICA, error)                      { return nil, nil }
func (fakeBackend) SetCAStatus(context.Context, string, string, string, string) error    { return nil }
func (fakeBackend) CACertPEM(context.Context, string) (string, error)                    { return "", context.Canceled }
func (fakeBackend) CAChainPEM(context.Context, string) (string, error)                   { return "", context.Canceled }
func (fakeBackend) TrustBundlePEM(context.Context) (string, error)                       { return "", nil }
func (fakeBackend) CreateOIDDef(context.Context, string, domain.PKIOIDDef, string) error { return nil }
func (fakeBackend) ListOIDDefs(context.Context) ([]domain.PKIOIDDef, error)              { return nil, nil }
func (fakeBackend) DeleteOIDDef(context.Context, string, string, string) error           { return nil }
func (fakeBackend) CreateProfile(context.Context, string, domain.PKIProfile, string) error {
	return nil
}
func (fakeBackend) ListProfiles(context.Context) ([]domain.PKIProfile, error) { return nil, nil }
func (fakeBackend) SubmitCertRequest(context.Context, string, string, string, string, int, string, string) (string, error) {
	return "", nil
}
func (fakeBackend) ApproveCertRequest(context.Context, string, string, string) (string, error) {
	return "", nil
}
func (fakeBackend) RejectCertRequest(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) ListCertRequests(context.Context, string) ([]domain.PKIRequest, error) {
	return nil, nil
}
func (fakeBackend) ListCertificates(context.Context, string) ([]domain.PKICertificate, error) {
	return nil, nil
}
func (fakeBackend) Certificate(context.Context, string) (domain.PKICertificate, error) {
	return domain.PKICertificate{}, context.Canceled
}
func (fakeBackend) CertificateOwner(context.Context, string) (string, error) {
	return "", context.Canceled
}
func (fakeBackend) RevokeCertificate(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) GenerateCRL(context.Context, string) ([]byte, error) { return nil, context.Canceled }
func (fakeBackend) OCSP(context.Context, string, []byte) ([]byte, error) {
	return nil, context.Canceled
}
func (fakeBackend) GPGSettings(context.Context) (domain.GPGSettings, error) {
	return domain.GPGSettings{UploadPolicy: "off"}, nil
}
func (fakeBackend) SetGPGSettings(context.Context, string, domain.GPGSettings, string) error {
	return nil
}
func (fakeBackend) SearchGPGKeys(context.Context, string, int) ([]domain.GPGKey, error) {
	return nil, nil
}
func (fakeBackend) GPGKey(context.Context, string) (domain.GPGKey, error) {
	return domain.GPGKey{}, nil
}
func (fakeBackend) ImportGPGKeys(context.Context, string, string, string, string) ([]domain.GPGKey, error) {
	return nil, nil
}
func (fakeBackend) DeleteGPGKey(context.Context, string, string, string) error     { return nil }
func (fakeBackend) ListGPGUpstreams(context.Context) ([]domain.GPGUpstream, error) { return nil, nil }
func (fakeBackend) AddGPGUpstream(context.Context, string, domain.GPGUpstream, string) error {
	return nil
}
func (fakeBackend) DeleteGPGUpstream(context.Context, string, string, string) error { return nil }
func (fakeBackend) RecordGPGGenerated(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) RecordGPGLDAP(context.Context, string, string, string, int, string) error {
	return nil
}
func (fakeBackend) BrandForHost(context.Context, string) (domain.Brand, error) {
	return domain.Brand{Name: "NativeSSO", Accent: "#776cff"}, nil
}
func (fakeBackend) BrandByID(context.Context, string) (domain.Brand, error) {
	return domain.Brand{}, nil
}
func (fakeBackend) BrandAsset(context.Context, string, string) (domain.BrandAsset, error) {
	return domain.BrandAsset{}, nil
}
func (fakeBackend) ListBrands(context.Context) ([]domain.Brand, error)            { return nil, nil }
func (fakeBackend) SaveBrand(context.Context, string, domain.Brand, string) error { return nil }
func (fakeBackend) DeleteBrand(context.Context, string, string, string) error     { return nil }
func (fakeBackend) ListRADIUSReplyAttributes(context.Context) ([]domain.RADIUSReplyAttribute, error) {
	return nil, nil
}
func (fakeBackend) CreateRADIUSReplyAttribute(context.Context, string, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) DeleteRADIUSReplyAttribute(context.Context, string, string, string) error {
	return nil
}
func (fakeBackend) SetRADIUSClientRequiredGroup(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) RADIUSClientRequiredGroups(context.Context) (map[string]string, error) {
	return nil, nil
}
func (fakeBackend) ListRADIUSSessions(context.Context, bool, int) ([]domain.RADIUSSession, error) {
	return nil, nil
}
func (fakeBackend) CreateProxyApp(context.Context, string, domain.ProxyApp, string, string) error {
	return nil
}
func (fakeBackend) ListProxyApps(context.Context) ([]domain.ProxyApp, error)              { return nil, nil }
func (fakeBackend) SetProxyAppActive(context.Context, string, string, bool, string) error { return nil }
func (fakeBackend) DeleteProxyApp(context.Context, string, string, string) error          { return nil }
func (fakeBackend) ProxyAppByHost(context.Context, string) (domain.ProxyApp, error) {
	return domain.ProxyApp{}, sql.ErrNoRows
}
func (fakeBackend) ProxyAppByID(context.Context, string) (domain.ProxyApp, error) {
	return domain.ProxyApp{}, sql.ErrNoRows
}
func (fakeBackend) ProxySessionMeetsAccess(context.Context, string, domain.ProxyApp, string) (bool, error) {
	return false, nil
}
func (fakeBackend) ProxyUserAllowed(context.Context, domain.ProxyApp, string) (bool, error) {
	return false, nil
}
func (fakeBackend) CreateProxyLogin(context.Context, string, string) (string, error) {
	return "", context.Canceled
}
func (fakeBackend) AuthorizeProxyLogin(context.Context, string, string, string, string) (string, error) {
	return "", context.Canceled
}
func (fakeBackend) ConsumeProxyLogin(context.Context, string, string, string, time.Duration) (string, string, error) {
	return "", "", context.Canceled
}
func (fakeBackend) ProxySessionUser(context.Context, string, string) (domain.User, error) {
	return domain.User{}, context.Canceled
}
func (fakeBackend) DeleteProxySession(context.Context, string) error { return nil }
func (fakeBackend) CreateSAMLSource(context.Context, string, domain.SAMLSource, string) error {
	return nil
}
func (fakeBackend) ListSAMLSources(context.Context, bool) ([]domain.SAMLSource, error) {
	return nil, nil
}
func (fakeBackend) SAMLSource(context.Context, string) (domain.SAMLSource, error) {
	return domain.SAMLSource{}, context.Canceled
}
func (fakeBackend) SetSAMLSourceActive(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) DeleteSAMLSource(context.Context, string, string, string) error { return nil }
func (fakeBackend) SetSAMLLoginRequestID(context.Context, string, string) error    { return nil }
func (fakeBackend) CreateSAMLLoginState(context.Context, string, string, string, string) (string, error) {
	return "", context.Canceled
}
func (fakeBackend) ConsumeSAMLLoginState(context.Context, string) (store.SAMLLoginState, error) {
	return store.SAMLLoginState{}, context.Canceled
}
func (fakeBackend) SAMLSourceSignIn(context.Context, domain.SAMLSource, saml.Result, string) (domain.User, error) {
	return domain.User{}, context.Canceled
}
func (fakeBackend) LinkSAMLSourceIdentity(context.Context, string, domain.SAMLSource, saml.Result, string) error {
	return nil
}
func (fakeBackend) ListSAMLLinks(context.Context, string) ([]domain.SAMLLink, error) { return nil, nil }
func (fakeBackend) UnlinkSAMLSourceIdentity(context.Context, string, string, string) error {
	return nil
}
func (fakeBackend) ListSocialSources(context.Context, bool) ([]domain.SocialSource, error) {
	return nil, nil
}
func (fakeBackend) SocialSource(context.Context, string) (domain.SocialSource, error) {
	return domain.SocialSource{}, context.Canceled
}
func (fakeBackend) CreateSocialSource(context.Context, string, domain.SocialSource, string) error {
	return nil
}
func (fakeBackend) SetSocialSourceActive(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) DeleteSocialSource(context.Context, string, string, string) error { return nil }
func (fakeBackend) TestSocialSource(context.Context, string) error                   { return nil }
func (fakeBackend) CreateSocialLoginState(context.Context, string, string, string) (string, string, string, error) {
	return "", "", "", context.Canceled
}
func (fakeBackend) ConsumeSocialLoginState(context.Context, string) (domain.SocialLoginState, error) {
	return domain.SocialLoginState{}, context.Canceled
}
func (fakeBackend) SocialSignIn(context.Context, domain.SocialSource, socialoidc.Claims, string) (domain.User, error) {
	return domain.User{}, context.Canceled
}
func (fakeBackend) LinkSocialIdentity(context.Context, string, domain.SocialSource, socialoidc.Claims, string) error {
	return nil
}
func (fakeBackend) ListSocialIdentities(context.Context, string) ([]domain.SocialIdentity, error) {
	return nil, nil
}
func (fakeBackend) UnlinkSocialIdentity(context.Context, string, string, string) error { return nil }
func (fakeBackend) CreateSCIMSource(context.Context, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) ListSCIMSources(context.Context) ([]domain.SCIMSource, error) { return nil, nil }
func (fakeBackend) SetSCIMSourceActive(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) DeleteSCIMSource(context.Context, string, string, string) error { return nil }
func (fakeBackend) SyncSCIMSourceNow(context.Context, string) (string, error)      { return "", nil }
func (fakeBackend) TestSCIMSource(context.Context, string) (int, int, error)       { return 0, 0, nil }
func (fakeBackend) SCIMGetUser(context.Context, string) (domain.SCIMUser, error) {
	return domain.SCIMUser{}, context.Canceled
}
func (fakeBackend) SCIMListUsers(context.Context, string, string, int, int) ([]domain.SCIMUser, int, error) {
	return nil, 0, nil
}
func (fakeBackend) SCIMCreateUser(context.Context, string, domain.SCIMUserChange) (domain.SCIMUser, error) {
	return domain.SCIMUser{}, nil
}
func (fakeBackend) SCIMUpdateUser(context.Context, string, string, domain.SCIMUserChange) (domain.SCIMUser, error) {
	return domain.SCIMUser{}, nil
}
func (fakeBackend) SCIMDeleteUser(context.Context, string, string) error { return nil }
func (fakeBackend) SCIMGetGroup(context.Context, string) (domain.SCIMGroup, error) {
	return domain.SCIMGroup{}, context.Canceled
}
func (fakeBackend) SCIMListGroups(context.Context, string, string, int, int) ([]domain.SCIMGroup, int, error) {
	return nil, 0, nil
}
func (fakeBackend) SCIMCreateGroup(context.Context, string, domain.SCIMGroupChange) (domain.SCIMGroup, error) {
	return domain.SCIMGroup{}, nil
}
func (fakeBackend) SCIMUpdateGroup(context.Context, string, string, domain.SCIMGroupChange) (domain.SCIMGroup, error) {
	return domain.SCIMGroup{}, nil
}
func (fakeBackend) SCIMDeleteGroup(context.Context, string, string) error               { return nil }
func (fakeBackend) Audit(context.Context, string, string, string, map[string]any) error { return nil }
func (fakeBackend) SigningPublicKeys(context.Context) ([]store.PublicSigningKey, error) {
	return nil, context.Canceled
}
func (fakeBackend) SetSAMLServiceProviderVerifiedEmailOnly(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) SetEndpointProtection(context.Context, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) EndpointProtections(context.Context) (map[string]string, error) { return nil, nil }
func (fakeBackend) SetSAMLServiceProviderSecurity(context.Context, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) StageSAMLKey(context.Context, string, string, string) error { return nil }
func (fakeBackend) RotateSigningKey(context.Context, string, string, string) (string, error) {
	return "", nil
}
func (fakeBackend) StageSAMLCustomKey(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) ImportSigningKey(context.Context, string, string, string) (string, error) {
	return "", nil
}
func (fakeBackend) ActivateSAMLKey(context.Context, string, string) error { return nil }
func (fakeBackend) SAMLExtraCerts(context.Context) ([][]byte, error)      { return nil, nil }
func (fakeBackend) SAMLKeyStatus(context.Context) (bool, error)           { return false, nil }
func (fakeBackend) SAMLIdentity(context.Context) (saml.Identity, error) {
	return saml.Identity{}, context.Canceled
}
func (fakeBackend) SAMLServiceProviderByEntityID(context.Context, string) (domain.SAMLServiceProvider, error) {
	return domain.SAMLServiceProvider{}, context.Canceled
}
func (fakeBackend) ListSAMLServiceProviders(context.Context) ([]domain.SAMLServiceProvider, error) {
	return nil, nil
}
func (fakeBackend) CreateSAMLServiceProvider(context.Context, string, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) SetSAMLServiceProviderActive(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) DeleteSAMLServiceProvider(context.Context, string, string, string) error {
	return nil
}
func (fakeBackend) UserGroupNames(context.Context, string) ([]string, error) { return nil, nil }
func (fakeBackend) ListScheduledTasks(context.Context) ([]domain.ScheduledTask, error) {
	return nil, nil
}
func (fakeBackend) UpdateScheduledTask(context.Context, string, string, bool, int, int, string) error {
	return nil
}
func (fakeBackend) RunScheduledTaskNow(context.Context, string, string, string) error { return nil }
func (fakeBackend) ListNotificationRules(context.Context) ([]domain.NotificationRule, error) {
	return nil, nil
}
func (fakeBackend) CreateNotificationRule(context.Context, string, string, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) SetNotificationRuleActive(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) DeleteNotificationRule(context.Context, string, string, string) error { return nil }
func (fakeBackend) RequestPasswordReset(context.Context, string, string, string) error   { return nil }
func (fakeBackend) PasswordResetTokenValid(context.Context, string) bool                 { return false }
func (fakeBackend) ResetPasswordWithToken(context.Context, string, string, string) error { return nil }
func (fakeBackend) SetUserActive(context.Context, string, string, bool, string) error    { return nil }
func (fakeBackend) SetUserEmailVerified(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) ListEmailReviews(context.Context) ([]domain.EmailReview, error) { return nil, nil }
func (fakeBackend) UserEmailReview(context.Context, string) (domain.EmailReview, error) {
	return domain.EmailReview{}, nil
}
func (fakeBackend) DenyUserEmail(context.Context, string, string, string) error { return nil }
func (fakeBackend) SendEmailVerification(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) EmailVerificationTokenValid(context.Context, string) string            { return "" }
func (fakeBackend) ConfirmEmailVerification(context.Context, string, string) error        { return nil }
func (fakeBackend) SetUserPassword(context.Context, string, string, string, string) error { return nil }
func (fakeBackend) UpdateUserProfile(context.Context, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) UpdateOwnDisplayName(context.Context, string, string, string) error { return nil }
func (fakeBackend) ChangeOwnPassword(context.Context, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) ListUserSessions(context.Context, string, string) ([]domain.UserSession, error) {
	return nil, nil
}
func (fakeBackend) RevokeUserSession(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) RevokeOtherSessions(context.Context, string, string, string) (int, error) {
	return 0, nil
}
func (fakeBackend) ListUserActivity(context.Context, string, int) ([]domain.AuditEvent, error) {
	return nil, nil
}
func (fakeBackend) RotateSession(context.Context, string) (string, string, error) { return "", "", nil }
func (fakeBackend) NotifyAccountChange(context.Context, string, string, string)   {}
func (fakeBackend) SetSAMLSourceEmailTrusted(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) SetSAMLSourceEmailVerifiedTrusted(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) SetOIDCClientScopes(context.Context, string, string, []string, string) error {
	return nil
}
func (fakeBackend) ListApps(context.Context) ([]domain.AppRef, error) { return nil, nil }
func (fakeBackend) AppSCIMTarget(context.Context, string, string) (domain.AppSCIMTarget, error) {
	return domain.AppSCIMTarget{}, nil
}
func (fakeBackend) ListAppSCIMTargets(context.Context) (map[string]domain.AppSCIMTarget, error) {
	return nil, nil
}
func (fakeBackend) SaveAppSCIMTarget(context.Context, string, string, string, string, string, bool, string, string) error {
	return nil
}
func (fakeBackend) ClearAppSCIMTarget(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) TestAppSCIMTarget(context.Context, string, string) (string, error) { return "", nil }
func (fakeBackend) PreviewAppSCIM(context.Context, string, string) (domain.AppSCIMPlan, error) {
	return domain.AppSCIMPlan{}, nil
}
func (fakeBackend) SyncAppSCIMNow(context.Context, string, string) (domain.AppSCIMPlan, error) {
	return domain.AppSCIMPlan{}, nil
}
func (fakeBackend) AppSCIMFailures(context.Context, string, string) ([]domain.AppSCIMFailure, error) {
	return nil, nil
}
func (fakeBackend) SetMFAAlways(context.Context, string, bool, string) error { return nil }
func (fakeBackend) App(context.Context, string, string) (domain.AppRef, error) {
	return domain.AppRef{}, nil
}
func (fakeBackend) ListAppAccess(context.Context) ([]domain.AppAccess, error) { return nil, nil }
func (fakeBackend) SetAppAccessSettings(context.Context, string, string, string, bool, string, string) error {
	return nil
}
func (fakeBackend) AddAppAssignment(context.Context, string, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) RemoveAppAssignment(context.Context, string, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) CheckAppAccess(context.Context, string, string, string) (domain.AccessDecision, error) {
	return domain.AccessDecision{Allowed: true}, nil
}
func (fakeBackend) UserAppAccess(context.Context, string) ([]domain.AccessDecision, error) {
	return nil, nil
}
func (fakeBackend) SMTPSettings(context.Context) (domain.SMTPSettings, error) {
	return domain.SMTPSettings{}, nil
}
func (fakeBackend) SaveSMTPSettings(context.Context, string, domain.SMTPSettings, string) error {
	return nil
}
func (fakeBackend) RevokeOIDCToken(context.Context, string, string, string) error { return nil }
func (fakeBackend) RotateRefreshToken(context.Context, string, string) (domain.RefreshGrant, string, string, error) {
	return domain.RefreshGrant{}, "", "", context.Canceled
}
func (fakeBackend) UserByAccessToken(context.Context, string) (domain.User, string, error) {
	return domain.User{}, "", context.Canceled
}
func (fakeBackend) SigningKey(context.Context) (crypto.Signer, string, error) {
	return nil, "", context.Canceled
}
func (fakeBackend) LDAPSettings(_ context.Context, defaults domain.LDAPSettings) (domain.LDAPSettings, error) {
	return defaults, nil
}
func (fakeBackend) UpdateLDAPSettings(context.Context, string, domain.LDAPSettings, string) error {
	return nil
}
func (fakeBackend) RADIUSSettings(_ context.Context, defaults domain.RADIUSSettings) (domain.RADIUSSettings, error) {
	return defaults, nil
}
func (fakeBackend) UpdateRADIUSSettings(context.Context, string, domain.RADIUSSettings, string) error {
	return nil
}
func (fakeBackend) ListRADIUSClients(context.Context) ([]domain.RADIUSClient, error) { return nil, nil }
func (fakeBackend) CreateRADIUSClient(context.Context, string, string, string, bool, bool, string) (domain.RADIUSClient, string, error) {
	return domain.RADIUSClient{}, "", nil
}
func (fakeBackend) SetRADIUSClientActive(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) ListLDAPSources(context.Context) ([]domain.LDAPSource, error) { return nil, nil }
func (fakeBackend) LDAPSource(context.Context, string) (domain.LDAPSource, error) {
	return domain.LDAPSource{}, context.Canceled
}
func (fakeBackend) CreateLDAPSource(_ context.Context, _ string, source domain.LDAPSource, _ string) (domain.LDAPSource, error) {
	return source, nil
}
func (fakeBackend) UpdateLDAPSource(context.Context, string, domain.LDAPSource, string) error {
	return nil
}
func (fakeBackend) RecordLDAPSourceInspection(context.Context, string, string, int, int, string, string) error {
	return nil
}
func (fakeBackend) SaveLDAPSyncOptions(context.Context, string, string, bool, int, string) error {
	return nil
}
func (fakeBackend) ListMissingLDAPUsers(context.Context) ([]domain.MissingLDAPUser, error) {
	return nil, nil
}
func (fakeBackend) ListLDAPSyncHolds(context.Context) ([]store.LDAPSyncHold, error) { return nil, nil }
func (fakeBackend) DisableMissingLDAPUser(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) DisableAllMissingLDAPUsers(context.Context, string, string, string) (int, error) {
	return 0, nil
}
func (fakeBackend) DismissMissingLDAPUser(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) DeleteMissingLDAPUser(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) SyncLDAPSource(context.Context, string, string, domain.ExternalLDAPSnapshot, string) error {
	return nil
}
func (fakeBackend) ListRADIUSSources(context.Context) ([]domain.RADIUSSource, error) { return nil, nil }
func (fakeBackend) RADIUSSource(context.Context, string) (domain.RADIUSSource, error) {
	return domain.RADIUSSource{}, context.Canceled
}
func (fakeBackend) CreateRADIUSSource(_ context.Context, _ string, source domain.RADIUSSource, _ string) (domain.RADIUSSource, error) {
	return source, nil
}
func (fakeBackend) UpdateRADIUSSource(context.Context, string, domain.RADIUSSource, string) error {
	return nil
}
func (fakeBackend) RecordRADIUSSourceTest(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) LinkRADIUSUser(context.Context, string, string, string, string) error { return nil }
func (fakeBackend) MFAStatus(context.Context, string) (domain.MFAStatus, error) {
	return domain.MFAStatus{}, nil
}
func (fakeBackend) BeginTOTPEnrollment(context.Context, string, string) (string, error) {
	return "", nil
}
func (fakeBackend) ActivateTOTP(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}
func (fakeBackend) VerifySecondFactor(context.Context, string, string) error { return nil }
func (fakeBackend) DisableMFA(context.Context, string, string, string) error { return nil }
func (fakeBackend) CreateMFAChallenge(context.Context, string, string, string, time.Duration) (string, error) {
	return "", nil
}
func (fakeBackend) CreateSourcedSession(context.Context, string, time.Duration, string, string, string, bool) (string, string, error) {
	return "", "", nil
}
func (fakeBackend) PasswordSource(context.Context, string) string                { return "password" }
func (fakeBackend) SignInMethods(context.Context) ([]domain.SignInMethod, error) { return nil, nil }
func (fakeBackend) AppAccess(context.Context, string, string) (domain.AppAccess, error) {
	return domain.AppAccess{}, nil
}
func (fakeBackend) SetAppSignInMethods(context.Context, string, string, string, []string, string) error {
	return nil
}
func (fakeBackend) SAMLServiceProvider(context.Context, string) (domain.SAMLServiceProvider, error) {
	return domain.SAMLServiceProvider{}, nil
}
func (fakeBackend) UpdateSAMLServiceProvider(context.Context, string, string, string, string, []string, string, string) error {
	return nil
}
func (fakeBackend) SetSAMLAttributeMapping(context.Context, string, string, string, string, string, string) error {
	return nil
}
func (fakeBackend) DeleteSAMLAttributeMapping(context.Context, string, string, string, string) error {
	return nil
}
func (fakeBackend) UserDirectoryAttributes(context.Context, string) ([]domain.DirectoryAttribute, error) {
	return nil, nil
}
func (fakeBackend) SessionIdleRemaining(context.Context, string, int) (time.Duration, bool, error) {
	return 0, true, nil
}
func (fakeBackend) SetDebug(context.Context, string, string, string, *time.Time, string) error {
	return nil
}
func (fakeBackend) DebugUntil(context.Context, string, string) (*time.Time, error) { return nil, nil }
func (fakeBackend) ListDebug(context.Context, string, string, int) ([]domain.DebugEvent, error) {
	return nil, nil
}
func (fakeBackend) ClearDebug(context.Context, string, string, string, string) error { return nil }
func (fakeBackend) SAMLDebugUntil(context.Context) (*time.Time, error)               { return nil, nil }
func (fakeBackend) SetSAMLDebug(context.Context, string, *time.Time, string) error   { return nil }
func (fakeBackend) RecordSAMLDebug(context.Context, domain.SAMLDebugMessage) error   { return nil }
func (fakeBackend) ListSAMLDebug(context.Context, int) ([]domain.SAMLDebugMessage, error) {
	return nil, nil
}
func (fakeBackend) ClearSAMLDebug(context.Context, string, string) error { return nil }
func (fakeBackend) CompleteMFAChallenge(context.Context, string, string, string) (domain.User, string, string, error) {
	return domain.User{}, "", "", nil
}
func (fakeBackend) CreatePasskeyChallenge(context.Context, string, string, string, time.Duration) (string, error) {
	return "", nil
}
func (fakeBackend) PasskeyChallenge(context.Context, string, string) (domain.User, string, error) {
	return domain.User{}, "", context.Canceled
}
func (fakeBackend) DeletePasskeyChallenge(context.Context, string) error { return nil }
func (fakeBackend) CreatePasskeyCredential(context.Context, string, domain.PasskeyCredential, string) error {
	return nil
}
func (fakeBackend) ListPasskeyCredentials(context.Context, string) ([]domain.PasskeyCredential, error) {
	return nil, nil
}
func (fakeBackend) PasskeyCredential(context.Context, string) (domain.PasskeyCredential, error) {
	return domain.PasskeyCredential{}, context.Canceled
}
func (fakeBackend) PasskeyLoginUser(context.Context, string) (domain.User, []domain.PasskeyCredential, error) {
	return domain.User{}, nil, context.Canceled
}
func (fakeBackend) CreateDiscoverablePasskeyChallenge(context.Context, string, time.Duration) (string, error) {
	return "", nil
}
func (fakeBackend) VerifyDiscoverablePasskeyChallenge(context.Context, string) (string, error) {
	return "", context.Canceled
}
func (fakeBackend) UseDiscoverablePasskeyChallenge(context.Context, string) error {
	return context.Canceled
}
func (fakeBackend) PasskeyUserByID(context.Context, string) (domain.User, error) {
	return domain.User{}, context.Canceled
}
func (fakeBackend) UpdatePasskeyUse(context.Context, string, string, uint32, string) error {
	return nil
}
func (fakeBackend) DeletePasskeyCredential(context.Context, string, string, string) error { return nil }
func (fakeBackend) ListAuthenticationPolicies(context.Context) ([]domain.AuthenticationPolicy, error) {
	return nil, nil
}
func (fakeBackend) CreateAuthenticationPolicy(_ context.Context, _ string, policy domain.AuthenticationPolicy, _ string) (domain.AuthenticationPolicy, error) {
	return policy, nil
}
func (fakeBackend) SetAuthenticationPolicyActive(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) EvaluateAuthenticationPolicy(context.Context, string, string) (domain.AuthenticationDecision, error) {
	return domain.AuthenticationDecision{}, nil
}
func (fakeBackend) SessionSettings(context.Context) (domain.SessionSettings, error) {
	return domain.SessionSettings{SessionLifetimeMinutes: 720}, nil
}
func (fakeBackend) SaveSessionSettings(context.Context, string, domain.SessionSettings, string) error {
	return nil
}
func (fakeBackend) TouchSessionIdle(_ context.Context, _ string, _ int) (bool, error) {
	return true, nil
}
func (fakeBackend) SetOIDCClientSkipConsent(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) SetOIDCClientPopupSignIn(context.Context, string, string, bool, string) error {
	return nil
}
func (fakeBackend) OIDCClientAllowsPopup(context.Context, string) bool { return false }
func (fakeBackend) MFAChallengeNext(context.Context, string) string    { return "" }

func TestRootRedirectsToLogin(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	New(config.Config{Issuer: "https://sso.example.com"}, fakeBackend{}).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/login" {
		t.Fatalf("unexpected response %d %q", response.Code, response.Header().Get("Location"))
	}
}

func TestDiscoveryAdvertisesAuthorizationCodeWithPKCE(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	response := httptest.NewRecorder()
	New(config.Config{Issuer: "https://sso.example.com", OIDCEnabled: true}, fakeBackend{}).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("unexpected status %d", response.Code)
	}
	body := response.Body.String()
	if !strings.Contains(body, `"authorization_endpoint":"https://sso.example.com/oauth2/authorize"`) || !strings.Contains(body, `"code_challenge_methods_supported":["S256"]`) {
		t.Fatalf("unexpected discovery: %s", body)
	}
}

func TestRejectsUnsafeLoginReturnPath(t *testing.T) {
	if got := safeNext("//evil.example"); got != "" {
		t.Fatalf("accepted unsafe path %q", got)
	}
	if got := safeNext("/oauth2/authorize?client_id=x"); got == "" {
		t.Fatal("rejected local path")
	}
}

func TestOIDCIsDisabledByDefault(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	response := httptest.NewRecorder()
	New(config.Config{Issuer: "https://sso.example.com"}, fakeBackend{}).ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unexpected status %d", response.Code)
	}
}

type mfaLoginBackend struct{ fakeBackend }

func (mfaLoginBackend) AuthenticateInteractive(context.Context, string, string) (domain.User, *domain.RADIUSChallenge, error) {
	return domain.User{ID: "user-1", Username: "alice", Active: true}, nil, nil
}
func (mfaLoginBackend) MFAStatus(context.Context, string) (domain.MFAStatus, error) {
	return domain.MFAStatus{Enabled: true}, nil
}
func (mfaLoginBackend) CreateMFAChallenge(context.Context, string, string, string, time.Duration) (string, error) {
	return "opaque-challenge", nil
}

func TestPasswordLoginRedirectsToMFAChallenge(t *testing.T) {
	csrf, _ := newSignedToken()
	form := url.Values{"csrf": {csrf}, "username": {"alice"}, "password": {"password"}, "next": {"/admin"}}
	request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "__Host-nativesso_login_csrf", Value: csrf})
	response := httptest.NewRecorder()
	New(config.Config{Issuer: "https://sso.example.com"}, mfaLoginBackend{}).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/login/mfa" {
		t.Fatalf("unexpected MFA redirect %d %q", response.Code, response.Header().Get("Location"))
	}
	found := false
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "__Host-nativesso_mfa_challenge" && cookie.Value == "opaque-challenge" && cookie.HttpOnly {
			found = true
		}
	}
	if !found {
		t.Fatal("MFA challenge cookie was not set")
	}
}

type passkeyBeginBackend struct{ fakeBackend }

func (passkeyBeginBackend) PasskeyLoginUser(context.Context, string) (domain.User, []domain.PasskeyCredential, error) {
	return domain.User{ID: "user-1", Username: "alice", Active: true}, []domain.PasskeyCredential{{ID: "Y3JlZGVudGlhbA", UserID: "user-1"}}, nil
}
func (passkeyBeginBackend) CreatePasskeyChallenge(context.Context, string, string, string, time.Duration) (string, error) {
	return "challenge-value", nil
}

func TestPasskeyLoginBeginReturnsBoundOptions(t *testing.T) {
	csrf, _ := newSignedToken()
	form := url.Values{"csrf": {csrf}, "username": {"alice"}, "next": {"/admin"}}
	request := httptest.NewRequest(http.MethodPost, "/login/passkey/begin", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "__Host-nativesso_login_csrf", Value: csrf})
	response := httptest.NewRecorder()
	New(config.Config{Issuer: "https://sso.example.com"}, passkeyBeginBackend{}).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"challenge":"challenge-value"`) || !strings.Contains(response.Body.String(), `"rpId":"sso.example.com"`) {
		t.Fatalf("unexpected options %d: %s", response.Code, response.Body.String())
	}
}

type stepUpPolicyBackend struct {
	fakeBackend
	fresh bool
}

func (b stepUpPolicyBackend) Session(context.Context, string) (domain.Session, error) {
	session := domain.Session{User: domain.User{ID: "admin", Username: "admin", DisplayName: "Administrator", IsAdmin: true, Active: true}, CSRFToken: "csrf", ExpiresAt: time.Now().Add(time.Hour)}
	if b.fresh {
		now := time.Now()
		session.MFAAt = &now
	}
	return session, nil
}
func (stepUpPolicyBackend) EvaluateAuthenticationPolicy(_ context.Context, _ string, policyContext string) (domain.AuthenticationDecision, error) {
	if policyContext == "admin" {
		return domain.AuthenticationDecision{RequireMFA: true, MaxAgeMinutes: 15}, nil
	}
	return domain.AuthenticationDecision{}, nil
}

func TestAdminPolicyRedirectsStaleSessionToStepUp(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/admin", nil)
	request.AddCookie(&http.Cookie{Name: "__Host-nativesso_session", Value: "session"})
	response := httptest.NewRecorder()
	New(config.Config{Issuer: "https://sso.example.com"}, stepUpPolicyBackend{}).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.HasPrefix(response.Header().Get("Location"), "/step-up?next=") {
		t.Fatalf("unexpected policy response %d %q", response.Code, response.Header().Get("Location"))
	}
	request = httptest.NewRequest(http.MethodGet, "/admin", nil)
	request.AddCookie(&http.Cookie{Name: "__Host-nativesso_session", Value: "session"})
	response = httptest.NewRecorder()
	New(config.Config{Issuer: "https://sso.example.com"}, stepUpPolicyBackend{fresh: true}).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("fresh MFA session rejected: %d", response.Code)
	}
}

type ldapWebBackend struct {
	fakeBackend
	settings domain.LDAPSettings
}

func (b *ldapWebBackend) Session(context.Context, string) (domain.Session, error) {
	return domain.Session{User: domain.User{ID: "admin", DisplayName: "Administrator", IsAdmin: true}, CSRFToken: "csrf-token"}, nil
}
func (b *ldapWebBackend) LDAPSettings(context.Context, domain.LDAPSettings) (domain.LDAPSettings, error) {
	return b.settings, nil
}
func (b *ldapWebBackend) UpdateLDAPSettings(_ context.Context, _ string, settings domain.LDAPSettings, _ string) error {
	b.settings = settings
	return nil
}

func TestLDAPSettingsPageAndUpdate(t *testing.T) {
	backend := &ldapWebBackend{settings: domain.LDAPSettings{ListenAddress: "127.0.0.1:1389", BaseDN: "dc=example,dc=com", SearchLimit: 1000}}
	handler := New(config.Config{Issuer: "https://sso.example.com", LDAPSearchLimit: 1000}, backend)
	request := httptest.NewRequest(http.MethodGet, "/admin/ldap", nil)
	request.AddCookie(&http.Cookie{Name: "__Host-nativesso_session", Value: "session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "dc=example,dc=com") {
		t.Fatalf("unexpected page %d: %s", response.Code, response.Body.String())
	}

	form := url.Values{"csrf": {"csrf-token"}, "listen_address": {"127.0.0.1:1636"}, "base_dn": {"dc=updated,dc=test"}, "search_limit": {"250"}, "allow_anonymous": {"true"}}
	request = httptest.NewRequest(http.MethodPost, "/admin/ldap", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "__Host-nativesso_session", Value: "session"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || backend.settings.SearchLimit != 250 || !backend.settings.AllowAnonymous {
		t.Fatalf("unexpected update %d: %#v", response.Code, backend.settings)
	}
}

func configWithoutSAML(issuer string) config.Config { return config.Config{Issuer: issuer} }
func newRecorder() *httptest.ResponseRecorder       { return httptest.NewRecorder() }
func newGet(path string) *http.Request              { return httptest.NewRequest("GET", path, nil) }

func mustURL(raw string) *url.URL { u, _ := url.Parse(raw); return u }

// Reloading the sign-in page (a second tab, the back button, a forward-auth
// bounce) must not invalidate a form that is already open.
func TestLoginPageReusesExistingCSRFToken(t *testing.T) {
	handler := New(config.Config{Issuer: "https://sso.example.com"}, fakeBackend{})
	get := func(cookie *http.Cookie) *http.Cookie {
		request := httptest.NewRequest(http.MethodGet, "/login", nil)
		if cookie != nil {
			request.AddCookie(cookie)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("unexpected status %d", response.Code)
		}
		if response.Header().Get("Cache-Control") != "no-store" {
			t.Error("sign-in page must not be cached")
		}
		for _, c := range response.Result().Cookies() {
			if c.Name == "__Host-nativesso_login_csrf" {
				return c
			}
		}
		t.Fatal("no CSRF cookie set")
		return nil
	}
	first := get(nil)
	if second := get(first); second.Value != first.Value {
		t.Fatalf("token rotated on reload: %q -> %q", first.Value, second.Value)
	}
	if forged := get(&http.Cookie{Name: "__Host-nativesso_login_csrf", Value: "short"}); forged.Value == "short" {
		t.Fatal("malformed cookie value was reused")
	}
}

// The passkey script is fixed often and sits behind a CDN that caches static files for hours: it must be
// revalidated, and every page must ask for it under the build's version.
func TestPasskeyScriptIsNotCachedAndPagesVersionIt(t *testing.T) {
	h := New(config.Config{Issuer: "https://sso.example.com"}, fakeBackend{})
	script := httptest.NewRecorder()
	h.ServeHTTP(script, httptest.NewRequest(http.MethodGet, "/static/passkeys.js", nil))
	if script.Code != http.StatusOK || script.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("script: status %d, Cache-Control %q", script.Code, script.Header().Get("Cache-Control"))
	}
	login := httptest.NewRecorder()
	h.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/login", nil))
	if !strings.Contains(login.Body.String(), `src="/static/passkeys.js?v=`) {
		t.Fatalf("the login page does not version the passkey script: %s", login.Body.String())
	}
}
