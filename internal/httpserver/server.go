package httpserver

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"nativesso/internal/brand"
	"nativesso/internal/config"
	"nativesso/internal/domain"
	"nativesso/internal/ldapsource"
	"nativesso/internal/pgp"
	"nativesso/internal/ratelimit"
	"nativesso/internal/saml"
	"nativesso/internal/socialoidc"
	"nativesso/internal/store"
	"nativesso/internal/version"
)

//go:embed templates/*.html static/*
var assets embed.FS

type Backend interface {
	Initialized(context.Context) (bool, error)
	CreateInitialAdmin(context.Context, string, string, string, string, string) error
	Authenticate(context.Context, string, string) (domain.User, error)
	CreateSession(context.Context, string, time.Duration, string) (string, string, error)
	CreateAssuredSession(context.Context, string, time.Duration, string, string) (string, string, error)
	Session(context.Context, string) (domain.Session, error)
	RotateSession(ctx context.Context, token string) (string, string, error)
	MarkSessionMFA(context.Context, string, string, string) error
	DeleteSession(context.Context, string) error
	ListUsers(context.Context) ([]domain.User, error)
	SetUserAdmin(context.Context, string, string, bool, string) error
	IsEffectiveAdmin(context.Context, string) (bool, error)
	SetGroupAdmin(context.Context, string, string, bool, string) error
	GroupGrantsAdmin(context.Context, string) (bool, error)
	RemoveGroupMember(context.Context, string, string, string, string) error
	RemoveGroupChild(context.Context, string, string, string, string) error
	DeleteRole(context.Context, string, string, string) error
	UnassignRole(context.Context, string, string, string, string, string) error
	SetServiceAccountActive(context.Context, string, string, bool, string) error
	RotateServiceAccountToken(context.Context, string, string, string) (string, error)
	DeleteServiceAccount(context.Context, string, string, string) error
	CreateUserAPIToken(context.Context, string, string, time.Duration, string) (domain.UserAPIToken, string, error)
	ListUserAPITokens(context.Context, string) ([]domain.UserAPIToken, error)
	RevokeUserAPIToken(context.Context, string, string, string) error
	UserByAPIToken(context.Context, string) (domain.User, domain.UserAPIToken, error)
	AuthenticateInteractive(context.Context, string, string) (domain.User, *domain.RADIUSChallenge, error)
	ContinueRADIUSChallenge(context.Context, string, string) (domain.User, *domain.RADIUSChallenge, string, error)
	LoginBlocked(context.Context, string, string) (time.Duration, error)
	ReserveLogin(context.Context, string, string) (time.Duration, *store.AttemptReservation, error)
	RecordLoginFailure(context.Context, string, string) error
	RecordLoginSuccess(context.Context, string, string, string, string, bool) error
	CreateCA(context.Context, string, store.CAParams, string) (string, error)
	ListCAs(context.Context) ([]domain.PKICA, error)
	SetCAStatus(context.Context, string, string, string, string) error
	CACertPEM(context.Context, string) (string, error)
	CAChainPEM(context.Context, string) (string, error)
	TrustBundlePEM(context.Context) (string, error)
	CreateOIDDef(context.Context, string, domain.PKIOIDDef, string) error
	ListOIDDefs(context.Context) ([]domain.PKIOIDDef, error)
	DeleteOIDDef(context.Context, string, string, string) error
	CreateProfile(context.Context, string, domain.PKIProfile, string) error
	ListProfiles(context.Context) ([]domain.PKIProfile, error)
	SubmitCertRequest(context.Context, string, string, string, string, int, string, string) (string, error)
	ApproveCertRequest(context.Context, string, string, string) (string, error)
	RejectCertRequest(context.Context, string, string, string, string) error
	ListCertRequests(context.Context, string) ([]domain.PKIRequest, error)
	ListCertificates(context.Context, string) ([]domain.PKICertificate, error)
	Certificate(context.Context, string) (domain.PKICertificate, error)
	CertificateOwner(context.Context, string) (string, error)
	RevokeCertificate(context.Context, string, string, string, string) error
	GenerateCRL(context.Context, string) ([]byte, error)
	OCSP(context.Context, string, []byte) ([]byte, error)
	GPGSettings(context.Context) (domain.GPGSettings, error)
	SetGPGSettings(context.Context, string, domain.GPGSettings, string) error
	SearchGPGKeys(context.Context, string, int) ([]domain.GPGKey, error)
	GPGKey(context.Context, string) (domain.GPGKey, error)
	ImportGPGKeys(context.Context, string, string, string, string) ([]domain.GPGKey, error)
	DeleteGPGKey(context.Context, string, string, string) error
	ListGPGUpstreams(context.Context) ([]domain.GPGUpstream, error)
	AddGPGUpstream(context.Context, string, domain.GPGUpstream, string) error
	DeleteGPGUpstream(context.Context, string, string, string) error
	RecordGPGGenerated(context.Context, string, string, string, string) error
	RecordGPGLDAP(context.Context, string, string, string, int, string) error
	BrandForHost(context.Context, string) (domain.Brand, error)
	BrandByID(context.Context, string) (domain.Brand, error)
	BrandAsset(context.Context, string, string) (domain.BrandAsset, error)
	ListBrands(context.Context) ([]domain.Brand, error)
	SaveBrand(context.Context, string, domain.Brand, string) error
	DeleteBrand(context.Context, string, string, string) error
	ListRADIUSReplyAttributes(context.Context) ([]domain.RADIUSReplyAttribute, error)
	CreateRADIUSReplyAttribute(context.Context, string, string, string, string, string, string) error
	DeleteRADIUSReplyAttribute(context.Context, string, string, string) error
	SetRADIUSClientRequiredGroup(context.Context, string, string, string, string) error
	RADIUSClientRequiredGroups(context.Context) (map[string]string, error)
	ListRADIUSSessions(context.Context, bool, int) ([]domain.RADIUSSession, error)
	CreateProxyApp(context.Context, string, domain.ProxyApp, string, string) error
	ListProxyApps(context.Context) ([]domain.ProxyApp, error)
	SetProxyAppActive(context.Context, string, string, bool, string) error
	DeleteProxyApp(context.Context, string, string, string) error
	ProxyAppByHost(context.Context, string) (domain.ProxyApp, error)
	ProxyAppByID(context.Context, string) (domain.ProxyApp, error)
	ProxyUserAllowed(context.Context, domain.ProxyApp, string) (bool, error)
	ProxySessionMeetsAccess(context.Context, string, domain.ProxyApp, string) (bool, error)
	CreateProxyLogin(context.Context, string, string) (string, error)
	AuthorizeProxyLogin(context.Context, string, string, string, string) (string, error)
	ConsumeProxyLogin(context.Context, string, string, string, time.Duration) (string, string, error)
	ProxySessionUser(context.Context, string, string) (domain.User, error)
	DeleteProxySession(context.Context, string) error
	CreateSAMLSource(context.Context, string, domain.SAMLSource, string) error
	ListSAMLSources(context.Context, bool) ([]domain.SAMLSource, error)
	SAMLSource(context.Context, string) (domain.SAMLSource, error)
	ListApps(context.Context) ([]domain.AppRef, error)
	AppSCIMTarget(context.Context, string, string) (domain.AppSCIMTarget, error)
	ListAppSCIMTargets(context.Context) (map[string]domain.AppSCIMTarget, error)
	SaveAppSCIMTarget(ctx context.Context, actorID, kind, id, baseURL, token string, enabled bool, removeAction, remote string) error
	ClearAppSCIMTarget(ctx context.Context, actorID, kind, id, remote string) error
	TestAppSCIMTarget(context.Context, string, string) (string, error)
	PreviewAppSCIM(context.Context, string, string) (domain.AppSCIMPlan, error)
	SyncAppSCIMNow(context.Context, string, string) (domain.AppSCIMPlan, error)
	AppSCIMFailures(context.Context, string, string) ([]domain.AppSCIMFailure, error)
	SetSAMLSourceEmailTrusted(context.Context, string, string, bool, string) error
	SetSAMLSourceEmailVerifiedTrusted(context.Context, string, string, bool, string) error
	SetSAMLSourceActive(context.Context, string, string, bool, string) error
	DeleteSAMLSource(context.Context, string, string, string) error
	SetSAMLLoginRequestID(context.Context, string, string) error
	CreateSAMLLoginState(context.Context, string, string, string, string) (string, error)
	ConsumeSAMLLoginState(context.Context, string) (store.SAMLLoginState, error)
	SAMLSourceSignIn(context.Context, domain.SAMLSource, saml.Result, string) (domain.User, error)
	LinkSAMLSourceIdentity(context.Context, string, domain.SAMLSource, saml.Result, string) error
	ListSAMLLinks(context.Context, string) ([]domain.SAMLLink, error)
	UnlinkSAMLSourceIdentity(context.Context, string, string, string) error
	ListSocialSources(context.Context, bool) ([]domain.SocialSource, error)
	SocialSource(context.Context, string) (domain.SocialSource, error)
	CreateSocialSource(context.Context, string, domain.SocialSource, string) error
	SetSocialSourceActive(context.Context, string, string, bool, string) error
	DeleteSocialSource(context.Context, string, string, string) error
	TestSocialSource(context.Context, string) error
	CreateSocialLoginState(context.Context, string, string, string) (string, string, string, error)
	ConsumeSocialLoginState(context.Context, string) (domain.SocialLoginState, error)
	SocialSignIn(context.Context, domain.SocialSource, socialoidc.Claims, string) (domain.User, error)
	LinkSocialIdentity(context.Context, string, domain.SocialSource, socialoidc.Claims, string) error
	ListSocialIdentities(context.Context, string) ([]domain.SocialIdentity, error)
	UnlinkSocialIdentity(context.Context, string, string, string) error
	CreateSCIMSource(context.Context, string, string, string, string, string) error
	ListSCIMSources(context.Context) ([]domain.SCIMSource, error)
	SetSCIMSourceActive(context.Context, string, string, bool, string) error
	DeleteSCIMSource(context.Context, string, string, string) error
	SyncSCIMSourceNow(context.Context, string) (string, error)
	TestSCIMSource(context.Context, string) (int, int, error)
	SCIMGetUser(context.Context, string) (domain.SCIMUser, error)
	SCIMListUsers(context.Context, string, string, int, int) ([]domain.SCIMUser, int, error)
	SCIMCreateUser(context.Context, string, domain.SCIMUserChange) (domain.SCIMUser, error)
	SCIMUpdateUser(context.Context, string, string, domain.SCIMUserChange) (domain.SCIMUser, error)
	SCIMDeleteUser(context.Context, string, string) error
	SCIMGetGroup(context.Context, string) (domain.SCIMGroup, error)
	SCIMListGroups(context.Context, string, string, int, int) ([]domain.SCIMGroup, int, error)
	SCIMCreateGroup(context.Context, string, domain.SCIMGroupChange) (domain.SCIMGroup, error)
	SCIMUpdateGroup(context.Context, string, string, domain.SCIMGroupChange) (domain.SCIMGroup, error)
	SCIMDeleteGroup(context.Context, string, string) error
	Audit(context.Context, string, string, string, map[string]any) error
	SetSAMLServiceProviderSecurity(context.Context, string, string, string, string, string) error
	SetEndpointProtection(context.Context, string, string, string, string, string) error
	EndpointProtections(context.Context) (map[string]string, error)
	SetSAMLServiceProviderVerifiedEmailOnly(context.Context, string, string, bool, string) error
	StageSAMLKey(context.Context, string, string, string) error
	RotateSigningKey(context.Context, string, string, string) (string, error)
	StageSAMLCustomKey(context.Context, string, string, string, string) error
	ImportSigningKey(context.Context, string, string, string) (string, error)
	ActivateSAMLKey(context.Context, string, string) error
	SAMLExtraCerts(context.Context) ([][]byte, error)
	SAMLKeyStatus(context.Context) (bool, error)
	SAMLIdentity(context.Context) (saml.Identity, error)
	SAMLServiceProviderByEntityID(context.Context, string) (domain.SAMLServiceProvider, error)
	ListSAMLServiceProviders(context.Context) ([]domain.SAMLServiceProvider, error)
	CreateSAMLServiceProvider(context.Context, string, string, string, string, string, string) error
	SetSAMLServiceProviderActive(context.Context, string, string, bool, string) error
	DeleteSAMLServiceProvider(context.Context, string, string, string) error
	UserGroupNames(context.Context, string) ([]string, error)
	ListScheduledTasks(context.Context) ([]domain.ScheduledTask, error)
	UpdateScheduledTask(context.Context, string, string, bool, int, int, string) error
	RunScheduledTaskNow(context.Context, string, string, string) error
	ListNotificationRules(context.Context) ([]domain.NotificationRule, error)
	CreateNotificationRule(context.Context, string, string, string, string, string, string, string) error
	SetNotificationRuleActive(context.Context, string, string, bool, string) error
	DeleteNotificationRule(context.Context, string, string, string) error
	RequestPasswordReset(context.Context, string, string, string) error
	PasswordResetTokenValid(context.Context, string) bool
	ResetPasswordWithToken(context.Context, string, string, string) error
	SetUserActive(context.Context, string, string, bool, string) error
	SetUserEmailVerified(context.Context, string, string, bool, string) error
	ListEmailReviews(context.Context) ([]domain.EmailReview, error)
	UserEmailReview(context.Context, string) (domain.EmailReview, error)
	DenyUserEmail(context.Context, string, string, string) error
	SendEmailVerification(context.Context, string, string, string, string) error
	EmailVerificationTokenValid(context.Context, string) string
	ConfirmEmailVerification(context.Context, string, string) error
	SetUserPassword(context.Context, string, string, string, string) error
	UpdateUserProfile(context.Context, string, string, string, string, string) error
	UpdateOwnDisplayName(context.Context, string, string, string) error
	ChangeOwnPassword(context.Context, string, string, string, string, string) error
	SetMFAAlways(context.Context, string, bool, string) error
	NotifyAccountChange(ctx context.Context, userID, what, remote string)
	ListUserSessions(context.Context, string, string) ([]domain.UserSession, error)
	RevokeUserSession(context.Context, string, string, string, string) error
	RevokeOtherSessions(context.Context, string, string, string) (int, error)
	ListUserActivity(context.Context, string, int) ([]domain.AuditEvent, error)
	App(context.Context, string, string) (domain.AppRef, error)
	ListAppAccess(context.Context) ([]domain.AppAccess, error)
	SetAppAccessSettings(context.Context, string, string, string, bool, string, string) error
	AddAppAssignment(context.Context, string, string, string, string, string, string) error
	RemoveAppAssignment(context.Context, string, string, string, string, string, string) error
	CheckAppAccess(context.Context, string, string, string) (domain.AccessDecision, error)
	UserAppAccess(context.Context, string) ([]domain.AccessDecision, error)
	SMTPSettings(context.Context) (domain.SMTPSettings, error)
	SaveSMTPSettings(context.Context, string, domain.SMTPSettings, string) error
	CreateUser(context.Context, string, string, string, string, string, string) error
	CreateLDAPUser(context.Context, string, string, domain.LDAPNewUser, string) error
	CreateLDAPGroup(context.Context, string, string, domain.LDAPNewGroup, string) error
	DetectLDAPSource(context.Context, string, string, string) ([]string, error)
	ListGroups(context.Context) ([]domain.Group, error)
	CreateGroup(context.Context, string, string, string, string) error
	AddGroupMember(context.Context, string, string, string, string) error
	AddGroupChild(context.Context, string, string, string, string) error
	ListRoles(context.Context) ([]domain.Role, error)
	CreateRole(context.Context, string, string, string, []string, string) error
	AssignRole(context.Context, string, string, string, string, string) error
	HasPermission(context.Context, string, string) (bool, error)
	ScopeFor(context.Context, string, string, string) (domain.Scope, error)
	ListServiceAccounts(context.Context) ([]domain.ServiceAccount, error)
	CreateServiceAccount(context.Context, string, string, string, string) (domain.ServiceAccount, string, error)
	ServiceAccountByToken(context.Context, string) (domain.ServiceAccount, []string, error)
	ListAuditEvents(context.Context, int) ([]domain.AuditEvent, error)
	CreateOIDCClient(context.Context, string, string, []string, bool, string) (domain.OIDCClient, string, error)
	ListOIDCClients(context.Context) ([]domain.OIDCClient, error)
	OIDCClient(context.Context, string) (domain.OIDCClient, error)
	AuthenticateOIDCClient(context.Context, string, string) (domain.OIDCClient, error)
	CreateAuthorizationCode(context.Context, string, string, string, string, string, string, time.Time, domain.Assurance) (string, error)
	ConsumeAuthorizationCode(context.Context, string, string, string, string) (domain.AuthorizationGrant, error)
	IssueOIDCTokens(context.Context, string, string, string, time.Time, domain.Assurance) (string, string, error)
	RotateRefreshToken(context.Context, string, string) (domain.RefreshGrant, string, string, error)
	UpdateOIDCClient(context.Context, string, string, string, []string, string) error
	RotateOIDCClientSecret(context.Context, string, string, string) (string, error)
	SetOIDCClientPKCEOptional(context.Context, string, string, bool, string) error
	DeleteOIDCClient(context.Context, string, string, string) error
	ResolveClaims(context.Context, domain.User, string, string) (map[string]any, error)
	AccessTokenClient(context.Context, string) (string, error)
	SetClaimMapping(context.Context, string, string, string, string, string, string) error
	DeleteClaimMapping(context.Context, string, string, string, string) error
	RevokeOIDCToken(context.Context, string, string, string) error
	UserByAccessToken(context.Context, string) (domain.User, string, error)
	SigningKey(context.Context) (crypto.Signer, string, error)
	SigningPublicKeys(context.Context) ([]store.PublicSigningKey, error)
	LDAPSettings(context.Context, domain.LDAPSettings) (domain.LDAPSettings, error)
	UpdateLDAPSettings(context.Context, string, domain.LDAPSettings, string) error
	RADIUSSettings(context.Context, domain.RADIUSSettings) (domain.RADIUSSettings, error)
	UpdateRADIUSSettings(context.Context, string, domain.RADIUSSettings, string) error
	ListRADIUSClients(context.Context) ([]domain.RADIUSClient, error)
	CreateRADIUSClient(context.Context, string, string, string, bool, bool, string) (domain.RADIUSClient, string, error)
	SetRADIUSClientActive(context.Context, string, string, bool, string) error
	ListLDAPSources(context.Context) ([]domain.LDAPSource, error)
	LDAPSource(context.Context, string) (domain.LDAPSource, error)
	CreateLDAPSource(context.Context, string, domain.LDAPSource, string) (domain.LDAPSource, error)
	UpdateLDAPSource(context.Context, string, domain.LDAPSource, string) error
	RecordLDAPSourceInspection(context.Context, string, string, int, int, string, string) error
	SyncLDAPSource(context.Context, string, string, domain.ExternalLDAPSnapshot, string) error
	SaveLDAPSyncOptions(context.Context, string, string, bool, int, string) error
	ListMissingLDAPUsers(context.Context) ([]domain.MissingLDAPUser, error)
	ListLDAPSyncHolds(context.Context) ([]store.LDAPSyncHold, error)
	DisableMissingLDAPUser(context.Context, string, string, string, string) error
	DisableAllMissingLDAPUsers(context.Context, string, string, string) (int, error)
	DismissMissingLDAPUser(context.Context, string, string, string, string) error
	DeleteMissingLDAPUser(context.Context, string, string, string, string) error
	ListRADIUSSources(context.Context) ([]domain.RADIUSSource, error)
	RADIUSSource(context.Context, string) (domain.RADIUSSource, error)
	CreateRADIUSSource(context.Context, string, domain.RADIUSSource, string) (domain.RADIUSSource, error)
	UpdateRADIUSSource(context.Context, string, domain.RADIUSSource, string) error
	RecordRADIUSSourceTest(context.Context, string, string, string, string) error
	LinkRADIUSUser(context.Context, string, string, string, string) error
	MFAStatus(context.Context, string) (domain.MFAStatus, error)
	BeginTOTPEnrollment(context.Context, string, string) (string, error)
	ActivateTOTP(context.Context, string, string, string) ([]string, error)
	VerifySecondFactor(context.Context, string, string) error
	DisableMFA(context.Context, string, string, string) error
	CreateMFAChallenge(context.Context, string, string, string, time.Duration) (string, error)
	CompleteMFAChallenge(context.Context, string, string, string) (domain.User, string, string, error)
	CreateSourcedSession(context.Context, string, time.Duration, string, string, string, bool) (string, string, error)
	PasswordSource(context.Context, string) string
	SignInMethods(context.Context) ([]domain.SignInMethod, error)
	AppAccess(context.Context, string, string) (domain.AppAccess, error)
	SetAppSignInMethods(context.Context, string, string, string, []string, string) error
	SAMLServiceProvider(context.Context, string) (domain.SAMLServiceProvider, error)
	UpdateSAMLServiceProvider(context.Context, string, string, string, string, []string, string, string) error
	SetSAMLAttributeMapping(context.Context, string, string, string, string, string, string) error
	DeleteSAMLAttributeMapping(context.Context, string, string, string, string) error
	SetDebug(context.Context, string, string, string, *time.Time, string) error
	DebugUntil(context.Context, string, string) (*time.Time, error)
	ListDebug(context.Context, string, string, int) ([]domain.DebugEvent, error)
	ClearDebug(context.Context, string, string, string, string) error
	SAMLDebugUntil(context.Context) (*time.Time, error)
	SetSAMLDebug(context.Context, string, *time.Time, string) error
	RecordSAMLDebug(context.Context, domain.SAMLDebugMessage) error
	ListSAMLDebug(context.Context, int) ([]domain.SAMLDebugMessage, error)
	ClearSAMLDebug(context.Context, string, string) error
	CreatePasskeyChallenge(context.Context, string, string, string, time.Duration) (string, error)
	PasskeyChallenge(context.Context, string, string) (domain.User, string, error)
	DeletePasskeyChallenge(context.Context, string) error
	CreatePasskeyCredential(context.Context, string, domain.PasskeyCredential, string) error
	ListPasskeyCredentials(context.Context, string) ([]domain.PasskeyCredential, error)
	PasskeyCredential(context.Context, string) (domain.PasskeyCredential, error)
	PasskeyLoginUser(context.Context, string) (domain.User, []domain.PasskeyCredential, error)
	CreateDiscoverablePasskeyChallenge(context.Context, string, time.Duration) (string, error)
	VerifyDiscoverablePasskeyChallenge(context.Context, string) (string, error)
	UseDiscoverablePasskeyChallenge(context.Context, string) error
	PasskeyUserByID(context.Context, string) (domain.User, error)
	UpdatePasskeyUse(context.Context, string, string, uint32, string) error
	DeletePasskeyCredential(context.Context, string, string, string) error
	ListAuthenticationPolicies(context.Context) ([]domain.AuthenticationPolicy, error)
	CreateAuthenticationPolicy(context.Context, string, domain.AuthenticationPolicy, string) (domain.AuthenticationPolicy, error)
	SetAuthenticationPolicyActive(context.Context, string, string, bool, string) error
	EvaluateAuthenticationPolicy(context.Context, string, string) (domain.AuthenticationDecision, error)
	SessionSettings(context.Context) (domain.SessionSettings, error)
	SaveSessionSettings(context.Context, string, domain.SessionSettings, string) error
	TouchSessionIdle(context.Context, string, int) (bool, error)
	SessionIdleRemaining(context.Context, string, int) (time.Duration, bool, error)
	UserDirectoryAttributes(context.Context, string) ([]domain.DirectoryAttribute, error)
	SetOIDCClientScopes(context.Context, string, string, []string, string) error
	SetOIDCClientSkipConsent(context.Context, string, string, bool, string) error
	SetOIDCClientPopupSignIn(context.Context, string, string, bool, string) error
	OIDCClientAllowsPopup(context.Context, string) bool
	MFAChallengeNext(context.Context, string) string
}

type handler struct {
	uploadMu          sync.Mutex
	uploadWindow      time.Time
	uploadCount       int
	smtpMu            sync.Mutex
	samlDebugMu       sync.Mutex
	samlDebugUntil    time.Time
	samlDebugChecked  time.Time
	smtpEnabled       bool
	smtpCheckedAt     time.Time
	sessionMu         sync.Mutex
	sessionSettings   domain.SessionSettings
	sessionSettingsAt time.Time
	proxyMu           sync.Mutex
	proxyHosts        map[string]proxyHostEntry
	config            config.Config
	backend           Backend
	templates         *template.Template
	mux               *http.ServeMux
	limiter           *ratelimit.Limiter
	logLimiter        *ratelimit.Limiter // throttles the rejection log, apart from the rate-limit buckets
	samlIDs           idCache
	crlMu             sync.Mutex
	crlCache          map[string]crlCacheEntry
}

type page struct {
	// AccessUserLookup: the viewer lacks users.read, so the access test takes a username instead of a list.
	AccessUserLookup   bool
	AccessTestUserName string

	Title                         string
	User                          *domain.User
	Users                         []domain.User
	Clients                       []domain.OIDCClient
	Groups                        []domain.Group
	Roles                         []domain.Role
	ServiceAccounts               []domain.ServiceAccount
	AuditEvents                   []domain.AuditEvent
	UserSessions                  []domain.UserSession
	Client                        *domain.OIDCClient
	ClientSecret                  string
	ServiceAccount                *domain.ServiceAccount
	ServiceToken                  string
	CSRF                          string
	Error                         string
	Next                          string
	Authorize                     map[string]string
	AccessRows                    []accessRow
	Provisioning                  []provisioningRow
	AccessDecision                *domain.AccessDecision
	AccessTestUser, AccessTestApp string
	AccessTestScope               string
	ReleasePreview                *releasePreview
	DetailUser                    *domain.User
	DetailGroups                  []string
	DetailDirectory               []domain.DirectoryAttribute
	UserAccess                    []domain.AccessDecision
	CanWriteUsers                 bool
	SMTP                          *domain.SMTPSettings
	SMTPOrigin, SMTPEnvHost       string
	Require                       string
	LDAPSettings                  *domain.LDAPSettings
	RADIUSSettings                *domain.RADIUSSettings
	RADIUSClients                 []domain.RADIUSClient
	RADIUSClient                  *domain.RADIUSClient
	RADIUSSecret                  string
	LDAPSources                   []domain.LDAPSource
	InspectedLDAPSource           *domain.LDAPSource
	EditLDAPSource                *domain.LDAPSource
	AccessPanels                  map[string]*accessPanel
	EndpointProtection            map[string]string
	NewLDAPSource                 *domain.LDAPSource
	CreateSources                 []domain.LDAPSource
	LDAPUserSamples               []string
	LDAPGroupSamples              []string
	RADIUSSources                 []domain.RADIUSSource
	EditRADIUSSource              *domain.RADIUSSource
	SourceMessage                 string
	CanManageLDAP                 bool
	CanManageRADIUS               bool
	Saved                         bool
	Version                       string
	SAMLProviders                 []domain.SAMLServiceProvider
	SCIMSources                   []domain.SCIMSource
	SocialSources                 []domain.SocialSource
	ProxyApps                     []domain.ProxyApp
	RadiusAttrs                   []domain.RADIUSReplyAttribute
	RadiusSessions                []domain.RADIUSSession
	RequiredGroups                map[string]string
	AttrNames                     []string
	SocialIdentities              []domain.SocialIdentity
	SAMLSources                   []domain.SAMLSource
	SAMLLinks                     []domain.SAMLLink
	SPInfo                        []string
	Redirect                      string
	AdminHome                     string
	// The signed-in user's temporary API tokens (/account/api).
	UserAPITokens                                            []domain.UserAPIToken
	MissingUsers                                             []domain.MissingLDAPUser
	EmailReviews                                             []domain.EmailReview
	EmailReview                                              domain.EmailReview
	EmailDelivery                                            bool
	EmailConfirmed                                           bool
	SyncHolds                                                []store.LDAPSyncHold
	CanManageUsers                                           bool
	NewAPIToken                                              string
	NewAPITokenShortened                                     bool
	APITokenCapUntil                                         time.Time
	NewAPITokenExpiry                                        time.Time
	MyAPIPermissions                                         []string
	Brand                                                    domain.Brand
	Brands                                                   []domain.Brand
	BrandForm                                                domain.Brand
	BrandEditing                                             bool
	BrandSchemes                                             []brand.Scheme
	BrandIcons                                               []brand.Icon
	PKICAs                                                   []domain.PKICA
	PKIProfiles                                              []domain.PKIProfile
	PKIOIDs                                                  []domain.PKIOIDDef
	PKIRequests                                              []domain.PKIRequest
	PKICerts                                                 []domain.PKICertificate
	PKIInspect                                               []pkiCertInfo
	PKIKeyUsages, PKIExtKeyUsages, PKIValueTypes, PKIReasons []string
	CanManagePKI, CanApprovePKI, CanRequestPKI               bool
	CanGrantAdmin                                            bool
	PKINote                                                  string
	GPGSettings                                              domain.GPGSettings
	GPGKeys                                                  []domain.GPGKey
	GPGUpstreams                                             []domain.GPGUpstream
	GPGAlgorithms                                            []pgp.Algorithm
	GPGGenerated                                             *pgp.Generated
	GPGProtected, GPGPublished                               bool
	GPGQuery, GPGMessage                                     string
	GPGForm                                                  gpgLDAPForm
	GPGSchema                                                *ldapsource.SchemaState
	GPGPublishRows                                           []gpgPublishRow
	SCIMBase                                                 string
	SCIMEnabled                                              bool
	Tasks                                                    []domain.ScheduledTask
	Rules                                                    []domain.NotificationRule
	SAMLPost                                                 *samlPost
	MetadataURL                                              string
	Issuer                                                   string
	SAMLEnabled                                              bool
	SAMLCertPEM, SAMLCertSHA256                              string
	SAMLCreated                                              *domain.SAMLServiceProvider
	SAMLWrite                                                bool
	// The sign-in page for an application that accepts only some methods.
	LoginApp, LoginAppRef     string
	HidePassword, HidePasskey bool
	AccessMethodNames         []string
	SAMLDebug                 []samlDebugEntry
	SAMLDebugUntil            *time.Time
	Debug                     *debugView
	SAMLStaged                bool
	SAMLFingerprints          []string
	Recovery                  bool
	Notice                    string
	Token                     string
	MFAStatus                 domain.MFAStatus
	TOTPSecret                string
	TOTPURI                   string
	RecoveryCodes             []string
	Passkeys                  []domain.PasskeyCredential
	Policies                  []domain.AuthenticationPolicy
	SessionSettings           *domain.SessionSettings
}

type sessionKey struct{}

func New(cfg config.Config, backend Backend) http.Handler {
	h := &handler{
		config: cfg, backend: backend,
		templates: template.Must(template.New("").Funcs(template.FuncMap{"kindLabel": kindLabel, "hasPrefix": strings.HasPrefix, "requirementLabel": requirementLabel, "join": strings.Join, "mappingSourceLabel": mappingSourceLabel, "splitScopes": func(s string) []string { return strings.Fields(s) }, "scopeChecked": func(c domain.OIDCClient, scope string) bool { return c.ScopeAllowed(scope) }, "ldapPresets": ldapsource.Presets, "endpointLevel": endpointLevel}).ParseFS(assets, "templates/*.html")),
		mux:       http.NewServeMux(), proxyHosts: map[string]proxyHostEntry{}, limiter: ratelimit.New(), logLimiter: ratelimit.NewWithMax(5000),
	}
	h.mux.HandleFunc("GET /static/app.css", h.css)
	h.mux.HandleFunc("GET /static/passkeys.js", h.passkeyJS)
	h.mux.HandleFunc("GET /static/saml-post.js", h.samlPostJS)
	h.mux.HandleFunc("GET /static/ui.js", h.uiJS)
	h.mux.HandleFunc("GET /saml/metadata", h.samlMetadata)
	h.mux.HandleFunc("GET /saml/sso", h.samlTrace(h.samlSSO))
	h.mux.HandleFunc("POST /saml/sso", h.samlTrace(h.samlSSO))
	h.mux.HandleFunc("GET /saml/slo", h.samlTrace(h.samlSLO))
	h.mux.HandleFunc("POST /saml/slo", h.samlTrace(h.samlSLO))
	h.mux.HandleFunc("GET /admin/saml/debug", h.samlDebugPage)
	h.mux.HandleFunc("GET /admin/oidc/debug", h.oidcDebugPage)
	h.mux.HandleFunc("POST /admin/oidc/debug", h.oidcDebugControl)
	h.mux.HandleFunc("GET /admin/debug/source", h.sourceDebugPage)
	h.mux.HandleFunc("POST /admin/debug/source", h.sourceDebugControl)
	h.mux.HandleFunc("GET /saml/debug", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/saml/debug", http.StatusSeeOther)
	})
	h.mux.HandleFunc("GET /oidc/debug", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/oidc/debug", http.StatusSeeOther)
	})
	h.mux.HandleFunc("POST /admin/saml/debug", h.samlDebugControl)
	h.mux.HandleFunc("POST /admin/saml/security", h.samlSecurity)
	h.mux.HandleFunc("POST /admin/applications/protection", h.endpointProtection)
	h.mux.HandleFunc("POST /admin/saml/email-policy", h.samlEmailPolicy)
	h.mux.HandleFunc("POST /admin/saml/update", h.samlUpdate)
	h.mux.HandleFunc("POST /admin/saml/attributes", h.samlAttributes)
	h.mux.HandleFunc("POST /admin/saml/key/stage", h.samlKeyStage)
	h.mux.HandleFunc("POST /admin/saml/key/activate", h.samlKeyActivate)
	h.mux.HandleFunc("POST /admin/saml/key/import", h.samlKeyImport)
	h.mux.HandleFunc("POST /admin/oidc/key/import", h.oidcKeyImport)
	h.mux.HandleFunc("POST /admin/oidc/key/generate", h.oidcKeyGenerate)
	h.registerSCIM()
	h.mux.HandleFunc("GET /login/social/callback/{id}", h.socialCallback)
	h.mux.HandleFunc("GET /login/saml/{id}", h.samlTrace(h.samlSourceStart))
	h.mux.HandleFunc("GET /saml/sp/{id}/metadata", h.samlSPMetadata)
	h.mux.HandleFunc("POST /saml/sp/{id}/acs", h.samlTrace(h.samlSPACS))
	h.mux.HandleFunc("POST /account/security/saml/link", h.samlTrace(h.samlSourceLink))
	h.mux.HandleFunc("POST /account/security/saml/unlink", h.samlSourceUnlink)
	h.mux.HandleFunc("GET /admin/saml/sources", h.samlSourcesAdmin)
	h.mux.HandleFunc("POST /admin/saml/sources", h.samlSourceCreate)
	h.mux.HandleFunc("POST /admin/saml/sources/status", h.samlSourceStatus)
	h.mux.HandleFunc("POST /admin/saml/sources/email-trust", h.samlSourceEmailTrust)
	h.mux.HandleFunc("POST /admin/saml/sources/email-verified-trust", h.samlSourceEmailVerifiedTrust)
	h.mux.HandleFunc("POST /admin/saml/sources/delete", h.samlSourceDelete)
	h.mux.HandleFunc("GET /login/social/{id}", h.socialStart)
	h.mux.HandleFunc("POST /account/security/social/link", h.socialLink)
	h.mux.HandleFunc("POST /account/security/social/unlink", h.socialUnlink)
	h.mux.HandleFunc("GET /admin/social", h.socialAdmin)
	h.mux.HandleFunc("POST /admin/social", h.socialCreate)
	h.mux.HandleFunc("POST /admin/social/status", h.socialStatus)
	h.mux.HandleFunc("POST /admin/social/delete", h.socialDelete)
	h.mux.HandleFunc("POST /admin/social/test", h.socialTest)
	h.mux.HandleFunc("GET /admin/scim", h.scimAdmin)
	h.mux.HandleFunc("POST /admin/scim/sources", h.scimSourceCreate)
	h.mux.HandleFunc("POST /admin/scim/sources/status", h.scimSourceStatus)
	h.mux.HandleFunc("POST /admin/scim/sources/delete", h.scimSourceDelete)
	h.mux.HandleFunc("POST /admin/scim/sources/sync", h.scimSourceSync)
	h.mux.HandleFunc("POST /admin/scim/sources/test", h.scimSourceTest)
	h.mux.HandleFunc("GET /admin/saml", h.samlAdmin)
	h.mux.HandleFunc("POST /admin/saml", h.samlCreate)
	h.mux.HandleFunc("POST /admin/saml/status", h.samlStatus)
	h.mux.HandleFunc("POST /admin/saml/delete", h.samlDelete)
	h.mux.HandleFunc("GET /admin/tasks", h.tasksPage)
	h.mux.HandleFunc("POST /admin/tasks", h.tasksUpdate)
	h.mux.HandleFunc("POST /admin/tasks/run", h.tasksRun)
	h.mux.HandleFunc("GET /admin/notifications", h.notificationsPage)
	h.mux.HandleFunc("POST /admin/notifications", h.notificationsCreate)
	h.mux.HandleFunc("POST /admin/notifications/status", h.notificationsStatus)
	h.mux.HandleFunc("POST /admin/notifications/delete", h.notificationsDelete)
	h.mux.HandleFunc("GET /health/live", h.health)
	h.mux.HandleFunc("GET /health/ready", h.ready)
	h.mux.HandleFunc("GET /.well-known/openid-configuration", h.discovery)
	h.mux.HandleFunc("GET /oauth2/jwks", h.jwks)
	h.mux.HandleFunc("GET /oauth2/authorize", h.oidcTrace(h.authorizeGet))
	h.mux.HandleFunc("POST /oauth2/authorize", h.oidcTrace(h.authorizePost))
	h.mux.HandleFunc("POST /oauth2/token", h.oidcTrace(h.token))
	h.mux.HandleFunc("POST /oauth2/revoke", h.oidcTrace(h.revoke))
	h.mux.HandleFunc("GET /oauth2/userinfo", h.oidcTrace(h.userinfo))
	h.mux.HandleFunc("POST /oauth2/userinfo", h.oidcTrace(h.userinfo))
	h.mux.HandleFunc("GET /", h.home)
	h.mux.HandleFunc("GET /setup", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "An operator must run nativesso admin create on the server before sign-in.", http.StatusServiceUnavailable)
	})
	h.mux.HandleFunc("GET /login", h.loginGet)
	h.mux.HandleFunc("POST /login", h.loginPost)
	h.mux.HandleFunc("POST /login/challenge", h.loginChallengePost)
	h.mux.HandleFunc("GET /login/forgot", h.forgotGet)
	h.mux.HandleFunc("POST /login/forgot", h.forgotPost)
	h.mux.HandleFunc("GET /login/reset", h.resetGet)
	h.mux.HandleFunc("POST /login/reset", h.resetPost)
	h.mux.HandleFunc("GET /login/mfa", h.loginMFAGet)
	h.mux.HandleFunc("POST /login/mfa", h.loginMFAPost)
	h.mux.HandleFunc("POST /login/passkey/begin", h.beginPasskeyLogin)
	h.mux.HandleFunc("POST /login/passkey/finish", h.finishPasskeyLogin)
	h.mux.HandleFunc("GET /step-up", h.stepUpGet)
	h.mux.HandleFunc("POST /step-up/totp", h.stepUpTOTP)
	h.mux.HandleFunc("POST /step-up/passkey/begin", h.beginStepUpPasskey)
	h.mux.HandleFunc("POST /step-up/passkey/finish", h.finishStepUpPasskey)
	h.mux.HandleFunc("POST /logout", h.logout)
	h.mux.HandleFunc("GET "+idleStatusPath, h.idleStatus)
	h.mux.HandleFunc("POST /session/activity", h.idleActivity)
	h.mux.HandleFunc("GET /account/security", h.accountSecurity)
	h.mux.HandleFunc("POST /account/profile", h.updateOwnProfile)
	h.mux.HandleFunc("POST /account/password", h.changeOwnPassword)
	h.mux.HandleFunc("POST /account/sessions/revoke", h.revokeSession)
	h.mux.HandleFunc("POST /account/mfa-preference", h.setMFAPreference)
	h.mux.HandleFunc("POST /account/security/totp/begin", h.beginTOTP)
	h.mux.HandleFunc("POST /account/security/totp/activate", h.activateTOTP)
	h.mux.HandleFunc("POST /account/security/mfa/disable", h.disableMFA)
	h.mux.HandleFunc("POST /account/security/passkeys/begin", h.beginPasskeyRegistration)
	h.mux.HandleFunc("POST /account/security/passkeys/finish", h.finishPasskeyRegistration)
	h.mux.HandleFunc("POST /account/security/passkeys/delete", h.deletePasskey)
	h.mux.HandleFunc("GET /admin", h.admin)
	h.mux.HandleFunc("POST /admin/users", h.createUser)
	h.mux.HandleFunc("POST /admin/users/status", h.setUserStatus)
	h.mux.HandleFunc("POST /admin/users/admin", h.setUserAdmin)
	h.mux.HandleFunc("POST /admin/groups/admin", h.setGroupAdmin)
	h.mux.HandleFunc("POST /admin/users/password", h.resetUserPassword)
	h.mux.HandleFunc("POST /admin/users/profile", h.updateUserProfile)
	h.mux.HandleFunc("POST /admin/users/email-verified", h.setUserEmailVerified)
	h.registerEmailReview()
	h.registerAccess()
	h.registerProvisioning()
	h.mux.HandleFunc("GET /admin/groups", h.groups)
	h.mux.HandleFunc("POST /admin/groups", h.createGroup)
	h.mux.HandleFunc("POST /admin/groups/members", h.addGroupMember)
	h.mux.HandleFunc("POST /admin/groups/children", h.addGroupChild)
	h.mux.HandleFunc("POST /admin/groups/members/remove", h.removeGroupMember)
	h.mux.HandleFunc("POST /admin/groups/children/remove", h.removeGroupChild)
	h.mux.HandleFunc("POST /admin/roles/delete", h.deleteRole)
	h.mux.HandleFunc("POST /admin/roles/unassign", h.unassignRole)
	h.mux.HandleFunc("POST /admin/service-accounts/status", h.setServiceAccountStatus)
	h.mux.HandleFunc("POST /admin/service-accounts/token", h.rotateServiceAccountToken)
	h.mux.HandleFunc("POST /admin/service-accounts/delete", h.deleteServiceAccount)
	h.mux.HandleFunc("GET /admin/deleted-users", h.deletedUsers)
	h.mux.HandleFunc("POST /admin/deleted-users/disable", h.deletedUserDisable)
	h.mux.HandleFunc("POST /admin/deleted-users/disable-all", h.deletedUsersDisableAll)
	h.mux.HandleFunc("POST /admin/deleted-users/dismiss", h.deletedUserDismiss)
	h.mux.HandleFunc("POST /admin/deleted-users/delete", h.deletedUserDelete)
	h.mux.HandleFunc("POST /admin/sources/ldap/sync-options", h.saveLDAPSyncOptions)
	h.mux.HandleFunc("GET /account/api", h.apiAccess)
	h.mux.HandleFunc("POST /account/api/tokens", h.apiTokenCreate)
	h.mux.HandleFunc("POST /account/api/tokens/revoke", h.apiTokenRevoke)
	h.mux.HandleFunc("GET /admin/roles", h.roles)
	h.mux.HandleFunc("POST /admin/roles", h.createRole)
	h.mux.HandleFunc("POST /admin/roles/assign", h.assignRole)
	h.mux.HandleFunc("GET /admin/service-accounts", h.serviceAccounts)
	h.mux.HandleFunc("POST /admin/service-accounts", h.createServiceAccount)
	h.mux.HandleFunc("GET /admin/audit", h.auditEvents)
	h.mux.HandleFunc("GET /admin/ldap", h.ldapSettings)
	h.mux.HandleFunc("POST /admin/ldap", h.updateLDAPSettings)
	h.mux.HandleFunc("GET /admin/radius", h.radiusSettings)
	h.mux.HandleFunc("POST /admin/radius", h.updateRADIUSSettings)
	h.mux.HandleFunc("POST /admin/radius/clients", h.createRADIUSClient)
	h.mux.HandleFunc("GET /admin/radius/policy", h.radiusPolicy)
	h.mux.HandleFunc("POST /admin/radius/policy/attributes", h.radiusAttributeCreate)
	h.mux.HandleFunc("POST /admin/radius/policy/attributes/delete", h.radiusAttributeDelete)
	h.mux.HandleFunc("POST /admin/radius/policy/group", h.radiusClientGroup)
	h.mux.HandleFunc("GET /admin/radius/sessions", h.radiusSessions)
	h.mux.HandleFunc("POST /admin/radius/clients/status", h.setRADIUSClientStatus)
	h.mux.HandleFunc("GET /admin/sources", h.directorySources)
	h.mux.HandleFunc("POST /admin/sources/ldap", h.createLDAPSource)
	h.mux.HandleFunc("GET /admin/sources/ldap/{id}", h.editLDAPSource)
	h.mux.HandleFunc("POST /admin/sources/ldap/{id}", h.updateLDAPSource)
	h.mux.HandleFunc("POST /admin/sources/ldap/inspect", h.inspectLDAPSource)
	h.mux.HandleFunc("POST /admin/sources/ldap/sync", h.syncLDAPSource)
	h.mux.HandleFunc("POST /admin/sources/ldap/detect", h.detectLDAPSource)
	h.mux.HandleFunc("POST /admin/sources/radius", h.createRADIUSSource)
	h.mux.HandleFunc("GET /admin/sources/radius/{id}", h.editRADIUSSource)
	h.mux.HandleFunc("POST /admin/sources/radius/{id}", h.updateRADIUSSource)
	h.mux.HandleFunc("POST /admin/sources/radius/test", h.testRADIUSSource)
	h.mux.HandleFunc("POST /admin/sources/radius/link", h.linkRADIUSUser)
	h.mux.HandleFunc("GET /admin/policies", h.authenticationPolicies)
	h.mux.HandleFunc("POST /admin/policies", h.createAuthenticationPolicy)
	h.mux.HandleFunc("POST /admin/policies/status", h.setAuthenticationPolicyStatus)
	h.registerAPI()
	h.mux.HandleFunc("POST /api/v1/sources/ldap/{id}/sync", h.apiSyncLDAPSource)
	h.mux.HandleFunc("GET /admin/applications", h.applications)
	h.mux.HandleFunc("POST /admin/applications", h.createApplication)
	h.mux.HandleFunc("POST /admin/applications/claims", h.setClaimMapping)
	h.mux.HandleFunc("POST /admin/applications/manage", h.manageApplication)
	h.registerOutpost()
	h.registerPKI()
	h.registerGPG()
	h.mux.HandleFunc("GET /static/brand.css", h.brandCSS)
	h.mux.HandleFunc("GET /brand/logo", h.brandImage("logo"))
	h.mux.HandleFunc("GET /brand/favicon", h.brandImage("favicon"))
	h.mux.HandleFunc("GET /favicon.ico", h.brandImage("favicon"))
	h.mux.HandleFunc("GET /brand/icon/{file}", h.brandIcon)
	h.mux.HandleFunc("GET /admin/branding/preview/{id}/{kind}", h.brandPreview)
	h.mux.HandleFunc("GET /admin/branding", h.brandingAdmin)
	h.mux.HandleFunc("POST /admin/branding", h.brandingSave)
	h.mux.HandleFunc("POST /admin/branding/delete", h.brandingDelete)
	h.mux.HandleFunc("GET /admin/session-settings", h.sessionSettingsGet)
	h.mux.HandleFunc("POST /admin/session-settings", h.sessionSettingsSave)
	setCSRFKey(cfg.EncryptionKey)
	return hostCookies(cfg.Issuer, clientInfo(cfg.TrustedProxies, h.rateLimit(h.proxyIntercept(h.logRejected(securityHeadersFor(cfg.Issuer, h.popupSignInCOOP(h.withBrand(h.loadSession(h.enforceAuthenticationPolicies(h))))))))))
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) { h.mux.ServeHTTP(w, r) }

func (h *handler) cachedSessionSettings(ctx context.Context) domain.SessionSettings {
	h.sessionMu.Lock()
	defer h.sessionMu.Unlock()
	if !h.sessionSettingsAt.IsZero() && time.Since(h.sessionSettingsAt) < 30*time.Second {
		return h.sessionSettings
	}
	ss, err := h.backend.SessionSettings(ctx)
	if err == nil {
		h.sessionSettings = ss
		h.sessionSettingsAt = time.Now()
	} else if h.sessionSettingsAt.IsZero() {
		h.sessionSettings = domain.SessionSettings{SessionLifetimeMinutes: 720}
	}
	return h.sessionSettings
}

func (h *handler) sessionLifetime(ctx context.Context) time.Duration {
	ss := h.cachedSessionSettings(ctx)
	if ss.SessionLifetimeMinutes <= 0 {
		return 12 * time.Hour
	}
	return time.Duration(ss.SessionLifetimeMinutes) * time.Minute
}

func (h *handler) loadSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The idle status check must not count as activity; it reads the session itself.
		if r.URL.Path == idleStatusPath {
			next.ServeHTTP(w, r)
			return
		}
		if cookie, err := r.Cookie("nativesso_session"); err == nil {
			if session, err := h.backend.Session(r.Context(), cookie.Value); err == nil {
				// Reporting activity resets the idle clock, so it must come from this application's own pages:
				// a page on a sibling site could otherwise keep a session alive forever. A custom header cannot be
				// sent cross-origin without a CORS preflight, which this server never grants.
				if r.URL.Path == "/session/activity" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(session.CSRFToken)) != 1 {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
				ss := h.cachedSessionSettings(r.Context())
				var active bool
				if countsAsActivity(r) {
					active, _ = h.backend.TouchSessionIdle(r.Context(), cookie.Value, ss.IdleTimeoutMinutes)
				} else {
					// Same-site subresource requests (an image on a sibling subdomain) must not keep the session alive,
					// but an idle-expired session still ends.
					_, active, _ = h.backend.SessionIdleRemaining(r.Context(), cookie.Value, ss.IdleTimeoutMinutes)
				}
				if active {
					if h.config.RequireAdminMFA && session.MFAAt == nil && (r.URL.Path == "/admin" || strings.HasPrefix(r.URL.Path, "/admin/") || strings.HasPrefix(r.URL.Path, "/account/api")) {
						if r.Method != http.MethodGet {
							http.Error(w, "strong authentication required", http.StatusForbidden)
							return
						}
						http.Redirect(w, r, stepUpURL(r.URL.RequestURI(), domain.AuthMFA), http.StatusSeeOther)
						return
					}
					r = r.WithContext(store.WithFreshAuth(store.WithActor(context.WithValue(r.Context(), sessionKey{}, session), store.Actor{UserID: session.User.ID}), sessionFreshForChanges(session)))
					if ss.IdleTimeoutMinutes > 0 {
						h.setCookie(w, "nativesso_idle_hint", strconv.Itoa(ss.IdleTimeoutMinutes), time.Duration(ss.IdleTimeoutMinutes)*time.Minute, false)
					}
				} else {
					h.endIdleSession(w, r.Context(), session, ss.IdleTimeoutMinutes)
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// countsAsActivity reports whether a request may reset the idle clock: not static files, and not a request that
// the browser says came from another origin of the same site (Lax cookies are still sent on those).
func countsAsActivity(r *http.Request) bool {
	if strings.HasPrefix(r.URL.Path, "/static/") {
		return false
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
		return true
	}
	return false
}

func currentSession(r *http.Request) (domain.Session, bool) {
	session, ok := r.Context().Value(sessionKey{}).(domain.Session)
	return session, ok
}

func (h *handler) home(w http.ResponseWriter, r *http.Request) {
	if session, ok := currentSession(r); ok {
		http.Redirect(w, r, h.adminLanding(r.Context(), session.User.ID), http.StatusSeeOther)
		return
	}
	initialized, err := h.backend.Initialized(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !initialized {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (h *handler) loginGet(w http.ResponseWriter, r *http.Request) {
	initialized, err := h.backend.Initialized(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !initialized {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	token, err := h.formCSRF(w, r, "nativesso_login_csrf", 20*time.Minute)
	if err != nil {
		h.internalError(w, err)
		return
	}
	notice, problem := "", ""
	if r.URL.Query().Get("reset") == "1" {
		notice = "Your password was changed. Sign in with the new password."
	}
	problem = socialErrorMessages[r.URL.Query().Get("error")]
	h.render(w, "login.html", h.withSocial(r, page{Title: "Sign in", CSRF: token, Next: safeNext(r.URL.Query().Get("next")), Notice: notice, Error: problem}))
}

func (h *handler) loginPost(w http.ResponseWriter, r *http.Request) {
	if !validDoubleSubmit(r, "nativesso_login_csrf") {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}
	next := safeNext(r.FormValue("next"))
	wait, reservation, blockErr := h.backend.ReserveLogin(r.Context(), webUsername(r.FormValue("username")), r.RemoteAddr)
	if blockErr != nil {
		h.internalError(w, blockErr)
		return
	} else if wait > 0 {
		// One audit event (and one round of notifications) per address and minute, however many blocked posts arrive.
		if h.limiter.Allow("login-blocked-audit|"+ratelimit.ClientKey(r.RemoteAddr), 1, 1.0/60) {
			_ = h.backend.Audit(r.Context(), "", "auth.login_blocked", r.RemoteAddr, map[string]any{"username": r.FormValue("username")})
		}
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		setFormActionCSP(w, h.formActionCSP("login.html", page{}))
		w.WriteHeader(http.StatusTooManyRequests)
		h.render(w, "login.html", h.withSocial(r, page{Title: "Sign in", CSRF: r.FormValue("csrf"), Next: next, Error: "Too many failed attempts. Try again in " + wait.Round(time.Minute+time.Second).String() + "."}))
		return
	}
	user, challenge, err := h.backend.AuthenticateInteractive(r.Context(), r.FormValue("username"), r.FormValue("password"))
	if err != nil {
		reservation.Fail() // the attempt was reserved before the check, so concurrent guesses are all counted
	} else {
		reservation.Release()
	}
	if err == nil && challenge != nil {
		h.showRADIUSChallenge(w, r, challenge, next)
		return
	}
	if err != nil {
		h.render(w, "login.html", h.withSocial(r, page{Title: "Sign in", CSRF: r.FormValue("csrf"), Next: next, Error: "Invalid username or password."}))
		return
	}
	h.finishLogin(w, r, user, next, h.backend.PasswordSource(r.Context(), user.ID), func(message string) {
		h.render(w, "login.html", h.withSocial(r, page{Title: "Sign in", CSRF: r.FormValue("csrf"), Next: next, Error: message}))
	})
}

// finishLogin applies MFA and authentication policy to a user whose primary
// credential was already accepted (a password or a social sign-in), then opens
// the session. source is how the user signed in (see domain.Session.Source).
// fail reports a message on the sign-in page.
func (h *handler) finishLogin(w http.ResponseWriter, r *http.Request, user domain.User, next, source string, fail func(message string)) {
	status, err := h.backend.MFAStatus(r.Context(), user.ID)
	if err != nil {
		h.internalError(w, err)
		return
	}
	if status.Enabled {
		challenge, challengeErr := h.backend.CreateMFAChallenge(r.Context(), user.ID, next, source, 10*time.Minute)
		if challengeErr != nil {
			h.internalError(w, challengeErr)
			return
		}
		h.setCookie(w, "nativesso_mfa_challenge", challenge, 10*time.Minute, true)
		http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
		return
	}
	decision, err := h.backend.EvaluateAuthenticationPolicy(r.Context(), user.ID, "login")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if decision.RequireMFA || status.Always {
		if status.Passkeys > 0 {
			fail("This account requires multifactor authentication. Use Sign in with a passkey.")
			return
		}
		fail("This account requires multifactor authentication, but no usable factor is enrolled. Contact an administrator.")
		return
	}
	lt := h.sessionLifetime(r.Context())
	token, _, err := h.backend.CreateSourcedSession(r.Context(), user.ID, lt, r.RemoteAddr, "password", source, false)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.recordLoginSuccess(r, user)
	h.startSession(w, r, token, lt)
	if next == "" {
		next = h.adminLanding(r.Context(), user.ID)
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// recordLoginSuccess notes a completed sign-in. It runs only once the session exists: a correct password alone
// (the second factor still pending) must not appear as a success, reset the failure counters or make the
// network look familiar.
func (h *handler) recordLoginSuccess(r *http.Request, user domain.User) {
	_ = h.backend.RecordLoginSuccess(r.Context(), user.ID, user.Username, user.Email, r.RemoteAddr, h.emailEnabled(r.Context()))
}

// startSession sets the new session cookie and ends the session the browser presented, if any. Signing in again
// (including a re-authentication an application asked for) replaces the session instead of leaving the old one
// valid, and a session id fixed by someone else is never carried into the new sign-in.
func (h *handler) startSession(w http.ResponseWriter, r *http.Request, token string, lifetime time.Duration) {
	if cookie, err := r.Cookie("nativesso_session"); err == nil && cookie.Value != token {
		_ = h.backend.DeleteSession(r.Context(), cookie.Value)
	}
	h.setCookie(w, "nativesso_session", token, lifetime, true)
}

func (h *handler) loginMFAGet(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie("nativesso_mfa_challenge"); err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	token, err := h.formCSRF(w, r, "nativesso_mfa_csrf", 10*time.Minute)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "login_mfa.html", page{Title: "Verify sign in", CSRF: token})
}

func (h *handler) loginMFAPost(w http.ResponseWriter, r *http.Request) {
	if !validDoubleSubmit(r, "nativesso_mfa_csrf") {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}
	cookie, err := r.Cookie("nativesso_mfa_challenge")
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	reservation, ok := h.reserveCredential(r, credentialSource(r, "mfa"))
	if !ok {
		http.Error(w, "retry later", http.StatusTooManyRequests)
		return
	}
	user, next, source, err := h.backend.CompleteMFAChallenge(r.Context(), cookie.Value, r.FormValue("code"), r.RemoteAddr)
	if err != nil {
		reservation.Fail()
		h.render(w, "login_mfa.html", page{Title: "Verify sign in", CSRF: r.FormValue("csrf"), Error: "Invalid or expired verification code."})
		return
	}
	lt := h.sessionLifetime(r.Context())
	token, _, err := h.backend.CreateSourcedSession(r.Context(), user.ID, lt, r.RemoteAddr, "totp", source, true)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.setCookie(w, "nativesso_mfa_challenge", "", -time.Hour, true)
	h.recordLoginSuccess(r, user)
	h.startSession(w, r, token, lt)
	if next == "" {
		next = h.adminLanding(r.Context(), user.ID)
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (h *handler) logout(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if cookie, err := r.Cookie("nativesso_session"); err == nil {
		_ = h.backend.DeleteSession(r.Context(), cookie.Value)
	}
	h.setCookie(w, "nativesso_session", "", -time.Hour, true)
	h.setCookie(w, "nativesso_idle_hint", "", -time.Hour, false)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (h *handler) admin(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "users.read")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	users, err := h.backend.ListUsers(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	canGrant, _ := h.backend.IsEffectiveAdmin(r.Context(), session.User.ID)
	h.render(w, "admin.html", page{Title: "Administration", User: &session.User, Users: users, CSRF: session.CSRFToken, CanGrantAdmin: canGrant, CreateSources: h.creatableSources(r.Context(), true)})
}

func firstError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// optionalInt reads a non-negative whole number from a form; blank is 0.
func optionalInt(value, label string) (int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, nil
	}
	number, err := strconv.Atoi(value)
	if err != nil || number < 0 {
		return 0, fmt.Errorf("%s must be a whole number", label)
	}
	return number, nil
}

// creatableSources lists the enabled LDAP sources that allow creating users
// (or groups) directly in the directory, for the create forms.
func (h *handler) creatableSources(ctx context.Context, users bool) []domain.LDAPSource {
	sources, err := h.backend.ListLDAPSources(ctx)
	if err != nil {
		return nil
	}
	var out []domain.LDAPSource
	for _, source := range sources {
		if source.Active && ((users && source.Provision.CreateUsers) || (!users && source.Provision.CreateGroups)) {
			out = append(out, source)
		}
	}
	return out
}

func (h *handler) createUser(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "users.write")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	username, email, display := strings.TrimSpace(r.FormValue("username")), strings.TrimSpace(r.FormValue("email")), strings.TrimSpace(r.FormValue("display_name"))
	if sourceID := r.FormValue("directory"); sourceID != "" {
		uid, uidErr := optionalInt(r.FormValue("uid_number"), "UID number")
		gid, gidErr := optionalInt(r.FormValue("gid_number"), "GID number")
		err = firstError(uidErr, gidErr)
		if err == nil {
			err = h.backend.CreateLDAPUser(r.Context(), session.User.ID, sourceID, domain.LDAPNewUser{Username: username, Email: email, DisplayName: display, GivenName: strings.TrimSpace(r.FormValue("given_name")), Surname: strings.TrimSpace(r.FormValue("surname")), Password: r.FormValue("password"), UIDNumber: uid, GIDNumber: gid, HomeDirectory: r.FormValue("home_directory"), LoginShell: r.FormValue("login_shell"), ExtraAttrs: r.FormValue("extra_attrs")}, r.RemoteAddr)
		}
	} else {
		err = h.backend.CreateUser(r.Context(), session.User.ID, username, email, display, r.FormValue("password"), r.RemoteAddr)
	}
	if err != nil {
		users, _ := h.backend.ListUsers(r.Context())
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "admin.html", page{Title: "Administration", User: &session.User, Users: users, CSRF: session.CSRFToken, Error: err.Error(), CreateSources: h.creatableSources(r.Context(), true)})
		return
	}
	h.flash(w, "User created")
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (h *handler) userAction(w http.ResponseWriter, r *http.Request, msg string, run func(session domain.Session) error) {
	session, allowed, err := h.permission(r, "users.write")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err = run(session); err != nil {
		users, _ := h.backend.ListUsers(r.Context())
		canGrant, _ := h.backend.IsEffectiveAdmin(r.Context(), session.User.ID)
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "admin.html", page{Title: "Administration", User: &session.User, Users: users, CSRF: session.CSRFToken, Error: err.Error(), CanGrantAdmin: canGrant, CreateSources: h.creatableSources(r.Context(), true)})
		return
	}
	h.flash(w, msg)
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

// setUserAdmin grants or removes the administrator flag. It needs users.write
// and the caller must themselves be an administrator: holding users.write alone
// must never be a path to full control.
func (h *handler) setUserAdmin(w http.ResponseWriter, r *http.Request) {
	h.userAction(w, r, "Administrator role updated", func(session domain.Session) error {
		if ok, err := h.backend.IsEffectiveAdmin(r.Context(), session.User.ID); err != nil {
			return err
		} else if !ok {
			return fmt.Errorf("only administrators can grant or remove administrator rights")
		}
		return h.backend.SetUserAdmin(r.Context(), session.User.ID, r.FormValue("user_id"), r.FormValue("admin") == "true", r.RemoteAddr)
	})
}

func (h *handler) setUserStatus(w http.ResponseWriter, r *http.Request) {
	h.userAction(w, r, "Account status updated", func(session domain.Session) error {
		return h.backend.SetUserActive(r.Context(), session.User.ID, r.FormValue("user_id"), r.FormValue("active") == "true", r.RemoteAddr)
	})
}

func (h *handler) resetUserPassword(w http.ResponseWriter, r *http.Request) {
	h.userAction(w, r, "Password reset", func(session domain.Session) error {
		if err := h.guardAdminTarget(r, session, r.FormValue("user_id")); err != nil {
			return err
		}
		return h.backend.SetUserPassword(r.Context(), session.User.ID, r.FormValue("user_id"), r.FormValue("password"), r.RemoteAddr)
	})
}

func (h *handler) setUserEmailVerified(w http.ResponseWriter, r *http.Request) {
	h.userAction(w, r, "Email verification updated", func(session domain.Session) error {
		if err := h.guardAdminTarget(r, session, r.FormValue("user_id")); err != nil {
			return err
		}
		return h.backend.SetUserEmailVerified(r.Context(), session.User.ID, r.FormValue("user_id"), r.FormValue("verified") == "true", r.RemoteAddr)
	})
}

func (h *handler) updateUserProfile(w http.ResponseWriter, r *http.Request) {
	h.userAction(w, r, "Profile saved", func(session domain.Session) error {
		if err := h.guardAdminTarget(r, session, r.FormValue("user_id")); err != nil {
			return err
		}
		return h.backend.UpdateUserProfile(r.Context(), session.User.ID, r.FormValue("user_id"), r.FormValue("email"), r.FormValue("display_name"), r.RemoteAddr)
	})
}

// guardAdminTarget refuses a change to an administrator's password or profile
// by someone who is not an administrator. Holding users.write alone must never
// be a path to taking over an administrator account (a new password, or a new
// email followed by password recovery), and with LDAP write-back such a change
// also reaches the directory.
func (h *handler) guardAdminTarget(r *http.Request, session domain.Session, userID string) error {
	target, err := h.backend.IsEffectiveAdmin(r.Context(), userID)
	if err != nil || !target {
		return err
	}
	actor, err := h.backend.IsEffectiveAdmin(r.Context(), session.User.ID)
	if err != nil {
		return err
	}
	if !actor {
		return fmt.Errorf("only administrators can change an administrator's password or profile")
	}
	return nil
}

// ready reports whether this instance can serve traffic: the database must
// answer. Load balancers should use it, so a node that lost the database is
// taken out of rotation while /health/live keeps it from being restarted.
func (h *handler) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if _, err := h.backend.Initialized(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, `{"status":"unavailable"}`)
		return
	}
	writeJSON(w, http.StatusOK, `{"status":"ok"}`)
}

func (h *handler) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, `{"status":"ok"}`)
}
func (h *handler) css(w http.ResponseWriter, r *http.Request) {
	data, err := assets.ReadFile("static/app.css")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(data)
}
func (h *handler) passkeyJS(w http.ResponseWriter, r *http.Request) {
	data, err := assets.ReadFile("static/passkeys.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(data)
}
func (h *handler) uiJS(w http.ResponseWriter, r *http.Request) {
	data, err := assets.ReadFile("static/ui.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(data)
}
func (h *handler) render(w http.ResponseWriter, name string, data page) {
	data.Version = version.String()
	data.Issuer = h.config.Issuer
	data.Brand = brandOf(w)
	data.Recovery = h.emailEnabled(context.Background())
	setFormActionCSP(w, h.formActionCSP(name, data))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	if err := h.templates.ExecuteTemplate(w, name, data); err != nil {
		slog.Error("render failed", "error", err)
	}
}
func (h *handler) internalError(w http.ResponseWriter, err error) {
	slog.Error("request failed", "error", err)
	http.Error(w, "internal server error", http.StatusInternalServerError)
}
func (h *handler) setCookie(w http.ResponseWriter, name, value string, lifetime time.Duration, httpOnly bool) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: int(lifetime.Seconds()), Expires: time.Now().Add(lifetime), Secure: strings.HasPrefix(h.config.Issuer, "https://"), HttpOnly: httpOnly, SameSite: http.SameSiteLaxMode})
}
func (h *handler) flash(w http.ResponseWriter, msg string) {
	http.SetCookie(w, &http.Cookie{Name: "flash", Value: url.QueryEscape(msg), Path: "/", MaxAge: 10, Secure: strings.HasPrefix(h.config.Issuer, "https://"), HttpOnly: false, SameSite: http.SameSiteLaxMode})
}
func validDoubleSubmit(r *http.Request, name string) bool {
	if err := r.ParseForm(); err != nil {
		return false
	}
	cookie, err := r.Cookie(name)
	if err != nil || !validSignedToken(cookie.Value) {
		return false
	}
	a, b := []byte(cookie.Value), []byte(r.FormValue("csrf"))
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}
func validSessionCSRF(r *http.Request, session domain.Session) bool {
	if err := r.ParseForm(); err != nil {
		return false
	}
	a, b := []byte(session.CSRFToken), []byte(r.FormValue("csrf"))
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}

// formCSRF returns the double-submit token for an anonymous form, reusing the
// one already in the browser's cookie when it is well formed. Minting a fresh
// token on every GET broke forms that were already open: a second tab, the
// back button, a prefetch, or a forward-auth outpost bouncing several parallel
// requests to /login would each overwrite the cookie, and the earlier form then
// failed with "invalid CSRF token". The cookie's lifetime is extended on reuse.
func (h *handler) formCSRF(w http.ResponseWriter, r *http.Request, name string, lifetime time.Duration) (string, error) {
	token := ""
	if cookie, err := r.Cookie(name); err == nil && validSignedToken(cookie.Value) {
		token = cookie.Value
	}
	if token == "" {
		var err error
		if token, err = newSignedToken(); err != nil {
			return "", err
		}
	}
	h.setCookie(w, name, token, lifetime, true)
	return token, nil
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func writeJSON(w http.ResponseWriter, status int, value string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(value))
}

// safeNext accepts only same-site paths for post-login redirects. Besides
// requiring a single leading slash it rejects backslashes (browsers read "/\evil.example"
// as "//evil.example", a protocol-relative URL) and control characters (header injection).
func safeNext(value string) string {
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsRune(value, '\\') {
		return ""
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return value
}

func (h *handler) adminLanding(ctx context.Context, userID string) string {
	for _, target := range []struct{ permission, path string }{
		{"users.read", "/admin"}, {"groups.read", "/admin/groups"},
		{"applications.read", "/admin/applications"}, {"roles.manage", "/admin/roles"},
		{"service-accounts.read", "/admin/service-accounts"}, {"ldap.manage", "/admin/ldap"},
		{"radius.manage", "/admin/radius"}, {"policies.manage", "/admin/policies"},
		{"audit.read", "/admin/audit"}, {"tasks.manage", "/admin/tasks"}, {"scim.manage", "/admin/scim"}, {"social.manage", "/admin/social"}, {"proxy.manage", "/admin/proxy"}, {"branding.manage", "/admin/branding"}, {"pki.read", "/admin/pki"}, {"pki.request", "/admin/pki/requests"}, {"pki.approve", "/admin/pki/requests"}, {"notifications.manage", "/admin/notifications"},
	} {
		if allowed, err := h.backend.HasPermission(ctx, userID, target.permission); err == nil && allowed {
			return target.path
		}
	}
	if scope, err := h.backend.ScopeFor(ctx, userID, "groups.read", "group"); err == nil && scope.Any() {
		return "/admin/groups"
	}
	if scope, err := h.backend.ScopeFor(ctx, userID, "applications.read", "application"); err == nil && scope.Any() {
		return "/admin/applications"
	}
	// Not an administrator of anything: the self-management screen is the user's home.
	return selfServicePath
}

// selfServicePath is where ordinary users land: their own security settings.
const selfServicePath = "/account/security"

// endpointLevel is an application's endpoint protection level for the templates, "stepup" when none was set.
func endpointLevel(levels map[string]string, kind, id string) string {
	if level := levels[kind+":"+id]; level != "" {
		return level
	}
	return "stepup"
}
