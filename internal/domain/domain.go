package domain

import (
	"strings"
	"time"
)

type User struct {
	ID       string
	Username string
	Email    string
	// EmailVerified is true while the stored address is one an administrator (or a source the
	// administrator trusts) confirmed. It is false again as soon as the address changes.
	EmailVerified bool
	DisplayName   string
	IsAdmin       bool
	Active        bool
	CreatedAt     time.Time
	// AdminViaGroup is true when the user is an administrator only through
	// membership of a group designated as administrators. Filled by ListUsers.
	AdminViaGroup bool
}

type Group struct {
	ID          string
	Name        string
	Description string
	MemberCount int
	ChildCount  int
	CreatedAt   time.Time
	Members     []Ref
	Children    []Ref
	// AdminGroup marks a group whose members (and members of its child groups) are administrators.
	AdminGroup bool
}

// Ref names another object by ID.
type Ref struct {
	ID   string
	Name string
}

type Role struct {
	ID          string
	Name        string
	Description string
	Permissions []string
	UserCount   int
	GroupCount  int
	Assignments []RoleAssignment
	CreatedAt   time.Time
}

type ServiceAccount struct {
	TokenExpiresAt, LastUsedAt *time.Time
	ID                         string
	Name                       string
	Active                     bool
	CreatedAt                  time.Time
}

// UserSession is one of a user's signed-in browser sessions. ID is the
// hexadecimal token hash: it identifies the session without being usable as it.
type UserSession struct {
	ID, AuthMethod       string
	CreatedAt, ExpiresAt time.Time
	MFA, Current         bool
}

type AuditEvent struct {
	ID            int64
	OccurredAt    time.Time
	ActorUsername string
	EventType     string
	RemoteAddress string
	Payload       string
}

type LDAPGroup struct {
	ID       string
	Name     string
	Members  []string
	Children []string
}

type DirectorySnapshot struct {
	Users  []User
	Groups []LDAPGroup
}

type LDAPSettings struct {
	ListenAddress  string
	BaseDN         string
	AllowAnonymous bool
	TLSCertFile    string
	TLSKeyFile     string
	TLSMode        string
	SearchLimit    int
	Compat         string
	BindGroupID    string // only members may bind; empty = every active user
	AnonAttributes string // comma-separated attributes anonymous searches may see; default uid, cn, objectClass
}

type RADIUSSettings struct {
	ListenAddress string
}

type RADIUSClient struct {
	ID              string
	Name            string
	Network         string
	Secret          string
	AllowPAP        bool
	AllowAccounting bool
	Active          bool
	CreatedAt       time.Time
}

type LDAPSource struct {
	ID                  string
	Name                string
	URL                 string
	StartTLS            bool
	BaseDN              string
	UserBaseDN          string
	GroupBaseDN         string
	UserFilter          string
	GroupFilter         string
	UsernameAttr        string
	EmailAttr           string
	DisplayNameAttr     string
	GroupNameAttr       string
	GroupMemberAttr     string
	BindDN              string
	BindPassword        string
	CAPEM               string
	Active              bool
	LastStatus          string
	LastUserCount       int
	LastGroupCount      int
	LastCheckedAt       *time.Time
	SyncIntervalMinutes int
	NextSyncAt          *time.Time
	LastSyncAt          *time.Time
	CreatedAt           time.Time
	// Sync says what a synchronization does with users that disappeared from the directory.
	Sync LDAPSyncOptions
	// IdentityMode says how a synchronization matches a directory entry to the local account it is linked to:
	// LDAPIdentityDN (the default: by the entry's DN), LDAPIdentityUUID (by an immutable unique ID, IdentityAttr, so
	// an entry that is renamed or moved keeps its account) or LDAPIdentityLogin (by the login name, the username
	// attribute: sAMAccountName on Active Directory). An empty mode is the DN.
	IdentityMode string
	// IdentityAttr is the unique ID attribute of the UUID mode: objectGUID on Active Directory, entryUUID on
	// OpenLDAP, nsUniqueId on 389 Directory Server, ipaUniqueID on FreeIPA, or another that never changes.
	IdentityAttr string
	// ProtectedDNs and ProtectedGroups extend the built-in Active Directory heuristic that keeps write-back away
	// from privileged entries. A DN matches itself and everything beneath it; a group DN protects its members,
	// direct or through nested groups. Sign-in is not affected.
	ProtectedDNs    []string
	ProtectedGroups []string
	// ImportAttributes are extra directory attributes copied to each user on
	// synchronization, for release in OIDC claims and SAML attributes.
	ImportAttributes []string
	// WriteProfile pushes administrator edits of a synchronized user's email and
	// display name to the directory, using the bind account.
	WriteProfile bool
	// PasswordWrite selects how password resets are written to the directory:
	// "" (disabled), LDAPPasswordModify or LDAPPasswordAD.
	PasswordWrite string
	// WriteGroups pushes group membership and nesting changes made in NativeSSO
	// to the directory (member / uniqueMember for groupOfNames and
	// groupOfUniqueNames, memberUid for posixGroup).
	WriteGroups bool
	// Provision says how users and groups are created in the directory.
	Provision LDAPProvisioning
}

// LDAP group kinds NativeSSO can create and maintain in a directory.
const (
	LDAPGroupOfNames       = "groupOfNames"
	LDAPGroupOfUniqueNames = "groupOfUniqueNames"
	LDAPPosixGroup         = "posixGroup"
	LDAPADGroup            = "group"
)

// LDAPProvisioning configures creating users and groups directly in an LDAP
// directory. Lists are comma separated; ExtraAttrs hold one "attribute=value"
// per line, where {username}, {displayname}, {email}, {uidnumber},
// {gidnumber}, {home} and {name} are replaced.
type LDAPProvisioning struct {
	CreateUsers       bool
	CreateGroups      bool
	UserClasses       string // e.g. "inetOrgPerson" or "inetOrgPerson,posixAccount,shadowAccount"
	UserRDNAttr       string // empty: the username attribute
	UserExtraAttrs    string
	GroupKind         string // one of the LDAPGroup* constants
	GroupExtraClasses string
	GroupExtraAttrs   string
	HomeTemplate      string // posixAccount homeDirectory, default /home/{username}
	LoginShell        string // posixAccount loginShell, default /bin/bash
	DefaultGID        int    // posixAccount gidNumber; 0 uses the user's own uidNumber
	FirstID           int    // lowest uidNumber/gidNumber handed out, default 10000
}

// LDAPNewUser is the input for creating a user in a directory.
type LDAPNewUser struct {
	Username, Email, DisplayName, GivenName, Surname, Password string
	UIDNumber, GIDNumber                                       int // 0: allocate
	HomeDirectory, LoginShell                                  string
	ExtraAttrs                                                 string
}

// LDAPNewGroup is the input for creating a group in a directory.
type LDAPNewGroup struct {
	Name, Description, Kind string
	GIDNumber               int // 0: allocate (posixGroup)
	ExtraAttrs              string
}

const (
	// LDAPPasswordModify uses the RFC 3062 Password Modify extended operation
	// (OpenLDAP, 389 Directory Server, FreeIPA and most other directories).
	LDAPPasswordModify = "passwordmodify"
	// LDAPPasswordAD replaces the Active Directory unicodePwd attribute. Active
	// Directory only accepts it over an encrypted connection.
	LDAPPasswordAD = "ad"
)

// How an LDAP source identifies its users (LDAPSource.IdentityMode).
const (
	LDAPIdentityDN    = "dn"
	LDAPIdentityUUID  = "uuid"
	LDAPIdentityLogin = "login"
)

type ExternalLDAPUser struct {
	// UniqueID is the value of the source's unique ID attribute, written as text (an objectGUID as a GUID); empty
	// unless the source identifies users by it, or when the entry has none.
	UniqueID    string
	DN          string
	Username    string
	Email       string
	DisplayName string
	// Attributes holds the source's import attributes, keyed by the configured name.
	Attributes map[string][]string
}

type ExternalLDAPGroup struct {
	DN      string
	Name    string
	Members []string
}

type ExternalLDAPSnapshot struct {
	Users  []ExternalLDAPUser
	Groups []ExternalLDAPGroup
	// Diagnose explains, for directory DNs the synchronization found nothing for, why the entry was not
	// in the search result. It is optional: the directory is only asked about users that went missing.
	Diagnose func(dns []string) map[string]string
}

// LDAPSyncOptions control what a synchronization does with users that are no longer in the directory.
type LDAPSyncOptions struct {
	// DeactivateMissing disables the account of a user that has disappeared from the directory. When false
	// the account stays active and the user is only listed under Deleted users.
	DeactivateMissing bool
	// GuardPercent holds the disabling back when more than this share of the source's users went missing at
	// once (1 to 100; 100 turns the check off), which usually means the source is misconfigured.
	GuardPercent int
	// GuardNote and GuardAt describe the latest sync that was held back, until a later one passes the check.
	GuardNote string
	GuardAt   *time.Time
}

// MissingLDAPUser is a user that disappeared from its LDAP source.
type MissingLDAPUser struct {
	SourceID, SourceName, UserID, Username, DisplayName, Email, ExternalDN, Reason string
	MissingSince                                                                   time.Time
	// Active is false once the account has been disabled.
	Active bool
}

type RADIUSSource struct {
	ID            string
	Name          string
	Server        string
	Secret        string
	TimeoutSecs   int
	JITProvision  bool
	Active        bool
	LastStatus    string
	LastCheckedAt *time.Time
	CreatedAt     time.Time
}

type Session struct {
	User            User
	CSRFToken       string
	ExpiresAt       time.Time
	AuthMethod      string
	AuthenticatedAt time.Time
	MFAAt           *time.Time
	// Source is how the session was opened: "password" (local account),
	// "passkey", or "ldap:<id>", "radius:<id>", "social:<id>", "saml:<id>".
	Source string
}

type AuthenticationPolicy struct {
	ID            string
	Name          string
	Priority      int
	Active        bool
	Context       string
	SubjectKind   string
	SubjectValue  string
	Requirement   string
	MaxAgeMinutes int
	CreatedAt     time.Time
}

type AuthenticationDecision struct {
	RequireMFA    bool
	MaxAgeMinutes int
}

type MFAStatus struct {
	Enabled       bool
	RecoveryCodes int
	Passkeys      int
	// Always is the user's own choice never to be signed in with a password
	// alone, even when no administrator policy asks for a second factor.
	Always bool
}

type PasskeyCredential struct {
	ID         string
	UserID     string
	Name       string
	PublicKey  []byte
	Algorithm  int64
	SignCount  uint32
	Transports string
	AAGUID     string
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

type OIDCClient struct {
	ID            string
	Name          string
	RedirectURIs  []string
	Confidential  bool
	CreatedAt     time.Time
	ClaimMappings []ClaimMapping
	// PKCEOptional lets a confidential client that cannot send PKCE use the
	// code flow without it. Public clients always need PKCE.
	PKCEOptional bool
	// SkipConsent bypasses the user-facing consent screen for trusted first-party
	// applications. The authorization code is issued immediately.
	SkipConsent bool
	// AllowPopupSignIn sends Cross-Origin-Opener-Policy: unsafe-none on this application's sign-in pages so a cross-origin
	// opener (e.g. Vault) can track the popup it opened. Off by default.
	AllowPopupSignIn bool
	// ScopesRestricted is true when the client has an allow-list (AllowedScopes). Clients created before the list
	// existed have none and may ask for every scope the server supports.
	ScopesRestricted bool
	AllowedScopes    string
}

// DefaultClientScopes is what a new client may ask for.
const DefaultClientScopes = "openid profile email"

// ScopeAllowed reports whether the client may be granted scope (one scope name).
func (c OIDCClient) ScopeAllowed(scope string) bool {
	if !c.ScopesRestricted {
		return true
	}
	for _, allowed := range strings.Fields(c.AllowedScopes) {
		if allowed == scope {
			return true
		}
	}
	return false
}

// ClaimMapping adds a custom claim to ID tokens and userinfo for one client.
// Source is one of user_id, username, email, display_name, is_admin, groups
// or static (which emits Value).
type ClaimMapping struct {
	ClientID string
	Claim    string
	Source   string
	Value    string
}

// Assurance is how the session behind a token was opened, kept so that a refresh can be checked against what the
// application requires now (FE-11). The zero value means unknown, as for tokens issued before it was recorded.
type Assurance struct {
	Known      bool
	AuthMethod string
	Source     string
	MFAAt      *time.Time
}

type AuthorizationGrant struct {
	Assurance     Assurance
	User          User
	ClientID      string
	RedirectURI   string
	Scope         string
	Nonce         string
	CodeChallenge string
	AuthTime      time.Time
	ExpiresAt     time.Time
}

type RefreshGrant struct {
	Assurance Assurance
	User      User
	ClientID  string
	Scope     string
	ExpiresAt time.Time
	AuthTime  time.Time
}

// Scope describes which resources of one kind a user may act on.
type Scope struct {
	All bool
	IDs map[string]bool
}

func (s Scope) Allows(id string) bool { return s.All || s.IDs[id] }
func (s Scope) Any() bool             { return s.All || len(s.IDs) > 0 }

// RoleAssignment records a role granted to a user, group or service account.
type RoleAssignment struct {
	SubjectType string
	SubjectID   string
	Name        string
}

// SAMLServiceProvider is a registered SAML relying party.
type SAMLServiceProvider struct {
	ID, EntityID, Name, ACSURL, NameIDFormat string
	Active                                   bool
	CreatedAt                                time.Time
	SLOURL, SigningCertPEM                   string
	// ACSURLs lists every accepted assertion consumer service URL; the first is
	// ACSURL, used when a request names none.
	ACSURLs []string
	// Attributes, when set, replace the default attributes in assertions.
	Attributes []SAMLAttributeMapping
	// VerifiedEmailOnly withholds the email address (as NameID and as attribute) from a user whose address is not
	// verified; the NameID then falls back to the persistent user ID (FE-5).
	VerifiedEmailOnly bool
}

// SAMLDebugMessage is one SAML message recorded while debugging is on.
// Direction is "in" (received) or "out" (sent); Party is the issuer of a
// received message or the destination of a sent one.
type SAMLDebugMessage struct {
	ID                                                                    string
	CreatedAt                                                             time.Time
	Direction, Party, MessageType, Binding, Endpoint, RelayState, Outcome string
	XML                                                                   string
}

// SAMLAttributeMapping releases one user property as a SAML attribute.
type SAMLAttributeMapping struct{ Attribute, Source, Value string }

// DirectoryAttribute is a value copied from a user's directory entry.
type DirectoryAttribute struct {
	Name   string
	Values []string
}

// DirectoryValues returns the values of one attribute, matching the name
// without regard to case as LDAP does.
func DirectoryValues(attrs []DirectoryAttribute, name string) []string {
	for _, a := range attrs {
		if strings.EqualFold(a.Name, name) {
			return a.Values
		}
	}
	return nil
}

// ScheduledTask is a recurring maintenance job run by the worker role.
type ScheduledTask struct {
	Name, Description, LastStatus string
	IntervalMinutes, Param        int
	Enabled                       bool
	NextRunAt                     time.Time
	LastRunAt                     *time.Time
	LastDurationMS                int
}

// NotificationRule sends matching audit events to an email address or webhook.
// EventPattern is an exact event type, a prefix ending in "*" (for example
// "auth.*") or "*" for everything.
type NotificationRule struct {
	ID, Name, EventPattern, Channel, Target string
	Active                                  bool
	HasSecret                               bool
	CreatedAt                               time.Time
}

// SCIMUser is the directory view of a user exchanged over SCIM.
type SCIMUser struct {
	ID, ExternalID, UserName, DisplayName, Email string
	Active                                       bool
	Created, Modified                            time.Time
	Groups                                       []Ref
}

// SCIMGroup is the directory view of a group exchanged over SCIM.
type SCIMGroup struct {
	ID, ExternalID, DisplayName string
	Created                     time.Time
	Members                     []Ref
}

// SCIMUserChange lists the attributes a SCIM write sets; nil means unchanged.
type SCIMUserChange struct {
	ExternalID, UserName, DisplayName, Email *string
	Active                                   *bool
}

// SCIMGroupChange lists the attributes of a group write. Members replaces the
// whole member list when non-nil; Add and Remove adjust it.
type SCIMGroupChange struct {
	ExternalID, DisplayName *string
	Members                 *[]string
	Add, Remove             []string
}

// SCIMSource is an external SCIM server that NativeSSO pulls users and groups from.
type SCIMSource struct {
	ID, Name, BaseURL, Token, LastStatus string
	Active                               bool
	LastCheckedAt                        *time.Time
	LastUserCount, LastGroupCount        int
}

// SCIMSnapshot is what a SCIM source currently contains.
type SCIMSnapshot struct {
	Users  []SCIMRemoteUser
	Groups []SCIMRemoteGroup
}

type SCIMRemoteUser struct {
	ID, UserName, DisplayName, Email string
	Active                           bool
}

type SCIMRemoteGroup struct {
	ID, DisplayName string
	MemberIDs       []string
}

// SocialSource is an external OpenID Connect provider users can sign in with.
type SocialSource struct {
	ID, Name, Issuer, ClientID, ClientSecret, Scopes, AllowedDomains string
	AllowCreate, Active                                              bool
}

// SocialIdentity links a local user to an account at a social source.
type SocialIdentity struct {
	SourceID, SourceName, Subject, Email string
	Provisioned                          bool
	LinkedAt                             time.Time
}

// SocialLoginState is what the callback needs to finish a flow.
type SocialLoginState struct {
	SourceID, Nonce, CodeVerifier, LinkUserID, Next string
}

// ProxyApp is a web application protected by the outpost, either by answering a
// reverse proxy's forward-auth requests ("forward") or by proxying to the
// application itself ("proxy").
type ProxyApp struct {
	ID, Name, ExternalURL, Host, Mode, UpstreamURL string
	RequiredGroupID, RequiredGroupName             string
	SessionHours                                   int
	Active                                         bool
}

// RADIUSReplyAttribute is added to Access-Accept packets. ClientID and GroupID
// scope it; empty means every client or every user.
type RADIUSReplyAttribute struct {
	ID, ClientID, ClientName, GroupID, GroupName, Name, Value string
}

// RADIUSAccounting is one accounting request, reduced to what NativeSSO tracks.
type RADIUSAccounting struct {
	SessionID, Username, Status, NASIP, FramedIP, TerminateCause string
	InputOctets, OutputOctets                                    uint64
	SessionTime                                                  uint32
}

// RADIUSSession is a tracked network session.
type RADIUSSession struct {
	Client, SessionID, Username, NASIP, FramedIP, Status, TerminateCause string
	StartedAt, LastUpdate                                                time.Time
	StoppedAt                                                            *time.Time
	InputOctets, OutputOctets                                            uint64
	SessionTime                                                          int64
}

// Brand customizes the product name, colours, logo and texts shown to users.
// Host "" is the default profile; any other host applies to requests that
// arrive on that custom domain.
type Brand struct {
	ID, Host, Name, Accent, Tagline, Footer string
	// Scheme names the colour preset the colours came from ("" for hand-picked colours); it is only a label.
	Scheme string
	Colors BrandColors
	// Logo and Favicon are "" (the product initial), "preset:<id>" (a built-in mark) or "upload" (a stored image).
	// An empty Favicon follows the logo.
	Logo, Favicon string
	// Version changes whenever the profile does; it makes image URLs cache-safe.
	Version string
	// LogoFile and FaviconFile carry freshly uploaded images into SaveBrand; they are never filled by reads.
	LogoFile, FaviconFile *BrandAsset
}

// BrandColors are the optional surface colours for the dark and the light theme, as #rrggbb. Empty means the
// built-in colour.
type BrandColors struct {
	Background, Surface, Text, BackgroundLight, SurfaceLight, TextLight string
}

// BrandAsset is an uploaded image.
type BrandAsset struct {
	ContentType string
	Data        []byte
}

// GPGKey is a public OpenPGP key held by the key server.
type GPGKey struct {
	Fingerprint, KeyID, Algo string
	Bits                     int
	UIDs                     []string
	Created                  time.Time
	Expires                  *time.Time
	Revoked                  bool
	SubkeyCount              int
	SigCount                 int
	Armor, Source, AddedBy   string
	AddedAt                  time.Time
}

// GPGSettings controls the key server (HKP) endpoints.
type GPGSettings struct {
	Enabled bool
	// UploadPolicy is "off" (keys are added by administrators only) or "anyone" (HKP uploads are accepted).
	UploadPolicy string
}

// GPGUpstream sends matching queries to another key server. Match is "*" (everything) or an email domain such as
// "example.org" (searches for addresses at that domain). Mode "redirect" answers with an HTTP redirect without
// looking locally; mode "proxy" looks locally first and asks the other server only when nothing is found.
type GPGUpstream struct {
	ID, Match, URL, Mode string
	Position             int
}

// Initial is the letter shown in the logo mark.
func (b Brand) Initial() string {
	for _, r := range b.Name {
		return strings.ToUpper(string(r))
	}
	return "N"
}

// PKICA is a certificate authority in the hierarchy.
type PKICA struct {
	ID, Name, ParentID, ParentName, Subject, Backend, Status, CertPEM string
	NotAfter                                                          time.Time
}

// PKIProfile constrains what a CA issues. Extensions reference registry entries.
type PKIProfile struct {
	ID, Name        string
	KeyUsage        []string
	ExtKeyUsage     []string
	MaxValidityDays int
	DefaultDays     int
	AllowedSANTypes []string
	RequireSAN      bool
	RequireCN       bool
	AllowedKeyAlgos []string
	MinRSABits      int
	Extensions      []PKIProfileExtension
	// NameRules limit the names the profile may issue (see internal/pki/names.go); empty means no limit.
	NameRules []string
	// CAIDs are the authorities allowed to issue with this profile; empty means any.
	CAIDs []string
}

type PKIProfileExtension struct {
	OIDDefID, Name, OID, Value string
	Critical                   bool
}

// PKIOIDDef is a named OID in the registry, usable as a custom certificate extension.
type PKIOIDDef struct {
	ID, OID, Name, Description, ValueType, DefaultValue string
	Critical                                            bool
}

type PKIRequest struct {
	ID, CAID, CAName, ProfileID, ProfileName, RequesterID, RequesterName, Subject, Status, Reason, DecidedBy, CertificateID, CSRPEM string
	RequestedDays                                                                                                                   int
	CreatedAt                                                                                                                       time.Time
}

type PKICertificate struct {
	ID, CAID, CAName, Serial, Subject, SANs, ProfileName, Status, CertPEM string
	NotBefore, NotAfter, CreatedAt                                        time.Time
	RevokedAt                                                             *time.Time
	RevocationReason                                                      int
}

// SAMLSource is an external SAML 2.0 identity provider users can sign in with.
type SAMLSource struct {
	ID, Name, IdPEntityID, SSOURL, IdPCertPEM, UsernameAttr, EmailAttr, DisplayAttr, AllowedDomains string
	AllowCreate, Active                                                                             bool
	// EmailTrusted: the identity provider's email address counts as verified (for the allowed-domain check and for
	// the address stored on a new account). Off by default; sources that existed before the setting keep it on.
	EmailTrusted bool
	// EmailVerifiedTrusted: an address the provider asserts at just-in-time sign-up is recorded as verified (and so
	// released as email_verified=true). Needs EmailTrusted. Off for every source unless an administrator opts in.
	EmailVerifiedTrusted bool
	// VerifiedAccounts: accounts whose current address is recorded as verified through this source (display only).
	VerifiedAccounts int
}

// SAMLLink ties a local user to a NameID at a SAML source.
type SAMLLink struct {
	SourceID, SourceName, NameID, Email string
	Provisioned                         bool
	LinkedAt                            time.Time
}

// RADIUSChallenge is an Access-Challenge from an external RADIUS source that
// the user must answer (for example with a one-time code).
type RADIUSChallenge struct {
	Token, Message string
}

// Application kinds that share the access model.
const (
	AppOIDC  = "oidc"
	AppSAML  = "saml"
	AppProxy = "proxy"
)

// Sign-in strength an application can require. AuthAny accepts any sign-in;
// AuthMFA needs a second factor (authenticator code or passkey) in the
// session; AuthPasskey needs a passkey in the session.
const (
	AuthAny     = ""
	AuthMFA     = "mfa"
	AuthPasskey = "passkey"
)

// AppRef identifies one application of any kind.
type AppRef struct {
	Kind, ID, Name string
	Active         bool
}

// AppAssignment grants one user or one group (with its nested groups) access.
type AppAssignment struct {
	SubjectKind, SubjectID, SubjectName string
}

// AppAccess is an application's access configuration. When Restricted is
// false every active user may use it; otherwise only its assignments.
type AppAccess struct {
	AppRef
	Restricted  bool
	Requirement string
	Assignments []AppAssignment
	// Methods limits the sign-in methods accepted for the application; empty
	// accepts any. Values are SignInMethod IDs.
	Methods []string
}

// SignInMethod is a way of signing in that an application can require.
type SignInMethod struct{ ID, Label string }

// AccessDecision explains whether a user may use an application and why.
type AccessDecision struct {
	App         AppRef
	Allowed     bool
	Restricted  bool
	Requirement string
	Reasons     []string
	Methods     []string
}

// SMTPSettings configure outgoing email from the administration interface.
type SMTPSettings struct {
	Host, Port, Username, Password, From, TLSMode string
	UpdatedAt                                     *time.Time
}

// UserAPIToken is a short-lived API token a signed-in user made for themselves. It acts as the user.
type UserAPIToken struct {
	ID, Name             string
	CreatedAt, ExpiresAt time.Time
	LastUsedAt           *time.Time
}

// SessionSettings configure the session lifetime and idle timeout.
// SessionLifetimeMinutes 0 falls back to the default 720 (12 h).
// IdleTimeoutMinutes 0 disables idle enforcement.
type SessionSettings struct {
	SessionLifetimeMinutes int
	IdleTimeoutMinutes     int
}

// AppSCIMTarget is an application's outbound SCIM provisioning configuration and status.
type AppSCIMTarget struct {
	AppKind, AppID, BaseURL string
	HasToken, Enabled       bool
	// RemoveAction is what happens to an account when its user loses access: "deactivate" (the default) or "delete".
	RemoveAction string
	LastSyncAt   *time.Time
	LastStatus   string
	// Counts of what is provisioned now.
	Users, Groups, Deactivated, Failing int
}

// AppSCIMPlan is what a synchronization would do, or did.
type AppSCIMPlan struct {
	UsersCreate, UsersUpdate, UsersReactivate, UsersRemove int
	GroupsCreate, GroupsUpdate, GroupsDelete               int
	// Held is set when removing accounts was held back because too many would go at once.
	Held bool
	// Sample names the first users that would be created or removed.
	SampleCreate, SampleRemove []string
	// Failed counts items that could not be done in this run; Errors lists some of them.
	Failed int
	Errors []string
}

// AppSCIMFailure is a resource whose last synchronization failed.
type AppSCIMFailure struct {
	Resource, LocalID, Name, Error string
	Attempts                       int
	NextAttempt                    *time.Time
}

// EmailReview is one user's address as the email verification page shows it.
type EmailReview struct {
	UserID      string
	Username    string
	DisplayName string
	Email       string
	Active      bool
	IsAdmin     bool
	// State is "verified", "denied", "link_sent" (a verification link is outstanding) or "unverified".
	State string
	// By is who verified or denied the address: an administrator's username, "the user (email link)", or a source.
	By string
	// At is when it was verified or denied, or when the outstanding link was sent.
	At time.Time
}

// DebugEvent is one recorded step of a debug log: a protocol message (category "oidc") or a step of a connection to
// a source (category "source", subject the source's ID). Detail is text for an administrator to read, with secrets
// already removed.
type DebugEvent struct {
	ID, Category, Subject, Event, Outcome, Detail string
	CreatedAt                                     time.Time
}
