package domain

import "time"

type User struct {
	ID          string
	Username    string
	Email       string
	DisplayName string
	IsAdmin     bool
	Active      bool
	CreatedAt   time.Time
}

type Group struct {
	ID        string
	Name      string
	Description string
	MemberCount int
	ChildCount int
	CreatedAt time.Time
}

type Role struct {
	ID          string
	Name        string
	Description string
	Permissions []string
	UserCount   int
	GroupCount  int
	CreatedAt   time.Time
}

type ServiceAccount struct {
	ID        string
	Name      string
	Active    bool
	CreatedAt time.Time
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
	ID      string
	Name    string
	Members []string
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
	SearchLimit    int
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

type Session struct {
	User      User
	CSRFToken string
	ExpiresAt time.Time
}

type OIDCClient struct {
	ID           string
	Name         string
	RedirectURIs []string
	Confidential bool
	CreatedAt    time.Time
}

type AuthorizationGrant struct {
	User         User
	ClientID     string
	RedirectURI  string
	Scope        string
	Nonce        string
	CodeChallenge string
	ExpiresAt    time.Time
}

type RefreshGrant struct {
	User      User
	ClientID  string
	Scope     string
	ExpiresAt time.Time
}
