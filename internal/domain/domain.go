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
	CreatedAt time.Time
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
