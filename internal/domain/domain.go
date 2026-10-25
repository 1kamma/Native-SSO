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
