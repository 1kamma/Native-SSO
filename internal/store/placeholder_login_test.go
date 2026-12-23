package store

import (
	"context"
	"testing"

	"nativesso/internal/domain"
	"nativesso/internal/socialoidc"
)

// Accounts created by federation or SCIM have no local password. Their stored
// hash must never verify, in particular not for the string the timing-equalising
// dummy hash is made from.
func TestProvisionedUsersCannotSignInWithPlaceholderPassword(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "placeholder-login")
	src := domain.SocialSource{ID: "src1", Name: "Example", AllowCreate: true, Active: true}
	if _, err := database.db.ExecContext(ctx, database.query(`INSERT INTO social_sources(id,name,issuer,client_id,client_secret,scopes,allow_create,active) VALUES($1,$2,'https://idp.example','c','s','openid email profile',true,true)`), src.ID, src.Name); err != nil { t.Skipf("cannot seed social source: %v", err) }
	user, err := database.SocialSignIn(ctx, src, socialoidc.Claims{Subject: "sub-1", Email: "jit@example.com", EmailVerified: true, Name: "Jit"}, "127.0.0.1:1")
	if err != nil { t.Fatal(err) }
	for _, guess := range []string{"not-a-real-user-password", "anything at all 123"} {
		if _, err = database.Authenticate(ctx, user.Username, guess); err == nil { t.Fatalf("social-provisioned user %q signed in with %q", user.Username, guess) }
	}
}
