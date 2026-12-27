package store

import (
	"context"
	"testing"
	"time"

	"nativesso/internal/domain"
)

// FE-11: a refresh token remembers how its session was opened, so raising the application's requirement later ends
// it, while a token that meets the new requirement keeps working.
func TestRefreshTokenIsRecheckedAgainstTheAppRequirement(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	admin, err := database.Authenticate(ctx, "admin", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	client, _, err := database.CreateOIDCClient(ctx, admin.ID, "Example", []string{"https://client.example/callback"}, true, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	mfa := time.Now().UTC()
	weak := domain.Assurance{Known: true, AuthMethod: "password", Source: "password"}
	strong := domain.Assurance{Known: true, AuthMethod: "password", Source: "password", MFAAt: &mfa}
	_, weakRefresh, err := database.IssueOIDCTokens(ctx, admin.ID, client.ID, "openid offline_access", time.Now(), weak)
	if err != nil {
		t.Fatal(err)
	}
	_, strongRefresh, err := database.IssueOIDCTokens(ctx, admin.ID, client.ID, "openid offline_access", time.Now(), strong)
	if err != nil {
		t.Fatal(err)
	}
	_, legacyRefresh, err := database.IssueOIDCTokens(ctx, admin.ID, client.ID, "openid offline_access", time.Now(), domain.Assurance{})
	if err != nil {
		t.Fatal(err)
	}
	if err = database.SetAppAccessSettings(ctx, admin.ID, domain.AppOIDC, client.ID, true, domain.AuthMFA, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = database.RotateRefreshToken(ctx, weakRefresh, client.ID); err == nil {
		t.Error("a token from a session without MFA survived the app requiring MFA")
	}
	grant, _, next, err := database.RotateRefreshToken(ctx, strongRefresh, client.ID)
	if err != nil || grant.Assurance.MFAAt == nil {
		t.Fatalf("a token from an MFA session was refused or lost its assurance: %#v %v", grant, err)
	}
	// the assurance is carried on to the rotated token, so a later raise to passkey ends it
	if err = database.SetAppAccessSettings(ctx, admin.ID, domain.AppOIDC, client.ID, true, domain.AuthPasskey, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = database.RotateRefreshToken(ctx, next, client.ID); err == nil {
		t.Error("the rotated token lost its assurance")
	}
	if _, _, _, err = database.RotateRefreshToken(ctx, legacyRefresh, client.ID); err != nil {
		t.Errorf("a token with no recorded assurance must stay usable: %v", err)
	}
}
