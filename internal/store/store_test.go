package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"
)

func TestSQLiteIdentityLifecycle(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "file:"+filepath.Join(t.TempDir(), "nativesso.db"))
	if err != nil { t.Fatal(err) }
	defer database.Close()
	if err = database.Migrate(ctx); err != nil { t.Fatal(err) }
	initialized, err := database.Initialized(ctx)
	if err != nil || initialized { t.Fatalf("unexpected initial state: %v %v", initialized, err) }
	if err = database.CreateInitialAdmin(ctx, "admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	user, err := database.Authenticate(ctx, "admin", "correct horse battery staple")
	if err != nil || !user.IsAdmin { t.Fatalf("authentication failed: %#v %v", user, err) }
	token, csrf, err := database.CreateSession(ctx, user.ID, time.Hour, "127.0.0.1:1234")
	if err != nil || token == "" || csrf == "" { t.Fatalf("session failed: %v", err) }
	session, err := database.Session(ctx, token)
	if err != nil || session.User.ID != user.ID { t.Fatalf("session lookup failed: %#v %v", session, err) }
	if err = database.CreateUser(ctx, user.ID, "alice", "alice@example.com", "Alice", "another secure password", "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	users, err := database.ListUsers(ctx)
	if err != nil || len(users) != 2 { t.Fatalf("users: %#v %v", users, err) }
}

func TestSQLiteOIDCLifecycle(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "file:"+filepath.Join(t.TempDir(), "oidc.db"))
	if err != nil { t.Fatal(err) }
	defer database.Close()
	if err = database.Migrate(ctx); err != nil { t.Fatal(err) }
	if err = database.CreateInitialAdmin(ctx, "admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	admin, err := database.Authenticate(ctx, "admin", "correct horse battery staple")
	if err != nil { t.Fatal(err) }
	client, secret, err := database.CreateOIDCClient(ctx, admin.ID, "Example", []string{"https://client.example/callback"}, true, "127.0.0.1:1234")
	if err != nil || secret == "" { t.Fatalf("create client: %#v %q %v", client, secret, err) }
	if _, err = database.AuthenticateOIDCClient(ctx, client.ID, secret); err != nil { t.Fatal(err) }
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	code, err := database.CreateAuthorizationCode(ctx, admin.ID, client.ID, client.RedirectURIs[0], "openid profile offline_access", "nonce", challenge)
	if err != nil { t.Fatal(err) }
	if _, err = database.ConsumeAuthorizationCode(ctx, code, client.ID, client.RedirectURIs[0], "wrong-verifier-that-is-at-least-forty-three-characters"); err == nil { t.Fatal("accepted invalid verifier") }
	grant, err := database.ConsumeAuthorizationCode(ctx, code, client.ID, client.RedirectURIs[0], verifier)
	if err != nil || grant.User.ID != admin.ID { t.Fatalf("consume code: %#v %v", grant, err) }
	if _, err = database.ConsumeAuthorizationCode(ctx, code, client.ID, client.RedirectURIs[0], verifier); err == nil { t.Fatal("authorization code was reusable") }
	access, refresh, err := database.IssueOIDCTokens(ctx, admin.ID, client.ID, grant.Scope)
	if err != nil { t.Fatal(err) }
	user, scope, err := database.UserByAccessToken(ctx, access)
	if err != nil || user.ID != admin.ID || scope != "openid profile offline_access" { t.Fatalf("access token: %#v %q %v", user, scope, err) }
	rotated, nextAccess, nextRefresh, err := database.RotateRefreshToken(ctx, refresh, client.ID)
	if err != nil || rotated.User.ID != admin.ID || nextAccess == "" || nextRefresh == "" { t.Fatalf("rotate: %#v %v", rotated, err) }
	if _, _, _, err = database.RotateRefreshToken(ctx, refresh, client.ID); err == nil { t.Fatal("refresh token was reusable") }
	key, kid, err := database.SigningKey(ctx)
	if err != nil || key == nil || kid == "" { t.Fatalf("signing key: %q %v", kid, err) }
	key2, kid2, err := database.SigningKey(ctx)
	if err != nil || kid2 != kid || key2.N.Cmp(key.N) != 0 { t.Fatal("signing key was not stable") }
}
