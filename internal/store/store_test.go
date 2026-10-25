package store

import (
	"context"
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
