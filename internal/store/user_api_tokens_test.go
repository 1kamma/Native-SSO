package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestUserAPITokens(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "userapitokens.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	if err := database.CreateUser(ctx, admin.ID, "cora", "cora@example.com", "Cora", "correct horse battery 9", ""); err != nil {
		t.Fatal(err)
	}
	cora, _ := database.UserByUsername(ctx, "cora")

	issued, token, err := database.CreateUserAPIToken(ctx, admin.ID, "  deploy script ", time.Hour, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, UserAPITokenPrefix) || len(token) < 40 || issued.Name != "deploy script" {
		t.Fatalf("token %q name %q", token, issued.Name)
	}
	// only a digest is stored
	var stored []byte
	database.db.QueryRowContext(ctx, `SELECT token_hash FROM user_api_tokens`).Scan(&stored)
	if strings.Contains(string(stored), token) || len(stored) != 32 {
		t.Error("the token must be stored as a SHA-256 digest")
	}

	user, found, err := database.UserByAPIToken(ctx, token)
	if err != nil || user.ID != admin.ID || found.ID != issued.ID {
		t.Fatalf("lookup: %v %v", user.Username, err)
	}
	if _, _, err = database.UserByAPIToken(ctx, token+"x"); err == nil {
		t.Error("a wrong token was accepted")
	}
	if _, _, err = database.UserByAPIToken(ctx, UserAPITokenPrefix+"nope"); err == nil {
		t.Error("an unknown token was accepted")
	}
	list, _ := database.ListUserAPITokens(ctx, admin.ID)
	if len(list) != 1 || list[0].LastUsedAt == nil {
		t.Fatalf("list after use: %+v", list)
	}
	if other, _ := database.ListUserAPITokens(ctx, cora.ID); len(other) != 0 {
		t.Error("another user's tokens are listed")
	}

	// lifetime bounds
	for _, bad := range []time.Duration{time.Minute, 25 * time.Hour, 0, -time.Hour} {
		if _, _, err = database.CreateUserAPIToken(ctx, admin.ID, "", bad, ""); err == nil {
			t.Errorf("lifetime %v accepted", bad)
		}
	}
	if _, _, err = database.CreateUserAPIToken(ctx, admin.ID, strings.Repeat("x", 61), time.Hour, ""); err == nil {
		t.Error("a 61 character name was accepted")
	}

	// expiry
	_, expiring, _ := database.CreateUserAPIToken(ctx, admin.ID, "short", 5*time.Minute, "")
	database.db.ExecContext(ctx, database.query(`UPDATE user_api_tokens SET expires_at=$1 WHERE name='short'`), time.Now().Add(-time.Second).UTC())
	if _, _, err = database.UserByAPIToken(ctx, expiring); err == nil {
		t.Error("an expired token was accepted")
	}
	if l, _ := database.ListUserAPITokens(ctx, admin.ID); len(l) != 1 {
		t.Errorf("expired token listed: %d", len(l))
	}

	// revoking: only your own
	if err = database.RevokeUserAPIToken(ctx, cora.ID, issued.ID, ""); err == nil {
		t.Error("revoked someone else's token")
	}
	if _, _, err = database.UserByAPIToken(ctx, token); err != nil {
		t.Error("a failed revoke ended the token")
	}
	if err = database.RevokeUserAPIToken(ctx, admin.ID, issued.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.UserByAPIToken(ctx, token); err == nil {
		t.Error("a revoked token still works")
	}
	if err = database.RevokeUserAPIToken(ctx, admin.ID, issued.ID, ""); err == nil {
		t.Error("revoked twice")
	}

	// a disabled account's token stops, and disabling clears them
	_, coraToken, _ := database.CreateUserAPIToken(ctx, cora.ID, "", time.Hour, "")
	if err = database.SetUserActive(ctx, admin.ID, cora.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.UserByAPIToken(ctx, coraToken); err == nil {
		t.Error("a disabled user's token works")
	}
	if l, _ := database.ListUserAPITokens(ctx, cora.ID); len(l) != 0 {
		t.Error("disabling left tokens behind")
	}
	// resetting a password ends them as well
	database.SetUserActive(ctx, admin.ID, cora.ID, true, "")
	_, again, _ := database.CreateUserAPIToken(ctx, cora.ID, "", time.Hour, "")
	if err = database.SetUserPassword(ctx, admin.ID, cora.ID, "another correct horse 7", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.UserByAPIToken(ctx, again); err == nil {
		t.Error("a token survived a password reset")
	}

	// at most ten at once
	for i := 0; i < maxActiveUserAPITokens; i++ {
		if _, _, err = database.CreateUserAPIToken(ctx, cora.ID, "", time.Hour, ""); err != nil {
			t.Fatalf("token %d: %v", i, err)
		}
	}
	if _, _, err = database.CreateUserAPIToken(ctx, cora.ID, "", time.Hour, ""); err == nil || !strings.Contains(err.Error(), "revoke") {
		t.Errorf("the eleventh token: %v", err)
	}
}
