package store

import (
	"context"
	"testing"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/password"
	"nativesso/internal/socialoidc"
)

// Accounts created by federation or SCIM have no local password. Their stored
// hash must never verify, in particular not for the string the timing-equalising
// dummy hash is made from.
func TestProvisionedUsersCannotSignInWithPlaceholderPassword(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "placeholder-login")
	src := domain.SocialSource{ID: "src1", Name: "Example", AllowCreate: true, Active: true, AllowedDomains: "example.com"}
	if _, err := database.db.ExecContext(ctx, database.query(`INSERT INTO social_sources(id,name,issuer,client_id,client_secret,scopes,allow_create,allowed_domains,active) VALUES($1,$2,'https://idp.example','c','s','openid email profile',true,'example.com',true)`), src.ID, src.Name); err != nil {
		t.Skipf("cannot seed social source: %v", err)
	}
	user, err := database.SocialSignIn(ctx, src, socialoidc.Claims{Subject: "sub-1", Email: "jit@example.com", EmailVerified: true, Name: "Jit"}, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	for _, guess := range []string{"not-a-real-user-password", "anything at all 123"} {
		if _, err = database.Authenticate(ctx, user.Username, guess); err == nil {
			t.Fatalf("social-provisioned user %q signed in with %q", user.Username, guess)
		}
	}
}

func TestStartupClosesAccountsHoldingThePlaceholderHash(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "placeholder-legacy")
	legacy, err := password.Hash(placeholderPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.db.ExecContext(ctx, database.query(`INSERT INTO users(id,username,email,display_name,password_hash,active) VALUES('legacy-1','legacy','','Legacy',$1,true)`), legacy); err != nil {
		t.Fatal(err)
	}
	if _, err = database.db.ExecContext(ctx, database.query(`INSERT INTO scim_sources(id,name,base_url,token) VALUES('s','Legacy','https://scim.example','t')`)); err != nil {
		t.Fatalf("seed SCIM source: %v", err)
	}
	if _, err = database.db.ExecContext(ctx, database.query(`INSERT INTO external_scim_users(source_id,user_id,external_id) VALUES('s','legacy-1','x')`)); err != nil {
		t.Fatalf("seed link: %v", err)
	}
	if _, err = database.Authenticate(ctx, "legacy", placeholderPassword); err != nil {
		t.Fatalf("precondition: legacy account should accept the placeholder before migration: %v", err)
	}
	token, _, err := database.CreateSession(ctx, "legacy-1", time.Hour, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = database.Session(ctx, token); err == nil {
		t.Fatal("a session of the closed account survived")
	}
	if _, err = database.Authenticate(ctx, "legacy", placeholderPassword); err == nil {
		t.Fatal("account still accepts the placeholder password after startup")
	}
}

// A-1: link rows cascade away with their source, so an account whose source was
// deleted before the upgrade keeps the public placeholder hash and no link. The
// first start of this version must close it regardless.
func TestStartupClosesPlaceholderAccountsWithNoLinkRow(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "placeholder-orphan")
	legacy, err := password.Hash(placeholderPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.db.ExecContext(ctx, database.query(`INSERT INTO users(id,username,email,display_name,password_hash,active,is_admin) VALUES('orphan-1','orphan','','Orphan',$1,true,true)`), legacy); err != nil {
		t.Fatal(err)
	}
	if _, err = database.Authenticate(ctx, "orphan", placeholderPassword); err != nil {
		t.Fatalf("precondition: %v", err)
	}
	// An upgrade from before this version has not recorded the sweep as done.
	if _, err = database.db.ExecContext(ctx, `DELETE FROM security_markers WHERE name='placeholder_sweep_full'`); err != nil {
		t.Fatal(err)
	}
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = database.Authenticate(ctx, "orphan", placeholderPassword); err == nil {
		t.Fatal("an account with no link row still accepts the public placeholder password")
	}
	// a normal local account is untouched
	if _, err = database.Authenticate(ctx, "admin", "correct horse battery staple"); err != nil {
		t.Fatalf("a local account was closed: %v", err)
	}
}

// R-3: the sweep is recorded as done only after it ran, and a missing marker makes the next start run it again.
func TestPlaceholderSweepMarkerIsWrittenAfterTheSweep(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "placeholder-marker")
	marked := func() int {
		var n int
		database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_markers WHERE name='placeholder_sweep_full'`).Scan(&n)
		return n
	}
	if marked() != 1 {
		t.Fatal("a completed migration did not record the sweep")
	}
	legacy, _ := password.Hash(placeholderPassword)
	if _, err := database.db.ExecContext(ctx, database.query(`INSERT INTO users(id,username,email,display_name,password_hash,active) VALUES('late','late','','Late',$1,true)`), legacy); err != nil {
		t.Fatal(err)
	}
	// the sweep did not complete (marker absent), even though the schema version is current: it must run again
	database.db.ExecContext(ctx, `DELETE FROM security_markers`)
	if err := database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Authenticate(ctx, "late", placeholderPassword); err == nil {
		t.Error("an account with the placeholder hash survived because the sweep was skipped")
	}
	if marked() != 1 {
		t.Error("the marker was not written after the sweep")
	}
}
