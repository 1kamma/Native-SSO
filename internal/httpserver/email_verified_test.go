package httpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
)

// email_verified is stored per user, follows the address it was recorded for, and reaches ID tokens and userinfo.
func TestEmailVerifiedPerUser(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.login()

	claimsAndInfo := func() (bool, bool) {
		t.Helper()
		resp, tokens := f.exchange(f.authorize("openid profile email"))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("token status %d: %v", resp.StatusCode, tokens)
		}
		claims := f.verifyIDToken(tokens["id_token"].(string), f.jwksKey())
		req, _ := http.NewRequest("GET", f.issuer+"/oauth2/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+tokens["access_token"].(string))
		_, body := f.do(req)
		var info map[string]any
		_ = json.Unmarshal([]byte(body), &info)
		idv, ok1 := claims["email_verified"].(bool)
		uiv, ok2 := info["email_verified"].(bool)
		if !ok1 || !ok2 {
			t.Fatalf("email_verified missing: %v / %v", claims, info)
		}
		return idv, uiv
	}

	if idv, uiv := claimsAndInfo(); idv || uiv {
		t.Fatalf("a new user's address must not be verified: %v %v", idv, uiv)
	}
	if err := f.db.SetUserEmailVerified(ctx, "", admin.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	if idv, uiv := claimsAndInfo(); !idv || !uiv {
		t.Fatalf("verified address not released: %v %v", idv, uiv)
	}
	// Changing the address ends the verification, whoever changes it.
	if err := f.db.UpdateUserProfile(ctx, admin.ID, admin.ID, "new-address@example.com", admin.DisplayName, ""); err != nil {
		t.Fatal(err)
	}
	if idv, uiv := claimsAndInfo(); idv || uiv {
		t.Fatalf("a changed address stayed verified: %v %v", idv, uiv)
	}
}

func TestEmailVerifiedAdminAction(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateUser(ctx, admin.ID, "gil", "gil@example.com", "Gil", "gil original password", ""); err != nil {
		t.Fatal(err)
	}
	gil, _ := f.db.UserByUsername(ctx, "gil")
	f.login()

	verified := func(id string) bool {
		users, _ := f.db.ListUsers(ctx)
		for _, u := range users {
			if u.ID == id {
				return u.EmailVerified
			}
		}
		t.Fatal("user not listed")
		return false
	}
	if resp, _ := f.post("/admin/users/email-verified", url.Values{"user_id": {gil.ID}, "verified": {"true"}}); resp.StatusCode != http.StatusSeeOther || !verified(gil.ID) {
		t.Fatalf("marking verified: %d %v", resp.StatusCode, verified(gil.ID))
	}
	if resp, _ := f.post("/admin/users/email-verified", url.Values{"user_id": {gil.ID}, "verified": {"false"}}); resp.StatusCode != http.StatusSeeOther || verified(gil.ID) {
		t.Fatalf("withdrawing: %d", resp.StatusCode)
	}
	// Nobody confirms their own address.
	if resp, _ := f.post("/admin/users/email-verified", url.Values{"user_id": {admin.ID}, "verified": {"true"}}); resp.StatusCode != http.StatusBadRequest || verified(admin.ID) {
		t.Fatalf("self verification: %d", resp.StatusCode)
	}
	// A user without an address has nothing to verify.
	if err := f.db.UpdateUserProfile(ctx, admin.ID, gil.ID, "", "Gil", ""); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetUserEmailVerified(ctx, admin.ID, gil.ID, true, ""); err == nil {
		t.Fatal("verified an empty address")
	}
}
