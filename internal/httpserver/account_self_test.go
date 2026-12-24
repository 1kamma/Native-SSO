package httpserver

import (
	"context"
	"encoding/base32"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/mfa"
)

// The account page lists only the applications the user may use.
func TestAccountPageListsAccessibleApplications(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "ann", "ann@example.com", "Ann", "ann long password", "")
	f.db.CreateGroup(ctx, admin.ID, "Staff", "", "")
	f.login()
	ann := f.asUser("ann", "ann long password")
	if _, pg := ann.page("/account/security"); !strings.Contains(pg, "<b>Example</b>") {
		t.Fatalf("open application missing:\n%s", pg)
	}
	if resp, _ := f.post("/admin/access/settings", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "restricted": {"true"}, "requirement": {""}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("restrict: %d", resp.StatusCode)
	}
	_, pg := ann.page("/account/security")
	if strings.Contains(pg, "<b>Example</b>") || !strings.Contains(pg, "do not have access to any application") {
		t.Fatal("a restricted application is still listed")
	}
}

func TestOwnPasswordChange(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "pam", "pam@example.com", "Pam", "pam original password", "")
	pam := f.asUser("pam", "pam original password")
	_, pg := pam.page("/account/security")
	csrf := pam.hidden(pg, "csrf")
	change := func(current, next, again string) (*http.Response, string) {
		return pam.postForm("/account/password", url.Values{"csrf": {csrf}, "current_password": {current}, "new_password": {next}, "confirm_password": {again}}, false)
	}
	if resp, _ := pam.postForm("/account/password", url.Values{"csrf": {"forged"}, "current_password": {"pam original password"}, "new_password": {"pam brand new password"}, "confirm_password": {"pam brand new password"}}, false); resp.StatusCode != http.StatusForbidden {
		t.Errorf("no CSRF: %d", resp.StatusCode)
	}
	if resp, body := change("wrong password here", "pam brand new password", "pam brand new password"); resp.StatusCode == http.StatusSeeOther || !strings.Contains(body, "current password was not accepted") {
		t.Errorf("wrong current password: %d", resp.StatusCode)
	}
	if resp, body := change("pam original password", "pam brand new password", "something else entirely"); resp.StatusCode == http.StatusSeeOther || !strings.Contains(body, "differ") {
		t.Errorf("mismatch: %d", resp.StatusCode)
	}
	if resp, _ := change("pam original password", "short", "short"); resp.StatusCode == http.StatusSeeOther {
		t.Error("a short password was accepted")
	}
	if resp, _ := change("pam original password", "pam brand new password", "pam brand new password"); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("change: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, err := f.db.Authenticate(ctx, "pam", "pam original password"); err == nil {
		t.Error("the old password still works")
	}
	if _, err := f.db.Authenticate(ctx, "pam", "pam brand new password"); err != nil {
		t.Errorf("the new password does not work: %v", err)
	}
	if resp, _ := pam.page("/account/security"); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("the session survived the change: %d", resp.StatusCode)
	}
}

func TestAlwaysRequireMFAPreference(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "ravi", "ravi@example.com", "Ravi", "ravi long password", "")
	ravi, _ := f.db.UserByUsername(ctx, "ravi")
	f.db.SetEncryptionKey([]byte("0123456789abcdef0123456789abcdef"))
	as := f.asUser("ravi", "ravi long password")
	_, pg := as.page("/account/security")
	csrf := as.hidden(pg, "csrf")
	set := func(mode, verification string) (*http.Response, string) {
		return as.postForm("/account/mfa-preference", url.Values{"csrf": {csrf}, "mode": {mode}, "verification": {verification}}, false)
	}
	if resp, body := set("always", ""); resp.StatusCode == http.StatusSeeOther || !strings.Contains(body, "before requiring multifactor") {
		t.Fatalf("enabled without a factor: %d", resp.StatusCode)
	}

	encoded, err := f.db.BeginTOTPEnrollment(ctx, ravi.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(encoded)
	recovery, err := f.db.ActivateTOTP(ctx, ravi.ID, mfa.Code(secret, time.Now().UTC()), "")
	if err != nil {
		t.Fatal(err)
	}
	if resp, _ := set("always", ""); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("enable: %d", resp.StatusCode)
	}
	if status, _ := f.db.MFAStatus(ctx, ravi.ID); !status.Always {
		t.Fatal("preference not stored")
	}
	// the last authenticator cannot be removed while the preference is on
	if err := f.db.DisableMFA(ctx, ravi.ID, recovery[0], ""); err == nil || !strings.Contains(err.Error(), "switch that off") {
		t.Errorf("last factor removed: %v", err)
	}
	// relaxing it needs proof, and a wrong value is refused
	if resp, _ := set("default", "not my password"); resp.StatusCode == http.StatusSeeOther {
		t.Error("relaxed without verification")
	}
	// A-3: for an account with an authenticator the password is not proof; a recovery code is
	if resp, _ := set("default", "ravi long password"); resp.StatusCode == http.StatusSeeOther {
		t.Fatal("the password alone relaxed the requirement of an account with an authenticator")
	}
	if resp, _ := set("default", recovery[1]); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("relax: %d", resp.StatusCode)
	}
	if status, _ := f.db.MFAStatus(ctx, ravi.ID); status.Always {
		t.Error("preference not cleared")
	}
}

// With the preference on and only a passkey (no authenticator), a password
// alone is refused at sign-in.
func TestAlwaysRequireMFARefusesPasswordOnlySignIn(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "sol", "sol@example.com", "Sol", "sol long password", "")
	sol, _ := f.db.UserByUsername(ctx, "sol")
	if err := f.db.CreatePasskeyCredential(ctx, sol.ID, domain.PasskeyCredential{ID: "c1", UserID: sol.ID, Name: "k", PublicKey: []byte{0}, Algorithm: -7}, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetMFAAlways(ctx, sol.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	if resp, body := f.attempt("sol", "sol long password"); resp.StatusCode == http.StatusSeeOther || !strings.Contains(body, "requires multifactor") {
		t.Errorf("password-only sign-in: %d", resp.StatusCode)
	}
}

func TestSessionListAndRevoke(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "uma", "uma@example.com", "Uma", "uma long password", "")
	f.db.CreateUser(ctx, admin.ID, "vic", "vic@example.com", "Vic", "vic long password", "")
	laptop := f.asUser("uma", "uma long password")
	phone := f.asUser("uma", "uma long password")
	vic := f.asUser("vic", "vic long password")
	_, pg := laptop.page("/account/security")
	if strings.Count(pg, "End session") != 1 || strings.Count(pg, "This session") != 1 {
		t.Fatalf("expected the current session and one other:\n%s", pg)
	}
	csrf := laptop.hidden(pg, "csrf")
	// another user's session cannot be revoked by id
	_, vpg := vic.page("/account/security")
	vsessions, _ := f.db.ListUserSessions(ctx, mustUser(t, f, "vic"), "")
	if len(vsessions) != 1 {
		t.Fatalf("vic sessions: %d", len(vsessions))
	}
	if resp, body := laptop.postForm("/account/sessions/revoke", url.Values{"csrf": {csrf}, "session_id": {vsessions[0].ID}}, false); resp.StatusCode == http.StatusSeeOther || !strings.Contains(body, "not found") {
		t.Errorf("revoked someone else's session: %d", resp.StatusCode)
	}
	if resp, _ := vic.page("/account/security"); resp.StatusCode != http.StatusOK {
		t.Error("vic was signed out")
		_ = vpg
	}
	if resp, _ := laptop.postForm("/account/sessions/revoke", url.Values{"csrf": {"forged"}, "session_id": {"others"}}, false); resp.StatusCode != http.StatusForbidden {
		t.Errorf("no CSRF: %d", resp.StatusCode)
	}
	if resp, _ := laptop.postForm("/account/sessions/revoke", url.Values{"csrf": {csrf}, "session_id": {"others"}}, false); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("revoke others: %d", resp.StatusCode)
	}
	if resp, _ := phone.page("/account/security"); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("the other session survived: %d", resp.StatusCode)
	}
	if resp, _ := laptop.page("/account/security"); resp.StatusCode != http.StatusOK {
		t.Errorf("the current session ended: %d", resp.StatusCode)
	}
	if _, pg = laptop.page("/account/security"); !strings.Contains(pg, "Recent activity") || !strings.Contains(pg, "session.revoked_others") {
		t.Error("activity not shown")
	}
}

func mustUser(t *testing.T, f *oidcFixture, name string) string {
	t.Helper()
	u, err := f.db.UserByUsername(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// A-2: attaching an authenticator, or linking an outside identity, needs proof even
// before any second factor exists, so a borrowed session cannot add permanent credentials.
func TestAddingFactorsNeedsProof(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "tia", "tia@example.com", "Tia", "tia long password", "")
	f.db.SetEncryptionKey([]byte("0123456789abcdef0123456789abcdef"))
	tia := f.asUser("tia", "tia long password")
	_, pg := tia.page("/account/security")
	csrf := tia.hidden(pg, "csrf")
	resp, body := tia.postForm("/account/security/totp/begin", url.Values{"csrf": {csrf}, "verification": {"wrong password!!"}}, false)
	if strings.Contains(body, "Provisioning URI") {
		t.Fatalf("an authenticator was started without proof: %d", resp.StatusCode)
	}
	if _, body = tia.postForm("/account/security/totp/begin", url.Values{"csrf": {csrf}}, false); strings.Contains(body, "Provisioning URI") {
		t.Fatal("an authenticator was started with no proof at all")
	}
	if _, body = tia.postForm("/account/security/totp/begin", url.Values{"csrf": {csrf}, "verification": {"tia long password"}}, false); !strings.Contains(body, "Provisioning URI") {
		t.Fatal("the right password did not start enrollment")
	}
}

// R-1: the security email goes out when a token is created, not when the page is opened.
func TestAPITokenNoticeIsSentOnCreationOnly(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "tok", "tok@example.com", "Tok", "tok long password", "")
	u := f.asUser("tok", "tok long password")
	_, pg := u.page("/account/api")
	if _, err := f.db.ClaimDueEmail(ctx, "t", time.Minute); err == nil {
		t.Fatal("opening the page queued a notice")
	}
	csrf := u.hidden(pg, "csrf")
	if resp, _ := u.postForm("/account/api/tokens", url.Values{"csrf": {csrf}, "name": {"ci"}, "lifetime": {"1h"}, "verification": {"tok long password"}}, false); resp.StatusCode >= 400 {
		t.Fatalf("create: %d", resp.StatusCode)
	}
	msg, err := f.db.ClaimDueEmail(ctx, "t", time.Minute)
	if err != nil || !strings.Contains(msg.Body, "API token was created") {
		t.Fatalf("no notice after creating a token: %v %q", err, msg.Body)
	}
}

// R-10: a user with passkeys and no authenticator is told what is actually needed.
func TestPasskeyOnlyUserIsToldToUseTheirPasskey(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "pk", "pk@example.com", "Pk", "pk long password", "")
	pk, _ := f.db.UserByUsername(ctx, "pk")
	if err := f.db.CreatePasskeyCredential(ctx, pk.ID, domain.PasskeyCredential{ID: "k1", UserID: pk.ID, Name: "k", PublicKey: []byte{0}, Algorithm: -7}, ""); err != nil {
		t.Fatal(err)
	}
	u := f.asUser("pk", "pk long password")
	_, pg := u.page("/account/security")
	_, body := u.postForm("/account/security/totp/begin", url.Values{"csrf": {u.hidden(pg, "csrf")}, "verification": {"pk long password"}}, false)
	if !strings.Contains(body, "Sign in again with your passkey") || strings.Contains(body, "Your current password is required") {
		t.Errorf("the message does not name the passkey:\n%s", body)
	}
}
