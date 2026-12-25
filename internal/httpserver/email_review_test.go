package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func (f *oidcFixture) queuedVerificationLink() string {
	f.t.Helper()
	msg, err := f.db.ClaimDueEmail(context.Background(), "test", time.Minute)
	if err != nil {
		f.t.Fatalf("no verification email queued: %v", err)
	}
	i := strings.Index(msg.Body, f.issuer+"/verify-email?token=")
	if i < 0 {
		f.t.Fatalf("no link in email:\n%s", msg.Body)
	}
	return strings.Fields(msg.Body[i:])[0]
}

// confirmLink opens a verification link and presses Confirm, returning the confirmation response.
func (f *oidcFixture) confirmLink(link string) (*http.Response, string) {
	f.t.Helper()
	req, _ := http.NewRequest("GET", link, nil)
	resp, pg := f.do(req)
	if resp.StatusCode != http.StatusOK {
		return resp, pg
	}
	u, _ := url.Parse(link)
	return f.postForm("/verify-email", url.Values{"csrf": {f.hidden(pg, "csrf")}, "token": {u.Query().Get("token")}}, false)
}

func TestEmailReviewAcceptDenyAndLink(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	for _, n := range []string{"gil", "hana"} {
		if err := f.db.CreateUser(ctx, admin.ID, n, n+"@example.com", n, n+" original password", ""); err != nil {
			t.Fatal(err)
		}
	}
	gil, _ := f.db.UserByUsername(ctx, "gil")
	hana, _ := f.db.UserByUsername(ctx, "hana")
	f.login()
	state := func(id string) string {
		t.Helper()
		r, err := f.db.UserEmailReview(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return r.State
	}
	act := func(action string, ids ...string) (*http.Response, string) {
		return f.post("/admin/email-verification", url.Values{"action": {action}, "user_id": ids})
	}

	if resp, pg := f.page("/admin/email-verification"); resp.StatusCode != http.StatusOK || !strings.Contains(pg, "gil@example.com") || !strings.Contains(pg, "Not verified") {
		t.Fatalf("review page: %d", resp.StatusCode)
	}
	// Accept, in bulk.
	if resp, _ := act("accept", gil.ID, hana.ID); resp.StatusCode != http.StatusSeeOther || state(gil.ID) != "verified" || state(hana.ID) != "verified" {
		t.Fatalf("bulk accept: %d %s %s", resp.StatusCode, state(gil.ID), state(hana.ID))
	}
	// Deny: no longer verified, and no link can be sent for the address.
	if resp, _ := act("deny", gil.ID); resp.StatusCode != http.StatusSeeOther || state(gil.ID) != "denied" {
		t.Fatalf("deny: %d %s", resp.StatusCode, state(gil.ID))
	}
	if users, _ := f.db.ListUsers(ctx); func() bool {
		for _, u := range users {
			if u.ID == gil.ID {
				return u.EmailVerified
			}
		}
		return true
	}() {
		t.Fatal("a denied address is still released as verified")
	}
	if resp, pg := act("send", gil.ID); resp.StatusCode != http.StatusBadRequest || !strings.Contains(pg, "denied") {
		t.Fatalf("a link was sent for a denied address: %d", resp.StatusCode)
	}
	// Reset, then verify through the emailed link.
	if resp, _ := act("reset", gil.ID); resp.StatusCode != http.StatusSeeOther || state(gil.ID) != "unverified" {
		t.Fatalf("reset: %d %s", resp.StatusCode, state(gil.ID))
	}
	if resp, _ := act("send", gil.ID); resp.StatusCode != http.StatusSeeOther || state(gil.ID) != "link_sent" {
		t.Fatalf("send: %d %s", resp.StatusCode, state(gil.ID))
	}
	link := f.queuedVerificationLink()
	// Opening the link alone must not verify (mail scanners open links).
	req, _ := http.NewRequest("GET", link, nil)
	if resp, pg := f.do(req); resp.StatusCode != http.StatusOK || !strings.Contains(pg, "gil@example.com") || state(gil.ID) != "link_sent" {
		t.Fatalf("link page: %d %s", resp.StatusCode, state(gil.ID))
	}
	if resp, pg := f.confirmLink(link); resp.StatusCode != http.StatusOK || !strings.Contains(pg, "Email address confirmed") || state(gil.ID) != "verified" {
		t.Fatalf("confirm: %d %s", resp.StatusCode, state(gil.ID))
	}
	if r, _ := f.db.UserEmailReview(ctx, gil.ID); !strings.Contains(r.By, "link") {
		t.Errorf("verified by %q, want the link", r.By)
	}
	if resp, _ := f.confirmLink(link); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("a link worked twice: %d", resp.StatusCode)
	}

	// A link stops working when the address is denied, or changed, before it is used.
	act("reset", hana.ID)
	act("send", hana.ID)
	link = f.queuedVerificationLink()
	act("deny", hana.ID)
	if resp, _ := f.confirmLink(link); resp.StatusCode != http.StatusBadRequest || state(hana.ID) != "denied" {
		t.Fatalf("link after deny: %d %s", resp.StatusCode, state(hana.ID))
	}
	act("reset", hana.ID)
	if err := f.db.SendEmailVerification(ctx, admin.ID, hana.ID, f.issuer, ""); err != nil {
		t.Fatal(err)
	}
	link = f.queuedVerificationLink()
	if err := f.db.SendEmailVerification(ctx, admin.ID, hana.ID, f.issuer, ""); err == nil {
		t.Fatal("a second link inside the cooldown was sent")
	}
	if err := f.db.UpdateUserProfile(ctx, admin.ID, hana.ID, "hana2@example.com", "hana", ""); err != nil {
		t.Fatal(err)
	}
	if resp, _ := f.confirmLink(link); resp.StatusCode != http.StatusBadRequest || state(hana.ID) == "verified" {
		t.Fatalf("link for a changed address: %d %s", resp.StatusCode, state(hana.ID))
	}
}

func TestOwnEmailVerifiedOnlyByLink(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.login()
	// An administrator cannot accept their own address...
	if resp, _ := f.post("/admin/email-verification", url.Values{"action": {"accept"}, "user_id": {admin.ID}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("self accept: %d", resp.StatusCode)
	}
	if r, _ := f.db.UserEmailReview(ctx, admin.ID); r.State == "verified" {
		t.Fatal("own address accepted")
	}
	// ...but can prove control of the mailbox.
	if resp, _ := f.post("/account/email/verify", url.Values{}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("own link: %d", resp.StatusCode)
	}
	link := f.queuedVerificationLink()
	// Changing the address makes the outstanding link useless.
	if err := f.db.UpdateUserProfile(ctx, admin.ID, admin.ID, "other@example.com", admin.DisplayName, ""); err != nil {
		t.Fatal(err)
	}
	if resp, _ := f.confirmLink(link); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("link for an old address worked: %d", resp.StatusCode)
	}
	if err := f.db.UpdateUserProfile(ctx, admin.ID, admin.ID, "admin@example.com", admin.DisplayName, ""); err != nil {
		t.Fatal(err)
	}
	if r, _ := f.db.UserEmailReview(ctx, admin.ID); r.State == "verified" {
		t.Fatal("old link verified the address")
	}
	if _, pg := f.page("/account/security"); !strings.Contains(pg, "not verified") {
		t.Error("account page does not show the address as not verified")
	}
}
