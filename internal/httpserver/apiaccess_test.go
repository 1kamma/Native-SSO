package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestTemporaryAPITokensForTheSignedInUser(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")

	// signing in is required
	if resp, _ := f.page("/account/api"); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("anonymous: %d", resp.StatusCode)
	}
	f.login()
	resp, page := f.page("/account/api")
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "My API access") || !strings.Contains(page, `class="tag">users.write`) {
		t.Fatalf("page: %d", resp.StatusCode)
	}
	for _, link := range []string{"/api/docs", `action="/account/api/tokens"`} {
		if !strings.Contains(page, link) {
			t.Errorf("page lacks %s", link)
		}
	}
	csrf := f.hidden(page, "csrf")
	create := func(values url.Values) (*http.Response, string) {
		if values.Get("csrf") == "" {
			values.Set("csrf", csrf)
		}
		return f.postForm("/account/api/tokens", values, false)
	}
	tokenOf := func(body string) string {
		i := strings.Index(body, `class="notice"`)
		if i < 0 {
			return ""
		}
		i += strings.Index(body[i:], "<code>")
		rest := body[i+len("<code>"):]
		return rest[:strings.Index(rest, "</code>")]
	}

	// refused: no CSRF, no/wrong verification, bad lifetime
	if resp, _ = create(url.Values{"csrf": {"wrong"}, "lifetime": {"1h"}, "verification": {"correct horse battery staple"}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("bad CSRF: %d", resp.StatusCode)
	}
	if resp, body := create(url.Values{"lifetime": {"1h"}, "verification": {"wrong password"}}); resp.StatusCode != http.StatusForbidden || tokenOf(body) != "" {
		t.Errorf("wrong password: %d", resp.StatusCode)
	}
	if resp, _ = create(url.Values{"lifetime": {"9999h"}, "verification": {"correct horse battery staple"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad lifetime: %d", resp.StatusCode)
	}
	if tokens, _ := f.db.ListUserAPITokens(ctx, admin.ID); len(tokens) != 0 {
		t.Fatalf("%d tokens created by refused requests", len(tokens))
	}

	// created: shown once, acts as the user
	resp, body := create(url.Values{"name": {"my script"}, "lifetime": {"8h"}, "verification": {"correct horse battery staple"}})
	token := tokenOf(body)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(token, "nsu_") || !strings.Contains(body, "shown only once") || !strings.Contains(body, "/api/v1/whoami") {
		t.Fatalf("create: %d %q", resp.StatusCode, token)
	}
	_, again := f.page("/account/api")
	if strings.Contains(again, token) {
		t.Error("the token is shown again after the first time")
	}
	if !strings.Contains(again, "my script") {
		t.Error("the new token is not listed")
	}

	r, who := f.api(token, "GET", "/whoami", "")
	if r.StatusCode != http.StatusOK || who["type"] != "user" || who["name"] != "admin" || len(who["permissions"].([]any)) < 10 {
		t.Fatalf("whoami: %d %v", r.StatusCode, who)
	}
	if r, got := f.api(token, "GET", "/users", ""); r.StatusCode != http.StatusOK || got["total"].(float64) < 1 {
		t.Errorf("list users: %d", r.StatusCode)
	}
	if r, got := f.api(token, "POST", "/groups", `{"name":"Made by token"}`); r.StatusCode != http.StatusCreated {
		t.Fatalf("create group: %d %v", r.StatusCode, got)
	}
	// administrators stay protected, even for an administrator's own token
	if r, _ := f.api(token, "PATCH", "/users/"+admin.ID, `{"display_name":"x"}`); r.StatusCode != http.StatusForbidden {
		t.Errorf("admin edit over the API: %d", r.StatusCode)
	}
	// the action is audited as the person, with the token named
	events, _ := f.db.ListAuditEvents(ctx, 50)
	audited := false
	for _, e := range events {
		if e.EventType == "group.created" && e.ActorUsername == "admin" && strings.Contains(e.Payload, `"api_token"`) {
			audited = true
		}
	}
	if !audited {
		t.Error("the group created with a token is not audited as the user with the token id")
	}
	// a user token is not a service-account token
	req, _ := http.NewRequest("GET", f.issuer+"/scim/v2/Users", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	if sr, err := http.DefaultClient.Do(req); err != nil || sr.StatusCode != http.StatusUnauthorized {
		t.Errorf("SCIM accepted a user token: %v", err)
	}

	// a user with limited roles gets only those permissions through a token
	if err := f.db.CreateUser(ctx, admin.ID, "dan", "dan@example.com", "Dan", "correct horse battery 9", ""); err != nil {
		t.Fatal(err)
	}
	dan, _ := f.db.UserByUsername(ctx, "dan")
	if err := f.db.CreateRole(ctx, admin.ID, "Readers", "", []string{"users.read"}, ""); err != nil {
		t.Fatal(err)
	}
	roles, _ := f.db.ListRoles(ctx)
	for _, role := range roles {
		if role.Name == "Readers" {
			if err := f.db.AssignRole(ctx, admin.ID, role.ID, "user", dan.ID, ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, danToken, err := f.db.CreateUserAPIToken(ctx, dan.ID, "", time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	if r, got := f.api(danToken, "GET", "/whoami", ""); r.StatusCode != http.StatusOK || len(got["permissions"].([]any)) != 1 || got["permissions"].([]any)[0] != "users.read" {
		t.Errorf("dan's permissions: %v", got)
	}
	if r, _ := f.api(danToken, "GET", "/users", ""); r.StatusCode != http.StatusOK {
		t.Errorf("dan reads users: %d", r.StatusCode)
	}
	for _, path := range []string{"/groups", "/roles", "/audit-events", "/service-accounts"} {
		if r, _ := f.api(danToken, "GET", path, ""); r.StatusCode != http.StatusForbidden {
			t.Errorf("dan reaches %s: %d", path, r.StatusCode)
		}
	}
	if r, _ := f.api(danToken, "POST", "/users", `{"username":"x","email":"x@example.com","password":"correct horse battery 9"}`); r.StatusCode != http.StatusForbidden {
		t.Errorf("dan creates a user: %d", r.StatusCode)
	}
	// his role changes take effect at once, and disabling him ends the token
	if err := f.db.SetUserActive(ctx, admin.ID, dan.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if r, _ := f.api(danToken, "GET", "/users", ""); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("a disabled user's token: %d", r.StatusCode)
	}

	// revoking from the page ends the token; someone else's token id is refused
	tokens, _ := f.db.ListUserAPITokens(ctx, admin.ID)
	if len(tokens) != 1 {
		t.Fatalf("%d tokens", len(tokens))
	}
	if resp, _ = f.postForm("/account/api/tokens/revoke", url.Values{"csrf": {csrf}, "token_id": {"unknown"}}, false); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("revoke unknown: %d", resp.StatusCode)
	}
	if resp, _ = f.postForm("/account/api/tokens/revoke", url.Values{"csrf": {"wrong"}, "token_id": {tokens[0].ID}}, false); resp.StatusCode != http.StatusForbidden {
		t.Errorf("revoke without CSRF: %d", resp.StatusCode)
	}
	if resp, _ = f.postForm("/account/api/tokens/revoke", url.Values{"csrf": {csrf}, "token_id": {tokens[0].ID}}, false); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	if r, _ := f.api(token, "GET", "/whoami", ""); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("a revoked token works: %d", r.StatusCode)
	}

	// it can be found from the console and the account page
	for _, p := range []string{"/admin", "/admin/service-accounts", "/account/security"} {
		if _, b := f.page(p); !strings.Contains(b, `href="/account/api"`) {
			t.Errorf("%s does not link to My API access", p)
		}
	}
}
