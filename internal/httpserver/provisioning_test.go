package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// miniSCIM is an application that accepts SCIM users: enough to see what NativeSSO sends.
type miniSCIM struct {
	mu    sync.Mutex
	users map[string]map[string]any
	next  int
}

func (m *miniSCIM) server(token string) *httptest.Server {
	m.users = map[string]map[string]any{}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		collection, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/scim/"), "/")
		switch {
		case collection == "ServiceProviderConfig":
			fmt.Fprint(w, `{}`)
		case r.Method == http.MethodGet:
			json.NewEncoder(w).Encode(map[string]any{"totalResults": len(m.users), "Resources": []any{}})
		case r.Method == http.MethodPost && collection == "Users":
			m.next++
			body["id"] = fmt.Sprintf("r%d", m.next)
			m.users[body["id"].(string)] = body
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(body)
		case r.Method == http.MethodPost:
			m.next++
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"id":"g%d"}`, m.next)
		default:
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `{}`)
		}
	}))
}

func TestProvisioningPage(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	f.db.SetEncryptionKey([]byte("0123456789abcdef0123456789abcdef"))
	app := &miniSCIM{}
	server := app.server("app-token")
	defer server.Close()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "ann", "ann@example.com", "Ann", "ann long password", "")
	f.db.CreateUser(ctx, admin.ID, "lee", "lee@example.com", "Lee", "lee long password", "")
	ann, _ := f.db.UserByUsername(ctx, "ann")
	f.db.CreateGroup(ctx, admin.ID, "Staff", "", "")
	groups, _ := f.db.ListGroups(ctx)
	f.db.AddGroupMember(ctx, admin.ID, groups[0].ID, ann.ID, "")
	f.db.SetAppAccessSettings(ctx, admin.ID, "oidc", f.clientID, true, "", "") // only the assigned group
	f.db.AddAppAssignment(ctx, admin.ID, "oidc", f.clientID, "group", groups[0].ID, "")
	f.login()
	app1 := "oidc:" + f.clientID

	_, pg := f.page("/admin/provisioning")
	if !strings.Contains(pg, "Example") || !strings.Contains(pg, `action="/admin/provisioning/save"`) || !strings.Contains(pg, `href="/admin/provisioning"`) {
		t.Fatalf("the page does not list the application:\n%.600s", pg)
	}
	// settings are validated: plain http to a public host and a missing token are refused
	if resp, body := f.post("/admin/provisioning/save", url.Values{"app": {app1}, "base_url": {"http://app.example.com/scim"}, "token": {"t"}, "remove_action": {"deactivate"}}); resp.StatusCode == http.StatusSeeOther {
		t.Errorf("plain http was saved: %s", body)
	}
	save := url.Values{"app": {app1}, "base_url": {server.URL + "/scim"}, "token": {"app-token"}, "remove_action": {"deactivate"}, "enabled": {"on"}}
	if resp, body := f.post("/admin/provisioning/save", save); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d %s", resp.StatusCode, body)
	}
	if _, pg = f.page("/admin/provisioning"); !strings.Contains(pg, "Test connection") || !strings.Contains(pg, "unchanged") {
		t.Error("the saved settings are not shown (the token must read 'unchanged', never be echoed)")
	}
	if strings.Contains(pg, "app-token") {
		t.Fatal("the token is shown on the page")
	}
	if _, body := f.post("/admin/provisioning/test", url.Values{"app": {app1}}); !strings.Contains(body, "connected") {
		t.Errorf("test connection: %s", body)
	}
	if _, body := f.post("/admin/provisioning/preview", url.Values{"app": {app1}}); !strings.Contains(body, "1 to create") || !strings.Contains(body, "Nothing was sent") {
		t.Errorf("preview: %s", body)
	}
	if len(app.users) != 0 {
		t.Fatal("the preview sent something")
	}
	if _, body := f.post("/admin/provisioning/sync", url.Values{"app": {app1}}); !strings.Contains(body, "1 to create") && !strings.Contains(body, "Synchronized") {
		t.Errorf("sync: %s", body)
	}
	if len(app.users) != 1 {
		t.Fatalf("expected ann to be provisioned, the application holds %v", app.users)
	}
	for _, u := range app.users {
		if u["userName"] != "ann" {
			t.Errorf("provisioned %v", u["userName"])
		}
	}
	// a user with no rights on the application can neither see nor change it
	lee := f.asUser("lee", "lee long password")
	if resp, _ := lee.page("/admin/provisioning"); resp.StatusCode == http.StatusOK {
		t.Error("an ordinary user opened the provisioning page")
	}
	_, pg2 := lee.page("/account/security")
	if resp, _ := lee.postForm("/admin/provisioning/sync", url.Values{"csrf": {lee.hidden(pg2, "csrf")}, "app": {app1}}, false); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an ordinary user synchronized an application: %d", resp.StatusCode)
	}
	// a delegated application administrator without users.read cannot point user data at an address
	f.db.CreateUser(ctx, admin.ID, "pat", "pat@example.com", "Pat", "pat long password", "")
	grant(t, f, "pat", "applications.read", "applications.write")
	pat := f.asUser("pat", "pat long password")
	_, pg3 := pat.page("/account/security")
	resp, body := pat.postForm("/admin/provisioning/save", url.Values{"csrf": {pat.hidden(pg3, "csrf")}, "app": {app1}, "base_url": {server.URL + "/scim"}, "token": {"x"}, "remove_action": {"deactivate"}}, false)
	if resp.StatusCode == http.StatusSeeOther || !strings.Contains(body, "users.read") {
		t.Errorf("an application administrator without users.read configured provisioning: %d", resp.StatusCode)
	}
	// removing the settings leaves the application alone
	if resp, _ := f.post("/admin/provisioning/clear", url.Values{"app": {app1}}); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("clear: %d", resp.StatusCode)
	}
	if len(app.users) != 1 {
		t.Error("removing the settings changed the application")
	}
}
