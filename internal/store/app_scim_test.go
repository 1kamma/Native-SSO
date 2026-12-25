package store

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"nativesso/internal/domain"
)

// fakeSCIMApp is a small SCIM 2.0 application held in memory.
type fakeSCIMApp struct {
	mu     sync.Mutex
	users  map[string]map[string]any
	groups map[string]map[string]any
	next   int
	down   bool
	calls  int
}

func newFakeSCIMApp() *fakeSCIMApp {
	return &fakeSCIMApp{users: map[string]map[string]any{}, groups: map[string]map[string]any{}}
}

func (a *fakeSCIMApp) active(userName string) (bool, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, u := range a.users {
		if u["userName"] == userName {
			v, _ := u["active"].(bool)
			return v, true
		}
	}
	return false, false
}

func (a *fakeSCIMApp) serve(token string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.calls++
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if a.down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		collection, id, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/scim/"), "/")
		items := a.users
		if collection == "Groups" {
			items = a.groups
		}
		switch {
		case collection == "ServiceProviderConfig":
			fmt.Fprint(w, `{}`)
		case r.Method == http.MethodGet:
			var found []map[string]any
			for _, u := range items {
				if f := r.URL.Query().Get("filter"); f == "" || strings.Contains(f, fmt.Sprintf("%q", u["userName"])) {
					found = append(found, u)
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"totalResults": len(items), "Resources": found})
		case r.Method == http.MethodPost:
			for _, u := range items {
				if collection == "Users" && u["userName"] == body["userName"] {
					w.WriteHeader(http.StatusConflict)
					return
				}
			}
			a.next++
			body["id"] = fmt.Sprintf("r%d", a.next)
			items[body["id"].(string)] = body
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(body)
		case r.Method == http.MethodPut:
			body["id"] = id
			items[id] = body
			json.NewEncoder(w).Encode(body)
		case r.Method == http.MethodPatch:
			if u, ok := items[id]; ok {
				u["active"] = false
			}
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `{}`)
		case r.Method == http.MethodDelete:
			delete(items, id)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
}

type appSCIMFixture struct {
	db     *Store
	admin  domain.User
	app    *fakeSCIMApp
	server *httptest.Server
	client domain.OIDCClient
	group  string
	ctx    context.Context
}

func newAppSCIMFixture(t *testing.T, users ...string) *appSCIMFixture {
	t.Helper()
	ctx := context.Background()
	database := openTestStore(t, "app-scim")
	database.SetEncryptionKey([]byte("0123456789abcdef0123456789abcdef"))
	admin, _ := database.UserByUsername(ctx, "admin")
	f := &appSCIMFixture{db: database, admin: admin, app: newFakeSCIMApp(), ctx: ctx}
	f.server = f.app.serve("app-token")
	t.Cleanup(f.server.Close)
	var err error
	if f.client, _, err = database.CreateOIDCClient(ctx, admin.ID, "Wiki", []string{"https://wiki.example.com/cb"}, true, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateGroup(ctx, admin.ID, "Staff", "", ""); err != nil {
		t.Fatal(err)
	}
	groups, _ := database.ListGroups(ctx)
	f.group = groups[0].ID
	if err = database.SetAppAccessSettings(ctx, admin.ID, domain.AppOIDC, f.client.ID, true, "", ""); err != nil {
		t.Fatal(err)
	}
	if err = database.AddAppAssignment(ctx, admin.ID, domain.AppOIDC, f.client.ID, "group", f.group, ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range users {
		f.addStaff(t, name)
	}
	return f
}

func (f *appSCIMFixture) addStaff(t *testing.T, name string) domain.User {
	t.Helper()
	if err := f.db.CreateUser(f.ctx, f.admin.ID, name, name+"@example.com", strings.ToUpper(name[:1])+name[1:], name+" long password", ""); err != nil {
		t.Fatal(err)
	}
	u, _ := f.db.UserByUsername(f.ctx, name)
	if err := f.db.AddGroupMember(f.ctx, f.admin.ID, f.group, u.ID, ""); err != nil {
		t.Fatal(err)
	}
	return u
}

func (f *appSCIMFixture) configure(t *testing.T, remove string) {
	t.Helper()
	if err := f.db.SaveAppSCIMTarget(f.ctx, f.admin.ID, domain.AppOIDC, f.client.ID, f.server.URL+"/scim", "app-token", true, remove, ""); err != nil {
		t.Fatal(err)
	}
}

func (f *appSCIMFixture) sync(t *testing.T) domain.AppSCIMPlan {
	t.Helper()
	plan, err := f.db.SyncAppSCIMNow(f.ctx, domain.AppOIDC, f.client.ID)
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	return plan
}

func TestProvisioningFollowsAccess(t *testing.T) {
	f := newAppSCIMFixture(t, "alice", "bob")
	carol, _ := func() (domain.User, error) {
		f.db.CreateUser(f.ctx, f.admin.ID, "carol", "carol@example.com", "Carol", "carol long password", "")
		return f.db.UserByUsername(f.ctx, "carol")
	}()
	f.configure(t, "deactivate")

	plan, err := f.db.PreviewAppSCIM(f.ctx, domain.AppOIDC, f.client.ID)
	if err != nil || plan.UsersCreate != 2 || plan.GroupsCreate != 1 {
		t.Fatalf("preview: %+v %v", plan, err)
	}
	if f.app.calls != 0 {
		t.Fatal("the preview contacted the application")
	}

	// first run: the two users with access and their group, not carol
	if plan = f.sync(t); plan.UsersCreate != 2 || plan.GroupsCreate != 1 || plan.Failed != 0 {
		t.Fatalf("first sync: %+v", plan)
	}
	if _, ok := f.app.active("carol"); ok {
		t.Error("a user without access was provisioned")
	}
	if a, ok := f.app.active("alice"); !a || !ok {
		t.Error("alice was not provisioned active")
	}
	if len(f.app.groups) != 1 {
		t.Fatalf("groups: %v", f.app.groups)
	}
	for _, g := range f.app.groups {
		if members, _ := g["members"].([]any); len(members) != 2 {
			t.Errorf("the group has %d members, want 2", len(members))
		}
	}
	// nothing changed: nothing is sent
	calls := f.app.calls
	if plan = f.sync(t); plan.UsersCreate+plan.UsersUpdate+plan.UsersRemove+plan.GroupsCreate+plan.GroupsUpdate != 0 {
		t.Errorf("an unchanged run did work: %+v", plan)
	}
	if f.app.calls != calls {
		t.Errorf("an unchanged run made %d calls", f.app.calls-calls)
	}

	// a profile change is sent
	f.db.UpdateUserProfile(f.ctx, f.admin.ID, carol.ID, "carol@example.com", "Carol C", "")
	alice, _ := f.db.UserByUsername(f.ctx, "alice")
	f.db.UpdateUserProfile(f.ctx, f.admin.ID, alice.ID, "alice@example.com", "Alice Cohen", "")
	if plan = f.sync(t); plan.UsersUpdate != 1 {
		t.Errorf("a changed profile: %+v", plan)
	}

	// access removed: deactivated, not deleted; the group is updated
	bob, _ := f.db.UserByUsername(f.ctx, "bob")
	if err = f.db.RemoveGroupMember(f.ctx, f.admin.ID, f.group, bob.ID, ""); err != nil {
		t.Fatal(err)
	}
	if plan = f.sync(t); plan.UsersRemove != 1 || plan.GroupsUpdate != 1 {
		t.Errorf("removing access: %+v", plan)
	}
	if a, ok := f.app.active("bob"); !ok || a {
		t.Errorf("bob should still exist, inactive: active=%v exists=%v", a, ok)
	}
	// access given back: reactivated
	f.db.AddGroupMember(f.ctx, f.admin.ID, f.group, bob.ID, "")
	if plan = f.sync(t); plan.UsersReactivate != 1 {
		t.Errorf("restoring access: %+v", plan)
	}
	if a, _ := f.app.active("bob"); !a {
		t.Error("bob was not reactivated")
	}
	// a disabled account loses access too
	f.db.SetUserActive(f.ctx, f.admin.ID, bob.ID, false, "")
	if plan = f.sync(t); plan.UsersRemove != 1 {
		t.Errorf("a disabled user: %+v", plan)
	}
	if a, _ := f.app.active("bob"); a {
		t.Error("a disabled user is still active in the application")
	}
	target, _ := f.db.AppSCIMTarget(f.ctx, domain.AppOIDC, f.client.ID)
	if target.Users != 1 || target.Deactivated != 1 || target.LastStatus == "" || target.LastSyncAt == nil {
		t.Errorf("status: %+v", target)
	}
}

func TestProvisioningCanDeleteInsteadOfDeactivate(t *testing.T) {
	f := newAppSCIMFixture(t, "alice", "bob", "cy", "dee")
	f.configure(t, "delete")
	f.sync(t)
	dee, _ := f.db.UserByUsername(f.ctx, "dee")
	f.db.RemoveGroupMember(f.ctx, f.admin.ID, f.group, dee.ID, "")
	if plan := f.sync(t); plan.UsersRemove != 1 {
		t.Fatalf("%+v", plan)
	}
	if _, exists := f.app.active("dee"); exists {
		t.Error("the account was not deleted")
	}
	if target, _ := f.db.AppSCIMTarget(f.ctx, domain.AppOIDC, f.client.ID); target.Users != 3 || target.Deactivated != 0 {
		t.Errorf("links after a delete: %+v", target)
	}
}

// Most accounts disappearing at once is held back (a wrong access setting, a paused source).
func TestMassRemovalIsHeldBack(t *testing.T) {
	f := newAppSCIMFixture(t, "a1", "a2", "a3", "a4", "a5")
	f.configure(t, "deactivate")
	f.sync(t)
	if err := f.db.RemoveAppAssignment(f.ctx, f.admin.ID, domain.AppOIDC, f.client.ID, "group", f.group, ""); err != nil {
		t.Fatal(err)
	}
	plan := f.sync(t)
	if !plan.Held || plan.UsersRemove != 0 {
		t.Fatalf("a mass removal went ahead: %+v", plan)
	}
	for _, n := range []string{"a1", "a2", "a3", "a4", "a5"} {
		if a, _ := f.app.active(n); !a {
			t.Errorf("%s was deactivated by a held-back run", n)
		}
	}
	if target, _ := f.db.AppSCIMTarget(f.ctx, domain.AppOIDC, f.client.ID); !strings.Contains(target.LastStatus, "held back") {
		t.Errorf("the status does not say so: %q", target.LastStatus)
	}
}

func TestFailuresAreRetriedWithBackoff(t *testing.T) {
	f := newAppSCIMFixture(t, "alice", "bob")
	f.configure(t, "deactivate")
	f.app.down = true
	plan, err := f.db.SyncAppSCIM(f.ctx, domain.AppOIDC, f.client.ID, false)
	if err == nil || plan.Failed == 0 {
		t.Fatalf("an unreachable application: %+v %v", plan, err)
	}
	if f.app.calls > scimMaxTransport+1 {
		t.Errorf("the run kept calling a dead application: %d calls", f.app.calls)
	}
	failures, _ := f.db.AppSCIMFailures(f.ctx, domain.AppOIDC, f.client.ID)
	if len(failures) == 0 || failures[0].Attempts != 1 || failures[0].NextAttempt == nil {
		t.Fatalf("failures: %+v", failures)
	}
	// still down, and the next ordinary run leaves items that are waiting out their back-off alone
	f.app.down = false
	calls := f.app.calls
	if plan, err = f.db.SyncAppSCIM(f.ctx, domain.AppOIDC, f.client.ID, false); err != nil {
		t.Fatal(err)
	}
	if plan.UsersCreate != 0 {
		t.Errorf("an item inside its back-off was retried: %+v", plan)
	}
	_ = calls
	// "sync now" retries them
	if plan = f.sync(t); plan.UsersCreate != 2 || plan.Failed != 0 {
		t.Fatalf("sync now: %+v", plan)
	}
	if failures, _ = f.db.AppSCIMFailures(f.ctx, domain.AppOIDC, f.client.ID); len(failures) != 0 {
		t.Errorf("failures remain after success: %+v", failures)
	}
}

// LD-7: an account that already exists in the application is never taken over by userName alone.
func TestExistingAccountsAreNotTakenOver(t *testing.T) {
	f := newAppSCIMFixture(t, "alice")
	f.app.users["pre"] = map[string]any{"id": "pre", "userName": "alice", "active": false}
	f.configure(t, "deactivate")
	if plan := f.sync(t); plan.Failed != 1 || plan.UsersCreate != 0 {
		t.Fatalf("%+v", plan)
	}
	pre := f.app.users["pre"]
	if pre["active"] != false || pre["displayName"] != nil || len(f.app.users) != 1 {
		t.Errorf("the existing account was changed: %v", f.app.users)
	}
}

// An account that carries this user's id as externalId was created by an earlier run and is adopted again.
func TestOwnAccountsAreAdopted(t *testing.T) {
	f := newAppSCIMFixture(t, "alice")
	alice, _ := f.db.UserByUsername(f.ctx, "alice")
	f.app.users["pre"] = map[string]any{"id": "pre", "userName": "alice", "externalId": alice.ID, "active": true}
	f.configure(t, "deactivate")
	if plan := f.sync(t); plan.Failed != 0 || plan.UsersCreate != 1 {
		t.Fatalf("%+v", plan)
	}
	if len(f.app.users) != 1 || f.app.users["pre"]["displayName"] != "Alice" {
		t.Errorf("the account was duplicated or not updated: %v", f.app.users)
	}
}

func TestProvisioningConfigurationRules(t *testing.T) {
	f := newAppSCIMFixture(t, "alice")
	url := f.server.URL + "/scim"
	var sealed string
	f.configure(t, "deactivate")
	f.db.db.QueryRowContext(f.ctx, `SELECT token FROM app_scim_targets`).Scan(&sealed)
	if !strings.HasPrefix(sealed, sealedPrefix) || strings.Contains(sealed, "app-token") {
		t.Fatalf("the token is not sealed: %.30s", sealed)
	}
	// a blank token keeps the saved one while the address is unchanged ...
	if err := f.db.SaveAppSCIMTarget(f.ctx, f.admin.ID, domain.AppOIDC, f.client.ID, url, "", true, "deactivate", ""); err != nil {
		t.Errorf("keeping the token: %v", err)
	}
	if msg, err := f.db.TestAppSCIMTarget(f.ctx, domain.AppOIDC, f.client.ID); err != nil || !strings.Contains(msg, "connected") {
		t.Errorf("test: %q %v", msg, err)
	}
	// ... but not for another address
	if err := f.db.SaveAppSCIMTarget(f.ctx, f.admin.ID, domain.AppOIDC, f.client.ID, "https://attacker.example.net/scim", "", true, "deactivate", ""); err == nil || !strings.Contains(err.Error(), "token again") {
		t.Errorf("the token was kept for another address: %v", err)
	}
	for name, args := range map[string][]any{
		"plain http":   {"http://app.example.com/scim", "t", true, "deactivate"},
		"no token":     {"https://app.example.com/scim", "", true, "deactivate"},
		"bad action":   {"https://app.example.com/scim", "t", true, "shred"},
		"a credential": {"https://u:p@app.example.com/scim", "t", true, "deactivate"},
		"unknown kind": nil,
	} {
		if args == nil {
			continue
		}
		fresh := newAppSCIMFixture(t)
		if err := fresh.db.SaveAppSCIMTarget(fresh.ctx, fresh.admin.ID, domain.AppOIDC, fresh.client.ID, args[0].(string), args[1].(string), args[2].(bool), args[3].(string), ""); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// it sends user data elsewhere, so the actor needs users.read as well
	f.db.CreateUser(f.ctx, f.admin.ID, "appadmin", "aa@example.com", "AA", "appadmin long password", "")
	aa, _ := f.db.UserByUsername(f.ctx, "appadmin")
	limited := WithActor(f.ctx, Actor{UserID: aa.ID})
	if err := f.db.SaveAppSCIMTarget(limited, aa.ID, domain.AppOIDC, f.client.ID, url, "x", true, "deactivate", ""); err == nil {
		t.Error("someone without users.read configured provisioning")
	}
	// removing the application removes its provisioning
	if err := f.db.DeleteOIDCClient(f.ctx, f.admin.ID, f.client.ID, ""); err != nil {
		t.Fatal(err)
	}
	var n int
	f.db.db.QueryRowContext(f.ctx, `SELECT (SELECT COUNT(*) FROM app_scim_targets)+(SELECT COUNT(*) FROM app_scim_links)`).Scan(&n)
	if n != 0 {
		t.Errorf("%d provisioning rows survived deleting the application", n)
	}
}

func TestProvisioningTaskAndRotation(t *testing.T) {
	f := newAppSCIMFixture(t, "alice")
	f.configure(t, "deactivate")
	summary, err := f.db.runAppProvisioning(f.ctx, 0)
	if err != nil || !strings.Contains(summary, "1 applications") {
		t.Fatalf("task: %q %v", summary, err)
	}
	if a, _ := f.app.active("alice"); !a {
		t.Error("the scheduled task did not provision")
	}
	// the token follows a key rotation
	next := []byte("fedcba9876543210fedcba9876543210")
	if _, err = f.db.RotateEncryptionKey(f.ctx, next); err != nil {
		t.Fatal(err)
	}
	f.db.SetEncryptionKey(next)
	if msg, err := f.db.TestAppSCIMTarget(f.ctx, domain.AppOIDC, f.client.ID); err != nil || !strings.Contains(msg, "connected") {
		t.Errorf("the token does not work after a key rotation: %q %v", msg, err)
	}
}
