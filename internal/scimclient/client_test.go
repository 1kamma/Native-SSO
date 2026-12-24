package scimclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
)

// The test server is on 127.0.0.1, which the guarded client refuses unless private egress is allowed.
func TestMain(m *testing.M) {
	os.Setenv("NATIVESSO_ALLOW_PRIVATE_EGRESS", "true")
	os.Exit(m.Run())
}

// fakeApp is a small SCIM 2.0 application: users and groups in memory, bearer authentication, 409 on a duplicate userName.
type fakeApp struct {
	mu       sync.Mutex
	users    map[string]map[string]any
	groups   map[string]map[string]any
	next     int
	requests []string
	noPatch  bool
	down     bool
}

func newFakeApp() *fakeApp {
	return &fakeApp{users: map[string]map[string]any{}, groups: map[string]map[string]any{}}
}

func (a *fakeApp) handler(token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.requests = append(a.requests, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if a.down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/scim+json")
		path := strings.TrimPrefix(r.URL.Path, "/scim")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		collection, id, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
		store := a.users
		if collection == "Groups" {
			store = a.groups
		}
		switch {
		case path == "/ServiceProviderConfig":
			fmt.Fprint(w, `{"patch":{"supported":true}}`)
		case r.Method == http.MethodGet && id == "":
			var found []map[string]any
			filter := r.URL.Query().Get("filter")
			for _, u := range store {
				if filter == "" || strings.Contains(filter, fmt.Sprintf("%q", u["userName"])) {
					found = append(found, u)
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"totalResults": len(store), "Resources": found})
		case r.Method == http.MethodPost:
			if collection == "Users" {
				for _, u := range a.users {
					if u["userName"] == body["userName"] {
						w.WriteHeader(http.StatusConflict)
						fmt.Fprint(w, `{"detail":"userName is taken"}`)
						return
					}
				}
			}
			a.next++
			body["id"] = fmt.Sprintf("r%d", a.next)
			store[body["id"].(string)] = body
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(body)
		case r.Method == http.MethodPut:
			if _, ok := store[id]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			body["id"] = id
			store[id] = body
			json.NewEncoder(w).Encode(body)
		case r.Method == http.MethodPatch:
			if a.noPatch {
				w.WriteHeader(http.StatusNotImplemented)
				return
			}
			if u, ok := store[id]; ok {
				u["active"] = false
				json.NewEncoder(w).Encode(u)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodDelete:
			if _, ok := store[id]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(store, id)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func TestProvisioningLifecycle(t *testing.T) {
	app := newFakeApp()
	server := httptest.NewServer(app.handler("secret-token"))
	defer server.Close()
	target := Target{BaseURL: server.URL + "/scim", Token: "secret-token"}
	ctx := context.Background()

	if msg, err := Test(ctx, target); err != nil || !strings.Contains(msg, "connected") {
		t.Fatalf("test: %q %v", msg, err)
	}
	if _, err := Test(ctx, Target{BaseURL: target.BaseURL, Token: "wrong"}); err == nil {
		t.Error("a wrong token was accepted")
	}

	alice := User{ExternalID: "u1", UserName: "alice", DisplayName: "Alice A", Email: "alice@example.com", Active: true}
	id, err := CreateUser(ctx, target, alice)
	if err != nil || id == "" {
		t.Fatalf("create: %q %v", id, err)
	}
	got := app.users[id]
	if got["userName"] != "alice" || got["externalId"] != "u1" || got["active"] != true {
		t.Errorf("the user as sent: %v", got)
	}
	if emails, _ := got["emails"].([]any); len(emails) != 1 {
		t.Errorf("the email was not sent: %v", got["emails"])
	}
	for key := range got {
		if strings.Contains(strings.ToLower(key), "password") {
			t.Errorf("a password attribute was sent: %s", key)
		}
	}
	// an account that already exists by hand is adopted, not an error
	again, err := CreateUser(ctx, target, alice)
	if err != nil || again != id {
		t.Errorf("an existing user was not adopted: %q vs %q: %v", again, id, err)
	}
	alice.DisplayName = "Alice Cohen"
	if err = UpdateUser(ctx, target, id, alice); err != nil || app.users[id]["displayName"] != "Alice Cohen" {
		t.Errorf("update: %v %v", err, app.users[id])
	}
	// groups
	gid, err := CreateGroup(ctx, target, Group{ExternalID: "g1", DisplayName: "Staff", MemberRemoteIDs: []string{id}})
	if err != nil {
		t.Fatal(err)
	}
	if members, _ := app.groups[gid]["members"].([]any); len(members) != 1 {
		t.Errorf("members: %v", app.groups[gid])
	}
	if err = UpdateGroup(ctx, target, gid, Group{ExternalID: "g1", DisplayName: "Staff"}); err != nil {
		t.Error(err)
	}
	// deactivation uses PATCH, and falls back to a full update when PATCH is unsupported
	if err = DeactivateUser(ctx, target, alice, id); err != nil || app.users[id]["active"] != false {
		t.Errorf("deactivate: %v %v", err, app.users[id]["active"])
	}
	bob := User{ExternalID: "u2", UserName: "bob", DisplayName: "Bob", Active: true}
	bid, _ := CreateUser(ctx, target, bob)
	app.noPatch = true
	if err = DeactivateUser(ctx, target, bob, bid); err != nil || app.users[bid]["active"] != false {
		t.Errorf("deactivate without PATCH: %v %v", err, app.users[bid]["active"])
	}
	// deleting something already gone is fine
	if err = DeleteUser(ctx, target, id); err != nil {
		t.Error(err)
	}
	if err = DeleteUser(ctx, target, id); err != nil {
		t.Errorf("deleting a missing user: %v", err)
	}
	if err = DeleteGroup(ctx, target, gid); err != nil {
		t.Error(err)
	}
}

func TestErrorsAreClassifiedAndLeakNothing(t *testing.T) {
	app := newFakeApp()
	server := httptest.NewServer(app.handler("secret-token"))
	defer server.Close()
	target := Target{BaseURL: server.URL + "/scim", Token: "secret-token"}
	ctx := context.Background()
	app.down = true
	_, err := CreateUser(ctx, target, User{ExternalID: "u", UserName: "x", Active: true})
	var e *Error
	if err == nil || !asError(err, &e) || !e.Transport {
		t.Fatalf("a 502 is a transport failure: %v", err)
	}
	// a refused connection is one too, and the message names neither the URL nor the token
	server.Close()
	_, err = CreateUser(ctx, target, User{ExternalID: "u", UserName: "x", Active: true})
	if err == nil || !asError(err, &e) || !e.Transport {
		t.Fatalf("a dead server is a transport failure: %v", err)
	}
	if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), server.URL) {
		t.Errorf("the error leaks the URL or token: %v", err)
	}
}

func asError(err error, target **Error) bool {
	e, ok := err.(*Error)
	if ok {
		*target = e
	}
	return ok
}

func TestValidate(t *testing.T) {
	for _, bad := range []Target{{"", "t"}, {"http://app.example.com/scim", "t"}, {"https://u:p@app.example.com/scim", "t"}, {"https://app.example.com/scim?x=1", "t"}, {"https://app.example.com/scim", ""}} {
		if Validate(bad) == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if err := Validate(Target{"https://app.example.com/scim/v2", "t"}); err != nil {
		t.Errorf("a good target was refused: %v", err)
	}
	if err := Validate(Target{"http://127.0.0.1:9/scim", "t"}); err != nil {
		t.Errorf("a loopback http target (development) was refused: %v", err)
	}
}
