package httpserver

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// scimToken creates a service account whose role grants the given permissions.
func (f *oidcFixture) scimToken(name string, permissions ...string) string {
	f.t.Helper()
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateRole(ctx, admin.ID, name+"-role", "", permissions, ""); err != nil {
		f.t.Fatal(err)
	}
	roles, _ := f.db.ListRoles(ctx)
	var roleID string
	for _, r := range roles {
		if r.Name == name+"-role" {
			roleID = r.ID
		}
	}
	_, token, err := f.db.CreateServiceAccount(ctx, admin.ID, name, roleID, "")
	if err != nil {
		f.t.Fatal(err)
	}
	return token
}

func (f *oidcFixture) scim(token, method, path, body string) (*http.Response, map[string]any) {
	f.t.Helper()
	req, _ := http.NewRequest(method, f.issuer+"/scim/v2"+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp, out
}

func TestSCIMProviderUsersAndGroups(t *testing.T) {
	f := newOIDCFixture(t)
	token := f.scimToken("idp", "users.read", "users.write", "groups.read", "groups.write")

	// authentication and authorization
	if resp, _ := f.scim("", "GET", "/Users", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token: %d", resp.StatusCode)
	}
	if resp, _ := f.scim("bogus", "GET", "/Users", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("bad token: %d", resp.StatusCode)
	}
	reader := f.scimToken("reader", "users.read")
	if resp, _ := f.scim(reader, "GET", "/Users", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("reader list: %d", resp.StatusCode)
	}
	if resp, body := f.scim(reader, "POST", "/Users", `{"userName":"x"}`); resp.StatusCode != http.StatusForbidden || body["status"] != "403" {
		t.Errorf("read-only write: %d %v", resp.StatusCode, body)
	}
	if resp, _ := f.scim(reader, "GET", "/Groups", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("reader groups: %d", resp.StatusCode)
	}

	// discovery
	resp, cfg := f.scim(token, "GET", "/ServiceProviderConfig", "")
	if resp.StatusCode != http.StatusOK || cfg["patch"].(map[string]any)["supported"] != true || resp.Header.Get("Content-Type") != "application/scim+json" {
		t.Errorf("config: %v", cfg)
	}

	// create
	resp, user := f.scim(token, "POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"gina","externalId":"ext-9","displayName":"Gina G","emails":[{"value":"gina@example.com","primary":true}],"active":true}`)
	if resp.StatusCode != http.StatusCreated || user["userName"] != "gina" || user["externalId"] != "ext-9" || resp.Header.Get("Location") == "" {
		t.Fatalf("create: %d %v", resp.StatusCode, user)
	}
	id := user["id"].(string)
	if resp, body := f.scim(token, "POST", "/Users", `{"userName":"GINA"}`); resp.StatusCode != http.StatusConflict || body["scimType"] != "uniqueness" {
		t.Errorf("duplicate: %d %v", resp.StatusCode, body)
	}
	if resp, _ := f.scim(token, "POST", "/Users", `{"displayName":"no name"}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("missing userName: %d", resp.StatusCode)
	}
	if resp, _ := f.scim(token, "POST", "/Users", `{`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad json: %d", resp.StatusCode)
	}

	// list with filters and paging
	_, list := f.scim(token, "GET", "/Users?"+url.Values{"filter": {`userName eq "gina"`}}.Encode(), "")
	if list["totalResults"].(float64) != 1 || list["Resources"].([]any)[0].(map[string]any)["id"] != id {
		t.Errorf("filter: %v", list)
	}
	_, list = f.scim(token, "GET", "/Users?"+url.Values{"filter": {`externalId eq "ext-9"`}}.Encode(), "")
	if list["totalResults"].(float64) != 1 {
		t.Errorf("externalId filter: %v", list)
	}
	_, list = f.scim(token, "GET", "/Users?startIndex=1&count=1", "")
	if list["totalResults"].(float64) < 2 || len(list["Resources"].([]any)) != 1 || list["itemsPerPage"].(float64) != 1 {
		t.Errorf("paging: %v", list)
	}
	if resp, body := f.scim(token, "GET", "/Users?filter="+url.QueryEscape(`active eq "true"`), ""); resp.StatusCode != http.StatusBadRequest || body["scimType"] != "invalidFilter" {
		t.Errorf("unsupported filter: %d %v", resp.StatusCode, body)
	}

	// PATCH (Azure style) deactivates and revokes access
	if resp, got := f.scim(token, "PATCH", "/Users/"+id, `{"Operations":[{"op":"Replace","path":"active","value":"False"}]}`); resp.StatusCode != http.StatusOK || got["active"] != false {
		t.Errorf("deactivate: %d %v", resp.StatusCode, got)
	}
	// PUT replaces
	resp, got := f.scim(token, "PUT", "/Users/"+id, `{"userName":"gina2","displayName":"Gina Two","active":true}`)
	if resp.StatusCode != http.StatusOK || got["userName"] != "gina2" || got["active"] != true || got["emails"] != nil {
		t.Errorf("put: %d %v", resp.StatusCode, got)
	}
	// DELETE deactivates; the user still reads back
	if resp, _ := f.scim(token, "DELETE", "/Users/"+id, ""); resp.StatusCode != http.StatusNoContent {
		t.Errorf("delete: %d", resp.StatusCode)
	}
	if _, got = f.scim(token, "GET", "/Users/"+id, ""); got["active"] != false {
		t.Errorf("deleted user should be inactive: %v", got)
	}
	if resp, _ := f.scim(token, "GET", "/Users/nope", ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("missing: %d", resp.StatusCode)
	}

	// the built-in administrator is protected
	admin, _ := f.db.UserByUsername(context.Background(), "admin")
	if resp, _ := f.scim(token, "PATCH", "/Users/"+admin.ID, `{"Operations":[{"op":"replace","path":"active","value":false}]}`); resp.StatusCode != http.StatusForbidden {
		t.Errorf("admin deactivation: %d", resp.StatusCode)
	}
	if resp, _ := f.scim(token, "DELETE", "/Users/"+admin.ID, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("admin delete: %d", resp.StatusCode)
	}
	if _, err := f.db.Authenticate(context.Background(), "admin", "correct horse battery staple"); err != nil {
		t.Errorf("admin locked out: %v", err)
	}

	// groups
	resp, group := f.scim(token, "POST", "/Groups", `{"displayName":"Physics","members":[{"value":"`+id+`"}]}`)
	if resp.StatusCode != http.StatusCreated || len(group["members"].([]any)) != 1 {
		t.Fatalf("group create: %d %v", resp.StatusCode, group)
	}
	gid := group["id"].(string)
	if resp, _ := f.scim(token, "POST", "/Groups", `{"displayName":"physics"}`); resp.StatusCode != http.StatusConflict {
		t.Errorf("duplicate group: %d", resp.StatusCode)
	}
	if resp, _ := f.scim(token, "POST", "/Groups", `{"displayName":"Bad","members":[{"value":"ghost"}]}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown member: %d", resp.StatusCode)
	}
	_, got = f.scim(token, "PATCH", "/Groups/"+gid, `{"Operations":[{"op":"remove","path":"members[value eq \"`+id+`\"]"},{"op":"add","path":"members","value":[{"value":"`+admin.ID+`"}]}]}`)
	members := got["members"].([]any)
	if len(members) != 1 || members[0].(map[string]any)["value"] != admin.ID {
		t.Errorf("member patch: %v", got)
	}
	_, got = f.scim(token, "GET", "/Users/"+admin.ID, "")
	if len(got["groups"].([]any)) != 1 {
		t.Errorf("user groups: %v", got["groups"])
	}
	if resp, _ := f.scim(token, "DELETE", "/Groups/"+gid, ""); resp.StatusCode != http.StatusNoContent {
		t.Errorf("group delete: %d", resp.StatusCode)
	}
	if resp, _ := f.scim(token, "GET", "/Groups/"+gid, ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("deleted group: %d", resp.StatusCode)
	}
}

func TestSCIMProvisionedUsersCannotUseSelfServiceRecovery(t *testing.T) {
	f := newOIDCFixture(t)
	token := f.scimToken("idp", "users.read", "users.write")
	f.scim(token, "POST", "/Users", `{"userName":"hank","emails":[{"value":"hank@example.com"}]}`)
	if err := f.db.RequestPasswordReset(context.Background(), "hank@example.com", f.issuer, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ClaimDueEmail(context.Background(), "t", 1); err == nil {
		t.Fatal("a SCIM-managed account received a local password reset link")
	}
	if _, err := f.db.Authenticate(context.Background(), "hank", "anything at all, really"); err == nil {
		t.Fatal("a SCIM-provisioned user can sign in with a password")
	}
}

func TestSCIMSourceSynchronizesFromAnotherServer(t *testing.T) {
	remote := newOIDCFixture(t)
	token := remote.scimToken("sync", "users.read", "groups.read", "users.write", "groups.write")
	for _, body := range []string{
		`{"userName":"ivy","displayName":"Ivy I","emails":[{"value":"ivy@example.com"}]}`,
		`{"userName":"jack","displayName":"Jack J"}`,
		`{"userName":"admin","displayName":"Remote admin lookalike"}`,
	} {
		if resp, out := remote.scim(token, "POST", "/Users", body); resp.StatusCode != http.StatusCreated && !strings.Contains(body, `"admin"`) {
			t.Fatalf("seed %s: %d %v", body, resp.StatusCode, out)
		}
	}
	_, ivy := remote.scim(token, "GET", "/Users?filter="+url.QueryEscape(`userName eq "ivy"`), "")
	_, jack := remote.scim(token, "GET", "/Users?filter="+url.QueryEscape(`userName eq "jack"`), "")
	ivyID := ivy["Resources"].([]any)[0].(map[string]any)["id"].(string)
	jackID := jack["Resources"].([]any)[0].(map[string]any)["id"].(string)
	remote.scim(token, "POST", "/Groups", `{"displayName":"Chemistry","members":[{"value":"`+ivyID+`"},{"value":"`+jackID+`"}]}`)

	local := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := local.db.UserByUsername(ctx, "admin")
	if err := local.db.CreateSCIMSource(ctx, admin.ID, "remote", "http://not-https.example.com/scim/v2", token, ""); err == nil {
		t.Fatal("accepted plain HTTP to a remote host")
	}
	if err := local.db.CreateSCIMSource(ctx, admin.ID, "remote", remote.issuer+"/scim/v2", token, ""); err != nil {
		t.Fatal(err)
	}
	sources, _ := local.db.ListSCIMSources(ctx)
	if sources[0].Token != "" {
		t.Fatal("the listing must not expose tokens")
	}
	if u, g, err := local.db.TestSCIMSource(ctx, sources[0].ID); err != nil || u < 3 || g != 1 {
		t.Fatalf("test: %d %d %v", u, g, err)
	}

	summary, err := local.db.SyncSCIMSourceNow(ctx, sources[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, "skipped 1") {
		t.Errorf("the clashing admin account must be skipped, got %q", summary)
	}
	got, err := local.db.UserByUsername(ctx, "ivy")
	if err != nil || got.Email != "ivy@example.com" || !got.Active || got.IsAdmin {
		t.Fatalf("ivy: %#v %v", got, err)
	}
	if me, _ := local.db.UserByUsername(ctx, "admin"); me.DisplayName != "Administrator" || !me.IsAdmin {
		t.Fatalf("the local administrator was taken over: %#v", me)
	}
	if _, err = local.db.Authenticate(ctx, "ivy", "whatever password"); err == nil {
		t.Fatal("imported users must not have a usable password")
	}
	names, _ := local.db.UserGroupNames(ctx, got.ID)
	if len(names) != 1 || names[0] != "Chemistry" {
		t.Fatalf("group membership: %v", names)
	}
	if err = local.db.RequestPasswordReset(ctx, "ivy@example.com", local.issuer, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = local.db.ClaimDueEmail(ctx, "t", 1); err == nil {
		t.Fatal("imported user got a local reset link")
	}

	// remote deactivates jack and deletes the group: next sync disables him locally
	remote.scim(token, "DELETE", "/Users/"+jackID, "")
	remote.scim(token, "PATCH", "/Users/"+ivyID, `{"Operations":[{"op":"replace","path":"displayName","value":"Ivy Renamed"}]}`)
	if _, err = local.db.SyncSCIMSourceNow(ctx, sources[0].ID); err != nil {
		t.Fatal(err)
	}
	if jackLocal, _ := local.db.UserByUsername(ctx, "jack"); jackLocal.Active {
		t.Error("a user deactivated remotely stayed active")
	}
	if ivyLocal, _ := local.db.UserByUsername(ctx, "ivy"); ivyLocal.DisplayName != "Ivy Renamed" || !ivyLocal.Active {
		t.Errorf("update not applied: %#v", ivyLocal)
	}

	// a failing source records its error and leaves data alone
	if _, err = local.db.SyncSCIMSourceNow(ctx, sources[0].ID); err != nil {
		t.Fatal(err)
	}
	remote.server.Close()
	if _, err = local.db.SyncSCIMSourceNow(ctx, sources[0].ID); err == nil {
		t.Fatal("sync against a dead server succeeded")
	}
	sources, _ = local.db.ListSCIMSources(ctx)
	if !strings.HasPrefix(sources[0].LastStatus, "failed:") {
		t.Errorf("status %q", sources[0].LastStatus)
	}
	if ivyLocal, _ := local.db.UserByUsername(ctx, "ivy"); !ivyLocal.Active {
		t.Error("a failed sync changed local data")
	}

	// deleting the source disables what it imported
	if err = local.db.DeleteSCIMSource(ctx, admin.ID, sources[0].ID, ""); err != nil {
		t.Fatal(err)
	}
	if ivyLocal, _ := local.db.UserByUsername(ctx, "ivy"); ivyLocal.Active {
		t.Error("imported user stayed active after the source was removed")
	}
}

func TestSCIMDisabledByDefault(t *testing.T) {
	f := newOIDCFixture(t)
	handler := New(configWithoutSAML(f.issuer), fakeBackend{})
	rec := newRecorder()
	handler.ServeHTTP(rec, newGet("/scim/v2/Users"))
	if rec.Code != http.StatusNotFound {
		t.Errorf("status %d", rec.Code)
	}
}
