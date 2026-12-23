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

func (f *oidcFixture) api(token, method, path, body string) (*http.Response, map[string]any) {
	f.t.Helper()
	req, _ := http.NewRequest(method, f.issuer+"/api/v1"+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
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

func TestRESTAPI(t *testing.T) {
	f := newOIDCFixture(t)
	token := f.scimToken("api", "users.read", "users.write", "groups.read", "groups.write", "roles.manage", "service-accounts.read", "service-accounts.write", "applications.read", "applications.write", "audit.read", "tasks.manage")
	reader := f.scimToken("apireader", "users.read")

	// authentication and authorization
	if resp, _ := f.api("", "GET", "/users", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token: %d", resp.StatusCode)
	}
	if resp, _ := f.api("bogus", "GET", "/users", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("bad token: %d", resp.StatusCode)
	}
	if resp, _ := f.api(reader, "GET", "/users", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("reader list: %d", resp.StatusCode)
	}
	if resp, _ := f.api(reader, "POST", "/users", `{}`); resp.StatusCode != http.StatusForbidden {
		t.Errorf("reader write: %d", resp.StatusCode)
	}
	if resp, _ := f.api(reader, "GET", "/groups", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("reader groups: %d", resp.StatusCode)
	}
	if resp, body := f.api(reader, "GET", "/whoami", ""); resp.StatusCode != http.StatusOK || body["type"] != "service_account" {
		t.Errorf("whoami: %d %v", resp.StatusCode, body)
	}

	// users
	if resp, _ := f.api(token, "POST", "/users", `{"username":"x"}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("incomplete user: %d", resp.StatusCode)
	}
	if resp, _ := f.api(token, "POST", "/users", `{`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad json: %d", resp.StatusCode)
	}
	resp, user := f.api(token, "POST", "/users", `{"username":"hana","email":"hana@example.com","display_name":"Hana","password":"correct horse battery 9"}`)
	if resp.StatusCode != http.StatusCreated || user["username"] != "hana" || user["id"] == nil {
		t.Fatalf("create user: %d %v", resp.StatusCode, user)
	}
	uid := user["id"].(string)
	if resp, b2 := f.api(token, "POST", "/users", `{"username":"hana","email":"h2@example.com","password":"correct horse battery 9"}`); resp.StatusCode != http.StatusConflict {
		t.Errorf("duplicate user: %d %v", resp.StatusCode, b2)
	}
	if resp, got := f.api(token, "GET", "/users?q=hana", ""); resp.StatusCode != http.StatusOK || got["total"].(float64) != 1 {
		t.Errorf("search: %v", got)
	}
	if resp, got := f.api(token, "GET", "/users?limit=1", ""); resp.StatusCode != http.StatusOK || len(got["items"].([]any)) != 1 || got["total"].(float64) < 2 {
		t.Errorf("paging: %v", got)
	}
	if resp, got := f.api(token, "PATCH", "/users/"+uid, `{"display_name":"Hana H","active":false}`); resp.StatusCode != http.StatusOK || got["display_name"] != "Hana H" || got["active"] != false || got["email"] != "hana@example.com" {
		t.Errorf("patch: %d %v", resp.StatusCode, got)
	}
	if resp, _ = f.api(token, "GET", "/users/nope", ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("missing user: %d", resp.StatusCode)
	}
	// administrators are protected
	_, admins := f.api(token, "GET", "/users?q=admin", "")
	adminID := admins["items"].([]any)[0].(map[string]any)["id"].(string)
	if resp, _ = f.api(token, "PATCH", "/users/"+adminID, `{"active":false}`); resp.StatusCode != http.StatusForbidden {
		t.Errorf("admin patch: %d", resp.StatusCode)
	}
	if resp, _ = f.api(token, "DELETE", "/users/"+adminID, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("admin delete: %d", resp.StatusCode)
	}

	// groups
	resp, group := f.api(token, "POST", "/groups", `{"name":"Engineers","description":"all of them"}`)
	if resp.StatusCode != http.StatusCreated || group["id"] == nil {
		t.Fatalf("create group: %d %v", resp.StatusCode, group)
	}
	gid := group["id"].(string)
	if resp, _ = f.api(token, "PUT", "/groups/"+gid+"/members/"+uid, ""); resp.StatusCode != http.StatusNoContent {
		t.Errorf("add member: %d", resp.StatusCode)
	}
	if _, got := f.api(token, "GET", "/groups/"+gid, ""); got["member_count"].(float64) != 1 {
		t.Errorf("member count: %v", got)
	}
	if resp, _ = f.api(token, "DELETE", "/groups/"+gid+"/members/"+uid, ""); resp.StatusCode != http.StatusNoContent {
		t.Errorf("remove member: %d", resp.StatusCode)
	}
	if _, got := f.api(token, "GET", "/groups/"+gid, ""); got["member_count"].(float64) != 0 {
		t.Errorf("member count after remove: %v", got)
	}

	// roles, service accounts
	resp, role := f.api(token, "POST", "/roles", `{"name":"Auditors","permissions":["audit.read"]}`)
	if resp.StatusCode != http.StatusCreated || role["ID"] == nil && role["id"] == nil {
		t.Fatalf("create role: %d %v", resp.StatusCode, role)
	}
	roleID, _ := role["ID"].(string)
	if roleID == "" {
		roleID, _ = role["id"].(string)
	}
	resp, account := f.api(token, "POST", "/service-accounts", `{"name":"bot","role_id":"`+roleID+`"}`)
	if resp.StatusCode != http.StatusCreated || account["token"] == nil {
		t.Fatalf("create service account: %d %v", resp.StatusCode, account)
	}
	botToken := account["token"].(string)
	if resp, got := f.api(botToken, "GET", "/audit-events?limit=5", ""); resp.StatusCode != http.StatusOK || got["items"] == nil {
		t.Errorf("audit via new token: %d %v", resp.StatusCode, got)
	}
	if resp, _ = f.api(botToken, "GET", "/users", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("bot users: %d", resp.StatusCode)
	}
	if resp, _ = f.api(token, "PATCH", "/service-accounts/"+account["id"].(string), `{"active":false}`); resp.StatusCode != http.StatusNoContent {
		t.Errorf("disable: %d", resp.StatusCode)
	}
	if resp, _ = f.api(botToken, "GET", "/audit-events", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("disabled token still works: %d", resp.StatusCode)
	}
	if resp, _ = f.api(token, "DELETE", "/roles/"+roleID, ""); resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusBadRequest {
		t.Errorf("delete role: %d", resp.StatusCode)
	}

	// applications and operations
	resp, client := f.api(token, "POST", "/oidc-clients", `{"name":"App","redirect_uris":["https://app.example.com/cb"],"confidential":true}`)
	if resp.StatusCode != http.StatusCreated || client["client_secret"] == "" {
		t.Fatalf("create client: %d %v", resp.StatusCode, client)
	}
	if resp, got := f.api(token, "GET", "/oidc-clients", ""); resp.StatusCode != http.StatusOK || got["total"].(float64) < 1 {
		t.Errorf("list clients: %v", got)
	}
	if resp, _ = f.api(token, "POST", "/saml-providers", `{"entity_id":"https://sp.example.com","name":"SP","acs_url":"https://sp.example.com/acs"}`); resp.StatusCode != http.StatusCreated {
		t.Errorf("create sp: %d", resp.StatusCode)
	}
	if resp, _ = f.api(token, "GET", "/tasks", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("tasks: %d", resp.StatusCode)
	}
	// the calls above were audited under the service account
	_, events := f.api(token, "GET", "/audit-events?limit=200", "")
	found := false
	for _, e := range events["items"].([]any) {
		if e.(map[string]any)["event"] == "user.created" {
			found = true
		}
	}
	if !found {
		t.Error("user.created not in the audit log")
	}
}

func TestOpenAPIAndSwaggerUI(t *testing.T) {
	f := newOIDCFixture(t)
	resp, err := http.Get(f.issuer + "/api/v1/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var spec struct {
		OpenAPI string                                `json:"openapi"`
		Paths   map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&spec); err != nil || resp.StatusCode != http.StatusOK || spec.OpenAPI != "3.0.3" {
		t.Fatalf("spec: %d %v", resp.StatusCode, err)
	}
	for _, route := range apiRoutes {
		if _, ok := spec.Paths[route.Path][strings.ToLower(route.Method)]; !ok {
			t.Errorf("%s %s missing from the spec", route.Method, route.Path)
		}
	}
	if _, ok := spec.Paths["/whoami"]["get"]; !ok {
		t.Error("whoami missing")
	}
	page, err := http.Get(f.issuer + "/api/docs")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(page.Body)
	page.Body.Close()
	if page.StatusCode != http.StatusOK || !strings.Contains(string(body), "swagger-ui-bundle.js") || !strings.Contains(page.Header.Get("Content-Security-Policy"), "style-src 'self' 'unsafe-inline'") {
		t.Errorf("docs page: %d csp=%q", page.StatusCode, page.Header.Get("Content-Security-Policy"))
	}
	for _, file := range []string{"swagger-ui-bundle.js", "swagger-ui.css", "init.js"} {
		asset, err := http.Get(f.issuer + "/static/swagger/" + file)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(asset.Body)
		asset.Body.Close()
		if asset.StatusCode != http.StatusOK || len(data) < 50 {
			t.Errorf("%s: %d (%d bytes)", file, asset.StatusCode, len(data))
		}
	}
	if asset, _ := http.Get(f.issuer + "/static/swagger/LICENSE-swagger-ui.txt"); asset.StatusCode != http.StatusNotFound {
		t.Error("only known assets should be served")
	}
}

// TestCreateAPIKeyFromTheServiceAccountsPage drives the "Create API key" form.
func TestCreateAPIKeyFromTheServiceAccountsPage(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	_, page := f.page("/admin/service-accounts")
	for _, want := range []string{`data-toggle="create-key"`, `id="create-key"`, `name="permissions" value="users.read"`, `name="permissions" value="audit.read"`} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	csrf := f.hidden(page, "csrf")
	create := func(values url.Values) (*http.Response, string) {
		values.Set("csrf", csrf)
		return f.postForm("/admin/service-accounts", values, false)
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

	// ticking permissions creates a dedicated role and shows the key once
	resp, body := create(url.Values{"name": {"report bot"}, "permissions": {"users.read", "audit.read"}})
	token := tokenOf(body)
	if resp.StatusCode != http.StatusOK || token == "" || !strings.Contains(body, "shown only once") {
		t.Fatalf("create: %d, token %q", resp.StatusCode, token)
	}
	if !strings.Contains(body, "curl -H") || !strings.Contains(body, "/api/v1/whoami") {
		t.Error("the result should show how to try the key")
	}
	if r, got := f.api(token, "GET", "/users", ""); r.StatusCode != http.StatusOK {
		t.Errorf("granted permission refused: %d %v", r.StatusCode, got)
	}
	if r, _ := f.api(token, "GET", "/audit-events", ""); r.StatusCode != http.StatusOK {
		t.Errorf("audit.read refused: %d", r.StatusCode)
	}
	if r, _ := f.api(token, "GET", "/groups", ""); r.StatusCode != http.StatusForbidden {
		t.Errorf("an ungranted permission was allowed: %d", r.StatusCode)
	}
	if r, _ := f.api(token, "POST", "/users", `{}`); r.StatusCode != http.StatusForbidden {
		t.Errorf("write allowed with read only: %d", r.StatusCode)
	}
	roles, _ := f.db.ListRoles(context.Background())
	found := false
	for _, r := range roles {
		if r.Name == "API key: report bot" {
			found = true
		}
	}
	if !found {
		t.Error("the dedicated role was not created")
	}

	// a duplicate name fails and leaves no stray role behind
	before := len(roles)
	if resp, body = create(url.Values{"name": {"report bot"}, "permissions": {"users.read"}}); resp.StatusCode != http.StatusBadRequest || tokenOf(body) != "" && strings.Contains(body, "created") {
		t.Errorf("duplicate: %d", resp.StatusCode)
	}
	if after, _ := f.db.ListRoles(context.Background()); len(after) != before {
		t.Errorf("%d roles before, %d after a failed key", before, len(after))
	}

	// an existing role works, and so does a key without any permission
	if resp, body = create(url.Values{"name": {"empty"}}); resp.StatusCode != http.StatusOK || tokenOf(body) == "" {
		t.Errorf("no permissions: %d", resp.StatusCode)
	}
	if r, _ := f.api(tokenOf(body), "GET", "/users", ""); r.StatusCode != http.StatusForbidden {
		t.Errorf("a key without permissions can read users: %d", r.StatusCode)
	}
	if resp, _ = create(url.Values{"name": {"both"}, "role_id": {roles[0].ID}, "permissions": {"users.read"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("role and permissions together: %d", resp.StatusCode)
	}
}

func TestDeleteServiceAccountsFromTheUIAndAPI(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	f.login()
	_, page := f.page("/admin/service-accounts")
	csrf := f.hidden(page, "csrf")
	create := func(name string) (id, token string) {
		_, body := f.postForm("/admin/service-accounts", url.Values{"csrf": {csrf}, "name": {name}, "permissions": {"service-accounts.read", "service-accounts.write"}}, false)
		i := strings.Index(body, `class="notice"`)
		i += strings.Index(body[i:], "<code>")
		rest := body[i+len("<code>"):]
		token = rest[:strings.Index(rest, "</code>")]
		accounts, _ := f.db.ListServiceAccounts(ctx)
		for _, a := range accounts {
			if a.Name == name {
				id = a.ID
			}
		}
		return
	}
	id1, token1 := create("first")
	id2, token2 := create("second")
	if id1 == "" || id2 == "" || token1 == "" {
		t.Fatal("setup failed")
	}

	// the page offers Delete, apart from the other actions
	_, page = f.page("/admin/service-accounts")
	if !strings.Contains(page, `action="/admin/service-accounts/delete"`) || !strings.Contains(page, `class="cell-actions"`) || !strings.Contains(page, `link danger`) {
		t.Error("the delete action or the separated actions cell is missing")
	}

	// UI delete
	resp, _ := f.postForm("/admin/service-accounts/delete", url.Values{"csrf": {csrf}, "service_account_id": {id1}}, false)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	if r, _ := f.api(token1, "GET", "/whoami", ""); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("a deleted account's token still works: %d", r.StatusCode)
	}
	if resp, _ = f.postForm("/admin/service-accounts/delete", url.Values{"csrf": {"wrong"}, "service_account_id": {id2}}, false); resp.StatusCode != http.StatusForbidden {
		t.Errorf("without CSRF: %d", resp.StatusCode)
	}
	if resp, _ = f.postForm("/admin/service-accounts/delete", url.Values{"csrf": {csrf}, "service_account_id": {"nope"}}, false); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown account: %d", resp.StatusCode)
	}

	// API delete, including an account deleting itself; afterwards there are none and the console still works
	if r, _ := f.api(token2, "DELETE", "/service-accounts/"+id2, ""); r.StatusCode != http.StatusNoContent {
		t.Errorf("API delete: %d", r.StatusCode)
	}
	if r, _ := f.api(token2, "GET", "/whoami", ""); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("token of the account that deleted itself: %d", r.StatusCode)
	}
	if accounts, _ := f.db.ListServiceAccounts(ctx); len(accounts) != 0 {
		t.Errorf("%d accounts left", len(accounts))
	}
	if r, body := f.page("/admin/service-accounts"); r.StatusCode != http.StatusOK || !strings.Contains(body, "No service accounts") {
		t.Errorf("empty state: %d", r.StatusCode)
	}
	if roles, _ := f.db.ListRoles(ctx); func() bool {
		for _, r := range roles {
			if strings.HasPrefix(r.Name, "API key: ") {
				return true
			}
		}
		return false
	}() {
		t.Error("the keys' dedicated roles were left behind")
	}
}
